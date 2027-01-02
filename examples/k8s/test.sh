#!/usr/bin/env bash
# Runs the two manifests in the current cluster and checks what the documentation claims.
# Needs the image quantum-go:kind in the cluster. It creates and deletes the namespace pq-test.
set -euo pipefail
cd "$(dirname "$0")"

k() { kubectl -n pq-test "$@"; }
fail() {
  echo "FAIL: $*" >&2
  k get pods -o wide >&2 || true
  for app in pq-server pq-client; do k logs "deploy/$app" -c pq-forward --tail=40 >&2 || true; done
  exit 1
}
key() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
set_key() { k create secret generic pq-psk --from-literal=psk.hex="$1" --dry-run=client -o yaml | k apply -f - >/dev/null; }
# Waits for the rollout and for the replaced pod to be gone, so a command reaches the new one.
up() {
  local d
  for d in "$@"; do
    k rollout status "deploy/$d" --timeout=180s || fail "$d is not ready"
    for _ in $(seq 1 120); do
      [[ "$(k get pod -l "app=$d" -o name | wc -l)" -eq 1 ]] && continue 2
      sleep 1
    done
    fail "$d still has more than one pod"
  done
}
# What the application receives over one connection.
fetch() { k exec deploy/pq-client -c app -- sh -c 'nc -w 30 127.0.0.1 8080 </dev/null' 2>/dev/null || true; }
whole() { [[ "$(tail -n 1 <<<"$1")" == END ]]; }
# The download started and then ended short of its last line.
cut_short() { [[ "$(head -n 1 <<<"$1")" == 1 ]] && ! whole "$1"; }
# Starts a download, deletes the server pod once the first line has arrived and leaves what
# arrived in $got.
download_across_delete() {
  local out pod reader
  out=$(mktemp)
  pod=$(k get pod -l app=pq-server -o name)
  fetch >"$out" &
  reader=$!
  for _ in $(seq 1 120); do [[ -s "$out" ]] && break; sleep 0.5; done
  [[ -s "$out" ]] || fail "no download to interrupt"
  k delete "$pod" --wait=false >/dev/null
  wait "$reader"
  got=$(cat "$out")
  rm -f "$out"
}
# Mounts the key in the stand-in container too, which unlike the forwarder has a shell.
watch_key() { k patch deploy "$1" --type=json -p '[{"op":"add","path":"/spec/template/spec/containers/0/volumeMounts","value":[{"name":"psk","mountPath":"/psk"}]}]' >/dev/null; }
await_key() {
  for _ in $(seq 1 180); do
    [[ "$(k exec "deploy/$1" -c "$2" -- cat /psk/psk.hex 2>/dev/null)" == "$3" ]] && return
    sleep 1
  done
  fail "the mounted key in $1 never changed"
}
fresh_server() {
  k delete deploy pq-server --wait=true >/dev/null
  k wait --for=delete pod -l app=pq-server --timeout=120s >/dev/null
  k apply -f server.yaml >/dev/null
}

kubectl delete namespace pq-test --ignore-not-found --wait=true >/dev/null
kubectl create namespace pq-test >/dev/null
first=$(key)
set_key "$first"
k apply -f server.yaml -f client.yaml >/dev/null
watch_key pq-server
watch_key pq-client
up pq-server pq-client
echo "ok: both pods are ready, so the probes reach the forwarders on the pod address"

whole "$(fetch)" || fail "no answer through the tunnel"
echo "ok: the application reaches the service through the tunnel"

second=$(key)
set_key "$second"
await_key pq-server service "$second"
await_key pq-client app "$second"
whole "$(fetch)" || fail "a secret update alone changed the key in use"
echo "ok: a secret update alone changes nothing"
k rollout restart deploy/pq-client >/dev/null
up pq-client
whole "$(fetch)" && fail "a client with a different key got through"
k logs deploy/pq-server -c pq-forward | grep -q "handshake refused" || fail "the server did not refuse the handshake"
echo "ok: the server refuses a client with a different key"
k rollout restart deploy/pq-server >/dev/null
up pq-server
whole "$(fetch)" || fail "no answer after both sides restarted on the new key"
echo "ok: a rollout restart of both sides takes the new key"

# With no drain at all, a download survives only if the sidecar is told to stop after the service
# has finished.
fresh_server
k patch deploy pq-server --type=json -p '[{"op":"replace","path":"/spec/template/spec/initContainers/0/args/10","value":"0s"}]' >/dev/null
up pq-server
download_across_delete
whole "$got" || fail "deleting the server pod cut a download: the sidecar did not outlast the service"
echo "ok: the sidecar stops after the service, so a download in progress completes"
up pq-server

# Control: the same forwarder as an ordinary container is stopped along with the service.
k get deploy pq-server -o json |
  jq 'del(.metadata.resourceVersion) | .spec.template.spec |= (.containers += [.initContainers[0] | del(.restartPolicy)] | del(.initContainers))' |
  k replace -f - >/dev/null
up pq-server
download_across_delete
cut_short "$got" || fail "the download was not cut without a native sidecar, so the case above proves nothing"
echo "ok: as an ordinary container the same forwarder cuts it"

# Control for the grace period: only it changes, and it is shorter than the service needs.
fresh_server
k patch deploy pq-server --type=json -p '[{"op":"replace","path":"/spec/template/spec/terminationGracePeriodSeconds","value":5}]' >/dev/null
up pq-server
download_across_delete
cut_short "$got" || fail "a grace period shorter than the shutdown did not cut the download"
echo "ok: a grace period shorter than the shutdown cuts it"

kubectl delete namespace pq-test --wait=false >/dev/null
