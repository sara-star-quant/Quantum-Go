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
# Starts a download, deletes the server pod in the middle of it and prints what arrived.
fetch_across_delete() {
  local out pod
  out=$(mktemp)
  pod=$(k get pod -l app=pq-server -o name)
  fetch >"$out" &
  local reader=$!
  sleep 4
  k delete "$pod" --wait=false >/dev/null
  wait "$reader"
  cat "$out"
  rm -f "$out"
}

kubectl delete namespace pq-test --ignore-not-found --wait=true >/dev/null
kubectl create namespace pq-test >/dev/null
first=$(key)
set_key "$first"
k apply -f server.yaml -f client.yaml >/dev/null
up pq-server pq-client
echo "ok: both pods are ready, so the probes reach the forwarders on the pod address"

whole "$(fetch)" || fail "no answer through the tunnel"
echo "ok: the application reaches the service through the tunnel"

set_key "$(key)"
sleep 120 # long enough for the kubelet to refresh the mounted file
whole "$(fetch)" || fail "a secret update alone changed the key in use"
echo "ok: a secret update alone changes nothing"
k rollout restart deploy/pq-client >/dev/null
up pq-client
whole "$(fetch)" && fail "a client with a different key got through"
echo "ok: a client with a different key is refused"
k rollout restart deploy/pq-server >/dev/null
up pq-server
whole "$(fetch)" || fail "no answer after both sides restarted on the new key"
echo "ok: a rollout restart of both sides takes the new key"

whole "$(fetch_across_delete)" || fail "deleting the server pod cut a download in progress"
echo "ok: a download in progress survives deletion of the server pod"
up pq-server

# The control for the case above: with no time to finish, the same deletion must cut it.
k patch deploy pq-server --type=json -p '[{"op":"replace","path":"/spec/template/spec/terminationGracePeriodSeconds","value":2},{"op":"remove","path":"/spec/template/spec/containers/0/lifecycle"}]' >/dev/null
up pq-server
whole "$(fetch_across_delete)" && fail "the download survived without a grace period, so the case above proves nothing"
echo "ok: without a grace period the same deletion cuts the download"

kubectl delete namespace pq-test --wait=false >/dev/null
