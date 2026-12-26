#!/usr/bin/env bash
# Run release-verify.sh against a fake release with stubbed gh, curl and cosign, and check the
# shape of the workflows. Needs no network.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export MARK="$W/binary-ran" GENUINE="$W/genuine"
failed=0

sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

mkdir "$W/stubs" "$W/good" "$W/src"
cat >"$W/stubs/gh" <<'EOF'
#!/usr/bin/env bash
case "$1 $2" in
"api "*) echo 0123456789abcdef0123456789abcdef01234567 ;;
"release view") echo 'false|10' ;;
"attestation verify")
	# Genuine content only, whatever its name.
	f=$3
	d=$( (sha256sum "$f" 2>/dev/null || shasum -a 256 "$f") | cut -d' ' -f1)
	grep -q "^$d" "$GENUINE" || exit 1
	tag=${FAKE_TAG:-v1.0.0}
	while [ $# -gt 0 ]; do
		if [ "$1" = --bundle ]; then
			grep -q genuine "$2" || exit 1
			if grep -q partial "$2" && [ "$f" = sbom.spdx.json ]; then exit 1; fi
			if grep -q othertag "$2"; then tag=v0.9.0; fi
		fi
		shift
	done
	echo "[{\"verificationResult\":{\"signature\":{\"certificate\":{\"subjectAlternativeName\":\"https://github.com/o/r/.github/workflows/release.yml@refs/tags/$tag\"}}}}]" ;;
esac
EOF
cat >"$W/stubs/curl" <<'EOF'
#!/usr/bin/env bash
echo '{"Version":"'"${FAKE_TAG:-v1.0.0}"'","Origin":{"Hash":"0123456789abcdef0123456789abcdef01234567"}}'
EOF
cat >"$W/stubs/cosign" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 1 ]; do [ "$1" != --bundle ] || grep -q genuine "$2" || exit 1; shift; done
grep -q "^$( (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | cut -d' ' -f1)" "$GENUINE"
EOF
chmod +x "$W"/stubs/*

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; *) arch=arm64 ;; esac
cd "$W/src"
printf '#!/bin/sh\ntouch "$MARK"\necho "${FAKE_TAG:-v1.0.0}" 0123456789ab\n' >"quantum-tunnel-$os-$arch"
touch LICENSE NOTICE THIRD_PARTY_NOTICES.md
for p in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
	echo "$p" >PLATFORM # tells the archives apart
	tar -czf "$W/good/quantum-tunnel-1.0.0-$p.tar.gz" ./*
done
cd "$W/good"
echo zip >quantum-tunnel-1.0.0-windows-amd64.zip
echo '{"spdxVersion":"SPDX-2.3","packages":[{}]}' >sbom.spdx.json
echo '{}' >scancode.json
sum ./*.tar.gz ./*.zip sbom.spdx.json scancode.json | sed 's| \./| |' >checksums-sha256.txt
sum ./* >"$GENUINE"
for f in *; do echo genuine >"$f.sigstore.json"; done
echo genuine >provenance.intoto.jsonl

# unlist NAME drops NAME from the checksums; relist recomputes them for the present files.
unlist() { grep -v " $1\$" checksums-sha256.txt >c && mv c checksums-sha256.txt; }
relist() { sum ./*.tar.gz ./*.zip sbom.spdx.json scancode.json | sed 's| \./| |' >checksums-sha256.txt; }

# check NAME ok|reject CHANGE: apply CHANGE to a copy of the good release and verify it.
check() {
	rm -rf "$W/case" "$MARK"
	cp -R "$W/good" "$W/case"
	(cd "$W/case" && eval "$3")
	got=reject
	PATH="$W/stubs:$PATH" "$ROOT/scripts/release-verify.sh" "${FAKE_TAG:-v1.0.0}" o/r --dir "$W/case" >"$W/log" 2>&1 && got=ok
	if [ "$got" != "$2" ]; then echo "FAIL $1: got $got"; cat "$W/log"; failed=1; fi
	if [ "$got" = reject ] && [ -e "$MARK" ]; then echo "FAIL $1: binary ran"; failed=1; fi
}

check "genuine release" ok :
check "archive removed" reject 'rm quantum-tunnel-1.0.0-linux-arm64.tar.gz*; unlist quantum-tunnel-1.0.0-linux-arm64.tar.gz'
check "every archive removed" reject 'rm quantum-tunnel-*; relist 2>/dev/null || true'
check "extra asset" reject 'echo x >install.sh'
check "unlisted SBOM replaced" reject 'unlist sbom.spdx.json; echo "{\"spdxVersion\":\"SPDX-2.3\",\"packages\":[1,2]}" >sbom.spdx.json'
check "SBOM replaced and relisted" reject 'echo "{\"spdxVersion\":\"SPDX-2.3\",\"packages\":[1,2]}" >sbom.spdx.json; relist'
check "archives swapped and relisted" reject 'cd . && mv quantum-tunnel-1.0.0-linux-amd64.tar.gz t; mv quantum-tunnel-1.0.0-linux-arm64.tar.gz quantum-tunnel-1.0.0-linux-amd64.tar.gz; mv t quantum-tunnel-1.0.0-linux-arm64.tar.gz; relist'
check "license scan replaced and relisted" reject 'echo "[]" >scancode.json; relist'
check "license scan unsigned" reject 'rm scancode.json.sigstore.json'
check "signature bundle removed" reject 'rm sbom.spdx.json.sigstore.json'
check "signature bundle replaced" reject 'echo bad >checksums-sha256.txt.sigstore.json'
check "provenance bundle replaced" reject 'echo bad >provenance.intoto.jsonl'
check "signature on an unsigned asset" reject 'echo genuine >provenance.intoto.jsonl.sigstore.json'
check "provenance bundle from another tag" reject 'echo genuine othertag >provenance.intoto.jsonl'
check "provenance bundle lacks the SBOM" reject 'echo genuine partial >provenance.intoto.jsonl'
# logged NAME TEXT: the last check's output holds TEXT.
logged() { grep -q "$2" "$W/log" || { echo "FAIL $1: no '$2' in the output"; failed=1; }; }
check "no provenance bundle" ok 'rm provenance.intoto.jsonl'
logged "no provenance bundle" '^NOTE  no provenance.intoto.jsonl'
export COSIGN=no-such-cosign
check "genuine release, no cosign" ok :
logged "genuine release, no cosign" 'verified; cosign bundles not checked'
check "provenance bundle lacks the SBOM, no cosign" reject 'echo genuine partial >provenance.intoto.jsonl'
unset COSIGN
# old TAG: the release as that version published it, under its own version number.
old() {
	rm -f scancode.json.sigstore.json # signed from v0.0.45
	for f in quantum-tunnel-1.0.0-*; do mv "$f" "${f/1.0.0/${1#v}}"; done
	sum ./*.tar.gz ./*.zip $(ls sbom.spdx.json 2>/dev/null) | sed 's| \./| |' >checksums-sha256.txt
	sum checksums-sha256.txt >>"$GENUINE"
}
FAKE_TAG=v0.0.16 check "release before signature bundles and SBOM" ok 'rm ./*.sigstore.json sbom.spdx.json provenance.intoto.jsonl; old v0.0.16'
FAKE_TAG=v0.0.44 check "release before the signed license scan" ok 'old v0.0.44'
FAKE_TAG=v0.0.27 check "release before the SBOM" ok 'rm sbom.spdx.json*; old v0.0.27'
FAKE_TAG=v0.0.28 check "SBOM removed" reject 'rm sbom.spdx.json*; old v0.0.28'
FAKE_TAG=v0.0.17 check "bundles removed" reject 'rm ./*.sigstore.json; old v0.0.17'

# CASES

# Workflow checks pass only when grep finds nothing (exit 1). A match or an error fails.
no_match() {
	rc=0
	grep -qE "$1" "${@:2}" || rc=$?
	[ "$rc" -eq 1 ]
}
# Every tool a workflow installs names a version.
pinned() { no_match '(go (run|install)|pip install)[^#]*@latest' "$1"/*.yml; }
# wf ok|reject CHECK DIR
wf() {
	got=reject
	"$2" "$3" 2>/dev/null && got=ok
	if [ "$got" != "$1" ]; then echo "FAIL $2 $3: got $got"; failed=1; fi
}
mkdir "$W/bad"
printf '  release:\n    - name: Build release binaries\n    - uses: actions/download-artifact\n    - uses: anchore/sbom-action\n    - run: go run x/y@latest\n  publish-docker:\n' >"$W/bad/release.yml"
wf ok pinned "$ROOT/.github/workflows"
wf reject pinned "$W/bad"
wf reject pinned "$W/absent"

# The job that signs runs no downloaded scanner: the SBOM comes from a read-only job.
signer_clean() {
	job=$(sed -n '/^  release:/,/^  publish-docker:/p' "$1/release.yml") && [ -n "$job" ] &&
		no_match 'anchore/' <<<"$job"
}
wf ok signer_clean "$ROOT/.github/workflows"
wf reject signer_clean "$W/bad"
wf reject signer_clean "$W/absent"

# Another job's artifact lands outside the source tree, after the build.
downloads_outside() {
	awk '/^  release:/ { on = 1 } /^  publish-docker:/ { on = 0 }
		!on { next }
		/name: Build release binaries/ { built = 1 }
		/actions\/download-artifact@/ { n++; if (!built) bad = 1 }
		/path: \$\{\{ runner\.temp \}\}/ { temp++ }
		END { exit !(n > 0 && n == temp && !bad) }' "$1/release.yml"
}
wf ok downloads_outside "$ROOT/.github/workflows"
wf reject downloads_outside "$W/bad"
wf reject downloads_outside "$W/absent"

[ "$failed" -eq 0 ] && echo "release tests passed"
