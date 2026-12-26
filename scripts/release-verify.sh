#!/usr/bin/env bash
# Verify a published release from the outside: download its assets into a fresh directory and
# check them the way a user would.
#
#   scripts/release-verify.sh v0.0.31 [owner/repo]
#   scripts/release-verify.sh v0.0.31 --dir DIR     check assets already downloaded into DIR
#
# Checks: every asset matches checksums-sha256.txt and every archive is listed in it; each
# archive, the checksum file and the SBOM have a build provenance attestation whose workflow
# identity names this tag; the SBOM parses; the Go module proxy resolves the tag to the tagged commit; the archive for this
# platform carries LICENSE, NOTICE and the third-party notices and its binary reports the tag
# and the tagged commit. The provenance bundle, when the release has one,
# must cover every signed asset. The cosign bundles are checked when cosign is on the PATH, and the
# last line says so when they were not. scancode.json is signed from v0.0.45 and not verified before that. Needs gh (logged in), curl,
# python3 and tar. Exits non-zero on the
# first class of failure it cannot excuse; it prints every check it ran.
set -uo pipefail

TAG=${1:-}
[ -n "$TAG" ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
shift
REPO=sara-star-quant/Quantum-Go
DIR=
while [ $# -gt 0 ]; do
	case "$1" in
	--dir) DIR=${2:?--dir needs a path}; shift ;;
	*/*) REPO=$1 ;;
	*) echo "unknown argument: $1" >&2; exit 2 ;;
	esac
	shift
done
VER=${TAG#v}
MODULE=$(printf '%s' "github.com/$REPO" | tr '[:upper:]' '[:lower:]')

for tool in gh curl python3 tar; do
	command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool not found in PATH" >&2; exit 2; }
done

failed=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failed=$((failed + 1)); }

if [ -z "$DIR" ]; then
	DIR=$(mktemp -d)
	trap 'rm -rf "$DIR"' EXIT
	gh release download "$TAG" -R "$REPO" -D "$DIR" >/dev/null 2>&1 || { echo "error: cannot download $TAG from $REPO" >&2; exit 2; }
fi
cd "$DIR" || exit 2

sha_check() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum -c "$1" 2>&1; else shasum -a 256 -c "$1" 2>&1; fi
}

# The commit the tag points at, from the API, not from a local clone.
COMMIT=$(gh api "repos/$REPO/commits/$TAG" --jq .sha 2>/dev/null)
if [ -n "$COMMIT" ]; then pass "tag $TAG resolves to ${COMMIT:0:12}"; else fail "tag $TAG does not resolve"; fi

# Release page: published, not a draft, with notes.
meta=$(gh release view "$TAG" -R "$REPO" --json isDraft,body -q '"\(.isDraft)|\(.body|length)"' 2>/dev/null)
case "$meta" in
false\|0) fail "release notes are empty" ;;
false\|*) pass "release is published with notes" ;;
*) fail "release page unreadable or still a draft ($meta)" ;;
esac

# The release holds these assets and no others. A signature bundle goes with a signed asset.
archives=
for p in linux-amd64.tar.gz linux-arm64.tar.gz darwin-amd64.tar.gz darwin-arm64.tar.gz windows-amd64.zip; do
	archives="$archives quantum-tunnel-$VER-$p"
done
for f in $archives; do
	[ -f "$f" ] || fail "$f is missing"
done
# Signature bundles ship from v0.0.17 and the SBOM from v0.0.28.
since() { [ "$(printf '%s\n' "$1" "$VER" | sort -V | head -1)" = "$1" ]; }
signed="$archives checksums-sha256.txt"
if since 0.0.28 || [ -e sbom.spdx.json ]; then signed="$signed sbom.spdx.json"; fi
if since 0.0.45; then signed="$signed scancode.json"; fi
allowed="$signed provenance.intoto.jsonl scancode.json"
for f in $signed; do allowed="$allowed $f.sigstore.json"; done
for f in *; do
	[ -f "$f" ] || continue
	case " $allowed " in
	*" $f "*) ;;
	*) fail "unexpected asset $f" ;;
	esac
done
since 0.0.45 || [ ! -f scancode.json ] || echo "NOTE  scancode.json is not signed or attested, not verified"

# Checksums: every listed file verifies, and every archive is listed.
if [ -f checksums-sha256.txt ]; then
	if out=$(sha_check checksums-sha256.txt); then pass "all listed assets match checksums-sha256.txt"; else fail "checksum mismatch: $(printf '%s' "$out" | grep -v ': OK$' | head -3 | tr '\n' ' ')"; fi
	for f in $signed; do
		[ "$f" != checksums-sha256.txt ] && [ -e "$f" ] || continue
		if grep -q " $f\$" checksums-sha256.txt; then pass "$f is listed"; else fail "$f is not in checksums-sha256.txt"; fi
	done
else
	fail "checksums-sha256.txt is missing"
fi

# The workflow identity of a verified attestation, empty when there is none.
identity() {
	gh attestation verify "$@" -R "$REPO" --format json 2>/dev/null | python3 -I -c '
import sys, json
try:
    d = json.load(sys.stdin)
    print(d[0]["verificationResult"]["signature"]["certificate"]["subjectAlternativeName"])
except Exception:
    pass'
}

# Attestation per signed asset: the signing workflow must be release.yml at this tag. The
# attested checksum file is what binds each asset to its name.
for f in $signed; do
	[ -e "$f" ] || continue
	id=$(identity "$f")
	case "$id" in
	*"/.github/workflows/release.yml@refs/tags/$TAG") pass "$f attested by release.yml at $TAG" ;;
	"") fail "$f has no verifiable attestation" ;;
	*) fail "$f attested by an unexpected identity: $id" ;;
	esac
done

# The cosign bundle beside each signed asset. The provenance bundle ships with the release too.
# Without cosign the provenance bundle stands in for the cosign bundles.
cosign=${COSIGN:-cosign}
for f in $signed; do
	[ -e "$f" ] || continue
	if [ ! -f "$f.sigstore.json" ]; then
		since 0.0.17 || continue
		fail "$f.sigstore.json is missing"
	elif ! command -v "$cosign" >/dev/null 2>&1; then
		echo "SKIP  cosign not found, $f.sigstore.json not verified"
	elif "$cosign" verify-blob --bundle "$f.sigstore.json" \
		--certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com "$f" >/dev/null 2>&1; then
		pass "$f signature bundle verifies"
	else
		fail "$f signature bundle does not verify"
	fi
done
# The workflow publishes without it when the attest step leaves no bundle, so absence is not a failure.
if [ -f provenance.intoto.jsonl ]; then
	for f in $signed; do
		[ -e "$f" ] || continue
		case "$(identity "$f" --bundle provenance.intoto.jsonl)" in
		*"/.github/workflows/release.yml@refs/tags/$TAG") pass "provenance.intoto.jsonl covers $f" ;;
		*) fail "provenance.intoto.jsonl does not verify $f" ;;
		esac
	done
else
	echo "NOTE  no provenance.intoto.jsonl in this release"
fi

# SBOM.
if [ -f sbom.spdx.json ]; then
	if n=$(python3 -I -c '
import json
d = json.load(open("sbom.spdx.json"))
assert d["spdxVersion"].startswith("SPDX-")
assert len(d["packages"]) > 0
print(len(d["packages"]))' 2>/dev/null); then pass "SBOM parses ($n packages)"; else fail "SBOM does not parse"; fi
elif since 0.0.28; then
	fail "sbom.spdx.json is missing"
fi

# Go module proxy: the tag resolves, to the tagged commit.
info=$(curl -fsS "https://proxy.golang.org/$MODULE/@v/$TAG.info" 2>/dev/null)
got=$(printf '%s' "$info" | python3 -I -c '
import sys, json
try:
    d = json.load(sys.stdin)
    print(d["Version"] + " " + d.get("Origin", {}).get("Hash", ""))
except Exception:
    pass')
if [ "$got" = "$TAG $COMMIT" ]; then pass "Go proxy resolves $TAG to the tagged commit"; else fail "Go proxy answer '$got' does not match '$TAG $COMMIT'"; fi

# The archive for this platform: contents, and the binary's own report.
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; arm64 | aarch64) arch=arm64 ;; *) arch=unknown ;; esac
archive="quantum-tunnel-$VER-$os-$arch.tar.gz"
if [ "$failed" -ne 0 ]; then
	# Never run a binary from a release that already failed a check: the asset may be the tampered one.
	echo "SKIP  binary not run: $failed check(s) failed above"
elif [ -f "$archive" ]; then
	rm -rf unpacked && mkdir unpacked && tar -xzf "$archive" -C unpacked
	for f in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do
		if [ -f "unpacked/$f" ]; then pass "$archive carries $f"; else fail "$archive lacks $f"; fi
	done
	bin="unpacked/quantum-tunnel-$os-$arch"
	if [ -f "$bin" ]; then
		chmod +x "$bin"
		report=$("$bin" version 2>&1)
		case "$report" in *"$TAG"*) pass "binary reports $TAG" ;; *) fail "binary does not report $TAG: $(printf '%s' "$report" | head -1)" ;; esac
		case "$report" in *"${COMMIT:0:12}"*) pass "binary reports commit ${COMMIT:0:12}" ;; *) fail "binary does not report commit ${COMMIT:0:12}" ;; esac
		if command -v go >/dev/null 2>&1; then
			if go version -m "$bin" 2>/dev/null | grep -q 'vcs.modified=true'; then fail "binary was built from a modified tree"; else pass "binary was not built from a modified tree"; fi
		fi
	else
		fail "no binary inside $archive"
	fi
else
	echo "SKIP  no archive for $os/$arch, binary not run"
fi

# A pass says what it left out.
unchecked=
if since 0.0.17 && ! command -v "$cosign" >/dev/null 2>&1; then unchecked="; cosign bundles not checked (cosign not found)"; fi
if [ "$failed" -eq 0 ]; then echo "release $TAG verified$unchecked"; else echo "release $TAG: $failed check(s) failed"; fi
[ "$failed" -eq 0 ]
