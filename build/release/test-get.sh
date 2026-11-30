#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Tests get.sh against a release laid out in a local directory, the way
# GitHub serves it (download/VERSION/FILE), with a stand-in for gh.
#
# Usage: build/release/test-get.sh ARCHIVE VERSION
# ARCHIVE is the file "make dist VERSION=VERSION" made. Run as root to
# include the test that get.sh hands its arguments to install.sh.

set -Eeuo pipefail

[ $# -eq 2 ] || { echo "usage: $0 ARCHIVE VERSION" >&2; exit 2; }
ARCHIVE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
VERSION="$2"
GET="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/get.sh"
NAME="$(basename "$ARCHIVE" .tar.gz)"

W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
REL="$W/releases/download/$VERSION"
mkdir -p "$REL" "$W/bin"
cp "$ARCHIVE" "$REL/"
echo "{}" > "$REL/fngx-$VERSION.sigstore.json"
(cd "$REL" && sha256sum "$NAME.tar.gz" > SHA256SUMS)

# Stand-in for gh: records its arguments, exits with $GH_EXIT.
cat > "$W/bin/gh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$GH_LOG"
exit "${GH_EXIT:-0}"
EOF
chmod +x "$W/bin/gh"
export GH_LOG="$W/gh.log"

# PATH without gh, keeping the tools get.sh needs.
NOGH="$W/nogh"
mkdir -p "$NOGH"
for c in bash curl sha256sum tar gzip awk grep mktemp uname id rm mv mkdir dirname basename cat; do
	ln -s "$(command -v "$c")" "$NOGH/$c"
done

pass=0
fail=0
ok() { echo "PASS: $*"; pass=$((pass + 1)); }
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }

get() {
	FNGX_RELEASES_URL="file://$W/releases" "$GET" "$@"
}

# 1. Download, checksum, attestation (gh present), unpack.
out="$W/out1"
if PATH="$W/bin:$PATH" GH_EXIT=0 get --version "$VERSION" --dir "$out" --download-only &&
	[ -x "$out/$NAME/install.sh" ] && [ -x "$out/$NAME/fngx" ]; then
	ok "download, check and unpack"
else
	bad "download, check and unpack"
fi
if grep -qx -- "--source-ref" "$GH_LOG" && grep -qx "refs/tags/$VERSION" "$GH_LOG" &&
	grep -qx "fornex/fngx/.github/workflows/release.yml" "$GH_LOG"; then
	ok "gh called with the tag and the workflow"
else
	bad "gh arguments: $(tr '\n' ' ' < "$GH_LOG")"
fi
if [ -z "$(find "$out" -maxdepth 1 -name '.fngx-get.*')" ]; then
	ok "temporary directory removed"
else
	bad "temporary directory left in $out"
fi
if "$out/$NAME/fngx" version 2>/dev/null | grep -q "^fngx $VERSION "; then
	ok "fngx version prints $VERSION"
elif [ "$(uname -s)" != Linux ]; then
	echo "SKIP: fngx version (not Linux)"
else
	bad "fngx version: $("$out/$NAME/fngx" version 2>&1)"
fi

# 2. The version without "v" is accepted.
if PATH="$W/bin:$PATH" get --version "${VERSION#v}" --dir "$W/out2" --download-only; then
	ok "version without v"
else
	bad "version without v"
fi

# 3. A failed attestation stops it before unpacking.
if PATH="$W/bin:$PATH" GH_EXIT=1 get --version "$VERSION" --dir "$W/out3" --download-only 2>/dev/null; then
	bad "failed attestation accepted"
elif [ -e "$W/out3/$NAME" ]; then
	bad "unpacked despite a failed attestation"
else
	ok "failed attestation rejected"
fi

# 4. Without gh: works, unless --require-attestation.
if PATH="$NOGH" get --version "$VERSION" --dir "$W/out4" --download-only; then
	ok "no gh: checksum only"
else
	bad "no gh: checksum only"
fi
if PATH="$NOGH" get --version "$VERSION" --dir "$W/out5" --download-only --require-attestation 2>/dev/null; then
	bad "--require-attestation without gh accepted"
else
	ok "--require-attestation without gh rejected"
fi

# 5. A changed archive is rejected.
cp "$REL/$NAME.tar.gz" "$W/orig.tar.gz"
printf 'x' >> "$REL/$NAME.tar.gz"
if PATH="$NOGH" get --version "$VERSION" --dir "$W/out6" --download-only 2>/dev/null; then
	bad "changed archive accepted"
else
	ok "changed archive rejected"
fi
cp "$W/orig.tar.gz" "$REL/$NAME.tar.gz"

# 6. Bad versions and missing releases.
for v in "v1.2" "v1.2.3/../x" "latest" "v01.2.3"; do
	if PATH="$NOGH" get --version "$v" --dir "$W/out7" --download-only 2>/dev/null; then
		bad "version $v accepted"
	else
		ok "version $v rejected"
	fi
done
if PATH="$NOGH" get --version v9.9.9 --dir "$W/out8" --download-only 2>/dev/null; then
	bad "missing release accepted"
else
	ok "missing release rejected"
fi

# 7. Without --download-only the remaining arguments reach install.sh: an
# unknown option makes install.sh print its usage and fail.
if [ "$(id -u)" -eq 0 ]; then
	log="$W/install.log"
	if PATH="$NOGH" get --version "$VERSION" --dir "$W/out9" --no-such-option > "$log" 2>&1; then
		bad "install.sh accepted an unknown option"
	elif grep -q "unknown option: --no-such-option" "$log" && grep -q "Usage: install.sh" "$log"; then
		ok "arguments passed to install.sh"
	else
		bad "install.sh not run: $(cat "$log")"
	fi
else
	echo "SKIP: install.sh hand-over (needs root)"
fi

echo "passed: $pass, failed: $fail"
[ "$fail" -eq 0 ]
