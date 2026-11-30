#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Downloads a release from GitHub, checks it and installs or upgrades the
# plugin (I-1, I-3):
#
#   1. downloads the release archive and SHA256SUMS;
#   2. checks the archive's SHA-256; with the GitHub CLI (gh) installed, also
#      checks that the release workflow of this repository built it from
#      the release tag (GitHub artifact attestation);
#   3. unpacks it into DIR/<product>-VERSION-linux-amd64;
#   4. runs install.sh from there with the remaining arguments.
#
# Run as root. See docs/install.md.

set -Eeuo pipefail
umask 022
trap 'printf "error: %s failed at line %s (exit %s)\n" "${BASH_COMMAND%% *}" "$LINENO" "$?" >&2' ERR

PRODUCT="fngx"
REPO="fornex/fngx"
WORKFLOW=".github/workflows/release.yml"
# Overridable for tests only, for example with a file:// URL.
RELEASES_URL="${FNGX_RELEASES_URL:-https://github.com/$REPO/releases}"

usage() {
	cat <<EOF
Usage: $(basename "$0") [options] [install.sh options] [-- install options]

Options:
  --version vX.Y.Z      release to install (default: the latest release;
                        pre-releases such as v0.1.0-rc.1 need this option)
  --dir DIR             where to unpack the archive (default: /usr/local/src)
  --download-only       download, check and unpack; do not run install.sh
  --require-attestation fail if gh is not installed to check the attestation
  -h, --help            show this help

Other options go to install.sh unchanged, for example:
  $(basename "$0") -- -check        only check the server
  $(basename "$0") --skip-build     upgrade the program, keep the built nginx
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*" >&2; }

VERSION=""
DIR="/usr/local/src"
DOWNLOAD_ONLY=0
REQUIRE_ATTESTATION=0
PASS=()
while [ $# -gt 0 ]; do
	case "$1" in
	--version)
		[ $# -ge 2 ] || die "--version needs a value"
		VERSION="$2"
		shift
		;;
	--dir)
		[ $# -ge 2 ] || die "--dir needs a value"
		DIR="$2"
		shift
		;;
	--download-only) DOWNLOAD_ONLY=1 ;;
	--require-attestation) REQUIRE_ATTESTATION=1 ;;
	-h | --help) usage; exit 0 ;;
	--) PASS+=("$@"); break ;;
	*) PASS+=("$1") ;;
	esac
	shift
done

if [ "$DOWNLOAD_ONLY" -eq 0 ]; then
	[ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported"
	[ "$(id -u)" -eq 0 ] || die "run as root (or use --download-only)"
fi
for c in curl sha256sum tar; do
	command -v "$c" >/dev/null || die "$c not found"
done

# A semantic version with a "v": v1.2.3 or v1.2.3-rc.1. It also keeps the
# value safe to use in URLs and file names.
SEMVER='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'

if [ -z "$VERSION" ]; then
	# github.com/OWNER/REPO/releases/latest redirects to .../releases/tag/TAG
	# of the latest release that is neither a draft nor a pre-release.
	log "looking up the latest release"
	url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$RELEASES_URL/latest")" ||
		die "cannot look up the latest release; give --version"
	VERSION="${url##*/tag/}"
	[ "$VERSION" != "$url" ] || die "no published release found; give --version (pre-releases are not \"latest\")"
fi
case "$VERSION" in
[0-9]*) VERSION="v$VERSION" ;;
esac
[[ "$VERSION" =~ $SEMVER ]] || die "not a release version: $VERSION (expected vX.Y.Z or vX.Y.Z-rc.N)"

NAME="$PRODUCT-$VERSION-linux-amd64"
ARCHIVE="$NAME.tar.gz"
BUNDLE="$PRODUCT-$VERSION.sigstore.json"

if ! mkdir -p -- "$DIR" 2>/dev/null || [ ! -w "$DIR" ]; then
	die "cannot write to $DIR; choose another with --dir"
fi
DIR="$(cd -- "$DIR" && pwd)"
TMP="$(mktemp -d "$DIR/.$PRODUCT-get.XXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT

fetch() {
	curl -fsSL --retry 3 -o "$TMP/$1" "$RELEASES_URL/download/$VERSION/$1" ||
		die "cannot download $1 of $VERSION"
}

log "downloading $ARCHIVE"
fetch "$ARCHIVE"
fetch SHA256SUMS

log "checking the SHA-256 checksum"
expected="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*" f { print $1 }' "$TMP/SHA256SUMS")"
[ "$(printf '%s\n' "$expected" | grep -c .)" -eq 1 ] || die "SHA256SUMS has no single line for $ARCHIVE"
actual="$(sha256sum "$TMP/$ARCHIVE" | awk '{ print $1 }')"
[ "$actual" = "$expected" ] || die "checksum mismatch for $ARCHIVE: the download is damaged or was changed"

if command -v gh >/dev/null; then
	log "checking the attestation with gh"
	fetch "$BUNDLE"
	# With --bundle, gh needs no GitHub login; it still fetches the
	# Sigstore trusted root over the network.
	gh attestation verify "$TMP/$ARCHIVE" --bundle "$TMP/$BUNDLE" \
		--repo "$REPO" --signer-workflow "$REPO/$WORKFLOW" \
		--source-ref "refs/tags/$VERSION" >/dev/null ||
		die "the attestation check of $ARCHIVE failed (see gh's message above); do not install it"
elif [ "$REQUIRE_ATTESTATION" -eq 1 ]; then
	die "gh (GitHub CLI) is not installed; cannot check the attestation"
else
	log "gh is not installed: attestation not checked (the checksum was); see docs/install.md"
fi

log "unpacking into $DIR/$NAME"
tar -xzf "$TMP/$ARCHIVE" -C "$TMP" --no-same-owner
[ -f "$TMP/$NAME/install.sh" ] || die "$ARCHIVE has no $NAME/install.sh"
rm -rf -- "${DIR:?}/$NAME"
mv -- "$TMP/$NAME" "$DIR/$NAME"
rm -rf -- "$TMP"

if [ "$DOWNLOAD_ONLY" -eq 1 ]; then
	log "done; to install: cd $DIR/$NAME && ./install.sh"
	exit 0
fi

cd -- "$DIR/$NAME"
exec ./install.sh ${PASS[@]+"${PASS[@]}"}
