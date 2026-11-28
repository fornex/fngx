#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Installs or upgrades the plugin from an unpacked release archive (I-1):
# builds nginx with build/nginx/build.sh (I-2), puts the program in
# /usr/local/sbin and runs "<product> install". With --uninstall it runs
# "<product> uninstall" and removes the program.
#
# Run as root from the unpacked archive. See docs/install.md.

set -Eeuo pipefail
umask 022
trap 'printf "error: %s failed at line %s (exit %s)\n" "${BASH_COMMAND%% *}" "$LINENO" "$?" >&2' ERR

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRODUCT="fngx"
BIN="/usr/local/sbin/$PRODUCT"

usage() {
	cat <<EOF
Usage: $(basename "$0") [options] [-- install options]
       $(basename "$0") --uninstall

Options:
  --skip-build           do not build nginx (it must already be built)
  --nginx-version X.Y.Z  nginx version to build (see build/nginx/build.sh)
  --uninstall            run "$PRODUCT uninstall", then remove $BIN
  -h, --help             show this help

Options after -- go to "$PRODUCT install", for example:
  $(basename "$0") -- -check
  $(basename "$0") -- -source /root/cpanel-data.json
EOF
}

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '==> %s\n' "$*" >&2; }

SKIP_BUILD=0
UNINSTALL=0
BUILD_ARGS=()
while [ $# -gt 0 ]; do
	case "$1" in
	--skip-build) SKIP_BUILD=1 ;;
	--nginx-version)
		[ $# -ge 2 ] || die "--nginx-version needs a value"
		BUILD_ARGS+=(--nginx-version "$2")
		shift
		;;
	--uninstall) UNINSTALL=1 ;;
	-h | --help) usage; exit 0 ;;
	--) shift; break ;;
	*) usage >&2; die "unknown option: $1" ;;
	esac
	shift
done

[ "$(id -u)" -eq 0 ] || die "run as root"
[ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported"

if [ "$UNINSTALL" -eq 1 ]; then
	[ -x "$BIN" ] || die "$BIN not found; nothing to uninstall"
	"$BIN" uninstall
	rm -f -- "$BIN"
	log "removed $BIN"
	exit 0
fi

[ -f "$SCRIPT_DIR/$PRODUCT" ] || die "$SCRIPT_DIR/$PRODUCT not found: run this script from the unpacked release archive"

# "install" needs the cPanel data; find out before a build of several
# minutes, not after it.
CHECK_ONLY=0
HAVE_SOURCE=0
for a in "$@"; do
	case "$a" in
	-check | --check) CHECK_ONLY=1 ;;
	-source | --source | -source=* | --source=*) HAVE_SOURCE=1 ;;
	esac
done
if [ "$CHECK_ONLY" -eq 1 ]; then
	exec "$SCRIPT_DIR/$PRODUCT" install -skip-nginx-check "$@"
fi
[ "$HAVE_SOURCE" -eq 1 ] || die "give the cPanel data after --: -- -source FILE (reading cPanel directly is not implemented yet)"

# Read-only checks first, with the same options as the installation, so a
# server that cannot take the plugin is not given a compiler and a build.
log "checking the server"
"$SCRIPT_DIR/$PRODUCT" install -check -skip-nginx-check "$@" || die "the checks failed; nothing was changed"

if [ "$SKIP_BUILD" -eq 0 ]; then
	log "building nginx (several minutes)"
	"$SCRIPT_DIR/build/nginx/build.sh" "${BUILD_ARGS[@]}"
fi

log "installing $BIN"
install -m 0755 -o root -g root -- "$SCRIPT_DIR/$PRODUCT" "$BIN.new"
mv -f -- "$BIN.new" "$BIN"

exec "$BIN" install "$@"
