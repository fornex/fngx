#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build nginx with build.sh and run smoke-test.sh inside a clean container.
# This is the test bed for the supported OS images (requirement I-2).
#
# Usage: run-in-container.sh IMAGE [build.sh options...]
#   IMAGE: almalinux:8, almalinux:9, almalinux:10, ubuntu:22.04 or ubuntu:24.04
#
# Environment:
#   PLATFORM  container platform (default: linux/amd64, the target arch)
#   ENGINE    container engine (default: docker; podman also works)
#   PRODUCT   product name passed to build.sh and smoke-test.sh
#   GO_TESTS  directory with a Linux render test binary, render.test (built
#             with "go test -c ./internal/render"); after the smoke tests it
#             runs the ModSecurity live tests against the built nginx (S-1
#             to S-4). They download the pinned OWASP CRS releases.
#   OS_CHECK  directory with a Linux fngx binary, fngx; at the end runs
#             build/os-check/os-check.sh with it: fngx against the
#             distribution's Apache and PHP-FPM without cPanel (Q-10,
#             docs/testing/os-containers.md). almalinux:9 and ubuntu:24.04
#             are the checked images.
#
# CloudLinux images are not freely available: CloudLinux must be checked on
# a real server.

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM="${PLATFORM:-linux/amd64}"
ENGINE="${ENGINE:-docker}"

[ $# -ge 1 ] || { sed -n '4,22p' "$0" >&2; exit 2; }
IMAGE="$1"
shift

case "$IMAGE" in
almalinux:8 | almalinux:9 | almalinux:10 | ubuntu:22.04 | ubuntu:24.04) ;;
*) echo "error: unsupported image: $IMAGE" >&2; exit 2 ;;
esac

echo "==> $IMAGE ($PLATFORM)"
"$ENGINE" pull -q --platform "$PLATFORM" "$IMAGE" >/dev/null
"$ENGINE" image inspect --format '==> image digest: {{index .RepoDigests 0}}' "$IMAGE" || true

started="$(date +%s)"
# A snapshot of the scripts is mounted read-only: bash reads a script while
# it runs, so editing the originals must not affect a running build. The
# build runs in the container's /var/tmp and installs into the container's
# filesystem only.
snapshot="$(mktemp -d)"
trap 'rm -rf "$snapshot"' EXIT
cp -R "$SCRIPT_DIR/." "$snapshot/"
chmod -R a+rX "$snapshot"
env_args=()
if [ -n "${PRODUCT:-}" ]; then
	env_args=(-e "PRODUCT=$PRODUCT")
fi
test_args=()
script='/src/build.sh "$@" && /src/smoke-test.sh'
if [ -n "${GO_TESTS:-}" ]; then
	[ -x "$GO_TESTS/render.test" ] || { echo "error: $GO_TESTS/render.test not found" >&2; exit 2; }
	product="${PRODUCT:-fngx}"
	test_args=(-v "$(cd "$GO_TESTS" && pwd):/tests:ro"
		-e NGINX_TEST_MODSECURITY=1 -e NGINX_TEST_REQUIRED=1 -e NGINX_TEST_REQUIRE_HTTP3=1
		-e "NGINX_TEST_BINARY=/opt/$product/nginx/sbin/nginx")
	script="$script"' && cd /tmp && /tests/render.test -test.run "ModSec.*Live" -test.v'
fi
if [ -n "${OS_CHECK:-}" ]; then
	[ -x "$OS_CHECK/fngx" ] || { echo "error: $OS_CHECK/fngx not found" >&2; exit 2; }
	os_check_dir="$(cd "$SCRIPT_DIR/../os-check" && pwd)"
	mkdir "$snapshot/os-check"
	cp -R "$os_check_dir/." "$snapshot/os-check/"
	chmod -R a+rX "$snapshot/os-check"
	test_args+=(-v "$(cd "$OS_CHECK" && pwd):/os-check-bin:ro")
	script="$script"' && /src/os-check/os-check.sh /os-check-bin/fngx'
fi
"$ENGINE" run --rm --platform "$PLATFORM" ${env_args[@]+"${env_args[@]}"} ${test_args[@]+"${test_args[@]}"} \
	-v "$snapshot:/src:ro" \
	"$IMAGE" \
	bash -c "$script" run-in-container "$@"
echo "==> $IMAGE: total $(($(date +%s) - started)) s"
