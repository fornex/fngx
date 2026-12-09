#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Shortened OS check without cPanel (requirement Q-10, decision 91): runs
# fngx with the nginx of build.sh against the distribution's own Apache and
# PHP-FPM in a clean container. Covered: rendering from a fixture (three
# modes, TLS, aliases, a subdomain), nginx -t, answers in every mode, a
# respdiff comparison with Apache, PHP-FPM in nginx mode, ModSecurity with
# the OWASP CRS, the proxy and FastCGI caches, and the failures of Q-7 that
# do not need cPanel. Not covered: installation, hooks, the WHM and cPanel
# interfaces and removal (docs/testing/os-containers.md).
#
# Usage: os-check.sh FNGX_BINARY   (as root, after build.sh, in a container
#        that is thrown away afterwards: it installs packages, creates users
#        and writes to /etc, /home and /run)
#
# PRODUCT (default fngx) must be the product name compiled into the binary:
# the paths below and the binary's defaults must agree.
#
# It deletes /etc/$PRODUCT/settings, /var/cache/$PRODUCT and
# /opt/$PRODUCT/crs, so it refuses to run outside a container (no
# /.dockerenv of Docker and no /run/.containerenv of Podman) and on a
# server with cPanel (/usr/local/cpanel). OS_CHECK_FORCE=1 skips both
# refusals: only for a machine that is thrown away afterwards.
#
# Supported: AlmaLinux 9 and Ubuntu 24.04 (other EL and Ubuntu releases may
# work but are not checked). Exit code 0 when every check passed.

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ $# -eq 1 ] || { sed -n '13,27p' "$0" >&2; exit 2; }
if [ "${OS_CHECK_FORCE:-}" != 1 ]; then
	if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then
		echo "error: not in a container (no /.dockerenv or /run/.containerenv): this check deletes fngx settings; set OS_CHECK_FORCE=1 to run it on a throwaway machine" >&2
		exit 2
	fi
	if [ -e /usr/local/cpanel ]; then
		echo "error: /usr/local/cpanel exists: this check deletes fngx settings and must not run on a cPanel server; set OS_CHECK_FORCE=1 to run it on a throwaway machine" >&2
		exit 2
	fi
fi
FNGX="$1"
[ -x "$FNGX" ] || { echo "error: $FNGX is not executable" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "error: run as root" >&2; exit 2; }

PRODUCT="${PRODUCT:-fngx}"
NGINX="/opt/$PRODUCT/nginx/sbin/nginx"
[ -x "$NGINX" ] || { echo "error: $NGINX not found: run build.sh first" >&2; exit 2; }

WORK=/etc/os-check
FIXTURE="$WORK/fixture.json"
TLS="$WORK/tls"
PHP_RUN=/run/os-check-php
SETTINGS="/etc/$PRODUCT/settings"
ROOT="/etc/$PRODUCT/nginx"
TEMPLATES="$WORK/templates"
OUT="${OS_CHECK_OUT:-/var/tmp/os-check}"
LIVE="$ROOT/live/nginx.conf"

PASSED=0
FAILED=0
FAILURES=()

log() { printf '==> %s\n' "$*"; }
pass() { PASSED=$((PASSED + 1)); printf '  ok    %s\n' "$1"; : >"$OUT/curl.err"; }
fail() {
	FAILED=$((FAILED + 1))
	FAILURES+=("$1")
	printf '  FAIL  %s\n' "$1"
	if [ $# -gt 1 ]; then printf '        %s\n' "${@:2}"; fi
	if [ -s "$OUT/curl.err" ]; then printf '        last curl error: %s\n' "$(head -n1 "$OUT/curl.err")"; fi
	: >"$OUT/curl.err"
}
# expect NAME WANT GOT
expect() {
	if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "want: $2" "got:  $3"; fi
}
# expect_match NAME REGEX TEXT
expect_match() {
	if [[ "$3" =~ $2 ]]; then pass "$1"; else fail "$1" "want match: $2" "got: $(printf '%s' "$3" | head -c 300)"; fi
}

# fetch URL [curl options...]: requests URL from 127.0.0.1 with the host's
# name in the Host header and in SNI; stores the headers in $HDR and the body
# in $BODY and sets CODE (000 when curl failed) and CURL_RC (curl's exit
# status).
HDR="$OUT/headers"
BODY="$OUT/body"
CODE=000
CURL_RC=0
fetch() {
	local url="$1"
	shift
	local hostport="${url#*://}"
	hostport="${hostport%%/*}"
	local host="${hostport%%:*}" port
	case "$url" in
	https://*) port=443 ;;
	*) port=80 ;;
	esac
	[[ "$hostport" == *:* ]] && port="${hostport##*:}"
	: >"$HDR"
	: >"$BODY"
	CURL_RC=0
	CODE="$(curl -sS -o "$BODY" -D "$HDR" -w '%{http_code}' --max-time 15 \
		--cacert "$TLS/ca.crt" --resolve "$host:$port:127.0.0.1" "$@" "$url" 2>"$OUT/curl.err")" || CURL_RC=$?
	[ "$CURL_RC" -eq 0 ] || CODE=000
}
header() { { grep -i "^$1:" "$HDR" || true; } | head -n1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//'; }

mkdir -p "$OUT"

# --- packages ---------------------------------------------------------------

# retry CMD...: package mirrors fail now and then ("Mirror sync in
# progress?" was seen on Ubuntu's security mirror).
retry() {
	local n
	for n in 1 2 3; do
		"$@" && return 0
		[ "$n" -lt 3 ] && { echo "  (attempt $n failed, retrying in 20 s)"; sleep 20; }
	done
	return 1
}

# shellcheck disable=SC1091
. /etc/os-release
log "OS: $PRETTY_NAME"
case "$ID" in
almalinux | rocky | rhel | centos | cloudlinux)
	FAMILY=el
	# curl-minimal of the image is enough (HTTP/2 included).
	# PHP 8.3 from the distribution (AppStream module stream).
	retry dnf -y -q module enable php:8.3
	retry dnf -y -q install httpd mod_ssl php-fpm php-cli openssl procps-ng >/dev/null
	APACHE_USER=apache
	PHP_FPM=/usr/sbin/php-fpm
	APACHECTL=(httpd)
	;;
ubuntu | debian)
	FAMILY=deb
	export DEBIAN_FRONTEND=noninteractive
	retry apt-get -qq update
	retry apt-get -qq install -y --no-install-recommends apache2 php-fpm php-cli openssl curl procps ca-certificates >/dev/null
	APACHE_USER=www-data
	PHP_FPM="$(compgen -G "/usr/sbin/php-fpm[0-9]*" | head -n1)"
	APACHECTL=(apache2ctl)
	;;
*) echo "error: unsupported OS $ID" >&2; exit 2 ;;
esac

# --- versions ---------------------------------------------------------------

log "versions"
{
	echo "os: $PRETTY_NAME"
	echo "kernel: $(uname -r) ($(uname -m))"
	echo "fngx: $("$FNGX" version 2>&1 | head -n1)"
	"$NGINX" -V 2>&1 | sed -n 's/^nginx version: /nginx: /p; s/^built with /tls: /p'
	echo "libmodsecurity: $(basename "$(readlink -f /opt/"$PRODUCT"/modsecurity/lib/libmodsecurity.so)")"
	if [ "$FAMILY" = el ]; then
		echo "apache: $(httpd -v | sed -n 's/^Server version: //p')"
	else
		echo "apache: $(apache2 -v | sed -n 's/^Server version: //p')"
	fi
	echo "php-fpm: $("$PHP_FPM" -v | head -n1)"
	echo "curl: $(curl --version | head -n1)"
} | tee "$OUT/versions.txt"

# --- users, sites and certificates -------------------------------------------

log "users, sites and certificates"
# A container reused for another run starts from scratch.
"$NGINX" -s quit -c "$LIVE" 2>/dev/null || true
pkill -x httpd 2>/dev/null || pkill -x apache2 2>/dev/null || true
for f in "$PHP_RUN"/*.pid; do
	# Only a php-fpm master of an earlier run: the PID may be reused.
	pid="$(cat "$f" 2>/dev/null || true)"
	if [[ "$pid" =~ ^[0-9]+$ ]] && grep -q '^php-fpm' "/proc/$pid/comm" 2>/dev/null; then
		kill "$pid" 2>/dev/null || true
	fi
done
rm -rf "$WORK" "$SETTINGS" "/var/cache/$PRODUCT" "/opt/$PRODUCT/crs" "$PHP_RUN" "${OUT:?}"/*
# nginx's temporary directories go below this one (build.sh creates it).
mkdir -p "/var/cache/$PRODUCT/nginx"
sleep 1
mkdir -p "$WORK" "$TLS" "$PHP_RUN" "$TEMPLATES"
cp "$SCRIPT_DIR/fixture.json" "$FIXTURE"
# cPanel gives the document roots the group "nobody" (EasyApache 4
# FileProtect), and fngx runs nginx's workers in it (render.NginxGroup).
# Ubuntu has no such group without cPanel ("nogroup" instead): create it as
# cPanel's servers have it.
getent group nobody >/dev/null || groupadd nobody
for u in alice bob carol dave; do
	id "$u" >/dev/null 2>&1 || useradd -m -s /bin/bash "$u"
	chmod 0711 "/home/$u"
done
site() { # site USER DIR NAME
	local dir="$2"
	mkdir -p "$dir"
	printf 'static %s\n' "$3" >"$dir/index.html"
	printf 'body { color: black } /* %s */\n' "$3" >"$dir/style.css"
	cat >"$dir/info.php" <<-'EOF'
	<?php
	header('Content-Type: text/plain');
	// The user of the PHP process, without the posix extension.
	preg_match('/^Uid:\s+(\d+)/m', file_get_contents('/proc/self/status'), $m);
	$user = $m[1];
	foreach (file('/etc/passwd') as $line) {
		$f = explode(':', $line);
		if ($f[2] === $m[1]) { $user = $f[0]; break; }
	}
	// The host without a port: Apache asked directly sees ":8080".
	echo 'php ', preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST']), ' ', php_sapi_name(), ' ', $user, "\n";
	EOF
	cat >"$dir/time.php" <<-'EOF'
	<?php
	header('Content-Type: text/plain');
	echo 'time ', microtime(true), "\n";
	EOF
	# Cached for one second only, for the stale copy of C-4.
	cat >"$dir/stale.php" <<-'EOF'
	<?php
	header('Content-Type: text/plain');
	header('X-Accel-Expires: 1');
	echo 'stale ', microtime(true), "\n";
	EOF
	chown -R "$1:$1" "$dir"
	chmod 0755 "$dir"
}
site alice /home/alice/public_html proxy.test
site alice /home/alice/public_html/sub sub.proxy.test
site alice /home/alice/secure.test secure.test
site bob /home/bob/public_html hybrid.test
site carol /home/carol/public_html nginx.test
site dave /home/dave/public_html plain.test

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=os-check CA" \
	-keyout "$TLS/ca.key" -out "$TLS/ca.crt" 2>/dev/null
for d in secure.test hybrid.test nginx.test; do
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$d" -keyout "$TLS/$d.key" -out "$TLS/$d.csr" 2>/dev/null
	printf 'subjectAltName=DNS:%s,DNS:www.%s\n' "$d" "$d" >"$TLS/$d.ext"
	openssl x509 -req -in "$TLS/$d.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial \
		-days 2 -extfile "$TLS/$d.ext" -out "$TLS/$d.crt" 2>/dev/null
done
chmod 0600 "$TLS"/*.key

# --- PHP-FPM: one master per account, as fngx runs its pools ----------------

log "PHP-FPM ($PHP_FPM)"
php_conf() { # php_conf NAME USER
	cat >"$WORK/php-fpm-$1.conf" <<-EOF
	[global]
	pid = $PHP_RUN/$1.pid
	error_log = $OUT/php-fpm-$1.log
	daemonize = yes
	[$1]
	user = $2
	group = $2
	listen = $PHP_RUN/$1.sock
	listen.mode = 0666
	pm = ondemand
	pm.max_children = 4
	EOF
}
php_start() { "$PHP_FPM" -y "$WORK/php-fpm-$1.conf"; }
php_stop() {
	if [ -s "$PHP_RUN/$1.pid" ] && kill "$(cat "$PHP_RUN/$1.pid")"; then
		sleep 1
	fi
}
php_conf www "$APACHE_USER" # Apache's PHP
php_conf carol carol
php_conf dave dave
for p in www carol dave; do php_start "$p"; done

# --- Apache on internal ports -----------------------------------------------

log "Apache on 127.0.0.1:8080 and :8443"
vhost() { # vhost PORT NAME DOCROOT PHP_POOL [ALIASES...]
	local port="$1" name="$2" root="$3" pool="$4"
	shift 4
	echo "<VirtualHost 127.0.0.1:$port>"
	echo "  ServerName $name"
	[ $# -gt 0 ] && echo "  ServerAlias $*"
	echo "  DocumentRoot $root"
	# PHP in the owner's pool where the domain has one (nginx mode), as
	# with cPanel's PHP-FPM: Apache and nginx then answer alike.
	echo "  <FilesMatch \"\\.php\$\">"
	echo "    SetHandler \"proxy:unix:$PHP_RUN/$pool.sock|fcgi://$pool\""
	echo "  </FilesMatch>"
	echo "  <Directory $root>"
	echo "    Require all granted"
	echo "  </Directory>"
	if [ "$port" = 8443 ]; then
		echo "  SSLEngine on"
		echo "  SSLCertificateFile $TLS/$name.crt"
		echo "  SSLCertificateKeyFile $TLS/$name.key"
	fi
	echo "</VirtualHost>"
}
{
	echo "Listen 127.0.0.1:8080"
	echo "Listen 127.0.0.1:8443 https"
	echo "Header always set X-Backend apache"
	echo "DirectoryIndex index.php index.html"
	vhost 8080 proxy.test /home/alice/public_html www www.proxy.test parked.test
	vhost 8080 sub.proxy.test /home/alice/public_html/sub www
	vhost 8080 secure.test /home/alice/secure.test www www.secure.test
	vhost 8080 hybrid.test /home/bob/public_html www www.hybrid.test
	vhost 8080 nginx.test /home/carol/public_html carol www.nginx.test
	vhost 8080 plain.test /home/dave/public_html dave
	vhost 8443 secure.test /home/alice/secure.test www www.secure.test
	vhost 8443 hybrid.test /home/bob/public_html www www.hybrid.test
	vhost 8443 nginx.test /home/carol/public_html carol www.nginx.test
} >"$WORK/apache-sites.conf"
if [ "$FAMILY" = el ]; then
	sed -i 's/^Listen 80$/# Listen 80 (os-check)/' /etc/httpd/conf/httpd.conf
	# The package's default TLS host, welcome page and PHP handler go: the
	# check has its own.
	for f in ssl.conf welcome.conf php.conf; do : >"/etc/httpd/conf.d/$f"; done
	cp "$WORK/apache-sites.conf" /etc/httpd/conf.d/os-check.conf
else
	: >/etc/apache2/ports.conf
	a2dissite -q 000-default >/dev/null
	a2enmod -q ssl headers proxy_fcgi >/dev/null
	cp "$WORK/apache-sites.conf" /etc/apache2/sites-enabled/os-check.conf
fi
"${APACHECTL[@]}" -t 2>&1 | tail -n1
apache_start() { "${APACHECTL[@]}" -k start; sleep 1; }
apache_stop() {
	"${APACHECTL[@]}" -k stop
	# Wait for the listening socket (port 8080 = 1F90, state 0A) to go, not
	# for the processes: in a container without an init process stopped
	# children stay as zombies, and a child that is still exiting keeps the
	# socket, so a connect can still succeed.
	for _ in $(seq 60); do
		grep -q ':1F90 00000000:0000 0A' /proc/net/tcp || return 0
		sleep 0.5
	done
	fail "Apache stopped within 30 s"
}
apache_start

# --- settings ---------------------------------------------------------------

log "settings and first rebuild"
mkdir -p "$SETTINGS/domains" /run/"$PRODUCT" /var/log/"$PRODUCT"/nginx /var/cache/"$PRODUCT"
chmod 0700 "$SETTINGS" "$SETTINGS/domains"
cat >"$SETTINGS/server.json" <<-'EOF'
{"version": 1, "cache": {"proxy": true, "fastcgi": true}}
EOF
domain() { printf '{"version": 1, %s}\n' "$2" >"$SETTINGS/domains/$1"; }
domain proxy.test '"mode": "proxy", "cache": true'
domain sub.proxy.test '"mode": "hybrid"'
domain secure.test '"mode": "proxy"'
domain hybrid.test '"mode": "hybrid"'
domain nginx.test '"mode": "nginx", "cache": true'
domain plain.test '"mode": "nginx"'
chmod 0600 "$SETTINGS/server.json" "$SETTINGS"/domains/*

fngx() { "$FNGX" "$@"; }
# settle: give nginx's new workers a moment after a reload. Under amd64
# emulation (Rosetta on an Apple machine) an HTTPS request sent the moment
# fngx reports the reload was seen to fail ("empty reply"); a second later
# it works. The "reload" section below measures it without failing.
settle() { sleep "${OS_CHECK_SETTLE:-2}"; }
rebuild() { fngx rebuild -source "$FIXTURE" -templates none all; }

if rebuild >"$OUT/rebuild-1.txt" 2>&1; then pass "rebuild all (6 domains)"; else fail "rebuild all" "$(cat "$OUT/rebuild-1.txt")"; fi
cat "$OUT/rebuild-1.txt"
if "$NGINX" -t -c "$LIVE" >"$OUT/nginx-t.txt" 2>&1; then pass "nginx -t"; else fail "nginx -t" "$(cat "$OUT/nginx-t.txt")"; fi
if "$NGINX" -c "$LIVE"; then pass "nginx started"; else fail "nginx started"; fi
sleep 1

# --- three modes ------------------------------------------------------------

log "answers in the three modes"
# check_static URL WANT_BACKEND (apache|nginx)
check_static() {
	fetch "$1"
	local who=nginx
	[ "$(header X-Backend)" = apache ] && who=apache
	expect "$1: 200 from $2" "200 $2 $(sed -n 1p "$3")" "$CODE $who $(head -n1 "$BODY")"
}
check_php() { # URL WANT_BACKEND WANT_USER
	fetch "$1"
	local who=nginx host="${1#*://}"
	host="${host%%/*}"
	[ "$(header X-Backend)" = apache ] && who=apache
	expect "$1: PHP via $2 as $3" "200 $2 php $host fpm-fcgi $3" "$CODE $who $(head -n1 "$BODY")"
}
exp_file() { printf '%s\n' "$1" >"$OUT/want"; echo "$OUT/want"; }

# proxy: everything from Apache
for u in http://proxy.test/ http://www.proxy.test/ http://parked.test/ https://secure.test/ https://www.secure.test/; do
	h="${u#*://}"; h="${h%%/*}"; h="${h#www.}"; [ "$h" = parked.test ] && h=proxy.test
	check_static "$u" apache "$(exp_file "static $h")"
done
check_static http://proxy.test/style.css apache "$(exp_file 'body { color: black } /* proxy.test */')"
check_php http://proxy.test/info.php apache "$APACHE_USER"
check_php https://secure.test/info.php apache "$APACHE_USER"
fetch http://secure.test/
expect "http://secure.test/: proxied to Apache over HTTP" "200 apache" "$CODE $(header X-Backend)"

# hybrid: static files from nginx, the rest from Apache
check_static http://sub.proxy.test/style.css nginx "$(exp_file 'body { color: black } /* sub.proxy.test */')"
check_static https://hybrid.test/style.css nginx "$(exp_file 'body { color: black } /* hybrid.test */')"
check_static https://www.hybrid.test/style.css nginx "$(exp_file 'body { color: black } /* hybrid.test */')"
check_php http://sub.proxy.test/info.php apache "$APACHE_USER"
check_php https://hybrid.test/info.php apache "$APACHE_USER"
check_static https://hybrid.test/ apache "$(exp_file 'static hybrid.test')"

# nginx: static and PHP-FPM without Apache
check_static https://nginx.test/ nginx "$(exp_file 'static nginx.test')"
check_static https://nginx.test/style.css nginx "$(exp_file 'body { color: black } /* nginx.test */')"
check_php https://nginx.test/info.php nginx carol
check_php https://www.nginx.test/info.php nginx carol
check_php http://plain.test/info.php nginx dave
check_static http://plain.test/ nginx "$(exp_file 'static plain.test')"

# HTTP/2 over TLS
fetch https://hybrid.test/style.css --http2
expect "https://hybrid.test/: HTTP/2" "HTTP/2 200" "$(head -n1 "$HDR" | tr -d '\r' | sed 's/ *$//')"
# Unknown names (docs/templates.md, "Default servers"): HTTP goes to Apache,
# HTTPS is refused in the handshake.
fetch http://unknown.test/
expect "http://unknown.test/: passed to Apache" "200 apache" "$CODE $(header X-Backend)"
# curl exit status 35: the TLS handshake failed (not a refused connection,
# 7, or a timeout, 28).
fetch https://unknown.test/ -k
expect "https://unknown.test/: handshake refused" "000 35" "$CODE $CURL_RC"
fetch https://proxy.test/ -k
expect "https://proxy.test/ (no certificate): handshake refused" "000 35" "$CODE $CURL_RC"

# --- respdiff: nginx against Apache directly --------------------------------

log "respdiff: Apache directly against nginx"
# HTTP for every domain, HTTPS for those with a certificate: nginx refuses
# the handshake for a name without one, while Apache answers it with its
# first TLS host.
printf '%s\n' proxy.test proxy.test/info.php www.proxy.test parked.test sub.proxy.test sub.proxy.test/style.css \
	sub.proxy.test/info.php secure.test secure.test/info.php hybrid.test hybrid.test/info.php hybrid.test/style.css \
	nginx.test nginx.test/style.css nginx.test/info.php plain.test plain.test/style.css plain.test/info.php \
	>"$OUT/targets-http.txt"
printf '%s\n' secure.test secure.test/info.php www.secure.test hybrid.test hybrid.test/info.php hybrid.test/style.css \
	nginx.test nginx.test/style.css nginx.test/info.php >"$OUT/targets-https.txt"
# The snapshots check certificates against the check's own CA.
for scheme in http https; do
	SSL_CERT_FILE="$TLS/ca.crt" fngx respdiff snapshot -server 127.0.0.1 -http-port 8080 -https-port 8443 -schemes "$scheme" -quiet \
		-targets "$OUT/targets-$scheme.txt" -out "$OUT/apache-$scheme.json" >"$OUT/respdiff-apache-$scheme.txt" 2>&1 || true
	SSL_CERT_FILE="$TLS/ca.crt" fngx respdiff snapshot -server 127.0.0.1 -schemes "$scheme" -quiet \
		-targets "$OUT/targets-$scheme.txt" -out "$OUT/nginx-$scheme.json" >"$OUT/respdiff-nginx-$scheme.txt" 2>&1 || true
	rc=0
	fngx respdiff compare -json "$OUT/respdiff-$scheme.json" \
		"$OUT/apache-$scheme.json" "$OUT/nginx-$scheme.json" >"$OUT/respdiff-$scheme.txt" 2>&1 || rc=$?
	cat "$OUT/respdiff-$scheme.txt"
	expect "respdiff $scheme: no critical difference between Apache and nginx" 0 "$rc"
done

# --- PHP versions: fngx php ---------------------------------------------------

log "fngx php with the distribution's PHP"
fngx php list >"$OUT/php-list.txt" 2>&1 || true
cat "$OUT/php-list.txt"
expect "fngx php list: no version found (only the header line)" 1 "$(grep -c . "$OUT/php-list.txt" || true)"
php_digits="$("$PHP_FPM" -v | sed -n '1s/^PHP \([0-9]*\)\.\([0-9]*\).*/\1\2/p')"
expect_match "PHP version of the distribution read" '^[0-9]{2}$' "$php_digits"
rc=0
fngx php add -no-rebuild "php$php_digits" >"$OUT/php-add.txt" 2>&1 || rc=$?
cat "$OUT/php-add.txt"
# A limitation, not a defect: fngx php knows the cPanel packages only.
expect_match "fngx php add: refuses a non-cPanel version (limitation)" 'want ea-phpNN or alt-phpNN' "$(cat "$OUT/php-add.txt")"

# --- caches -----------------------------------------------------------------

log "proxy and FastCGI cache"
cache_check() { # URL
	fetch "$1"
	local first s1
	s1="$(header X-Cache-Status)"
	first="$(cat "$BODY")"
	fetch "$1"
	expect "$1: cache MISS then HIT, same body" "MISS HIT $first" "$s1 $(header X-Cache-Status) $(cat "$BODY")"
}
cache_check http://proxy.test/time.php
cache_check https://nginx.test/time.php
fetch http://secure.test/time.php
expect "secure.test (cache off): 200 without cache status" "200 " "$CODE $(header X-Cache-Status)"
fetch "http://proxy.test/time.php" -H 'Cookie: wordpress_logged_in_x=1'
expect "proxy.test with a session cookie: BYPASS" BYPASS "$(header X-Cache-Status)"

# --- ModSecurity with OWASP CRS ---------------------------------------------

log "ModSecurity with OWASP CRS"
ms() { fngx modsecurity "$@" -source "$FIXTURE" -templates none; }
if ms crs install >"$OUT/crs-install.txt" 2>&1; then pass "modsecurity crs install"; else fail "modsecurity crs install" "$(tail -n5 "$OUT/crs-install.txt")"; fi
if ms allow on >"$OUT/ms-allow.txt" 2>&1; then pass "modsecurity allow on"; else fail "modsecurity allow on" "$(tail -n5 "$OUT/ms-allow.txt")"; fi
for d in hybrid.test nginx.test proxy.test; do
	if ms set on "$d" >"$OUT/ms-set.txt" 2>&1; then pass "modsecurity set on $d"; else fail "modsecurity set on $d" "$(tail -n5 "$OUT/ms-set.txt")"; fi
done
settle
{ grep -h 'OWASP CRS' "$OUT/crs-install.txt" || true; } | head -n3
SQLI="/?id=1%27%20OR%20%271%27=%271"
XSS="/?q=%3Cscript%3Ealert(1)%3C/script%3E"
for base in https://hybrid.test https://nginx.test http://proxy.test; do
	fetch "$base/"
	expect "$base/: 200 with ModSecurity on" 200 "$CODE"
	fetch "$base$SQLI"
	expect "$base: SQL injection 403" 403 "$CODE"
	fetch "$base$XSS"
	expect "$base: XSS 403" 403 "$CODE"
done
fetch "http://plain.test$SQLI"
expect "plain.test (ModSecurity off): SQL injection passes" 200 "$CODE"
if [ -s "/var/log/$PRODUCT/modsecurity/audit.log" ]; then pass "audit log written"; else fail "audit log written"; fi

# --- failures (Q-7) ---------------------------------------------------------

log "Q-7: Apache stopped"
fetch http://proxy.test/stale.php
stale_body="$(cat "$BODY")"
expect "stale.php cached (X-Accel-Expires: 1)" "200 MISS" "$CODE $(header X-Cache-Status)"
apache_stop
sleep 2 # stale.php has expired
fetch http://sub.proxy.test/info.php
expect "Apache down: hybrid PHP 502" 502 "$CODE"
fetch http://secure.test/info.php
expect "Apache down: proxy PHP 502" 502 "$CODE"
fetch http://secure.test/
expect "Apache down: proxy site 502" 502 "$CODE"
fetch http://proxy.test/stale.php
expect "Apache down: expired cached page served as STALE (C-4)" "200 STALE $stale_body" "$CODE $(header X-Cache-Status) $(cat "$BODY")"
check_static https://hybrid.test/style.css nginx "$(exp_file 'body { color: black } /* hybrid.test */')"
check_php https://nginx.test/info.php nginx carol
check_php http://plain.test/info.php nginx dave
apache_start
fetch http://secure.test/
expect "Apache back: proxy site 200" 200 "$CODE"

log "Q-7: PHP-FPM pool of one account fails"
php_stop dave
fetch http://plain.test/info.php
expect "dave's pool down: plain.test PHP 502" 502 "$CODE"
check_static http://plain.test/ nginx "$(exp_file 'static plain.test')"
check_php https://nginx.test/info.php nginx carol
check_php http://proxy.test/info.php apache "$APACHE_USER"
php_start dave
sleep 1
check_php http://plain.test/info.php nginx dave

log "Q-7: error in the admin's own template"
fngx templates show -builtin hybrid.conf.tmpl >"$OUT/hybrid.builtin.tmpl"
# Valid Go template, invalid nginx: only the hybrid domains fail at nginx -t.
awk '{print} /\{\{- *template "site" \.\}\}/ && !done {print "    os_check_unknown_directive on;"; done=1}' \
	"$OUT/hybrid.builtin.tmpl" >"$TEMPLATES/hybrid.conf.tmpl"
grep -q os_check_unknown_directive "$TEMPLATES/hybrid.conf.tmpl" || fail "broken template prepared"
rc=0
fngx rebuild -source "$FIXTURE" -templates "$TEMPLATES" all >"$OUT/rebuild-broken.txt" 2>&1 || rc=$?
settle
cat "$OUT/rebuild-broken.txt"
expect "rebuild with a broken hybrid template: exit 1" 1 "$rc"
expect "rebuild: both hybrid domains failed at nginx -t" 2 "$(grep -cE '^ *FAILED +(sub\.proxy|hybrid)\.test .*nginx' "$OUT/rebuild-broken.txt" || true)"
expect "rebuild: the four other domains not failed" 0 "$(grep -cE '^ *FAILED +(proxy|secure|nginx|plain)\.test' "$OUT/rebuild-broken.txt" || true)"
if "$NGINX" -t -c "$LIVE" >/dev/null 2>&1; then pass "live configuration still passes nginx -t"; else fail "live configuration still passes nginx -t"; fi
check_static https://hybrid.test/style.css nginx "$(exp_file 'body { color: black } /* hybrid.test */')"
check_php https://hybrid.test/info.php apache "$APACHE_USER"
check_php https://nginx.test/info.php nginx carol
check_static http://proxy.test/ apache "$(exp_file 'static proxy.test')"
check_static http://sub.proxy.test/style.css nginx "$(exp_file 'body { color: black } /* sub.proxy.test */')"
check_static https://secure.test/ apache "$(exp_file 'static secure.test')"
check_php http://plain.test/info.php nginx dave
# The same text through "fngx templates set" is refused and not saved.
mkdir -p "$WORK/templates-set"
chmod 0700 "$WORK/templates-set"
rc=0
fngx templates set -source "$FIXTURE" -templates "$WORK/templates-set" hybrid.conf.tmpl "$TEMPLATES/hybrid.conf.tmpl" \
	>"$OUT/templates-set.txt" 2>&1 || rc=$?
cat "$OUT/templates-set.txt"
expect "templates set with the broken template: refused" 1 "$rc"
expect "templates set: nothing saved" "" "$(ls -A "$WORK/templates-set")"
rm -f "$TEMPLATES/hybrid.conf.tmpl"
if rebuild >"$OUT/rebuild-2.txt" 2>&1; then pass "rebuild after removing the template"; else fail "rebuild after removing the template" "$(cat "$OUT/rebuild-2.txt")"; fi
settle
check_static https://hybrid.test/style.css nginx "$(exp_file 'body { color: black } /* hybrid.test */')"

# --- reload -----------------------------------------------------------------

# Measured, not checked: an HTTPS request the moment "fngx service reload"
# returns, and a second one after settle (see settle above).
log "reload: HTTPS right after fngx service reload (information only)"
now=""
later=""
for _ in 1 2 3 4 5; do
	fngx service reload nginx >/dev/null 2>&1 || fail "fngx service reload nginx"
	fetch https://hybrid.test/style.css
	now="$now $CODE"
	settle
	fetch https://hybrid.test/style.css
	later="$later $CODE"
done
: >"$OUT/curl.err"
echo "  right after the reload:$now; after ${OS_CHECK_SETTLE:-2} s:$later" | tee "$OUT/reload.txt"
expect "HTTPS after a reload has settled" " 200 200 200 200 200" "$later"

# --- result -----------------------------------------------------------------

"$NGINX" -s quit -c "$LIVE" || true
log "result: $PASSED passed, $FAILED failed"
for f in "${FAILURES[@]+"${FAILURES[@]}"}"; do echo "  FAIL  $f"; done
[ "$FAILED" -eq 0 ]
