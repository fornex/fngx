# AlmaLinux 9 and Ubuntu 24.04 in containers (Q-10, 9 December 2026)

Requirement Q-10 asks that every check pass on AlmaLinux, CloudLinux and
Ubuntu. Every earlier server check ran on CloudLinux with cPanel
([server-run.md](server-run.md), [parity-rerun.md](parity-rerun.md)).
Decision 91 of the customer (9 December 2026): AlmaLinux 9 and Ubuntu 24.04
are checked only in containers, without cPanel, with a shortened run of
what does not need cPanel.

**Q-10 is therefore not fully closed by this run.** Installation, the
cPanel hooks, the WHM and cPanel interfaces and removal were not checked
on AlmaLinux or Ubuntu (see [Not checked](#not-checked-no-cpanel)).

## Result

| | AlmaLinux 9.9 | Ubuntu 24.04.5 |
| --- | --- | --- |
| nginx build and smoke tests (`build/nginx/`) | pass | pass |
| Checks of `build/os-check/os-check.sh` | 83 of 83 | 83 of 83 |
| Defects found in fngx | one, both OSes (PR #78) | the same |

The one defect is a misleading error message of the apply engine, not a
failure of the sites; it is described [below](#defect-found).

## How to run it

The check is [`build/os-check/os-check.sh`](https://github.com/fornex/fngx/blob/main/build/os-check/os-check.sh)
with its fixture [`build/os-check/fixture.json`](https://github.com/fornex/fngx/blob/main/build/os-check/fixture.json).
It runs as root in a throwaway container after `build/nginx/build.sh`,
with a Linux fngx binary as its argument. On a workstation with Docker:

```sh
make build-linux
mkdir -p /tmp/os-check-bin && cp bin/fngx-linux-amd64 /tmp/os-check-bin/fngx
OS_CHECK=/tmp/os-check-bin build/nginx/run-in-container.sh almalinux:9
OS_CHECK=/tmp/os-check-bin build/nginx/run-in-container.sh ubuntu:24.04
```

CI runs it in the same jobs that build nginx
([`.github/workflows/nginx-build.yml`](https://github.com/fornex/fngx/blob/main/.github/workflows/nginx-build.yml)),
for `almalinux:9` and `ubuntu:24.04` only: the build is already done there,
and the check adds about a minute (70 s per OS here under emulation). The
workflow runs on changes to `build/nginx/`, `build/os-check/`, the
generator, the settings model, ModSecurity and the apply engine, and by
hand (`workflow_dispatch`). It does not run on every change of fngx: the
nginx build takes about ten minutes per OS.

The script deletes fngx's settings, cache and rule set and installs
packages, so it refuses to run (exit code 2) outside a container (no
`/.dockerenv`, which Docker creates, and no `/run/.containerenv`, which
Podman creates in each container, [podman-run(1)](https://docs.podman.io/en/latest/markdown/podman-run.1.html))
and on a server with cPanel (`/usr/local/cpanel` exists).
`OS_CHECK_FORCE=1` skips both refusals, for a machine that is thrown away
afterwards.

Package installation is retried up to three times: once a full run through
`run-in-container.sh` stopped at `apt-get update` on a mirror that was
being synced. That run also showed that the wiring works: build, smoke
tests, then the check.

Output (versions, rebuild reports, respdiff reports, logs) goes to
`/var/tmp/os-check` in the container (`OS_CHECK_OUT` overrides it).

## Test bed

- 9 December 2026, Docker 29.9.2 on an Apple machine: the images run as
  `linux/amd64` under emulation (Rosetta), the target architecture
  (decision 53). Images `almalinux:9` and `ubuntu:24.04`.
- fngx from `main` 7e4f68e, built with `make build-linux`.
- nginx built in each container by `build/nginx/build.sh` with the pinned
  versions; then `smoke-test.sh`.
- Apache and PHP from the distribution: AlmaLinux's AppStream stream
  `php:8.3`, Ubuntu's `php-fpm` (8.3). No EasyApache, no alt-php, no Remi or
  ondrej repositories.
- Apache listens on `127.0.0.1:8080` and `127.0.0.1:8443` (TLS) and adds
  the header `X-Backend: apache`, so that the check can tell which server
  answered. Its PHP runs in PHP-FPM through `mod_proxy_fcgi`: proxy and
  hybrid domains in a pool `www` as Apache's user, nginx-mode domains in
  their owner's pool, as with cPanel's PHP-FPM.
- PHP-FPM masters of their own, one per account (`carol`, `dave` for the
  nginx-mode domains, `www` for Apache), started from config files of the
  check. In nginx mode the fixture gives each domain its pool's socket
  (`php_socket`), so `fngx php` is not used (see
  [PHP versions](#php-versions-fngx-php)).
- Settings written as files (`server.json`, `domains/<domain>`), as the
  installer and the interfaces would. nginx started by hand with
  `-c /etc/fngx/nginx/live/nginx.conf`; there is no systemd in the
  container.
- Certificates from a CA of the check; curl and respdiff check them against
  it.

### Fixture

| Domain | Account | Mode | TLS | Names | Other |
| --- | --- | --- | --- | --- | --- |
| `proxy.test` | alice | proxy | no | `www.proxy.test`, `parked.test` (alias) | proxy cache on |
| `sub.proxy.test` | alice | hybrid | no | — | subdomain (`kind: sub`) |
| `secure.test` | alice | proxy | yes | `www.secure.test` | addon domain |
| `hybrid.test` | bob | hybrid | yes | `www.hybrid.test` | ModSecurity on |
| `nginx.test` | carol | nginx | yes | `www.nginx.test` | FastCGI cache on, ModSecurity on |
| `plain.test` | dave | nginx | no | — | — |

Every document root has `index.html`, `style.css`, `info.php` (prints the
host, the PHP SAPI and the user of the PHP process), `time.php` (prints
the time, for the cache) and `stale.php` (the same with
`X-Accel-Expires: 1`, for the stale copy).

## What was checked

Every row passed on both OSes.

| Area | Check | Requirements |
| --- | --- | --- |
| Rendering | `fngx rebuild -source fixture.json all`: 6 domains applied; `nginx -t` on the live configuration; nginx starts | U-11, A-1, A-5 |
| proxy | `/` from Apache for the main name, `www.` and the alias; `style.css` and PHP from Apache for the main name; HTTPS `/` and PHP for `secure.test`, `/` for `www.secure.test`; HTTP of a TLS domain also goes to Apache | M-3 |
| hybrid | `style.css` from nginx (no `X-Backend`), `/` and PHP from Apache, on HTTP (subdomain) and HTTPS | M-3, M-7 |
| nginx | static files and PHP from nginx and PHP-FPM, PHP running as the domain's owner (`carol`, `dave`), HTTP and HTTPS, `www.` | M-3, M-9 |
| Protocols | HTTP/2 over TLS | M-1 |
| Unknown names | HTTP goes to Apache; HTTPS handshake refused (curl exit status 35), also for a known domain without a certificate ([templates.md](../templates.md#default-servers)) | M-6 |
| respdiff | Apache asked directly (8080/8443) against nginx (80/443): 18 HTTP and 9 HTTPS targets, no critical difference ([below](#respdiff-apache-against-nginx)) | Q-5 |
| PHP versions | `fngx php list` finds no version; `fngx php add php83` refused: a limitation, [below](#php-versions-fngx-php) | PHP-2 |
| Cache | `time.php` of `proxy.test` (proxy cache) and `nginx.test` (FastCGI cache): `MISS`, then `HIT` with the same body; `secure.test` without the cache answers 200 without `X-Cache-Status`; a WordPress session cookie gives `BYPASS` | C-1 to C-3, C-7, C-9 |
| ModSecurity | `fngx modsecurity crs install` (OWASP CRS 4.25.2, SHA-256 and PGP checked), `allow on`, `set on` for three domains; on `hybrid.test`, `nginx.test` and `proxy.test` a clean request gives 200, SQL injection (`?id=1' OR '1'='1`) and XSS (`?q=<script>alert(1)</script>`) give 403; on `plain.test` (off) the SQL injection passes; the audit log is written | S-1 to S-3 |
| Q-7: Apache stopped | PHP of a proxy and of a hybrid domain and `/` of a proxy domain give 502; `stale.php` of `proxy.test`, cached before and expired, is served with `X-Cache-Status: STALE` and its cached body; hybrid static files and both nginx-mode domains keep working; after Apache starts again the proxy domain answers 200 | Q-7, C-4, N-4 |
| Q-7: PHP-FPM pool fails | with dave's master stopped, PHP of `plain.test` gives 502, its static files still answer, PHP of `nginx.test` (carol) and of the proxy domains keeps working; after the restart `plain.test` answers again | Q-7, PHP-5 |
| Q-7: error in the admin's template | a `hybrid.conf.tmpl` that is valid Go template text but has an unknown nginx directive: `rebuild all` exits 1, both hybrid domains fail at `nginx -t` with the nginx message, no other domain is reported failed, the live configuration still passes `nginx -t`, and all six domains still answer (static files and PHP of `hybrid.test`, `sub.proxy.test`, `proxy.test`, `secure.test`, `nginx.test`, `plain.test`); the same text through `fngx templates set` is refused and not saved; after removing the template a rebuild applies all six | Q-7, T-3, T-9, U-4, N-4, A-5 |
| Reload | after `fngx service reload nginx` HTTPS answers 200 once the reload has settled (see [Reload under emulation](#https-right-after-a-reload-under-emulation)) | N-5 |

## Versions

| Component | AlmaLinux 9 | Ubuntu 24.04 |
| --- | --- | --- |
| OS | AlmaLinux 9.9 (Chartreuse Bobcat) | Ubuntu 24.04.5 LTS |
| fngx | dev, commit 7e4f68e | the same |
| nginx | 1.30.8 | 1.30.8 |
| OpenSSL (static, in nginx) | 3.5.9 | 3.5.9 |
| libmodsecurity | 3.0.17 | 3.0.17 |
| OWASP CRS | 4.25.2 | 4.25.2 |
| Apache | 2.4.62 (AlmaLinux) | 2.4.58 (Ubuntu) |
| PHP-FPM | 8.3.37 (AppStream `php:8.3`) | 8.3.6 (Ubuntu package) |
| curl | 7.76.1 (curl-minimal of the image) | 8.5.0 |
| Kernel (Docker VM) | 7.0.14-linuxkit, x86_64 under emulation | the same |

Times under emulation, which are slower than a real amd64 machine (CI times
are in [build.md](../build.md#results-per-os)):

| Step | AlmaLinux 9 | Ubuntu 24.04 |
| --- | --- | --- |
| Build dependencies | 322 s | 469 s |
| Download, build and install nginx | 576 s | 630 s |
| `os-check.sh` (packages included) | about 70 s | about 70 s |

## Differences between the OSes

- **Group `nobody`.** fngx runs nginx's workers in the group `nobody`
  (`render.NginxGroup`), the group cPanel gives the document roots with
  EasyApache 4's FileProtect
  ([cPanel documentation](https://docs.cpanel.net/ea4/apache/the-easyapache-4-fileprotect-option/)).
  AlmaLinux has that group; Ubuntu 24.04 does not (`getent group nobody`
  is empty, the group of the user `nobody` is `nogroup`). Without it,
  `user nobody;` in nginx and `useradd --gid nobody` in `fngx enable` would
  fail. The check creates the group on Ubuntu, as a cPanel server has it.
  **Assumption**, not checked: that cPanel creates the group `nobody` on
  Ubuntu. It must be confirmed when fngx is installed on a cPanel server
  with Ubuntu.
- **Packages.** On AlmaLinux 9 the default PHP stream is older; the check
  enables the AppStream stream `php:8.3`. The image's `curl-minimal`
  conflicts with the `curl` package, so the check keeps `curl-minimal`
  (it has HTTP/2). On Ubuntu Apache needs `ssl`, `headers` and
  `proxy_fcgi` switched on; on AlmaLinux they are loaded by default.
- **Apache defaults seen by respdiff** (warnings, not failures):
  AlmaLinux's `httpd.conf` sets `AddDefaultCharset UTF-8`, so Apache sends
  `text/html; charset=utf-8` where nginx in nginx mode sends `text/html`
  for the same file; Ubuntu enables `mod_deflate`, so Apache compresses
  PHP answers that nginx in nginx mode sends uncompressed. Both concern
  only nginx mode, where Apache is not involved; with cPanel the Apache
  settings differ again.
- Nothing else differed: the same nginx build, the same 83 results.

## respdiff: Apache against nginx

`fngx respdiff snapshot` of Apache directly (ports 8080 and 8443) and of
nginx (80 and 443), `-tls strict` against the check's CA, then `compare`.
HTTP for every domain, HTTPS only for the domains with a certificate:
nginx refuses the handshake for a name without one, as designed, while
Apache answers it with its first TLS host.

| | HTTP (18 targets) | HTTPS (9 targets) |
| --- | --- | --- |
| Critical | 0 | 0 |
| Warning | 2 on AlmaLinux (charset), 2 on Ubuntu (compression) | 1 and 1, the same |
| Info only | the rest: `Server`, `X-Backend`, `X-Cache-Status` and similar | the rest |

## PHP versions (`fngx php`)

`fngx php add php83` fails with `PHP version "php83": want ea-phpNN or
alt-phpNN`, and `fngx php list` prints only its header line. `fngx php` knows only the
PHP of cPanel: EasyApache 4 (`/opt/cpanel/ea-phpNN/root/usr/sbin/php-fpm`)
and CloudLinux alt-php (`/opt/alt/phpNN/usr/sbin/php-fpm`)
([php-fpm.md](../php-fpm.md#php-versions-php-2)). The distribution's PHP
(`/usr/sbin/php-fpm` on AlmaLinux, `/usr/sbin/php-fpm8.3` on Ubuntu), Remi
and ondrej are not supported.

This is a **limitation, not a defect**: fngx is a cPanel plugin, and on a
cPanel server the PHP versions come from EasyApache 4 or alt-php. PHP-FPM
in nginx mode itself works on both OSes with the distribution's PHP when a
domain is given its socket, which is what the check did.

## Defect found

**Misleading error of the apply engine** (PR #78, `feat/apply-test-error-cause`).
Seen on both OSes when the check was run a second time in the same
container and its clean-up had removed nginx's temporary directory
`/var/cache/fngx/nginx`. The rebuild also dropped ModSecurity from the
main file (the rule set had been removed). `nginx -t` of the change failed
on `mkdir() ".../client_temp" failed`; the engine then tested the change
with every domain back at its live version, which failed on
`unknown directive "modsecurity"` of a live domain, and reported only that.
Every domain showed the ModSecurity message and the real cause was hidden.
The fix reports the failure of the change first and, on a line of its
own, the output with the domains at their live version. The sites themselves were not affected: nothing was applied, as A-5
requires.

## HTTPS right after a reload under emulation

Measured, not a failed check. Five times `fngx service reload nginx`, then
at once one HTTPS request; then, two seconds later, another:

| | Right after the reload | After 2 s |
| --- | --- | --- |
| AlmaLinux 9 | 000, 200, 200, 000, 000 | 200 × 5 |
| Ubuntu 24.04 | 000, 000, 000, 000, 000 | 200 × 5 |

The share of failures right after the reload varied between runs (from one
to five of five on either OS).

A failed request ended with "empty reply from server" or "failed sending
HTTP request". HTTP requests right after a reload did not fail, and
`nginx -s reload` followed by a request did not fail either (that request
reaches the old workers before the master acts on the signal). fngx returns
from a reload as soon as the master has started a new worker process
(`internal/apply/reload_pid.go`). Under Rosetta each new worker process
starts slowly (the binary is translated per process), so the window
between the old workers stopping and the new ones serving is long.
**Assumption**: this is an effect of the emulation, and on a real amd64
machine the window is too short to notice. The CI run on amd64 prints the
same measurement in the log of the check and will confirm or refute it.
The check waits two seconds after each reload (`OS_CHECK_SETTLE`).

## Not checked (no cPanel)

By decision 91 these were not checked on AlmaLinux 9 and Ubuntu 24.04:

- installation, `fngx enable`/`disable` and the guard of the nginx worker
  account (`fngx-nginx`, the group `nobody` above), the firewall rule;
- the cPanel data reader (`internal/cpanel`): accounts, domains, aliases,
  certificates and addresses came from the fixture;
- the cPanel hooks and the periodic reconcile;
- the WHM and cPanel interfaces;
- `fngx php` with EasyApache 4 or alt-php, MultiPHP;
- the migration from Cpnginx;
- removal;
- systemd units (`fngx-nginx.service`, `fngx-php-fpm@.service`): nginx and
  PHP-FPM were started by hand in the container;
- dedicated IP addresses, IPv6, the hostname and cPanel service names
  (M-2);
- HTTP/3: nginx is built with it and the smoke tests check it, but no
  HTTP/3 client was run against the rendered configuration;
- CloudLinux: not available as a container image; checked on the test
  server in the earlier runs.

## Q-10 after this run

| OS | Status |
| --- | --- |
| CloudLinux 9 | Full runs with cPanel on the test server ([server-run.md](server-run.md), [parity-rerun.md](parity-rerun.md)). |
| AlmaLinux 9 | Shortened run without cPanel passed (this document). Installation, hooks, interfaces and removal not checked. |
| Ubuntu 24.04 | The same as AlmaLinux 9; additionally the group `nobody` on a cPanel server with Ubuntu is an open assumption. |

Q-10 is closed only partly. Closing it fully needs a run with cPanel on
AlmaLinux and Ubuntu, which decision 91 does not include.
