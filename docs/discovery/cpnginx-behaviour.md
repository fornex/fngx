# Cpnginx behaviour observed from outside

Stage 0 discovery: how Cpnginx answers requests in proxy and hybrid mode,
whether its proxy cache applies in hybrid, how admin `.rewrite` and
`.include` files with `location` blocks behave, and what reaches the cPanel
logs and bandwidth counters. This closes the open items of the project's
"not verified" list on modes, the cache in hybrid (C-1), admin locations
(T-6) and statistics (N-8) as far as one test account allows.

Settings files and their fields are in
[cpnginx-settings.md](cpnginx-settings.md).

## How this was observed

- Test server, 2026-11-28: CloudLinux 9, cPanel & WHM 134 (LTS),
  Cpnginx 13.6 with its own nginx build, Apache 2.4 from EA4 on ports 9080 and
  9443. One account, one main domain (`example.com` below), server default
  mode hybrid.
- Black-box only: requests with `curl` and log files. Cpnginx code, its
  templates and the nginx configs it generates were not opened, so every
  explanation of *why* nginx behaves as it does is an assumption.
- Changes, each approved by the customer and undone at the end (see
  [Changes made for the test](#changes-made-for-the-test)): domain mode
  switched in Cpnginx WHM, proxy cache enabled, test files in the docroot,
  admin `.rewrite`/`.include` files.
- Requests went to the server's address with the domain in `Host` and TLS
  SNI, through an SSH tunnel (`ssh -L`), so Apache and nginx saw the
  server's own address as the client. Real-client-IP handling (M-6) is
  therefore not covered here.

### Telling nginx from Apache

The `Server` header does not help: nginx sends `Server: nginx` on every
response, including those it proxies from Apache. Instead the docroot got a
`.htaccess` with

```apache
Header always set X-Fngx-Origin apache
```

so any response produced by Apache carries `X-Fngx-Origin: apache` and a
response nginx produced itself does not. Apache's 404 pages on this server
come from a custom `ErrorDocument`, so 404 responses carry no marker either
way; the probe tables leave their origin open. In the log section the
origin of a 404 is taken from the log line instead.

Test files in the docroot: `t.css`, `t.txt` (extensions in
`STATIC_FILES`), `t.php` (prints `microtime(true)` and `REMOTE_ADDR`, so
every response differs), `.htaccess` as above; the docroot has no index
file, so `/` is a directory listing.

## What nginx and Apache serve

Probe: one request per path and scheme, before and after each change.
Columns show who produced the response (`apache` = marker present).

| Path | proxy | hybrid | Notes |
| --- | --- | --- | --- |
| `/t.css`, `/t.txt` (static extension) | Apache | nginx | Matches the documented modes ([modes][cpn-modes]) and `STATIC_FILES` (M-7). |
| `/t.php` | Apache | Apache | Both modes. |
| `/` (directory, no index) | Apache | Apache | Apache's listing (`text/html;charset=ISO-8859-1`); hybrid does not list directories itself, although `DIRECTORY_LIST` is `1`. Assumption: that setting governs listings in mode nginx. |
| `/.htaccess` | nginx, 403 | nginx, 403 | nginx refuses dot-ht files in both modes; logged as "access forbidden by rule" in nginx's error log. |
| Missing `*.css`, missing `*.php` | 404 | 404 | Origin not determinable (see above). |

HTTP and HTTPS behaved the same in every row. Headers added by nginx in
both modes: `X-XSS-Protection: 1; mode=block` and
`X-Frame-Options: SAMEORIGIN` (firewall switches `XSS_PROTECTION` and
`XFRAME_ATTACK_PROTECTION`, S-6). Static files served by nginx in hybrid
carried `Expires` 30 days ahead and `Cache-Control: max-age=2592000` plus
`Cache-Control: public, must-revalidate, proxy-revalidate` (two headers)
(C-6); the same with the proxy cache off.

`nginxctl rebuildvhost example.com` kept the mode set in WHM (the mode is
stored in the user's `~/.cpnginx/` file, see
[settings](cpnginx-settings.md)).

## Proxy cache in proxy and hybrid (C-1)

Setup: `PROXY_CACHE` allowed in Cpnginx WHM settings, then enabled for the
domain (`PROXY_CACHE: ["1"]` in the user's domain file). Eight identical
requests in a row per path; `PROXY_CACHE_MIN_USES` is `5`.

| Path | proxy | hybrid |
| --- | --- | --- |
| `/t.css` | `X-Proxy-Cache: MISS` five times, then `HIT` | served by nginx from disk, no cache header |
| `/` (Apache listing) | not measured | `MISS` five times, then `HIT` |
| `/t.php` | never cached (new body every time) | never cached; `X-Proxy-Cache: MISS` on a single request |

So **the proxy cache applies in hybrid**: a response nginx fetched from
Apache (`/`) was cached there as in proxy. Dynamic (`t.php`) and
query-string requests were not cached in either mode (below). This answers
the open question in C-1 for the cases tried.

Other observations with the cache on, both modes:

- Cached `HIT` responses keep the headers Apache sent (the
  `X-Fngx-Origin` marker was present on `HIT`s).
- `t.php` responses carried `Set-Cookie: _mcnc=1; Max-Age=2; Path=/` and
  `X-Microcachable: 0`; a direct request to Apache's port did not have them,
  so nginx adds them. Assumption: a marker that keeps dynamic responses out
  of the cache for two seconds; the mechanism is not visible from outside.
  `t.php` sends no cookie of its own, yet it was not cached, so C-7's
  cookie rules were not the reason.
- Proxied responses carried `Set-Cookie: uid=...; domain=$host; path=/`
  with a literal `$host` as the cookie domain. Assumption: an nginx user-id
  cookie whose domain variable is not expanded. With the cache off again,
  neither `uid` nor `_mcnc` nor `X-Microcachable` was sent.
- The cache status header is `X-Proxy-Cache` (C-9); values seen: `MISS`,
  `HIT`, `EXPIRED` (after `PROXY_CACHE_VALID` of one minute).
- URLs with a query string were never cached: `/t.css?x=...` got the
  `_mcnc` cookie and `X-Microcachable: 0` and went to Apache every time,
  while `/t.css` was cached.
- Cache files are under `/var/cache/nginx/proxycache/` (owner `nobody`,
  two-level directories), one file per entry. The `KEY:` line at the start of
  each file read `httpexample.com/t.cssGET`, `httpsexample.com/t.cssGET` and
  `httpexample.com/GET`, so the key is scheme, host, URI and method, and
  HTTP and HTTPS are cached separately (confirmed: HTTPS needed its own five
  misses).

Not tested: stale copies while Apache is down (C-4), the FCGI cache (mode
nginx), cache purge (C-8).

## Admin `.rewrite` and `.include` files (T-6)

Files created for the test (documented locations, [rewrite][cpn-rewrite],
[include][cpn-include]), each followed by `nginxctl rebuildvhost
example.com` and `nginx -t` (both succeeded):

```nginx
# vhost.d/example.com.rewrite (HTTP); the HTTPS copy in vhost.ssl.d says "https"
location /fngx-admin-http/ { add_header X-Fngx-Admin rewrite-http always; return 200 "admin rewrite http\n"; }
location /fngx-admin-loc/  { add_header X-Fngx-Admin bare-location-http always; }

# vhost.d/example.com.include (HTTP); the HTTPS copy says "https"
location = /fngx-inc-http.txt { add_header X-Fngx-Admin include-http always; return 200 "admin include http\n"; }
```

`/fngx-admin-loc/` existed in the docroot with `s.php` and `s.txt`. The bare
`location` (no `return`, `proxy_pass` or `root`) is the case SPEC decision
26 worried about for clients: does nginx then serve the files itself?

| Request | proxy | hybrid |
| --- | --- | --- |
| `location` with `return` from `.rewrite` | applied | applied |
| `location =` with `return` from `.include` | applied | applied |
| HTTP file's location requested over HTTPS, and the reverse | 404 | 404 |
| Bare `location /fngx-admin-loc/`: `s.php`, directory, path without extension | **no effect**: Apache answered, PHP executed, no admin header | **applied**: nginx answered 404 with the admin header; PHP did not run and its source was not shown |
| Bare `location`: `s.txt` (static extension) | no effect, Apache | nginx served the file from disk, without the admin header |
| Same with `location ^~ /fngx-admin-loc/` | no effect, Apache | applied as above (`s.php` → 404 with admin header) |

Findings:

1. `.rewrite` and `.include` both land in the vhost of their own scheme
   only. A rule meant for both schemes has to be written twice, as the
   documentation implies.
2. A `location` with `return` works in both modes.
3. A bare `location` behaves differently per mode. In proxy it had no
   visible effect at all, even with `^~`. In hybrid it took the matching
   non-static requests away from Apache and answered 404, so PHP under that
   path **stopped working** but its source did not leak. Assumption: the
   location has no `root` pointing at the docroot in hybrid, and in proxy
   the requests are proxied before the admin location is consulted; neither
   is visible from outside.
4. Static-extension requests under the bare location in hybrid were still
   served from disk by the static-files rule, and without the admin header.
   Assumption: a regex location for `STATIC_FILES` wins over the admin
   prefix location.

Consequences for fngx (inference): the migration (I-8) cannot assume that an
admin `location` copied from Cpnginx means the same thing in fngx's
templates; the migration report (I-10) should list every admin file with a
`location` for manual review, and `respdiff` (I-11) should include paths
under those locations.

## Logs, bandwidth and statistics (N-8)

### Where the logs are

| Log | Path on this server | Written by | Evidence |
| --- | --- | --- | --- |
| Apache per-domain access log | `/etc/apache2/logs/domlogs/example.com` and `example.com-ssl_log` (`/etc/apache2/logs` → `/var/log/apache2` → `/home/var/log/apache2`, symlinks) | Apache through `splitlogs`, and **also nginx directly** | `httpd.conf` `CustomLog "\|/usr/local/cpanel/bin/splitlogs --dir=/etc/apache2/logs/domlogs ..." combined env=!isproxyrequest`; `lsof -p <nginx worker>` shows the worker holding `example.com-ssl_log` and `example.com-bytes_log` open for writing |
| Per-domain bytes log | `example.com-bytes_log` | Apache (`splitlogs --suffix=-bytes_log`); nginx holds it open, and that it writes there is inferred from line counts (finding 4 below) | same |
| nginx access log | `/home/var/log/nginx/access.log` | nginx | open in the worker; format differs from Apache's (host in the user field, empty size) |
| nginx error log | `/home/var/log/nginx/error.log` | nginx | open in the worker |
| Cpnginx logs named in its documentation | `/var/log/cpnginx.access.log` (empty), `/var/log/cpnginx.error.log` | Assumption: Cpnginx's own tools | [file structure][cpn-files]; sizes from `ls` |
| Apache server traffic log | `/var/log/cpanel-server-traffic/web/traffic-apache.log` | Apache through `splitlogs` | `httpd.conf` |

Domain log targets come from cPanel's userdata (`customlog` in
`/var/cpanel/userdata/<user>/<domain>`: format `combined` to
`domlogs/<domain>`, and `"%{%s}t %I .\n%{%s}t %O ."` to
`domlogs/<domain>-bytes_log`), see [cpanel.md](cpanel.md#a-1-observed-on-the-test-server).

### Buffering

Lines appear in the domlogs minutes after the request: requests made at
14:53 were not in `domlogs/example.com` at 14:57 and were there at 15:19.
cPanel documents that `splitlogs` buffers writes by default
([splitlogs][kb-splitlogs]); `/var/cpanel/conf/splitlogs.conf` does not
exist on this server, so the default applies. Requests answered by nginx
alone were also delayed. Any test of N-8 has to wait for the flush (or set
`buffer=no`, a server change).

### What is logged

Method: three requests per path and scheme, each with a unique query
(`?n8=<tag>-<scheme>-<n>`), then, after the buffers flushed, `grep -c` for
each tag in the domain's domlogs and in nginx's `access.log`. Who wrote a
domlog line is told by the protocol in it: the client spoke HTTP/2 to nginx
over HTTPS, while nginx talks HTTP/1.1 to Apache, so an `HTTP/2.0` line in a
domlog was written by nginx and an `HTTP/1.1` line for an HTTPS request by
Apache. `~/access-logs/` holds hard links to the same domlog files, so it
is not counted twice.

Hybrid (proxy cache on for the domain):

| Request | Answered by | HTTP: domlog | HTTP: nginx `access.log` | HTTPS: `-ssl_log` | HTTPS: nginx `access.log` |
| --- | --- | --- | --- | --- | --- |
| `t.css` (static) | nginx | **0** | 3 | 3 (written by nginx) | 3 |
| `t.php` | Apache | 3 (Apache) | 0 | 3 (Apache) | 0 |
| admin `location` with `return 200` | nginx | **0** | 3 | 3 (written by nginx) | 3 |
| other scheme's admin path, 404 | Apache | 3 | 0 | 3 | 0 |

Findings for hybrid:

1. Requests that Apache answers are logged once, by Apache, in the usual
   domlog. No duplicates from nginx.
2. Over **HTTPS**, nginx writes the requests it answers itself into the
   domain's `-ssl_log` in Apache's combined format (and also into its own
   `access.log`). They reach cPanel's log processing.
3. Over **plain HTTP**, the requests nginx answers itself (static files,
   admin `return` locations) are written **only** to nginx's own
   `access.log`, which cPanel does not process. They are missing from the
   domain's raw access log and, by inference, from its bandwidth. In hybrid
   that is all static traffic over HTTP.
4. `-bytes_log` (what cPanel's bandwidth count reads, per the userdata
   `customlog` format) had 30 lines in the seconds of the hybrid run. That
   equals 12 Apache-answered requests × 2 lines (`%I` and `%O`) plus 6
   nginx-answered HTTPS requests × 1 line, and nothing for the 6
   nginx-answered HTTP requests. Inference from the counts: nginx writes one
   bytes line per HTTPS request it answers, none for HTTP.

Proxy (proxy cache on):

| Request | Answered by | HTTP: domlog | HTTPS: `-ssl_log` | nginx `access.log` (both) |
| --- | --- | --- | --- | --- |
| `t.css?n8=...` (query string, never cached) | Apache | 3 (Apache) | 3 (Apache) | 0 |
| `t.php` | Apache | 3 | 3 | 0 |
| admin `location` with `return 200` | nginx | **0** | **0** | **0** |
| other scheme's admin path, 404 | Apache | 3 | 3 | 0 |
| `/t.css` ×8 over HTTP, all cache `HIT` | nginx | **0** | — | **0** |
| `/t.css` ×8 over HTTPS, 5 `MISS` + 3 `HIT` | Apache, then nginx | — | 5 (the misses) | **0** |

The counts were taken 20 minutes after the requests and again after
`nginxctl rebuildvhost` (which reloads nginx and so flushes its log
buffers); nothing more appeared. nginx's `access.log` got no line at all
after the switch to proxy.

Findings for proxy:

5. Requests passed to Apache are logged once, by Apache, as without
   nginx.
6. Requests nginx answers itself — admin `return` locations and **proxy
   cache hits** — are logged **nowhere**, over either scheme. With the
   proxy cache on, every hit is missing from the raw access log and, by
   inference, from bandwidth.

Not checked: whether a cache hit in hybrid over HTTPS is logged (hybrid
hits were measured before the marked runs), mode nginx, and the effect on
the bandwidth numbers in WHM (they are recomputed by `cpanellogd` from the
logs above; with all-curl traffic of a few kilobytes the totals were not a
usable measure).

Consequences for fngx (inference): N-8 needs nginx to write the requests it
answers itself — static files, `return` locations and cache hits — into
the domain's domlogs in Apache's format, for both schemes and every mode,
and into `-bytes_log` in the format cPanel's userdata names, and to
leave requests passed to Apache to Apache's logging so nothing is counted
twice. Copying Cpnginx's behaviour would carry over the missing HTTP lines.

### Bandwidth in cPanel

`cpanellogd` runs "Checking Bandwidth" and "Checking Logs" roughly every
eight minutes (`/usr/local/cpanel/logs/stats_log`); after processing,
domlogs are emptied and copied to `~/logs/<domain>-<Mon>-<year>.gz` and
`~/access-logs/` (observed: `~/logs/example.com-ssl_log-Nov-2026.gz`).
Bandwidth is stored in `/var/cpanel/bandwidth/<user>.sqlite` and is read
with WHM API 1 `showbw` (per-domain `usage` for the month). AWStats, Webalizer and Analog are
disabled (`skipawstats=1`, `skipwebalizer=1`, `skipanalog=1` in
`/var/cpanel/cpanel.config`), so only bandwidth and raw access logs can be
checked here.

## Changes made for the test

All approved by the customer on 2026-11-28 and reverted; the state before
the test was recorded with `md5sum` of every Cpnginx data file, vhost and
generated config and a copy of `/etc/cpnginx/data/`.

| Change | How it was undone |
| --- | --- |
| Domain saved in Cpnginx WHM (hybrid → proxy → hybrid); created `/etc/cpnginx/domains/example.com.json` and `~/.cpnginx/example.com.json` | Files and the `~/.cpnginx` directory removed, `nginxctl rebuildvhost example.com` |
| `PROXY_CACHE` allowed in WHM settings (the form also rewrote `PHP_FPM`, added `HTTP3` and rewrote `fpm.json` with the same content in another layout) | `settings.json` and `fpm.json` restored byte for byte from the copy (`cmp`), vhost rebuilt |
| Test files `t.css`, `t.txt`, `t.php`, `.htaccess`, `fngx-admin-loc/` in the docroot | Removed |
| `example.com.rewrite` and `example.com.include` in `vhost.d` and `vhost.ssl.d` | Removed, vhost rebuilt |
| Proxy cache entries in `/var/cache/nginx/proxycache/`, empty temp directories in `/var/cache/nginx/proxy_temp/` | Removed |
| WHM sessions created with `whmapi1 create_user_session` for the browser | Expire on their own |

After the rollback every Cpnginx data file and the HTTP vhost matched the
`md5sum` taken before the test. The HTTPS vhost differs from that checksum
but equals the one produced by the first save in hybrid, i.e. a rebuild from
the same settings produces a different file than the one generated the day
before; the cause is not visible without reading the generated file.

## Commands

```sh
# probe (via ssh -L 18080:<server>:80 -L 18443:<server>:443)
curl -s -H 'Host: example.com' -D - -o body http://127.0.0.1:18080/t.css
curl -sk --resolve example.com:18443:127.0.0.1 -D - -o body https://example.com:18443/t.css
# direct to Apache, on the server
curl -s -H 'Host: example.com' -D - -o /dev/null http://<server-ip>:9080/t.php
# admin rules
nginxctl rebuildvhost example.com && /usr/local/nginx/sbin/nginx -t
# logs
lsof -p "$(pgrep -n -x nginx)" | grep -i log
grep -c 'n8=<tag>' /etc/apache2/logs/domlogs/example.com*
tail /usr/local/cpanel/logs/stats_log
/usr/local/cpanel/bin/whmapi1 --output=json showbw searchtype=user search=user1
```

<!-- Links -->

[cpn-modes]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/nginx-modes
[cpn-rewrite]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/domain-specific-rewrite-rules
[cpn-include]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/domain-specific-nginx-includes
[cpn-files]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/cpnginx-file-structure
[kb-splitlogs]: https://docs.cpanel.net/knowledge-base/web-services/the-splitlogs-binary/
