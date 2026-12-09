# Test server run: main as of 29 November 2026

Results of deploying the current `main` (commit `e076de5`, after #22–#26)
to the cPanel test server and checking it end to end: the upgrade path, the
account and domain lifecycle (Q-2), the parity list (Q-4), failures (Q-7)
and the local spoofing protection of #26 (M-6). Defects found are listed at
the end with the branches that fix them.

## How this was run

- Test server, 29–30 November 2026: CloudLinux 9.9, cPanel & WHM 134 (LTS),
  CSF v14.24, systemd 252, EasyApache 4 with ea-php56 to ea-php85 and alt-php83.
  Apache's PHP handler is lsapi. One IPv4 address (`192.0.2.10` below), no
  global IPv6 address. The server is the customer's test machine; every
  change was approved by the customer beforehand.
- Before the run the server had an earlier build of the plugin (the
  `feat/local-spoofing` branch before merge), enabled, with the
  `fngx-nginx` account and the `FNGX-APACHE` rule, but without the cPanel
  hooks (only `enable` had been run there).
- Three test accounts, one per mode, each with a main domain
  (`proxy.example.com`, `hybrid.example.com`, `nginx.example.com` below), an
  addon domain, a subdomain and a parked domain. One existing account
  (`existing.example.com`) stayed in proxy mode throughout.
- The test names had no public DNS records. Requests were sent from the
  server itself with `curl --resolve` (so the client address is the
  server's own), and from outside only for the server's hostname: the
  network path from the workstation dropped requests for other `Host`
  names. AutoSSL could therefore not be tested.
- Domain settings were changed by editing the JSON files in
  `/etc/fngx/settings/` and running `fngx rebuild`, since the WHM and
  cPanel interfaces (stage 4) do not exist yet.
- `fngx rebuild` returns once nginx has been signalled to reload; the new
  workers take over about 90 ms later (measured: 83–96 ms). Requests sent
  right after a rebuild still reached the old configuration, so the checks
  waited one second after each rebuild.

Result column: **pass**, **fail**, **partial** (works with a gap named in
the row), **n/a** (cannot apply on this server, or belongs to a later
stage), **not run**. "Known gap" marks a feature not implemented yet and
already known, without a defect ID of this run.

Decisions 38–40 cited below are the customer's: a suspended account goes
to Apache (38), a server may keep proxy as the default for new domains
until PHP-FPM is ready there (39), and the settings of a removed domain
are kept for when it comes back (40).

## 1. Upgrade from the installed build (I-1)

| Requirement | What was done | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| I-1, I-4 | `make dist`; archive unpacked on the server; `./install.sh -- -check` | Checks pass on an installed server, nothing changed | Exit 0. Warnings: two leftover mod_remoteip files trust extra proxies; `-A ALLOWIN -j ACCEPT` opens Apache's ports | pass |
| I-1, I-2 | `./install.sh` (full: build, program, `fngx install`) with a request to a site every 0.6 s | nginx rebuilt from source; program replaced; nginx restarted with the new binary; sites keep answering | 6 min 9 s in all, nginx build 346 s (sources verified by SHA-256 and PGP). New binary recorded in `install.json`. 613 of 614 probes answered 200; one failed during the restart (about 0.6 s) | pass |
| A-2 | Same run | Hooks and units installed on a server where only `enable` had run | 19 hooks registered; `fngx-queue.path` and `fngx-reconcile.timer` active; hook script written | pass |
| M-6 | Same run | `fngx-nginx`, the `FNGX-APACHE` rule and the `csfpost.sh` block kept | All "already done"; the unit gained a step that puts the firewall rule back before nginx starts, errors ignored (`ExecStartPre=-… guard … apply`) | pass |
| M-4 | Install output with no `server.json` (default mode nginx) | A correct hint about new domains | Warned that "this version has no PHP-FPM support", which is no longer true | fail (D1) |
| I-1 | `./install.sh --skip-build` with a newer build and back to `main` | Program swapped, hooks re-registered both ways | Done twice; going back removed the hooks the newer build had added | pass |

## 2. Lifecycle in each mode (Q-2)

The server's default mode for new domains was set to the mode under test in
`server.json`; ea-php82 and ea-php83 were set up with `fngx php add`. Times
are from the end of the cPanel call to the new nginx configuration being
live, measured by polling.

| Requirement | Step | Expected | proxy | hybrid | nginx |
| --- | --- | --- | --- | --- | --- |
| A-2, M-4 | `whmapi1 createacct` | Domain registered with the default mode, served | live in 2.5 s | live in 2.5 s | live in 3.0 s; own PHP-FPM pool running as the owner (`fpm-fcgi`) |
| A-2 | Addon domain (`cpapi2 AddonDomain addaddondomain`) | Served under its own name | live before the call returned | same | same |
| A-2 | Subdomain (`uapi SubDomain addsubdomain`) | Served | 1.5 s | 1.5 s | 1.5 s |
| A-2 | Parked domain (`cpapi2 Park park`) | Added to the `server_name` of the main domain | 2 s | 1 s | 2 s |
| M-2, A-2 | Certificate (`uapi SSL install_ssl`, self-signed) | nginx serves the new certificate | 3 s | 4 s | 4 s |
| PHP-1 | `whmapi1 php_set_vhost_versions` to ea-php82 | Site runs the new version | 0–8 s; Apache runs PHP in this mode, so only its own reload counts | 1 s (Apache) | **not followed**: still 8.3 after 41 s; picked up only by the next event of the account | 
| A-2, decision 38 | `whmapi1 suspendacct` | Every domain to Apache without cache; cPanel's suspension page | 302 to the suspension page once cPanel's own Apache restart was done (checked after 15 s; not yet after 5 s) | same; static files also 302 | same; pools removed |
| A-2 | `whmapi1 unsuspendacct` | Own modes back | proxy | hybrid | nginx, pool back |
| A-2 | Unpark, delete subdomain, delete addon domain | Names and configurations removed | 2.5 s each | same | same; pools of removed domains removed |
| A-2, decision 40 | `whmapi1 removeacct` | Configuration removed, settings file kept | removed in 2.5 s, settings kept | same | same; masters without pools stopped |
| decision 40 | Same three accounts created again with the default mode nginx | Domains get their former modes | proxy | hybrid | nginx |
| A-2 | `whmapi1 modifyacct` (raising the addon limit; done once, on the proxy account) | `Accounts::Modify` handled | Fired and led to a full reconcile of every account (first observation of this event) | not repeated | not repeated |
| M-2 | AutoSSL | Certificate issued and served | not run: no DNS records for the test names | | |

Results: proxy **pass**, hybrid **pass**, nginx **partial** (D2: a MultiPHP
version change is not followed). AutoSSL **not run**.

After each domain change, cPanel itself restarts Apache gracefully 10–20 s
later. Until then Apache answers new names with its default page,
in every mode that passes the request to Apache; this is the same without
nginx and not a defect of the plugin.

The periodic reconcile did not run after the installation until it was
started by hand: see D3.

## 3. Parity list (Q-4)

Rows of the parity list in SPEC section 17. "All modes" means the check was
repeated on the proxy, hybrid and nginx domains.

The rows that did not pass here (6, 8, 11, 14, 15, 32–35, 37, 38, 42–44)
and D4 (HTTPS for the hostname and service names) were checked again on 9 December 2026:
[parity-rerun.md](parity-rerun.md).

| Row | Feature | What was done | Expected | Observed | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | Virtual host templates | Custom `proxy.conf.tmpl` (built-in copy plus a header) given with `-templates`; then a copy with an unknown directive | Proxy domains use the custom template; a broken one fails only its domains | Header present on both proxy domains, absent on nginx mode; broken template: the 2 proxy domains failed `nginx -t` with the message and kept their configuration, the 3 others were applied | pass |
| 2 | Directory listing | `autoindex` on and off, all modes | Listing in nginx mode only when on; proxy and hybrid leave it to Apache | nginx mode: 200 with listing when on, 403 when off; proxy and hybrid: Apache's listing in both cases | pass |
| 3 | Three modes | Section 2 | | | pass |
| 4 | PHP version per domain and subdomain | `php_version` ea-php82 on the domain, ea-php83 on a subdomain (nginx mode); a version not set up | Each runs its version; a missing version fails the domain only | 8.2 and 8.3 served; alt-php83 (not set up) failed with `run "fngx php add alt-php83"` and kept the live configuration | pass |
| 5 | Userdir | `userdir` on, nginx mode; proxy mode | Owner's `/~user/` only in nginx mode; Apache decides in proxy | `/~owner/` 200 (static and PHP), another account's `/~user/` 404, 404 when off; proxy: Apache served `/~user/` | pass |
| 6 | Application templates | `app_template: wordpress` | Template applied | `app template "wordpress" does not exist`; the domain kept its configuration (T-2 not implemented) | fail (known gap) |
| 7 | Hotlink protection | `hotlink` on; image with a foreign, own and no Referer, all modes | 403, 200, 200 | As expected in all modes | pass |
| 8 | MP4 and FLV | `mp4`, `flv` on; `?start=` on a `.mp4` and `.flv`, all modes | nginx seeks in hybrid and nginx mode; proxy leaves the files to Apache (customer decision) | hybrid and nginx: FLV with `start=100` returned the FLV header and the rest of the file; MP4 `start=1` on a file that is not a real MP4 gave 500 from the mp4 module (module active). Proxy: Apache returned the whole files. A real MP4 file was not available | partial (MP4 seek on a valid file not shown) |
| 9 | Proxy settings | `proxy_read_timeout` 2 s, script sleeping 5 s (proxy) | 504, then 200 when reset | 504, then 200 | pass |
| 10 | PHP-FPM and FastCGI | `fcgi_read_timeout` 2 s and `fpm_max_children` 3 (nginx mode) | 504; pool file has the value | 504; `pm.max_children = 3`; 200 after reset | pass |
| 11 | Extensions nginx serves itself | Image on the hybrid domain; Apache's domlog | nginx serves the files; the list is configurable | Served by nginx (no line in Apache's domlog). The list is built in: no setting changes it | partial (D6) |
| 12 | DDoS protection | Combination of rows 13–18 (docs/firewall.md) | | See rows 13–18 | pass |
| 13 | Traffic per visitor | `fw_rate` 100 KB/s; `fw_conn_ip` 1 with two downloads (hybrid) | About 100 KB/s; second download 429 | 102 318 B/s; second request 429 | pass |
| 14 | Traffic per domain | `fw_conn_host`, `fw_rate` per domain | | Same mechanism as row 13 (`limit_conn` per domain); not measured separately | partial |
| 15 | Request rate per IP and per domain | `fw_req_ip` with server rate 2r/s, burst 1, then burst 0 | Requests above rate and burst get 429 | burst 1: `200 200 429…`. burst 0: the domain failed `nginx -t` (`invalid burst value "burst=0"`). `fw_req_host` at the built-in 100r/s let 8 quick requests through, as it should | fail (D5) |
| 16 | Slowloris | `client_header_timeout` 5 s; a socket sending half a header | Closed after 5 s | Closed after 5.0 s | pass |
| 17 | Keep-alive and timeouts | `keepalive_timeout` 4 s | Idle connection closed after 4 s | Closed after 4.0 s | pass |
| 18 | Range attacks | `fw_max_ranges` 2; requests with 2 and 3 ranges, all modes | 206; 416 | 206; 416 | pass |
| 19 | HTTP methods | `fw_methods` GET, HEAD, POST; DELETE and PUT, all modes | 403 | 403 | pass |
| 20 | Bad user agents | Server list `bad_user_agents: ["BadBotTest"]`, `fw_bad_ua` on, all modes | 403 | 403 (the built-in list is empty by design) | pass |
| 21 | Scanners | `User-Agent: sqlmap/1.7`, all modes | 403 | 403 | pass |
| 22 | XSS, SQL injection, file injection; X-XSS-Protection | `<script>`, `union select`, `../../etc/passwd` in the query; `fw_xss_header` on, all modes | 403; header present | 403 each; `X-XSS-Protection: 1; mode=block` | pass |
| 23 | Clickjacking | `fw_frame_options` sameorigin, all modes | Header on every response | `X-Frame-Options: SAMEORIGIN` on HTML, PHP, files and 403 pages | pass |
| 24 | Referer spam | Server list `referer_spam: ["spam.example"]`; Referer from a subdomain of it, all modes | 403 | 403 | pass |
| 25 | Symbolic links | Link to another account's file (nginx and hybrid); link to an own file | Refused; own link served | Foreign link 404 (nginx mode) and 403 (hybrid); own link 200 | pass |
| 26 | IP and network blocking | `fw_deny` with the client address (nginx mode); `fw_deny` written as `x.x.x.x/32` | 403 for this domain only | 403 on the domain, 200 on another; `/32` refused at the settings stage ("not in canonical form") with a clear message | pass |
| 27 | Proxy cache | Server allows proxy and FastCGI cache; `cache` on for each domain; PHP page twice; POST; session cookie; `fngx cache purge` | MISS then HIT; POST and session cookie not cached; purge empties | MISS, HIT on proxy and hybrid; POST without cache status; `PHPSESSID` gave BYPASS; purge removed the entry, next request MISS | pass |
| 28 | FastCGI cache | Same, nginx mode | | MISS, HIT | pass |
| 29 | Browser expiry of static files | `static_expires` max, all modes | `Expires` and `Cache-Control` on images | `Expires: Thu, 31 Dec 2037 23:55:55 GMT`, `Cache-Control: max-age=315360000` | pass |
| 30 | SSL protocols | Default; `["TLSv1.3"]`; all four versions | 1.2 and 1.3; only 1.3; 1.0–1.3 with `@SECLEVEL=0` | As expected; `ssl_ciphers "HIGH:!aNULL:!MD5:@SECLEVEL=0"` written for TLS 1.0/1.1 | pass |
| 31 | HTTP/2 | `curl --http2` | HTTP/2 | HTTP/2 200 | pass |
| 32 | HTTP/3 and QUIC | `Alt-Svc` header; UDP listener | Answers over HTTP/3 | `alt-svc: h3=":443"` sent; nginx listens on UDP 443. No HTTP/3 client was available on the server or the workstation | partial (not exercised) |
| 33 | WHM section | | | Stage 4, not implemented | n/a |
| 34 | Feature Manager | | | Stage 4 | n/a |
| 35 | cPanel section | | | Stage 4 | n/a |
| 36 | Command line | `rebuild`, `status`, `domain`, `php`, `cache`, `install`, `guard` used throughout | | Worked as documented | pass |
| 37 | Domains with a dedicated IP | | | The server has one address | n/a |
| 38 | Interface translations | | | Stage 4 | n/a |
| 39 | Forced HTTPS and www redirect | `https_redirect` on, all modes; `www_redirect` `to_www` and `to_bare` | 301 to HTTPS keeping the query; ACME path not redirected; www redirects | 301 with query kept; `/.well-known/acme-challenge/` served over HTTP; `to_www` and `to_bare` 301 the right way; unknown values refused with the allowed ones named | pass |
| 40 | Admin rewrite rules and includes | `http-rewrite.conf`, `http-include.conf` (a `location`), `https-include.conf` (a header) for each domain; then an unknown directive | Rules apply per scheme; a broken rule fails only that domain | Rewrite 301, admin location 200 in all modes; HTTPS-only header only over HTTPS; broken rule failed the domain with nginx's message, the site kept answering | pass |
| 41 | nginx from source with ModSecurity | `install.sh` | Builds | nginx 1.30.8, OpenSSL 3.5.9, ModSecurity 3.0.17 built in 346 s | pass |
| 42 | Vendor ModSecurity rules | | | Being built in a separate branch; not in this `main` | n/a |
| 43 | Logs in WHM | | | Stage 4 | n/a |
| 44 | nginx on and off | | | Not repeated in this run; an earlier run of `disable` and `enable` is described in docs/install.md ("Enabling and disabling") | not run |
| 45 | PHP-FPM pool template | `/etc/fngx/php-fpm/pool.conf.tmpl` = built-in plus `php_admin_value[memory_limit] = 77M` | Pools follow the custom template | `memory_limit` 77M, back to 128M after removing the file | pass |

Other checks done along the way:

| Requirement | What was done | Observed | Result |
| --- | --- | --- | --- |
| M-2 | `/.well-known/pki-validation/` and `/.well-known/acme-challenge/` over HTTP, all modes | Served from the document root (hidden files stay 403 in nginx mode) | pass |
| M-2 | HTTPS for names nginx has no server block for: the server's hostname, cPanel service subdomains | TLS handshake refused (`unrecognized name`); Apache answered these names on 443 before. Service subdomains are off on this server, so only the hostname could be shown | fail (D4) |
| U-14, U-16 | `fngx domain block on` (hybrid) | Every name answered 444 over HTTP and HTTPS; `-json` output as documented | pass |
| U-14 | `fngx domain limit on` | `200 200 200 445 445 445` for quick requests; `domain state` reported it | pass |
| U-17 | Request from outside straight to Apache's port | Answered: this server's CSF configuration has `-A ALLOWIN -j ACCEPT`, which `install` reports | n/a on this server |
| M-7 | Static files in hybrid | Served by nginx, other requests by Apache (`.htaccess` rewrite worked) | pass |
| M-8 | `.htaccess` rewrite in nginx mode | Not applied (404), as documented | pass |

## 4. Failures (Q-7)

| Requirement | What was done | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| Q-7, C-4 | `systemctl stop httpd` for about 3 s, with a cached PHP page on the proxy and hybrid domains | nginx-mode sites unaffected; cached pages served; the rest 502 | nginx mode: PHP and files 200. Proxy and hybrid: the cached PHP page 200 (stale copy), uncached pages 502, hybrid static files 200. Everything 200 after `restartsrv_httpd` | pass |
| Q-7, PHP-6 | `kill -9` of the ea-php82 master (used by one nginx-mode domain; its subdomain on ea-php83) | Only that version's domains fail; the master comes back | That domain 502; the subdomain on 8.3 and the proxy and hybrid sites 200; systemd restarted the master within 5 s (`Restart=on-failure`, `RestartSec=5`) and the domain answered 200 | pass |
| Q-7, N-4, T-9 | `rebuild all` with a custom template containing an unknown directive | Domains of that template fail with the message and keep their configuration; others applied; no site down | 2 failed, 3 applied; every site answered | pass |
| Q-7, N-4 | Admin include with an unknown directive | Same for one domain | Domain failed with nginx's message, kept its configuration | pass |

## 5. Visitor address and local programs (M-6, #26)

Requests sent as a cPanel account and as `nobody` with `runuser`, with
forged `X-Forwarded-For: 198.51.100.7`, `X-Real-IP` and `CF-Connecting-IP`,
to a page printing `REMOTE_ADDR`. Caching was off for these checks.

| Requirement | What was done | Expected | Observed | Result |
| --- | --- | --- | --- | --- |
| M-6 | Straight to Apache: `192.0.2.10:9080`, `127.0.0.1:9080`, `[::1]:9080`, `192.0.2.10:9443`, as the account and as `nobody` | Connection refused | curl exit 7 (could not connect: the firewall answers with a TCP reset) in all eight cases | pass |
| M-6 | As root to `192.0.2.10:9080` (chkservd's path) | Allowed | 200 | pass |
| M-6 | Through nginx on `192.0.2.10`, `127.0.0.1` and `::1`, proxy and hybrid | `REMOTE_ADDR` is the connecting address | `192.0.2.10`, `127.0.0.1`, `::1` respectively; forged headers ignored | pass |
| M-6 | Through nginx with `X-Forwarded-For: 198.51.100.7, 192.0.2.10, 173.245.48.1` (a Cloudflare-style chain) | Not taken | `192.0.2.10` | pass |
| M-6 | From outside to the server's hostname with the same forged headers, and with a Cloudflare-style chain | Apache logs the visitor's real address | `access_log` showed the workstation's public address (`203.0.113.5` here) for both | pass |
| M-6 | `csf -r` | Rule back as the first `OUTPUT` rule in iptables and ip6tables; local program still refused; sites up | As expected; account to `:9080` exit 7 after the restart; nginx 200 | pass |

The `-A ALLOWIN -j ACCEPT` rule also came back after `csf -r`: it comes
from CSF's own configuration on this server, not from a manual command.

## Defects

| ID | Requirement | Defect | Fix |
| --- | --- | --- | --- |
| D1 | M-4 | `install` warned that the plugin has no PHP-FPM support, which has not been true since the PHP-FPM pools were merged | #31 (`feat/install-phpfpm-warning`): warn only when new domains get nginx mode and no PHP version is set up |
| D2 | A-2, PHP-1 | A PHP version change in MultiPHP (WHM API `php_set_vhost_versions`, the system default, or the account's own `uapi LangPHP php_set_vhost_versions`) fired no registered hook, so a domain in nginx mode without its own `php_version` kept the old version until another event of the account or the next reconcile | #29 (`feat/hooks-multiphp`): register `Whostmgr` `Lang::PHP::set_vhost_versions`, `Lang::PHP::set_system_default_version` and `Cpanel` `UAPI::LangPHP::php_set_vhost_versions` (event data observed on this server). With the fix the pool followed in 3 s (WHM) and 4 s (account) |
| D3 | A-2 | The reconcile timer used `OnActiveSec=15min`. Until its first run, every `systemctl daemon-reload` restarts that count, and cPanel reloaded systemd 22 times in 90 minutes during account changes; the first reconcile after the installation never came (the next run moved from 20:41 to 20:54 to 20:58). After one run, reloads no longer moved it | #30 (`feat/reconcile-timer`): `OnCalendar=*:00/15`. With the fix two reloads left the next run in place |
| D4 | M-2 | HTTPS requests for names nginx has no server block for (the server's hostname, and cPanel service subdomains such as `cpanel.`, `webmail.`, `autodiscover.` where they are on) are refused during the TLS handshake (`ssl_reject_handshake`), while Apache answered them on 443 before the plugin | `feat/service-names` (decision 45): a server block for the hostname with cPanel's service certificate, and one per domain for its service subdomains with the domain's certificate, both passed to Apache in every mode (docs/templates.md, "cPanel service names and the hostname") |
| D5 | S-6, row 15 | `fw_req_ip_burst` / `fw_req_host_burst` of 0 pass validation but nginx refuses `burst=0`, so the domain failed `nginx -t` | #28 (`feat/fw-burst-zero`): leave the parameter out for 0. With the fix: `200 429 429 429 429` at 2r/s |
| D6 | M-7, row 11 | The list of extensions nginx serves itself in hybrid mode is built in (`render.DefaultStaticExtensions`); no setting changes it, and `migrate cpnginx` cannot carry a server's own list | `feat/static-extensions`: the server setting `site.static_extensions` (built-in list as before, validated, an empty list leaves hybrid domains to Apache); `migrate cpnginx` moves `STATIC_FILES` (docs/templates.md, "Static files in hybrid mode") |
| D7 | A-2, M-6 | Found while reviewing the fix of D3, not seen on the server: `enable` rebuilds the configuration before it moves Apache to its internal ports. A drain or reconcile in between reads the ports cPanel still lists (80/443); once nginx starts, it passes requests to itself until the next reconcile. Possible for any hook event during an `enable`; a quarter-hour schedule makes it likely during a long first install | #30: drains and reconciles take the installer's lock and wait for `install`, `enable`, `disable` and `uninstall`. Checked by tests only |

Observations that are not defects of this run:

- The upgrade restarts nginx (stop and start) when its binary changed; one
  probe in 614 failed. A binary upgrade with `USR2` would avoid the gap.
- `fngx rebuild` and `fngx domain` return before the new workers take over
  (about 90 ms); a caller that checks the result at once may still see the
  old answer.
- cPanel's own graceful restart of Apache lags 10–20 s behind domain
  changes, so new names first get Apache's default page in proxy and
  hybrid mode.
- `/etc/apache2/conf.modules.d/380_mod_remoteip.conf` and
  `900_mod_cpgninx.conf` (left from before) still trust 127.0.0.1, `::1`
  and the main address. They did not let a forged address through in this
  run (nginx replaces the header, the firewall rule blocks direct
  connections), and `install` warns about them.

Seen during the cleanup, both as documented:

- When the last test account was removed, its 2 domains were 2 of the 3
  still configured (the third belongs to the existing account), so the
  removal was more than half: the hooks and `rebuild all` refused it
  (docs/hooks.md, "Large removals"). `fngx rebuild -force all` applied it;
  `fngx hook reconcile -force`, which that section names, does the same.
  On a server with few domains every account removal can hit this.
- The cache directories of removed domains stay in `/var/cache/fngx`
  (docs/cache.md) and were removed by hand. cPanel's `removeacct` left a
  `cpmove-<account>.tar.gz` archive in `/home` for each account (a cPanel
  setting of this server).

## Changes made on the server and their state

Approved by the customer before each step. At the end of the run:

- `main` (`e076de5`) installed with the full `install.sh`: nginx rebuilt,
  19 hooks registered, the queue and reconcile units running, the
  `FNGX-APACHE` rule first in `OUTPUT`. The program and state from before
  the run are kept in a backup directory on the server.
- A verification build with the fixes of D1, D2, D3 and D5 was installed
  for the checks in the defect table, then `main` again
  (`install.sh --skip-build` both ways).
- A temporary hook that recorded the MultiPHP events was registered and
  removed.
- `server.json` now holds `{"version": 1, "defaults": {"mode": "proxy"}}`
  (it did not exist before the run), as decision 39 provides for the test
  server.
- Removed: the test accounts and their domains, their settings files and
  admin rules, the PHP versions set up for the run (`fngx php remove`),
  their cache directories, cPanel's removal archives and the run directory.
  The existing account was left in proxy mode and answers as before.
