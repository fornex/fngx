# Test server run: parity list, remaining rows (9 December 2026)

The first run of the parity list (Q-4) on 29–30 November
([server-run.md](server-run.md), section 3) left rows that failed, were
partial, or could not be checked because the feature did not exist yet.
This run checks those rows again on the current `main`, so that every row
of section 17 of the requirements has been checked on the test server.

| Row | Feature | 30 November | This run |
| --- | --- | --- | --- |
| 6 | Application templates | fail (not implemented) | pass |
| 8 | MP4 and FLV streaming | partial (no real MP4 file) | pass |
| 11 | Extensions nginx serves itself | partial (list built in, D6) | pass |
| 14 | Traffic per domain | partial (not measured separately) | pass |
| 15 | Request rate per IP and per domain | fail (`burst=0`, D5) | pass |
| 32 | HTTP/3 and QUIC | partial (no HTTP/3 client) | pass, from the server itself |
| 33 | WHM section | n/a (stage 4) | pass |
| 34 | Feature Manager | n/a (stage 4) | pass |
| 35 | cPanel section | n/a (stage 4) | pass |
| 37 | Domains with a dedicated IP | n/a (one address) | pass |
| 38 | Interface translations | n/a (stage 4) | pass |
| 42 | Vendor ModSecurity rules | n/a (not merged) | pass |
| 43 | Logs in WHM | n/a (stage 4) | pass |
| 44 | nginx on and off | not run | pass |
| M-2 | HTTPS for the hostname and cPanel service names (D4 of server-run.md) | fail | pass |

With the rows that passed on 30 November, every row of the list has now
passed on the test server; row 32 only from the server itself. What could
not be shown is listed under "Not checked". D4, D5 and D6 below are the
defect IDs of server-run.md.

## How this was run

- 9 December 2026, the same test server: CloudLinux 9.9, cPanel & WHM
  11.134.0.86, EasyApache 4, Apache on its internal ports behind nginx,
  CSF. One IPv4 address (`192.0.2.10` below).
- Before the run the server had the build `f2ba90f` with one existing
  account in proxy mode. Its state was recorded first: the program, `/etc/fngx`,
  `/var/lib/fngx`, the units, feature lists, hook registrations, the MD5 of
  every file of the live nginx configuration, and a `fngx respdiff`
  snapshot of 14 addresses of the existing site over HTTP and HTTPS.
- Program: `main` at `cbb47e2`, `make dist`, installed with
  `install.sh --skip-build` (nginx 1.30.8 with OpenSSL 3.5.9 and
  ModSecurity 3 already built there). The installer registered 24 hooks,
  the WHM plugin and the cPanel section.
- One test account with a main domain in hybrid mode
  (`hybrid.example.com` below), an addon domain in nginx mode with
  `ea-php83` (`nginx.example.com`) and a subdomain in proxy mode
  (`proxy.example.com`). Its password was generated on the server and not
  printed.
- Requests were sent from the server itself with `curl --resolve` to the
  server's address. Where a second visitor was needed (rows 14 and 15),
  the same request went to `127.0.0.1`, so nginx saw `127.0.0.1` as the
  client address. From the workstation only the server's hostname is
  reachable (see row 32).
- Settings were changed by editing the files in `/etc/fngx/settings/`,
  with the CLI, and for rows 33–35 through the WHM and cPanel pages.
- Claims about Cpnginx come from its documentation only.

## Rows

### 6. Application templates (T-2)

The templates were added after the first run (#35) and checked with real
WordPress and Joomla sites in [app-templates.md](app-templates.md) (Q-3).
Repeated briefly on `main`: the nginx-mode domain had a small `index.php`
that prints the request URI.

| What was done | Observed | Result |
| --- | --- | --- |
| `fngx templates list` | 8 application templates (`wordpress`, `wordpress-multisite`, `joomla`, `drupal`, `drupal7`, `laravel`, `react`, `opencart`) and the three vhost templates | pass |
| No template; `/hello-world/` and PHP in `wp-content/uploads/` | 404; the upload PHP ran (200) | baseline |
| `app_template` `wordpress`, `laravel`, `joomla`, `drupal`, `opencart` | `/hello-world/` reached `index.php` with the original URI (200); `/.env` 403 in every template; PHP in `wp-content/uploads/`: 403 with `wordpress` and `drupal`, 404 with `laravel` (only `index.php` runs), ran with `joomla` and `opencart`, whose upload directories are elsewhere | pass |
| `react` | No `index.php` routing (404 without an `index.html`, as a single-page site has no PHP); `/.env` 403 | pass |
| An unknown template name | `rebuild` failed the domain with `app template "nosuch" does not exist`; the domain kept its configuration | pass |

### 8. MP4 and FLV streaming (U-5)

A real file was generated with ffmpeg: 30 s of H.264 video (320×240,
25 fps, a key frame every second) with AAC audio, 498 156 bytes. `mp4` and
`flv` were on for all three domains; FLV was not repeated (it passed on
30 November).

| Mode | `video.mp4` | `?start=10` | `?start=10&end=20` | `Range: 0-99` |
| --- | --- | --- | --- | --- |
| hybrid | 200, whole file | 200, 333 013 bytes, 20.08 s | 200, 169 902 bytes, 10.08 s | 206, 100 bytes |
| nginx | same | same | same | same |
| proxy | 200, whole file | 200, whole file (30 s) | 200, whole file | 206 |

The downloaded parts were checked with ffprobe and decoded with ffmpeg
without errors (500 and 250 video frames). In proxy mode Apache serves the
file and ignores `start`, as decided for proxy mode (FLV was shown on
30 November). Result: **pass**.

### 11. Extensions nginx serves itself (M-7)

The server setting `site.static_extensions` was added after the first run
(#33, D6). The site's `.htaccess` had `Header always set X-Served-By
apache`, so a response without the header did not come from Apache.

| `site.static_extensions` | `style.css` | `img.png` | `index.php` |
| --- | --- | --- | --- |
| not set (built-in list) | nginx | nginx | Apache |
| `["css"]` | nginx | Apache | Apache |
| `[]` | Apache | Apache | Apache |
| `["../x"]` | `rebuild` refused: `extension "../x": only a-z and 0-9 allowed`; nothing applied | | |

Result: **pass**.

### 14. Traffic per domain (S-6)

`fw_rate` limits the bandwidth of each response and `fw_conn_host` the
connections of a whole domain (docs/firewall.md: nginx has no total
bandwidth per domain; the total is at most `fw_conn_host` × `fw_rate`).
The hybrid domain had `fw_rate` 100 KB/s and `fw_conn_host` 1, the
subdomain `fw_rate` 300 KB/s. A 10 MB file was downloaded for 6 s.

| What was done | Observed | Result |
| --- | --- | --- |
| One download from each name | 102 341 B/s on the domain, 307 107 B/s on the subdomain | pass |
| A second visitor (another source address) on the domain during a download, and the subdomain at the same time | Second visitor 429; the subdomain 200 at 307 061 B/s; the first download continued at 102 341 B/s | pass |
| HTTPS | 102 281 B/s | pass |

### 15. Request rate per IP and per domain (S-6)

Server rates `req_ip_rate` and `req_host_rate` set to `2r/s`; quick
requests for a static file of the hybrid domain.

| Domain setting | Observed | Result |
| --- | --- | --- |
| `fw_req_ip`, burst 0, one address | `200 429 429 429 429` (failed `nginx -t` on 30 November, fixed in #28) | pass |
| `fw_req_ip`, burst 0, two addresses alternating | The second address got its own first 200 | pass |
| `fw_req_ip`, burst 2 | `200 200 200 429 429 429` | pass |
| `fw_req_host`, burst 0, two addresses alternating | `200 429 429 429 429 429`: one limit for the domain; another domain 200 meanwhile | pass |
| `fw_req_host`, burst 0, one request every 0.55 s | all 200 | pass |

### 32. HTTP/3 and QUIC (M-1)

No curl with HTTP/3 was available, so a small client was built with
[quic-go](https://github.com/quic-go/quic-go) `http3` (v0.66.0): it sends a
GET over QUIC only, to a given address with the domain as SNI, and prints
the protocol of the answer. It is not part of the repository.

| What was done | Observed | Result |
| --- | --- | --- |
| HTTPS over TCP, each domain | HTTP/2 200 with `alt-svc: h3=":443"; ma=86400` | pass |
| The HTTP/3 client from the server to its address, each mode | `proto=HTTP/3.0 status=200` and the page, in hybrid, nginx and proxy mode | pass |
| A 10 MB file over HTTP/3 | 200, 10 485 760 bytes | pass |
| The same client from the workstation to the hostname | Timeout. A counting rule for UDP port 443 on the server stayed at 0 packets; CSF allows UDP 443 (`UDP_IN`). The network between the workstation and the server drops UDP 443 | not run from outside |

### 33. WHM section (U-1–U-7)

The WHM pages were checked in a browser on 3 December (all sections,
edits, the CRS button, the audit log) and 8 December, the cPanel section
on 5–6 December; this run fetched them over
HTTP with a root session from `whmapi1 create_user_session`.

| What was done | Observed | Result |
| --- | --- | --- |
| The section and its seven pages: server settings, domains, firewall, ModSecurity, templates, services, logs | All 200 inside WHM's frame; the domain list showed the three test domains with type, account, mode and PHP version; services showed nginx running, its live generation, the `ea-php83` master | pass |
| The domain form of the subdomain, `static_expires` set to `7d` and saved with the form's token | The domain file got `"static_expires": "7d"`; images answered `Cache-Control: max-age=604800` | pass |

### 34. Feature Manager (U-10)

| What was done | Observed | Result |
| --- | --- | --- |
| A feature list with `fngx=0`, a package with it, `changepackage` of the test account | The section disappeared from the account's cPanel home page; its URL answered 403 inside cPanel's page with the Russian text of "The nginx section is not enabled for your account…" (account language Russian) | pass |
| The default package again; the package and the list removed | 200; the item back on the home page; feature lists equal to before (MD5) | pass |

### 35. cPanel section (U-8, U-9, A-7)

| What was done | Observed | Result |
| --- | --- | --- |
| The section as the test account (session from `create_user_session`) | 200; the account's three domains with type and mode; links to the domain pages and the ModSecurity log | pass |
| Another account's domain by URL | 404 | pass |
| The hybrid domain's form, `static_expires` `3d`, saved | Applied: `Cache-Control: max-age=259200` | pass |

### 37. Domains with a dedicated IP (A-1, U-2)

Checked in detail on 8 December ([cpanel-leftovers.md](cpanel-leftovers.md),
"Dedicated and other addresses"). Repeated on `main`: an address added
with `whmapi1 addips`, the test account moved to it with
`whmapi1 setsiteip`.

| What was done | Observed | Result |
| --- | --- | --- |
| The three domains through the dedicated address, HTTP and HTTPS | 200 in every mode; nginx listened on the dedicated address (TCP 80, 443 and UDP 443) and passed requests to Apache on the dedicated address with `proxy_bind` on the main one | pass |
| The same names through the main address | 404 over HTTP and the TLS handshake refused over HTTPS, as for unknown names | as documented |
| Account moved back, address removed with `whmapi1 delip` | 200 on the main address | pass |

### 38. Interface translations (U-13)

Cpnginx adds languages with language files
([language](https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/language)).

| What was done | Observed | Result |
| --- | --- | --- |
| Account language `ru` (`uapi Locale set_locale`) | The cPanel section in Russian (`lang="ru"`), Cyrillic passed through cPanel | pass |
| `/etc/fngx/locale/de.json` with one text, account language `de` | That text came from the file, the rest in English | pass |
| WHM | English for root (root's language). Russian text through WHM's template was checked on 1 December (docs/whm.md) | pass |

### 42. Vendor ModSecurity rules (S-1)

Cpnginx installs the vendor rules with an `nginxctl` command
([nginxctl](https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/nginxctl)).

| What was done | Observed | Result |
| --- | --- | --- |
| `fngx modsecurity crs install` | OWASP CRS 4.25.2 downloaded, SHA-256 and PGP signature checked, every domain rebuilt | pass |
| `allow on`; `set on` for the hybrid and nginx domains; SQL injection, XSS and path traversal in the query | 403 on both domains (`949110 Inbound Anomaly Score Exceeded`, in the audit log); normal pages 200 | pass |
| The proxy domain without ModSecurity | SQL injection and XSS reached the site (200) | pass |

### 43. Logs in WHM (U-7)

The logs page listed the nginx error and request logs, the operation
journal, Apache's error log and the `ea-php83` PHP-FPM log, with line
counts and a filter; the nginx error log showed its last lines with the
file's size and time. Result: **pass**.

### 44. nginx on and off (I-6)

Cpnginx: `nginxctl enable` and `disable`
([nginxctl](https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/nginxctl)).
A request every 0.3 s to the hybrid domain's PHP page during both.

| What was done | Observed | Result |
| --- | --- | --- |
| `fngx disable` | 14.1 s; Apache on 80 and 443 (`apache_port` back), every domain served by Apache | pass |
| The reconcile and `rebuild all` while disabled | Both succeeded (they failed before #75: D4 of [cpnginx-migrate.md](cpnginx-migrate.md)) | pass |
| `fngx enable` | 25.1 s; nginx on 80 and 443 with HTTP/2 and `alt-svc`, hybrid static files from nginx again | pass |
| Probe | No answer for 9.0 s around `disable` and 9.7 s around `enable` (the port switch; 8.5 s and 9.3 s in [cpnginx-migrate.md](cpnginx-migrate.md)) | as documented |

### M-2. HTTPS for the hostname and cPanel service names (D4 of server-run.md)

Fixed after the first run (#34) and checked then; repeated on `main`.

| What was done | Observed | Result |
| --- | --- | --- |
| HTTPS for the server's hostname through nginx | The certificate of `/var/cpanel/ssl/cpanel/mycpanel.pem` (same SHA-256), HTTP/2 200 | pass |
| `proxysubdomains` on; `cpanel.` and `webmail.` of the main domain, `cpanel.` of the addon (nginx mode) over HTTP and HTTPS | 200 from cPanel through Apache | pass |
| `proxysubdomains` off again (as before the run) and a reconcile | Done | |

## Not checked

- HTTP/3 from outside the server: UDP 443 does not reach the server from
  the workstation's network (row 32).
- The WHM and cPanel pages were fetched over HTTP in this run, not looked
  at in a browser; the browser checks were on 3, 5–6 and 8 December.
- AutoSSL, Team Manager: unchanged from
  [cpanel-leftovers.md](cpanel-leftovers.md) (no public DNS, no `teams`
  in the licence).

## Defects

| ID | Requirement | Defect | Fix |
| --- | --- | --- | --- |
| R1 | Q-5, I-11 | `fngx respdiff compare` in the rollback check reported critical `body.stability` on Apache's 404 pages of the existing site: their text has the request time to the second, so the baseline's two repeats looked stable and the later ones varied. Status and size never changed; each run flagged other URLs | #76 (`feat/respdiff-error-page-time`): on an error page with the same status, a body that only varies between repeats is a warning, like a changed body there; a varying status, a failed repeat (later repeats are now still made) and a varying redirect stay critical |

Seen and as documented, during the rollback: removing the test account
removed 3 of the 4 configured domains. The queued hook event was drained
2 s later and refused by the large removal guard (docs/hooks.md, "Large
removals"), which left `fngx-queue.service` failed. The rollback script
then ran `fngx rebuild -force all` (the equivalent of
`fngx hook reconcile -force` for a whole server), which removed the three
domains. After `systemctl reset-failed` the queue unit ran again without
error.

## Rollback

1. During the run: the address of row 37 removed, `proxysubdomains` set
   back to 0, the temporary UDP counting rule of row 32 deleted, the test
   feature list and package removed.
2. ModSecurity set back to inherit and not allowed, the CRS removed; the
   test account removed (and cPanel's `cpmove` archive), `ea-php83`
   removed with `fngx php remove`.
3. The cPanel section and the WHM plugin of `main` unregistered
   (`uninstall_plugin`, `unregister_appconfig`) and their files removed:
   `f2ba90f` has none.
4. The previous binary put back and its `fngx install` run: it removed
   the two hooks it does not know. `/etc/fngx` and `/var/lib/fngx`
   restored from the record, the `fngx-php-fpm@.service` template that
   `main` writes removed, `rebuild all` and a reload.

Compared with the record: the live nginx configuration (MD5 of all 10
files), every hook registration (101, of them 22 of the plugin, same
events, stages and order), feature lists, AppConfig (no `fngx`), the
plugin files (none), accounts and `userdomains`, the installer check,
ports, units, RPM packages, `apache_port` and `apache_ssl_port`, the
`Listen` lines and virtual hosts of `httpd.conf`, and `iptables` were the
same. `fngx respdiff compare`: same status on
28 of 28 answers; the critical findings were the 404 pages of R1 only.
Different and not undone: `httpd.conf` (cPanel rebuilt it for the account
and the address; `Listen` lines and virtual hosts the same) and
`cloudflare.conf` (rewritten by cPanel, as in
[cpnginx-migrate.md](cpnginx-migrate.md) earlier the same day). The run
directory on the server (record, logs, the HTTP/3 client and the MP4 file)
is kept until the results are accepted; ffmpeg ran on the workstation, not
on the server.
