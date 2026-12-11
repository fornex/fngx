# Test server run: switching from Cpnginx, 9 December 2026

A switch from Cpnginx to the plugin, run end to end on the cPanel test
server: Cpnginx was installed fresh and configured to use every setting
the migration reads (I-8, I-9); the answers of all sites were recorded; the
switch followed decision 31 (save Cpnginx's settings, remove Cpnginx with
its own command, then install the plugin); the answers were compared with
Apache's (decision of 9 December 2026: Apache is the reference); the server was
then put back as it was before the run. Defects found are listed with the
pull requests that fix them.

This run does not close Q-5. The settings here were chosen by the
developer to touch every field, and they do not stand in for the settings
of a production server.

## How this was run

- Test server: CloudLinux 9, cPanel & WHM with a trial licence, EasyApache 4
  (ea-php81 to ea-php83 used), one IPv4 address. Requests were sent from
  the server itself with `curl --resolve` and `fngx respdiff`.
- Before the run the plugin (`f2ba90f`) was installed and enabled, with one
  existing account in proxy mode. The plugin was removed with
  `fngx uninstall` before Cpnginx was installed, as decision 78
  (a fresh Cpnginx on the test server, installed as its documentation says)
  requires.
- Cpnginx 13.7 was installed with its documented installer and no licence
  key. Settings were made in its WHM pages and, where the pages store them,
  read back from its data files. The ModSecurity module of Cpnginx was not
  installed, so its switch was not tested.
- Four test accounts held 11 sites (main, addon, sub and parked domains);
  with the existing account's site, 12 sites.
  The mode settings covered proxy, hybrid and nginx; two application
  templates (WordPress, and Magento 2, which has no equivalent); the
  `req_limit` and `suspend` templates; one custom template; admin
  `.rewrite` and `.include` files for HTTP and HTTPS; proxy and FastCGI
  cache; and every firewall and site switch. Server settings covered the
  default mode, default PHP, body size, proxy tuning, cache values, the
  static file list, the server php.ini values and one user's php.ini
  values. Each site had a self-signed certificate. 14 paths were requested
  per name over HTTP and HTTPS, for 17 names (the 12 sites, 3 addon service
  names and 2 `www.` names): 476 targets per snapshot, each requested twice
  to see whether the answer is stable.
- Switch: copy Cpnginx's files → `fngx migrate -dry-run
  cpnginx` → `install.py remove` → `install.sh -- -clean-cpnginx` (build of
  `main` at `6868eed`) → `fngx migrate -from COPY cpnginx` →
  `fngx php add` for the three versions → `fngx rebuild all`.
- This order differs from docs/migrate.md, which writes the settings before
  Cpnginx is removed, so that `install` finds them. Here `migrate` ran
  after `install` (from the copy) and replaced the proxy mode that
  `install` had given every domain. The documented order was not run.
- During the removal of Cpnginx and the installation, a probe asked one
  site over HTTP and one over HTTPS every 0.5 s.

## Switch

| Step | What was observed | Result |
| --- | --- | --- |
| Dry run (`6868eed`) | 0 errors, 10 warnings, 11 domains mapped. Two values were not moved although Cpnginx had used them: the www redirects and the php.ini values (D1, D2). A user's php.ini file was taken for a domain named `<user>.fpm` (D2). Settings of an addon's service name were called "not a domain in cPanel" (D3) | partial |
| `install.py remove` | 19 s. Sites did not answer for 3.2 s (both probes); then Apache answered alone | pass |
| `install.sh -- -clean-cpnginx` | 820 s in all, nginx build 299 s. Sites did not answer for about 10 s while Apache moved to its internal ports and nginx started (docs/install.md gives 7.6 s for one site). `install` warned that new domains get nginx mode without a PHP version set up | pass |
| `migrate -from` | 0.11 s; 11 domain files, 6 admin rule files. No failed probe | pass |
| First `rebuild all` | The two nginx-mode domains were not applied: their PHP versions were not set up yet. The migration report had not said so (D3). After `fngx php add ea-php81 ea-php82 ea-php83`: 11 applied, about 3 s | partial |
| `migrate` again: once with `6868eed`, then twice with the fixes of D1 and D2 | Settings files unchanged by a repeated run with the same build (checksums). The first run with the fixes changed only what they add. One run, started within the same second as the previous one, failed on the backup name and wrote nothing (D3); run again a second later, it changed nothing | partial |

Downtime in total: about 3 s at the removal of Cpnginx and about 10 s at
the installation. Between the two, Apache served the sites alone for
7.5 min: the first part of the installation (build dependencies and the
nginx build), until Apache moved to its internal ports.

## Answers compared with Apache

Apache's answers were recorded right after Cpnginx's removal, while Apache
served the sites alone on ports 80 and 443. Cpnginx's own answers, recorded
just before, were not usable as a reference: Cpnginx answered `445` to most
requests of that snapshot (10 requests per second, 8 at a time). With the
per-address limit of 20 r/s configured (see "Known differences") this is
probably that limit without a burst, so that 8 requests arriving together
are rejected; that was not confirmed. With the same rates the plugin did
not limit the snapshot.

After the switch, with the fixes of D1 and D2: 476 targets, 186 with a
critical difference, 225 with warnings only, 65 with info only. Every
difference is explained below. None is a defect of the migration.

| Difference | Sites | Explanation |
| --- | --- | --- |
| `X-Frame-Options: SAMEORIGIN`, `X-XSS-Protection: 1; mode=block` added | all except the blocked one | Expected: the firewall switches moved from Cpnginx (`XFRAME_ATTACK_PROTECTION`, `XSS_PROTECTION`) |
| Connection closed without an answer | the `suspend` site | Expected: `suspend` becomes the blocked state, answered with 444 (decisions 28 and 32) |
| `445` on some requests | the `req_limit` site | Expected: `req_limit` becomes the request-limited state, answered with 445 (decisions 29 and 32). Which requests hit the limit depends on timing |
| `301` to `https://www.` | the site with HTTPS and www redirects | Expected: `HTTPS_REDIRECTION` and `WWW_REDIRECTION` (`nontowww`) moved. Cpnginx redirected the same way |
| `/admin-rw` and `/admin-inc` answer `302` and `200` instead of `404` | the hybrid site with admin rules | Expected: the admin `.rewrite` and `.include` files moved |
| `/old`, `/pretty/x`, `/dir/` answer differently; `404` becomes `200` | the two sites in nginx mode | Known mode difference: nginx mode does not read `.htaccess`; the WordPress template passes unknown paths to `index.php`; nginx's directory listing differs from Apache's |
| `ini.php` shows other values | the nginx-mode sites | Expected: the server's and the user's php.ini values moved (`memory_limit`, `max_execution_time` and others, unchangeable with `ini_set`). Apache's PHP never had them |
| `Cache-Control`, `Pragma` missing; `charset` missing or different in `Content-Type` on error pages and listings | nginx-mode and hybrid sites | Known mode difference: these pages come from nginx, not from Apache's error documents |
| Body "varies" between two identical requests | Apache's error pages | Not a difference: cPanel's error page contains the request time to the second (two requests 1 s apart differ in that line only) |
| HTTPS to an addon's service name (`addon.main`) fails in the TLS handshake; HTTP is served | 3 addon domains | Known limitation, documented in docs/cpanel-source.md ("Serving the service name"), awaiting the customer's decision. Apache answered it. Cpnginx's own settings for the service name are not moved (they now get a clear line in the report, D3) |
| `www.addon.main` follows the addon domain's settings (here: HTTPS redirect) | 1 addon domain | Expected: the name belongs to the addon domain's virtual host in cPanel, as it does for Apache |

Known differences that the comparison does not show, because Cpnginx was
not the reference:

- Request limits. Cpnginx probably rejected the snapshot's requests with
  its limit of 20 r/s per address (`445`, see above). The plugin moves the
  rates but adds its default bursts (20 per address, 200 per domain,
  docs/firewall.md) and answers `429`. Cpnginx's
  burst is not documented. A server that relied on Cpnginx rejecting
  short bursts needs `fw_req_ip_burst` and `fw_req_host_burst` set by
  hand.
- Cpnginx set a `uid` cookie on every answer. The plugin does not.
- Values the report names as not moved stay unmoved: the client header and
  body timeouts did not save in Cpnginx's form, the method and range limits
  are not documented, `SYMLINK_ATTACK` has no equivalent, `HTTP2` off is
  not offered, and the FastCGI cache time is taken from the proxy cache.

## What migrated without changes

All 11 domains kept their mode, PHP version, application template, cache
switches, site switches (directory listing, hotlink, MP4, FLV, userdir,
HTTPS redirect), firewall switches, body size, read timeout and admin rules.
The server kept its default mode, default PHP, proxy tuning, cache values,
static file list, connection and request rates, keep-alive and blocked
addresses (two IPv4 entries; Cpnginx's form dropped an IPv6 network on
save). The blocked and request-limited states were set for the `suspend`
and `req_limit` sites. With the fixes, the www redirects and the php.ini
values move too.

## Cpnginx's own behaviour, observed

- `WWW_REDIRECTION` is stored as `none`, `nontowww` or `wwwtonon`;
  `nontowww` redirected the bare name to `www.`, `wwwtonon` the reverse.
- The server php.ini values of `fpmini.json` were applied so that
  `ini_set` could not change them.
- The values of the page "User Custom PHP-FPM INI"
  (`/etc/cpnginx/domains/<user>.fpm.json`) were not applied to the user's
  sites, even with the page's status on, after restarting PHP-FPM and
  rebuilding the user's virtual hosts.
- The installation changed no RPM packages.
- `install.py remove` left an enabled `nginx.service`,
  `/etc/cron.d/cpnginx-cron`, `/etc/logrotate.d/cpnginx`, a new log archive
  and the clients' `/home/<user>/.cpnginx/` directories. `-clean-cpnginx`
  moved the cron and logrotate files aside and disabled the service; the
  clients' directories and the log archive were removed by hand. The other
  leftovers listed in docs/install.md were there before the run.

## Going back

| Check | What was observed | Result |
| --- | --- | --- |
| `fngx disable` | Apache back on 80 and 443. Its answers equal the reference: 476 targets, all critical lines are the request time in cPanel's error pages | pass |
| `enable` and `disable` again, probed | No answer for 9.3 s at `enable` and 8.5 s at `disable` (docs/install.md: 7.6 s and 10 s) | pass |
| Reconcile while disabled | The reconcile timer kept running and failed every time: the configuration was rendered with Apache's ports 80/443, which nginx itself listens on ("nginx listens there itself"). The unit stayed "failed" after `uninstall` | fail (D4) |
| `fngx uninstall` | Apache on 80 and 443, plugin files and units removed, backup archive written | pass |

## Defects

| ID | Requirement | Defect | Fix |
| --- | --- | --- | --- |
| D1 | U-8, I-8 | `WWW_REDIRECTION` values `nontowww` and `wwwtonon` were reported as unknown and not moved, so www redirects were lost | #71 (`feat/migrate-www-values`) |
| D2 | PHP-3, I-8 | The server php.ini values (`fpmini.json`) were reported as not implemented, although PHP-3 exists; a user's php.ini file was read as a domain | #72 (`feat/migrate-php-ini`): server values to the server's `php_admin_ini`, a user's values that differ from the server's to the user's, with a warning that Cpnginx did not apply them (customer decision 89, 9 December 2026) |
| D3 | U-12, PHP-2 | The report did not name PHP versions that rebuild cannot use, so the first rebuild left nginx-mode domains unapplied; a service name's settings were called "not a domain"; names were reported in map order, sometimes twice; a run in the same second failed on the backup name | #73 (`feat/migrate-report`) |
| D4 | I-6, A-2 | While the plugin is disabled, the reconcile timer and hooks fail on every run, so domain changes do not reach the configuration that `enable` would put in front | #75 (`feat/disabled-render-ports`): while disabled, the configuration is rendered for Apache's internal ports; `uninstall` resets failed units |

## Not checked

The documented order, Cpnginx's ModSecurity switches and the way back
were checked on 10 December 2026 ([server-checks-2.md](server-checks-2.md)),
and AutoSSL for the server's hostname; the list below is as of this run.

- The documented order of docs/migrate.md (migrate before removing
  Cpnginx), in which `install` keeps the migrated modes.
- Production settings (Q-5).
- Cpnginx's ModSecurity, which was not installed.
- Going back to Cpnginx after the switch.
- The downtime of the `rebuild` right after the migration (the probe had
  stopped).
- AutoSSL and outside access: the test names had no DNS records.

## Changes made on the server and their state

At the end of the run Cpnginx was gone, with the leftovers it created in
this run, and the four test accounts and their certificates were removed.
The plugin was installed again from the same commit as before (`f2ba90f`;
the binary's checksum matched) with the settings saved before the run.
Checked against the state recorded before the run: generated nginx
configuration identical, 22 hooks, feature lists, cPanel's configuration,
listening ports, RPM packages and Apache's modules unchanged; the existing
site answers as Apache did. Remaining differences: `httpd.conf` lists the
DCV rewrite conditions in another order and `cloudflare.conf` was
regenerated by cPanel; the template unit `fngx-php-fpm@.service`, which an
earlier `php add` had left, is not there.
