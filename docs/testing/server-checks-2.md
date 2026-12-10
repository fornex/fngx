# Test server checks, 10 December 2026

Items earlier reports left unverified, checked on the cPanel test server:
AutoSSL with the plugin in front (M-2), Apache's addresses and IPv6
(M-1, M-6), the switch from Cpnginx in the documented order with
Cpnginx's ModSecurity and the way back (I-8 to I-11, S-2), and the
licence's Team Manager feature. Names and addresses are left out:
`192.0.2.1` stands for the server's main IPv4 address; the other
addresses below are the documentation addresses actually used.

| Item | Result |
| --- | --- |
| 1. AutoSSL: HTTP DCV through nginx, a real issuance | Real issuance for the server's hostname (the only name with public DNS): Let's Encrypt fetched the challenge through nginx, the certificate was issued, the plugin served it after the next reconcile or rebuild, and it verified from the workstation. Account domains: no public DNS, so only the DCV paths were checked, in all three modes |
| 1. Outside access | Checked from the workstation over IPv4, HTTP and HTTPS, in all three modes |
| 2. Apache reserved addresses | Checked: cPanel's `Listen` lines read correctly; unknown names on the reserved address go to Apache's own address with a warning |
| 2. `Listen [::]:port` alone | The plugin's assumption holds: cPanel's Apache takes no IPv4 connections there (checked on the server and in code); a test added |
| 2. Dedicated IPv6 address | Served through nginx with the visitor's IPv6 address; the server's other sites also answer on that address, unlike Apache (proposal below) |
| 2. Visitors from another host | Checked over IPv4 from the workstation; not over IPv6 (no global IPv6 address on the server) |
| 3. Cpnginx: migrate before removal, ModSecurity, way back | See [item 3](#3-switching-from-cpnginx-in-the-documented-order) |
| 4. Team Manager | The licence still has no `teams` feature |
| 5. Main domain change (A-2, steps of #85) | cPanel renames the subdomains of the old main domain; settings, admin and client rules follow. A defect blocked the change on a small server; fixed here |

Two defects were found and fixed in this change:

- The requests nginx answers itself were not written into cPanel's access
  logs for subdomains and addon domains (N-8), because cPanel 134 names a
  log only in the virtual host file of an account's main domain. See
  [the access logs of subdomains](#access-logs-of-subdomains-and-addon-domains-n-8).
- A main domain change was refused as a mass removal when the account
  held most of the server's domains, on every reconcile (A-2). See
  [item 5](#5-main-domain-change-a-2).

## How this was run

- Test server: CloudLinux 9.9, cPanel & WHM 11.134.0.86, EasyApache 4
  (Apache 2.4.71), CSF, one IPv4 address, no global IPv6 address
  (loopback and link-local only), AutoSSL provider Let's Encrypt.
- The plugin: `main` at `85676c9`, installed earlier with `install.sh`
  from `make dist`; the archive built for this run has the same binary
  (MD5). One existing account with one domain in proxy mode.
- Before the run the state was recorded: the binary, `fngx status` and
  `install -check`, `/etc/fngx` and `/var/lib/fngx` (MD5 of every file
  and an archive), the MD5 of every file of the live nginx
  configuration, hook registrations, feature lists, AppConfig, listening
  TCP and UDP ports, units, `cpanel.config`, Apache's `Listen` lines and
  virtual hosts, `httpd.conf`, the RPM list, `iptables` and `ip6tables`,
  root's crontab, and `listips`.
- Order: item 1, item 2, item 4, item 3. Item 1 and 2 change only
  certificates, addresses and Apache's configuration, and can be undone
  one by one; item 4 is one read-only command; item 3 removes the plugin,
  installs Cpnginx and removes it again, so it went last, to leave the
  server on the plugin at the end whatever happened before.

## 1. AutoSSL with the plugin in front (M-2)

The account domains on the server have no public DNS records, and the
account's AutoSSL exclusions cover all of its names. The only name with a
public A record pointing at the server is the hostname, which the plugin
serves from `hostname.conf` and passes to Apache (proxy). So a real
issuance was done for the hostname, and the DCV paths of an account
domain were checked with local requests in each mode.

### Hostname: a real issuance

| Step | Observed | Result |
| --- | --- | --- |
| `whmapi1 reset_service_ssl_certificate service=cpanel`, `checkallsslcerts` | The certificate in the system SSL storage was installed again; no new order | not a test |
| Same, with the stored Let's Encrypt certificates moved out of the storage | A new certificate was issued, but no DCV request reached the server: Let's Encrypt reused the authorization of an earlier issuance (they stay valid for some days) | issued, DCV not exercised |
| The cached authorization deactivated with the account key of cPanel's Let's Encrypt account (ACME `deactivated`), a self-signed certificate installed for the `cpanel` service (`install_service_ssl_certificate`), `checkallsslcerts` | Seven validation requests of Let's Encrypt for `/.well-known/acme-challenge/<token>` in the plugin's nginx log, all `200`, passed to Apache; `checkallsslcerts`: "validated domain control … using the HTTP DCV method"; a new certificate in `mycpanel.pem` | pass |
| Picked up by the plugin | After the first issuance the reconcile timer put the new certificate's hash into `hostname.conf` and reloaded nginx about 1.5 min later; after the second, a `rebuild domain` of the account's domain did. `openssl s_client` then showed the new serial | pass |
| From the workstation | `curl https://<hostname>/` verified the chain (`ssl_verify_result` 0), `200` | pass |

The hostname is not a domain with a mode: it is always passed to Apache.
A real issuance for a domain in hybrid or nginx mode needs a domain with
public DNS and was not done.

Observed on the way, not defects of the plugin:

- `reset_service_ssl_certificate` renames `mycpanel.pem` away. Until the
  next reconcile or rebuild, `hostname.conf` names a missing file; a
  `nginx -t` in that window would fail. The reconcile and any rebuild
  write the fallback (`cpanel.pem`) at once. A normal renewal replaces
  the file in place.
- The server has its own Apache include that names `mycpanel.pem`. The
  attempt with the file renamed away made Apache fail to start for 37 s
  (`SSLCertificateFile … does not exist`), and Let's Encrypt's request
  then got `502` from nginx. Apache was started again by hand with the
  issued certificate put back. This is the server's include and cPanel's
  reset, not the plugin.
- cPanel restarts Apache when the service certificate changes; nginx
  answers `502` for the few seconds Apache is down (connection refused),
  as Apache alone would not answer.

### Account domain: the DCV paths in each mode

Files `/.well-known/acme-challenge/<name>` and
`/.well-known/pki-validation/<name>.txt` were put into the document root,
the domain set to each mode with `rebuild domain`, and the files requested
from the server through nginx (`curl --resolve` to the main address) for
the domain, its `www.` and `mail.` names and `cpanel.`, over HTTP and
HTTPS. Nginx mode needed a PHP version set up (`fngx php add ea-php83`;
removed with the plugin afterwards).

| Name | proxy | hybrid | nginx | Apache directly |
| --- | --- | --- | --- | --- |
| domain, `www.`, `mail.`, both paths, HTTP and HTTPS | 200, file content | 200 | 200 | 200 |
| `cpanel.` | 404 over HTTP, refused over HTTPS | same | same | 404 (proxy subdomains are off on this server) |

`autossl_check --user=<account>`: "User-excluded domains: 3",
"coverage is already optimal"; nothing was ordered.

### Outside access

From the workstation, with the name resolved to the server's address
(`curl --resolve`), in each mode: the DCV file and a PHP page `200` over
HTTP/1.1 and HTTP/2 with TLS; `/` `200` in proxy and hybrid mode, `403` in
nginx mode (no index file; nginx mode does not list directories, a known
mode difference). The hostname answered `200` over HTTP and HTTPS from the
workstation.

Not checked: AutoSSL's own event `AutoSSL::installssl` (no account
domain can be issued), a real issuance for hybrid and nginx mode.

## 2. Apache's addresses and IPv6 (M-1, M-6)

### `Listen [::]:port` alone

The plugin takes an Apache with only `Listen [::]:port` as not listening
on IPv4 (`render.Apache.listens`). Checked:

- `httpd -V` of cPanel's Apache: `APR_HAVE_IPV6 (IPv4-mapped addresses
  disabled)`; `net.ipv6.bindv6only = 0`.
- A second Apache, started from the same binary with a minimal
  configuration and only `Listen [::]:19080`: `ss` showed one socket on
  `[::]:19080`; connections to `127.0.0.1:19080` and the main address
  were refused, `[::1]:19080` answered. Stopped and removed afterwards.
- cPanel's own code that writes the `Listen` lines
  (`Cpanel::ConfigFiles::Apache::Config`) adds `[::]` only when the
  system has IPv6, Apache has IPv6, and IPv4-mapped addresses are not
  supported, and always next to IPv4 entries. So cPanel does not write
  `[::]` alone.

The assumption is right; the code is unchanged. A unit test
(`TestApacheListensFamily`) and a comment now record it.

### Apache reserved addresses

cPanel reads them from `/etc/apache_reservedips` (the same module). An
address `192.0.2.10/32` was added with `whmapi1 addips` (listed as
dedicated, no account on it) and put into that file; `httpd.conf`
rebuilt and Apache stopped and started.

- `httpd.conf`: `Listen 127.0.0.1:9080`, `Listen 192.0.2.1:9080`,
  `Listen [::]:9080` and the same for 9443; the reserved address has no
  line; the account's virtual hosts unchanged.
- `fngx rebuild all`: applied, with one warning: "dedicated address
  192.0.2.10: Apache does not listen on 192.0.2.10:9080; requests for
  unknown names there are passed to 192.0.2.1:9080 instead".
- Through nginx on the main address: the domain `200` over HTTP and
  HTTPS, hostname and unknown names as before. On the reserved address:
  HTTP to the domain, the hostname and an unknown name reached Apache on
  the main address; HTTPS to the domain and an unknown name was refused
  in the handshake (the dedicated address's default server), the
  hostname answered. This is the dedicated-address behaviour of PR #68,
  unchanged by the reservation.

Then the file was removed, `httpd.conf` rebuilt, Apache restarted, the
address deleted (`delip`) and `rebuild all` run.

### Dedicated IPv6 address

An IPv6 range from the documentation prefix was added
(`ipv6_range_add`), and a temporary account was given an address from it
(`ipv6_enable_account`). cPanel put the address on the interface, wrote
it into the account's userdata (`ipv6:` key, `dedicated: 1`) and bound
the virtual hosts to the main IPv4 address and that IPv6 address
(`<VirtualHost 192.0.2.1:9080 [2001:db8:…]:9080>`). Requests from the
server:

| Request | Through nginx | Apache directly |
| --- | --- | --- |
| The account's domain on the IPv6 address, HTTP and HTTPS | 200, its site; PHP `REMOTE_ADDR` the client's IPv6 address, `SERVER_ADDR` the main IPv4 address | 200, its site; `SERVER_ADDR` the IPv6 address |
| The account's domain on the main IPv4 address | 200 | 200 |
| Another account's domain on that IPv6 address | 200, that other site | 404 from the address owner's site |
| An unknown name on that IPv6 address | HTTP: passed to Apache on the main IPv4 address, which answered with its 404 page; HTTPS: refused in the handshake | 404 from the owner's site |

The plugin does not read the `ipv6` key: nginx listens on the IPv6
wildcard for every domain and passes this domain to Apache on its IPv4
address. The site works, but every site of the server answers on an
account's dedicated IPv6 address, where Apache answers only with that
account's site. See the proposal below.

Not checked: requests over IPv6 from another host (the server has no
global IPv6 address and no IPv6 route).

Afterwards: the account removed (`removeacct`), the range removed
(`ipv6_range_remove`), the address that stayed on the interface removed
with `ip -6 addr del`; no file under `/etc/sysconfig`, NetworkManager or
the userdata kept it. The settings file the hook had written for the
temporary domain was removed by hand (settings of removed domains are
kept by design, [hooks.md](../hooks.md)).

### Proposal: dedicated IPv6 addresses

Too large for this change (cPanel reader, render and the dedicated
address handling): read the `ipv6` key of the userdata, treat an address
marked `dedicated: 1` like a dedicated IPv4 address (the domain listens
on it, a default server on it passes to Apache on that address), and pass
`[address]:port` to Apache when Apache listens on `[::]`. Decide first
whether the customer needs it: no customer server with IPv6 has been
seen.

## 4. Team Manager

`/usr/local/cpanel/3rdparty/bin/perl -MCpanel::Server::Type -e '…
has_feature("teams") … get_producttype()'` on 10 December 2026:
`teams=0 product=STANDARD`. Unchanged; Team Manager stays unchecked
([cpanel-leftovers.md](cpanel-leftovers.md)).

## 3. Switching from Cpnginx in the documented order

The run of 9 December ([cpnginx-migrate.md](cpnginx-migrate.md)) moved the
settings after the plugin was installed, left Cpnginx's ModSecurity out and
did not go back. This run did those three things, on a small setup.

### Setup

- The plugin removed with `fngx uninstall`; Cpnginx 13.7 installed with
  `python3 install.py install` from its release archive, as its
  documentation says (about 90 s, no licence key asked for, no refusal).
- ModSecurity: `nginxctl nginxbuild --enable-modsec` built Cpnginx's nginx
  with the module (exit 0). `nginxctl mosecurityrules install owasp`
  cloned the CRS development branch (4.31-dev), which Cpnginx's
  libmodsecurity 3.0.6 refused, so `nginxctl restart` failed and Cpnginx's
  nginx was down for 27 s, until `mosecurityrules remove owasp` and a start.
  A second try with an older CRS tag failed the same way (the installer
  clones the latest again), and the rules were removed. So Cpnginx itself
  never enforced ModSecurity here; its switches were set and moved.
- One subdomain added to the existing account. Cpnginx's switches written
  into its data files, in the format of the earlier run's files (not
  through its WHM pages): `MOD_SECURITY` on in the server settings; the
  main domain in proxy mode with `MOD_SECURITY` `1`, the subdomain in
  hybrid mode with `MOD_SECURITY` `0`; then `nginxctl rebuildvhost` for
  both and `nginxctl restart`.

### Switch in the order of docs/migrate.md

| Step | Observed | Result |
| --- | --- | --- |
| 1. `respdiff snapshot` of Cpnginx | 3 names, HTTP and HTTPS | done |
| 2. `migrate -dry-run cpnginx` | 0 errors, 8 warnings, 2 domains. `MOD_SECURITY`: on in Cpnginx; the report says to install the CRS with `fngx modsecurity crs install` | pass |
| 3. `migrate cpnginx` | Backup archive written. Server settings: ModSecurity allowed, on by default; the subdomain: hybrid, `"modsecurity": false`; the main domain: proxy, ModSecurity inherited | pass |
| 4. `install.py remove` | Sites did not answer for about 3 s (6 probes of 0.5 s), then Apache answered on 80 and 443 | pass |
| 5. `install.sh -- -clean-cpnginx` (`main` at `85676c9`) | About 6.5 min. Sites did not answer for 9.0 s. The migrated modes were kept (proxy, hybrid): `install` did not overwrite them. Warnings for Cpnginx's leftover Apache files (`380_mod_remoteip.conf`, `900_mod_cpgninx.conf`, known from [install.md](../install.md)) | pass |
| `fngx modsecurity crs install` | CRS 4.25.2 installed and applied | pass |
| ModSecurity in effect | SQL injection and XSS probes: `403` on the main domain, `200` on the subdomain | pass |
| 6. `respdiff snapshot` and `compare` | 3 identical, 3 with warnings only: `X-Frame-Options: SAMEORIGIN` and `X-XSS-Protection: 1; mode=block` added on every HTTP name. HTTPS was not compared (self-signed certificates, strict mode, on both sides) | see below |

The added headers come from Cpnginx's `XFRAME_ATTACK_PROTECTION` and
`XSS_PROTECTION`, which were on in the domain files written for this run;
the plugin sends them after the migration, as docs/migrate.md describes.
Cpnginx itself did not send them: not over HTTP before the switch, and
not over HTTP or HTTPS after going back, where its generated configuration
had no such header. Why was not found out (Cpnginx's program code is not
read). An assumption: Cpnginx applies these switches only when they are
set through its pages, or only with its firewall on. So the mapping of
these two switches stays as docs/migrate.md describes it, unconfirmed
against Cpnginx's own answers.

### Access logs of subdomains and addon domains (N-8)

After the switch `rebuild all` warned for the subdomain: "nginx does not
write the requests it answers itself into cPanel's access log: cPanel's
data names no access log for it". cPanel 134 writes a `customlog` list
only into the HTTP virtual host file of an account's main domain; a new
subdomain, and the subdomain behind a new addon domain, got none (also
checked with a second subdomain and an addon domain created for this).
Apache still logs their requests: `httpd.conf` pipes every request to
`splitlogs`, which writes `domlogs/<virtual host>`, `-ssl_log` and
`-bytes_log`. So in proxy and hybrid mode the static files nginx serves
itself, and in nginx mode every request, were missing from those domains'
access logs and bandwidth.

Fixed in this change: a virtual host file without a `customlog` list gets
the files `splitlogs` writes for it (`internal/cpanel/logs.go`). The
U-7 logs page uses the same rule, and now also lists the `-ssl_log` of
every domain, which it missed for the same reason.

Checked on the server with the build of this change: the subdomain, a
second subdomain and an addon domain (hybrid) each got their log name in
the configuration, no warning; a static file requested over HTTP and HTTPS
appeared in `domlogs/<virtual host>` and `-ssl_log` with the bytes in
`-bytes_log`, and Apache's own lines were still written. The lines show up
when `splitlogs` writes its buffer (here after a `HUP`, otherwise later);
that is how it works for Apache's lines as well.

### Way back to Cpnginx

docs/migrate.md said only that going back means installing Cpnginx again
and that whether it picks up its old settings was not tested.

| Step | Observed | Result |
| --- | --- | --- |
| `fngx uninstall` | Backup archive of the plugin's settings written; Apache on 80 and 443 | pass |
| `install.py install` again | About 90 s, exit 0, Cpnginx's nginx on 80 and 443 in front of Apache | pass |
| Domain modes | Kept: the clients' files in `/home/<user>/.cpnginx/` survive `install.py remove` and the plugin's `-clean-cpnginx` (which leaves them, as documented), and Cpnginx rendered the main domain in proxy and the subdomain in hybrid mode from them | pass |
| Server settings and admin domain files | Lost: `/etc/cpnginx` was new (`MOD_SECURITY` `0`, no files in `domains/`) | as expected |
| Restored from the archive of `migrate` (step 3) | `tar xzf <archive> -C / etc/cpnginx`, then `nginxctl rebuildvhost` for each domain and `nginxctl restart`: the server settings came back; compared with the fresh files only `MOD_SECURITY` differed | pass |
| ModSecurity | The reinstalled nginx was built without the module, so `nginxctl nginxbuild --enable-modsec` is needed again. After it (6 min, exit 0) and a rebuild of the domains, Cpnginx's configuration had `modsecurity on` for the server and `SecRuleEngine Off` for the subdomain only, as before the switch. No rules were installed (see Setup), so enforcement was not tested | pass |

docs/migrate.md now describes these steps.

## 5. Main domain change (A-2)

The steps written for the change that makes settings follow an account's
main domain, run with the build of this change on top of it (`main` at
`1b7a1af`), with a temporary account whose main domain was `old.test`
with the subdomain `sub.old.test` (names here are placeholders). The
server then had three domains: this account's two and the existing one.

| Step | Observed | Result |
| --- | --- | --- |
| 1. Record | `.domain-names.json` had the account with `main` and both names | pass |
| 2. Settings of the old names | Main domain: nginx mode, PHP set up, WordPress template, a denied address, ModSecurity off, an admin `http-include` and a client rule (`add_header` lines; the mode, template and client rule were written into the settings files, not through the WHM and cPanel pages); subdomain: hybrid. Both headers answered | done |
| 3. `modifyacct DNS=new.test` | `Account Modified` | done |
| 4. First reconcile (hook) | **Refused**: "refusing to remove more than half of the configured domains: 2 of 3 would be removed"; the moves were undone, nothing applied, and every later reconcile would be refused the same way, so the new names were never served (defect, below) | fail |
| 4. With the fix | `fngx hook reconcile`: both names moved and applied, the old names removed. The new name's settings file had mode, PHP, template, `fw_deny`, `modsecurity: false`; `firewall deny list`, `rules show`, `client-rules show` matched; the admin and client rule directories had the new name | pass |
| 5. Request | `Host: new.test`: `200` with both headers; no old name left in the live configuration | pass |
| 6. Subdomains | **cPanel renamed the subdomain**: the account's `main` file listed `sub.new.test`, the userdata files were renamed; `sub.new.test` got the hybrid mode of `sub.old.test` | pass |
| 7. Account removed and created again with another domain | The new main domain got the default mode; the old name's settings file stayed; the record held only the new name | pass |
| 8. Missed hook (`fngx-queue.path` stopped) | `fngx hook reconcile` moved the admin rule and applied the new name with it (`200` with the header); the queued event, drained after the path unit was started again, changed nothing | pass |
| 9. Rename and main domain change in one `modifyacct` | The user layer, the client rules under the new account name and the new main domain's settings all followed; the client rule answered | pass |
| 10. Back | Account removed, its settings, rules and the PHP version removed; the server compared with the snapshot taken before the run | pass |

The defect: the guard against mass removal counted the old names as
domains no longer in cPanel. On a server where one account holds most of
the domains (here two of three) a main domain change was refused on
every reconcile; the new names were served by nobody but Apache. Fixed
in `internal/pipeline`: names cPanel renamed with the main domain are not
counted (`TestMainDomainChangeNotMassRemoval`). `install.sh` with the
change pending still stopped, because `install` runs `rebuild all`,
which does not follow renames; the next reconcile then applied it. Not
changed here: a pending rename while the plugin is installed again is
unlikely.

Also seen: after the account was removed and created again under the same
name, the client rules of the removed account's domain stayed in that
account's directory (they name a domain the new account does not have, so
they are not used). That matches the decision to keep the data of removed
domains.

## End state

The plugin at this change's build, the existing site in proxy mode, Apache
on its internal ports, the relay writing nginx's lines into the domain's
`-ssl_log`. Compared with the snapshot of the start: the same ports,
units, RPMs, hooks, accounts, Apache `Listen` lines and virtual hosts,
iptables rules; different are the binary, the configuration generations,
the hostname certificate (item 1) and `install.json`. The Cpnginx files
this run created and the temporary files were removed.

