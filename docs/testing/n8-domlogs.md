# Requests nginx answers in cPanel's access logs (N-8): server check

Checked on 9 December 2026 on the test server (cPanel 11.134, CloudLinux
9, the plugin's nginx 1.30.8) with a build of the `feat/n8-domlogs` branch,
installed over the main build with `fngx install`. The review fixes made
after the check (the installer's rollback, the template warning, refusing
`nobody` and over-long lines) do not change what nginx logs. One test account with
one domain; names and addresses are left out. The design is in
[domlogs.md](../domlogs.md). The server was put back afterwards (see
"Rollback").

The two items left open, the visitor address behind Cloudflare and
`uninstall`, were checked on 10 December 2026 with a build of main; the
second found a defect, fixed in the same change (see
[Reinstall](#reinstall)).

| Item | Result |
| --- | --- |
| Install writes and starts `fngx-domlog.socket` and `.service` | Checked; the relay runs two `splitlogs` |
| A second `install` restarts nothing | Checked: the relay's PID stayed |
| proxy, hybrid, nginx mode; HTTP and HTTPS; static, PHP, 403, 2 MB file, cache hit | Checked: one line per request, nginx's or Apache's, never both |
| Bandwidth counts nginx's requests | Checked after `runweblogs` |
| Raw Access archives hold nginx's lines | Checked |
| Rotation by `cpanellogd` | Checked: lines after the HUP go into the new files |
| Relay restart during traffic | Checked: 300 of 300 lines |
| `disable` and `enable` | Checked: one line each, Apache's then nginx's |
| Other accounts cannot write to the socket | Checked |
| 10,000 domains | Checked on a separate directory: 20,000 lines a second, nothing dropped |
| Visitor address from Cloudflare | Checked on 10 December 2026 in a simulation (no Cloudflare in front of the server): `CF-Connecting-IP` from a trusted range logged by nginx and Apache, ignored from other addresses; see [Visitor address behind Cloudflare](#visitor-address-behind-cloudflare-simulation) |
| `uninstall` on the server | Checked on 10 December 2026: nginx, the relay and its `splitlogs` gone, Apache logs every request once; reinstalled, one line per request again after fixing a defect of the first minute; see [Uninstall and reinstall](#uninstall-and-reinstall) |

## Method

For each mode the domain's settings file got `mode` and `cache: true`, the
server's `cache` switches were turned on, then `fngx rebuild all`. Each
request carried a unique tag in its query string
(`?n8r1.<mode>.<kind>.<scheme>`) and was sent with `curl --resolve` to the
domain's address:

- `static`: a 11-byte `.png` file;
- `php`: a PHP page;
- `deny`: `/.htaccess`, refused with 403;
- `big`: a 2,000,000-byte `.png` file;
- `cache`: a PHP page, requested again until `X-Cache-Status: HIT`.

nginx mode needed PHP-FPM: `fngx php add ea-php83`. After the requests,
`killall -HUP splitlogs` flushed the buffers of Apache's and the relay's
`splitlogs`, as `cpanellogd` does, and each tag was counted in the
domain's access log, its `-ssl_log` and in every file of the domlogs
directory. cPanel 134 keeps a second hard link of each log in
`domlogs/<user>/`; it was left out of the count.

## Results by mode

"want" is the number of requests sent with the tag. The counts were the
same for HTTP (in the access log) and HTTPS (in `-ssl_log`), and no tag
appeared in the other file.

| Request | proxy | hybrid | nginx | want |
| --- | --- | --- | --- | --- |
| static | 1 (Apache) | 1 (nginx) | 1 (nginx) | 1 |
| php | 1 (Apache) | 1 (Apache) | 1 (nginx) | 1 |
| deny | 1 (Apache) | 1 (nginx) | 1 (nginx) | 1 |
| big | 1 (Apache) | 1 (nginx) | 1 (nginx) | 1 |
| cache, MISS then HIT | 2 (Apache, nginx) | 2 (Apache, nginx) | 2 (nginx) | 2 |

One exception in the table: the first request in hybrid mode, the HTTP
static file sent right after the rebuild, came back with
`X-Cache-Status: MISS`, so it still went through Apache (assumption: a
worker of the previous configuration answered it during the reload). It
was logged once too.

Who wrote a line is told by the response: Apache's 403 page is about 10 KB,
nginx's 146 bytes; over HTTPS nginx logs `HTTP/2.0`, while Apache sees
`HTTP/1.1` from nginx. The visitor address was the same in nginx's and
Apache's lines.

Two differences were seen, both documented in
[domlogs.md](../domlogs.md#not-covered): for an HTTP/1.1 response sent
chunked, nginx logs the size with the chunk framing (31 instead of 20
bytes for the cached page, 17 instead of 7 for the PHP page); the bytes
log counts all bytes sent anyway.

## Bandwidth and Raw Access

`/usr/local/cpanel/scripts/runweblogs` for the account, then
`whmapi1 showbw`:

| | Bytes this month |
| --- | --- |
| Before | 11,991,799 |
| After | 24,080,365 |
| Difference | 12,088,566 |

The 2 MB file was downloaded six times: twice through Apache (proxy mode)
and four times from nginx (hybrid and nginx mode). Without nginx's lines
the difference would have been about 4 MB.

After processing the access logs were empty (`keeplogs=0`), and the
month's archives in the account's `~/logs/` held 18 tagged lines each
for HTTP and HTTPS: 6 requests in each of the three modes.

## Rotation, restart, disable

- After `runweblogs` (rename of the bytes log, HUP, new access log files),
  new requests went into the new files.
- 300 requests in a row to a static file in nginx mode, with
  `systemctl restart fngx-domlog.service` during them: 300 lines, 300
  distinct tags. The journal of the stopped relay: `lines=321 dropped=0`.
- `fngx disable`, one request: one line by Apache. `fngx enable`, one
  request: one line by nginx. The relay stayed active while nginx was
  stopped.

## Who may write

The socket was `srw-rw---- root nobody`. A datagram with a forged line:

- from the account's user: `Permission denied`;
- from `nobody` (allowed by the file mode, not by the relay): sent, and
  no line in the log.

## 10,000 domains

A second relay ran as a transient systemd unit with its own socket and
directory, and with systemd's default limit of 1,024 open files (the
default unit has the same limit). A sender wrote lines for 10,000 names
(`d<N>.example`) at a fixed rate for 10 seconds. "Lines" is what the
sender sent in the 10 seconds (its loop sends a little less than the
nominal rate) and the relay received; "Dropped" is the relay's count:

| Rate | Open files limit | Lines | Dropped |
| --- | --- | --- | --- |
| 5,000/s | 1,024 | 49,994 | 0 |
| 10,000/s | 1,024 | 99,998 | 0 |
| 10,000/s | 65,536 | 99,992 | 0 |
| 20,000/s | 65,536 | 199,998 | 0 |
| 20,000/s | 1,024 | 199,988 | 0 |

`splitlogs` kept 1,024 files open at the limit and still wrote all 20,000
files (access and bytes logs). A burst of 100,000 lines in 0.5 seconds,
far beyond any real server's request rate, dropped 55,416 lines; the
relay counted them and logged the count. The relay used about 22 MB of
memory, each `splitlogs` about 52 MB with 10,000 files open.

## Visitor address behind Cloudflare (simulation)

Checked on 10 December 2026 with a build of main (`d27076e`), installed
over the build on the server with `install.sh --skip-build`. The server
has no Cloudflare in front of it, so this is a simulation: a source
address was made trusted the way cPanel trusts Cloudflare's ranges, and
requests from it carried the header Cloudflare sets. A request through a
real Cloudflare zone was not made.

Setup:

- A network namespace with a veth pair held two documentation addresses,
  `203.0.113.10` and `203.0.113.20`, and a route to the server's main
  address; the server had a route back to each. To nginx and Apache they
  are outside hosts. An address of the server would not do: nginx counts
  it as local ([install.md](../install.md), the server's addresses and
  `whmapi1 listips`), which a Cloudflare address never is.
- `RemoteIPTrustedProxy 203.0.113.10/32` was added to
  `/etc/apache2/conf.d/includes/cloudflare.conf` (a copy kept), then
  `fngx rebuild all` (nginx's `geo` got `203.0.113.10 cloudflare`) and
  `restartsrv_httpd`, so both read the same list. `203.0.113.20` stayed
  untrusted.
- Each request sent `CF-Connecting-IP: 198.51.100.7`, with `curl
  --interface` and `--resolve` to the domain's address, over HTTP and
  HTTPS, for a static file and a PHP page that prints `REMOTE_ADDR`.

Before the change (proxy mode) every line showed the source address: the
header was ignored from both. After it:

| Request | proxy | hybrid | nginx |
| --- | --- | --- | --- |
| static, trusted source | 198.51.100.7 (Apache) | 198.51.100.7 (nginx) | 198.51.100.7 (nginx) |
| PHP, trusted source | 198.51.100.7 (Apache) | 198.51.100.7 (Apache) | 198.51.100.7 (nginx) |
| static, untrusted source | 203.0.113.20 (Apache) | 203.0.113.20 (nginx) | 203.0.113.20 (nginx) |
| PHP, untrusted source | 203.0.113.20 (Apache) | 203.0.113.20 (Apache) | 203.0.113.20 (nginx) |

Each cell is the address in the domlog line, the same for HTTP (access
log) and HTTPS (`-ssl_log`); each request gave one line. In proxy and
hybrid mode the PHP page printed the same address as the log (Apache's
`REMOTE_ADDR` after mod_remoteip).

One difference outside N-8: in nginx mode the PHP page printed the
source address (`203.0.113.10`, the "Cloudflare" address) for the trusted
source, while the log line had `198.51.100.7`. PHP-FPM gets nginx's
`$remote_addr` (`snippets/fastcgi.conf`), and nginx does not replace it
with `CF-Connecting-IP`. M-6 asks for the visitor address in Apache and
its logs, in proxy and hybrid mode; the log line is right in all three
modes.

Restoring: cPanel writes `cloudflare.conf` itself, from Cloudflare's
list (`https://api.cloudflare.com/client/v4/ips`), whenever it builds
`httpd.conf` (the `ea4_main.default` template calls
`generate_cloudflare_config`; observed on the server). So
`/usr/local/cpanel/scripts/rebuildhttpdconf` put it back: it differed
from the kept copy only in the generation time. Then `restartsrv_httpd`
and `fngx rebuild all`: nginx's `geo` had the 22 ranges of cPanel's list
and not the test address. The same requests from `203.0.113.10` were
then logged with `203.0.113.10` (nginx mode). The edit was safe only
because nothing rebuilt `httpd.conf` meanwhile; a change of Apache's
ports (`fngx enable`, `disable`, `uninstall`) would have rewritten it.

## Uninstall and reinstall

Checked on 10 December 2026 after the Cloudflare simulation, with the
domain in nginx mode and `ea-php83` set up.

`fngx uninstall` took 30 seconds and ended with `done`. Compared with
the state before it:

| Item | Before | After |
| --- | --- | --- |
| nginx | `fngx-nginx.service` active, master and four workers | no nginx process |
| Relay | `fngx-domlog.socket` and `.service` active and enabled | both stopped (journal: `stopped lines=20 dropped=0`), unit files and their `.wants` links gone; `systemctl list-unit-files 'fngx*'` lists nothing and `LoadState=not-found` with `NeedDaemonReload=no`, so systemd was reloaded |
| `/run/fngx/domlog.sock` | present | `/run/fngx` gone |
| `splitlogs` | two of the relay, three of Apache's | three of Apache's, now without `--sslport=9443` |
| Apache | ports 9080 and 9443, `apache_port` `0.0.0.0:9080` | ports 80 and 443 (IPv4 and IPv6), `apache_port` `0.0.0.0:80`, `apache_ssl_port` `0.0.0.0:443` |
| Apache's configuration | `conf.d/fngx-remoteip.conf` | `grep -ril fngx /etc/apache2`: nothing |
| Other units | hook queue, reconcile, PHP-FPM `ea-php83` | none; `systemctl --failed` lists the same four units of other software as before |
| cPanel hooks of the plugin | 24 lines in `manage_hooks list` | 0 |
| Firewall | `FNGX-APACHE` in iptables and ip6tables, `csfpost.sh` with only the plugin's block | no rule; `csfpost.sh` removed (the plugin had created it) |
| Account `fngx-nginx` | present | removed |

Then one request each over HTTP and HTTPS for the static file and the PHP
page: four lines, each written once by Apache (`HTTP/1.1`, the
connecting address), two in the access log and two in `-ssl_log`.

What was left on disk, against [install.md](../install.md#removing-i-7):

- `/usr/local/sbin/fngx`, as documented for `fngx uninstall`
  (`./install.sh --uninstall` also deletes it);
- `/var/log/fngx/`: the journal `apply.log`, the nginx and ModSecurity
  logs and the PHP-FPM logs of nginx mode (`php-fpm-ea-php8x.log`);
  install.md now names all of them (its list of what stays named only
  the journal);
- `/root/fngx-backup-<time>.tar.gz`;
- files cPanel and CloudLinux keep themselves: the version stamp
  `/var/cpanel/version/addons_update/whostmgr_fngx` of the WHM plugin
  (cPanel keeps the same stamp of a removed Cpnginx), the compiled WHM
  template under `/var/cpanel/template_compiles/`, and an empty
  `/var/cagefs/<n>/fngx-nginx.lock` written when the account was
  removed.

Everything else in install.md's list was gone: `/opt/fngx`, `/etc/fngx`,
`/var/lib/fngx`, `/var/cache/fngx`, the units, `/etc/tmpfiles.d/fngx.conf`,
the chkservd entry, the WHM plugin and the cPanel section.

### Reinstall

`install.sh` from the release archive of the same build, with the nginx
build (334 s), then `fngx install`: done. The domain got proxy mode
(install's step for existing sites), the relay and its two `splitlogs`
ran. In proxy mode every request gave one line by Apache. Then hybrid
mode and `fngx rebuild all`:

- the static file over HTTP and HTTPS, sent 31 seconds after the relay
  started, and again over HTTP at 55 seconds, was answered by nginx (200)
  and **not logged**;
- the PHP page was logged once by Apache;
- the same requests 81 seconds after the relay started gave one line
  each, the static file by nginx (`HTTP/2.0` over HTTPS).

This was a defect. On a first install (and on an install after
`uninstall`) the relay starts before `enable` creates `fngx-nginx`: here
the relay started at 0 s, the account was created at 1 s and nginx
started at 13 s. The relay took only root's lines and looked the account
up again at most once a minute, so nginx's lines of the first minute
were refused. The earlier check installed over an installed plugin,
where the account already existed. Fixed: while the account is missing,
a refused line makes the relay look it up again at most once a second
([domlogs.md](../domlogs.md#who-may-write)); test
`TestUIDFilterAccountCreatedAfterStart`.

The fix was checked the same way: `fngx uninstall` again, then
`install.sh` with the build of the fix (nginx built again), hybrid mode,
and ten requests for the static file, one a second, sent 14 to 23
seconds after the relay started. All ten were logged once. The relay
counted nine lines when it was restarted afterwards (`stopped lines=9
dropped=0`); the first request,
sent right after the rebuild's reload, was logged by Apache, as in the
hybrid exception above.

## Rollback

- the original program put back and `fngx rebuild all`: the configuration
  no longer had the access log of the relay;
- `systemctl disable --now` on both units, the unit files removed,
  `daemon-reload`;
- the settings directory restored from its copy (proxy mode, cache off);
- `fngx php remove ea-php83`;
- the test files in the document root and the work files removed.

The tagged lines stay in the account's log archives and bandwidth, as
ordinary traffic.

After the check of 10 December the server was put back the same way, to
the state saved before it: the relay's units disabled and removed, the
saved nginx build in `/opt/fngx`, the original program and `fngx
install`, the saved settings directory, then `fngx rebuild all`. The
program, nginx, every file of the live configuration, the unit files,
the installer state (except its time) and Apache's `conf.d` and
`conf.modules.d` matched the saved copies. `httpd.conf` differed only in
the order of the DCV conditions and `cloudflare.conf` only in its
generation time, both rewritten by cPanel. The test files, the network
namespace and the backup archives of the two uninstalls were removed.
