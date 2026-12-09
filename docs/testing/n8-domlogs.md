# Requests nginx answers in cPanel's access logs (N-8): server check

Checked on 9 December 2026 on the test server (cPanel 11.134, CloudLinux
9, the plugin's nginx 1.30.8) with a build of the `feat/n8-domlogs` branch,
installed over the main build with `fngx install`. The review fixes made
after the check (the installer's rollback, the template warning, refusing
`nobody` and over-long lines) do not change what nginx logs. One test account with
one domain; names and addresses are left out. The design is in
[domlogs.md](../domlogs.md). The server was put back afterwards (see
"Rollback").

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
| Visitor address from Cloudflare | Not checked on the server (no Cloudflare in front of it); covered by the live test in CI |
| `uninstall` on the server | Not checked (it removes the nginx build); covered by unit tests |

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
