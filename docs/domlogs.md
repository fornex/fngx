# cPanel access logs (N-8)

cPanel counts a domain's bandwidth and builds its statistics and Raw
Access downloads from the domain's access logs in
`/etc/apache2/logs/domlogs/`. Apache writes them through cPanel's
`splitlogs` program. Requests that nginx answers itself never reach
Apache, so fngx writes them into the same files, in the same format. A
request that reached Apache is left to Apache's log, so no request is
counted twice. The server check is in
[testing/n8-domlogs.md](testing/n8-domlogs.md).

## How it works

cPanel 134 makes Apache send every request to piped `splitlogs` processes
(from `httpd.conf` on the test server):

```
CustomLog "|/usr/local/cpanel/bin/splitlogs --dir=/etc/apache2/logs/domlogs --main=<host> --mainout=/etc/apache2/logs/access_log --sslport=<port>" combined env=!isproxyrequest
```

and a second instance with `--suffix=-bytes_log` for the bytes log, which
cPanel's bandwidth counting reads. `splitlogs` takes the virtual host name
and port from the start of each line, writes the rest into `DIR/<name>`
(`DIR/<name>-ssl_log` for the TLS port) and keeps the files open
([splitlogs][kb-splitlogs]; `splitlogs --help`).

fngx does the same for nginx:

1. The http level of `nginx.conf` has one access log that goes to the
   datagram socket `/run/fngx/domlog.sock` in syslog form
   ([syslog][ngx-syslog], [access_log][ngx-log]).
2. Each domain's server block sets `$fngx_domlog` to the domain's log name
   (the `domlog` helper of the templates, [templates.md](templates.md)).
   The log line starts with that name and the port, 80 or 443 by the
   scheme of the request, then the bytes received and sent, then Apache's
   `combined` line.
3. `fngx domlog`, run by `fngx-domlog.service` with the socket of
   `fngx-domlog.socket` (socket activation), reads the lines and passes
   them to two `splitlogs` processes of its own:
   `--dir=/etc/apache2/logs/domlogs --sslport=443` for the access logs and
   `--dir=/etc/apache2/logs/domlogs --suffix=-bytes_log` for the bytes
   logs, in the formats of cPanel's virtual host data (`combined`, and
   `%{%s}t %I .\n%{%s}t %O .`).

nginx holds no log file open: it only sends datagrams. The files are
created and written by `splitlogs`, as root, as Apache's are.

## Which requests are logged

The access log sends a line only when the server block names a log and
either the domain is in nginx mode or the request went to no upstream
(`$upstream_addr` is empty, [upstream][ngx-upstream]).

| Mode | Logged by nginx | Logged by Apache |
| --- | --- | --- |
| proxy | cache hits, answers of the firewall, the request limit and other `return`s | everything passed to Apache |
| hybrid | static files nginx serves, cache hits, nginx's own answers | everything passed to Apache, missing static files included |
| nginx | every request, PHP included | nothing of this domain |

Not logged by nginx:

- requests of the default servers (an unknown name), of the server's own
  name and of cPanel's service subdomains (Apache answers those);
- requests to a blocked domain ([domain-state.md](domain-state.md));
- a request nginx rejects before it reads the server block's `set`, such
  as a malformed request line (400);
- a domain whose log in cPanel's data is not `<domlogs>/<name>` with the
  bytes log `<domlogs>/<name>-bytes_log`, or whose name is not a domain
  name: the rebuild warns and the domain has no log;
- a domain whose custom template lacks the `domlog` helper first in a
  server block: the rebuild warns;
- an `access_log` of the admin's own rules in a location replaces the
  http-level log there ([access_log][ngx-log] is inherited only when the
  level has none).

## Visitor address

The address is the one Apache logs behind nginx (mod_remoteip, M-6,
[install.md](install.md#visitor-address-in-apache-m-6)): the connection's
address, or `CF-Connecting-IP` when the connection comes from a
Cloudflare network that Apache trusts.

## Rotation and processing

`cpanellogd` processes the logs ("Checking Bandwidth"). Seen with `strace`
on the test server, cPanel 134:

- the bytes log is renamed to `.bkup`, every process named `splitlogs`
  gets SIGHUP (`Cpanel/Logd.pm`, `_SIGHUP_splitlogs`), the renamed file is
  read and removed;
- an access log is copied and replaced by a new file.

SIGHUP makes `splitlogs` write out its buffer and close its files; the
next line opens the file by name again. The relay's processes are named
`splitlogs` too, so they are handled exactly like Apache's. With
`keeplogs=0` the access logs are emptied after processing and their lines
go into the account's `~/logs/<domain>-<Mon>-<year>.gz` archives (Raw
Access).

`splitlogs` buffers its writes by default, as Apache's do, so a line
reaches the file at the next HUP or when the buffer fills.

## Who may write

The socket is `root:nobody`, mode 0660 (`nobody` is the group of nginx's
worker processes). The relay also checks each datagram's sender
credentials (`SO_PASSCRED`) and takes only lines from root and from the
account of nginx's workers (`fngx-nginx`; `nobody` when that account does
not exist). An account's program can therefore not add lines to any
domain's log. The log name in a line must be a lowercase domain name; the
port must be 80 or 443; the other fields are checked for their form, and
nginx escapes quotes and control characters in the request fields
(`escape=default`), so a line never holds a newline.

## Load

Each request costs one datagram of a few hundred bytes. On the test
server one relay passed 20,000 lines a second spread over 10,000 domains
for 10 seconds without a loss, with systemd's default limit of 1,024 open
files. With more domains than the limit, `splitlogs` closes files and
opens them again, and no line was lost.

If the relay or `splitlogs` falls behind, lines wait in the socket (8 MB,
`ReceiveBuffer=`) and in a queue of 65,536 lines for each `splitlogs`.
Beyond that a line is dropped and counted; the relay writes the counts to
its journal once a minute (`journalctl -u fngx-domlog`). A burst of 150,000
lines a second for over a second dropped lines in the test.

If the relay stops, systemd starts it again after a second; the socket
keeps the lines that arrive meanwhile. On a stop the relay closes the
input of its `splitlogs`, which write out their buffers.

## Install, rebuild, disable and remove

- `install` writes and starts the two units. Another `install` restarts
  the relay only when the units changed, it is not running, or the program
  was replaced on disk (an upgrade).
- `rebuild` writes the log configuration only while
  `/etc/systemd/system/fngx-domlog.service` exists: with no one at the
  socket, nginx would log an alert for every request.
- `disable` stops nginx; Apache logs every request again. The relay stays
  and does nothing.
- `uninstall` stops and removes the units after nginx is stopped.
- A mode change takes effect with the domain's next rebuild.

## Not covered

- The server's traffic log `/var/log/cpanel-server-traffic/web/traffic-apache.log`
  (Apache's own `splitlogs` instance) does not get nginx's requests.
- cPanel's Errors page shows Apache's error log; nginx's errors are in
  `/var/log/fngx/nginx/error.log` ([rebuild.md](rebuild.md#services-and-logs-u-6-u-7)).
- A stale cache entry served after a backend error is logged only by
  Apache, if Apache answered at all.
- nginx counts the chunk framing of an HTTP/1.1 chunked response in
  `$body_bytes_sent`, Apache does not count it in `%b`: such a line shows
  a few bytes more than Apache would (31 instead of 20 for a 20-byte page
  in the test). The bytes log counts all bytes sent in both cases.
- A request nginx answers over HTTP/2 shows `HTTP/2.0`; a request nginx
  passes to Apache shows `HTTP/1.1`, the protocol between them, as before
  N-8.

[kb-splitlogs]: https://docs.cpanel.net/knowledge-base/web-services/the-splitlogs-binary/
[ngx-syslog]: https://nginx.org/en/docs/syslog.html
[ngx-log]: https://nginx.org/en/docs/http/ngx_http_log_module.html#access_log
[ngx-upstream]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#var_upstream_addr
