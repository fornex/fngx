# Domain states: block and request limit (U-14, U-15, U-16)

The billing system blocks a domain, limits its requests and lifts either
again. It calls a command over SSH and reads a JSON answer (customer
decision 27). [domain-ssh.md](domain-ssh.md) describes an SSH key that
can run only these commands. Both are **states** on top of the domain's
mode:

- **blocked**: every name the site opens under answers `444`. nginx
  closes the connection without a response (decision 28). A server
  setting replaces `444` with `403` and the admin's HTML page (decision
  94, see "Own page instead of 444").
- **request-limited**: requests are limited per visitor address and per
  domain. Rejected requests get `445` (decision 29).

Switching a state on or off changes nothing else: not the mode, not the PHP
version, not the firewall or the rules (U-15). Only the admin or the
billing system can change a state. The client cannot.

## Commands

```
fngx domain block on|off DOMAIN [options]
fngx domain limit on|off DOMAIN [options]
fngx domain state DOMAIN [options]
```

Options can come before, between or after the arguments. The options are
those of `rebuild` (see [rebuild.md](rebuild.md)): `-settings`, `-root`,
`-nginx`, `-pid`, `-log`, `-templates`, `-source` and `-json`. `block` and
`limit` read the cPanel data ([cpanel-source.md](cpanel-source.md));
`-source FILE` replaces it with a fixture file for tests. `state` reads
only the settings.

`block` and `limit` do the following:

1. Take the settings lock, so that no other operation runs in between (A-6).
2. Check that the domain is in the cPanel data and has a settings file.
   Otherwise they stop with exit code 3 and change nothing. A rebuild of
   such a domain would remove its configuration.
3. Change only the `blocked` or `request_limited` key of the domain's
   settings file. `on` when the state is already on (or `off` when it is
   already off) changes nothing and succeeds. If the rebuild in step 4 then
   fails, the command still succeeds, with a warning, when the live
   configuration of the domain already has the state (read from the live
   vhost); otherwise, for example after an `unknown` outcome, it fails, so
   that a retry is not reported as done before the state is live.
4. Rebuild the domain as `rebuild domain DOMAIN` does: `nginx -t`, an atomic
   switch, a reload, and a rollback on failure (A-5). The rebuild also runs
   when nothing changed, so a configuration that is out of date for any
   reason is brought in line.
5. If the domain was not applied, undo the settings change: the file is
   read again and only this key is set back, so a change written meanwhile
   is kept. The stored state then still matches the live configuration. The exception is the
   `unknown` outcome (the reload and the rollback both failed, see
   rebuild.md): the new state is kept, and the command should be run again
   once nginx works.

### JSON output

`-json` prints one object. It is printed for every outcome except usage
errors:

```json
{
  "ok": true,
  "domain": "example.com",
  "user": "alice",
  "mode": "hybrid",
  "blocked": true,
  "request_limited": false,
  "changed": true,
  "rebuild": { "id": "…", "applied": true, "domains": [ … ] }
}
```

| Key | Meaning |
| --- | --- |
| `ok` | `true` when everything that was asked for was done. |
| `error` | Present when `ok` is `false`. |
| `domain` | The domain name in canonical form: lower case, punycode. |
| `user`, `mode` | The owner and the mode (`block`/`limit` only). |
| `blocked`, `request_limited` | The stored states after the command: the new ones, or the old ones if the change was undone. They are missing when the command stopped before reading the settings (unknown domain, bad settings); then nothing was changed. |
| `changed` | The settings file was changed. `false` for a repeated `on`/`off` and for `state`. |
| `reverted` | The change was undone because it was not applied. |
| `warnings` | Names of a blocked domain left open (see "Names of a blocked domain"), a failed rebuild of an unchanged state, and the warnings of the rebuild. Billing should show or log them. |
| `rebuild` | The rebuild report, as printed by `rebuild -json` (`block`/`limit` only). |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, including a repeated `on` or `off`. |
| 1 | Not applied (the change was undone unless `rebuild.rollback_failed`), or another error. |
| 2 | Usage error. Only a message on standard error, no JSON. |
| 3 | Unknown domain: `block` and `limit` check that it is in the cPanel data and has a settings file, `state` only the settings file. Nothing was changed. |

Every change is written to the journal (`-log`, N-9). It appears as a
`domain state` record (domain, user, state, on, changed). Then come the
rebuild records and, if the change was undone, `domain state reverted`.

## Settings

The states are keys of the domain layer (`/etc/fngx/settings/domains/<domain>`):

```json
{"version": 1, "mode": "hybrid", "blocked": true, "request_limited": true}
```

`off` removes the key, so the file becomes exactly what it was before. The
keys are refused in the server defaults and in user layers, and their
access level cannot be set: they belong to one domain, and only the admin
can change them. A client change from cPanel that touches them is refused
(U-1, U-15).

The server file `server.json` holds the request limit profile, the
suffixes of the shared technical domains and the page of blocked domains
in `domain_state`:

| Key | Default | Meaning |
| --- | --- | --- |
| `limit_ip_rate`, `limit_ip_burst` | `5r/s`, `1` | Per visitor address (`nodelay`). |
| `limit_host_rate`, `limit_host_burst` | `10r/s`, `10` | Per domain (excess requests are delayed, not `nodelay`). |
| `limit_status` | `445` | Status of a rejected request (400–599). |
| `limit_zone_size_mb` | `10` | Size of each of the two zones. |
| `account_tech_suffixes` | empty | See "Names of a blocked domain". |
| `blocked_page` | empty | Absolute path of the HTML page of blocked domains. Empty: blocked domains answer `444`. See "Own page instead of 444". |

The defaults are the values of the customer's current `limit.conf`
(decision 29). A burst must be at least 1, because nginx refuses
`burst=0`.

## Blocking (U-16, decisions 28 and 94)

A blocked domain is rendered from the built-in template
`state/blocked.conf.tmpl` instead of the template of its mode. Its HTTP
server, and its HTTPS server if it has a certificate, contain only `listen`,
`server_name`, the certificate and `return 444;`
([return](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return)),
or, with `blocked_page`, the two locations of the page (see "Own page
instead of 444").
Nothing of the mode, the firewall or the admin and client rules is
rendered. The server blocks listen on every address nginx listens on, not
only on the domain's own: nginx picks the address first and then the name
([request processing](https://nginx.org/en/docs/http/request_processing.html)),
so on any other address the name would reach a default server, and the
HTTP default servers pass unknown names to Apache. So:

- no request for the domain's names reaches Apache or PHP-FPM through nginx,
  on any address;
- a custom template (T-3) cannot leave a way open;
- blocking works even if the domain cannot be rendered in its mode, for
  example when the PHP-FPM socket of an nginx-mode domain is missing or
  nginx refuses its rules.

With `444`, nginx closes the connection over HTTP/1.1. Over HTTP/2, nginx
resets the stream: curl reports `PROTOCOL_ERROR` (seen with nginx 1.27
during development). Certificate validation (`/.well-known/`) is blocked
too, with `444` and with the page. Assumption: AutoSSL cannot renew the
certificate of a blocked domain.

### Own page instead of 444 (decision 94)

By default a blocked domain answers `444`. Closing the connection costs
nginx the least, which matters during an HTTP flood. With `blocked_page`
set, every request to a blocked domain gets `403 Forbidden` with the
admin's HTML page instead: every name, HTTP and HTTPS, any method and any
path. nginx reads the page from the file itself. Apache and PHP are not
involved.

Set it up:

1. Put the page outside `/etc/fngx`. That directory is readable by root
   only, so nginx could not read the page there.

   ```sh
   mkdir -p /usr/local/share/fngx
   install -o root -g root -m 644 blocked.html /usr/local/share/fngx/blocked.html
   ```

2. Add `blocked_page` to the `domain_state` object of
   `/etc/fngx/settings/server.json`:

   ```json
   {"version": 1, "domain_state": {"blocked_page": "/usr/local/share/fngx/blocked.html"}}
   ```

3. Rebuild every domain, so that the blocked ones get the page:

   ```sh
   fngx rebuild all
   ```

   The report has no line `warning: blocked_page: ...`.

Check it on a blocked domain, here `example.com`:

```sh
curl -si http://example.com/ | head -n 1
```

The first line is `HTTP/1.1 403 Forbidden`. Without `| head -n 1`, curl
prints the page after the headers, with `Content-Type: text/html;
charset=utf-8`.

Every rebuild checks the file before nginx is told to read it (N-6):

| Requirement | Reason |
| --- | --- |
| An absolute path of letters, digits and `/._-+@,=~` | It goes into the nginx configuration unquoted. Another path makes `server.json` invalid, like any bad value. |
| A regular file. No part of the path is a symbolic link. | A link could point anywhere. nginx refuses links on this path too (`disable_symlinks on`). |
| The file and every directory above it belong to root and are not writable by group or others, so not under `/tmp`. | Only root may change the page of every blocked domain. In `/tmp`, anyone could put a link to another account's file in place of a removed page. |
| The file is readable by everyone (mode `644`), every directory above it searchable by everyone (`755` or `711`). | The nginx workers run as `fngx-nginx`, not as root. The page is public anyway. |
| At most 64 KiB (65 536 bytes). | nginx sends it with every request to a blocked domain, a flood included. |
| UTF-8 text without NUL bytes. | nginx sends it as `text/html; charset=utf-8`. |

If the file fails a check, the rebuild reports a warning:
`blocked_page: <reason>; blocked domains answer 444 once rebuilt`. A
blocked domain the rebuild covers then answers `444`. `fngx rebuild all`
covers every domain. `fngx domain block on DOMAIN` covers that domain
only, and prints the warning as a `warning:` line, or in `warnings` with
`-json`; the other blocked domains keep the page in their configuration until the next
`fngx rebuild all` or the periodic reconcile. The block itself succeeds:
if it failed, `fngx domain block on` would undo the change and leave the
domain open.

nginx reads the file at every request. An edit of the file is live at
once, without a rebuild and without the checks. The periodic reconcile
([hooks.md](hooks.md), every 15 minutes) checks the file again and
switches blocked domains to `444` if it no longer passes.

The server blocks get:

```
error_page 403 /.fngx-blocked.html;
error_page 404 =403 /.fngx-blocked.html;

location / {
    return 403;
}

location = /.fngx-blocked.html {
    internal;
    alias /usr/local/share/fngx/blocked.html;
    disable_symlinks on;
    charset utf-8;
}
```

`return 403` is in `location /`, not at server level:
[error_page](https://nginx.org/en/docs/http/ngx_http_core_module.html#error_page)
makes an internal redirect, which runs the server-level `return` again,
and nginx would then send its own page (checked with nginx 1.30.8).
`error_page` with a URI also turns every method except HEAD into GET, so
POST, PUT and DELETE get the page too. A request for `/.fngx-blocked.html`
itself gets 404 from the `internal` location, which the second
`error_page` turns into 403 with the page. A request body larger than
`max_body_size` gets `413` instead of `403`: nginx checks the size as
soon as it picks the location, before `return 403` runs. In every case
nothing reaches Apache.

What to do if the page does not show (nginx's journal is
`/var/log/fngx/nginx/error.log`):

| Sign | Cause | Action |
| --- | --- | --- |
| Blocked domains close the connection, the rebuild reports `warning: blocked_page: ...` | The file failed a check. | Fix what the warning names, then run `fngx rebuild all`. |
| `403 Forbidden` with nginx's own page; `error.log` has `openat() "..." failed (13: Permission denied)` | The file or a directory lost its read permission after the rebuild. | `chmod 644` the file, `chmod 755` the directories. |
| `404 Not Found` with nginx's own page; `error.log` has `openat() "..." failed (2: No such file or directory)` | The file was removed or renamed after the rebuild. | Put it back, or remove `blocked_page` from `server.json` and run `fngx rebuild all`. |

### Names of a blocked domain

All of the following answer like the domain: `444`, or `403` with the
page:

- the domain itself and its aliases as cPanel reports them (`www.`, parked
  domains, aliases);
- the cPanel **service name** of the domain (the `servername` of its cPanel
  data). Otherwise requests for it go through the default server to
  Apache; U-16 and U-17 describe the customer's case.

The service name is left out, and the domain is still blocked, when:

- it is the **shared technical domain of the account**: `<user>.<suffix>`
  for the owner's account name and one of the suffixes in
  `account_tech_suffixes`. For example, with the suffix
  `host01.example.net`, the account `alice` keeps
  `alice.host01.example.net` open, but `site.alice.host01.example.net` and
  `bob.host01.example.net` are blocked. The suffixes are the hoster's own,
  so none are built in.
- it is a name or alias of another domain, of any account: that domain
  keeps its own configuration, and has to be blocked separately (two server
  blocks with one name: nginx gives it to the first it reads). The name is
  then **left open**, which the result reports in `warnings`.
- it is not a valid domain name (also a warning).

An account whose data cannot be read is skipped in that check, with a
warning: the service name is then blocked unless a readable account
serves it.

The service name is the `servername` of the domain's virtual host in
`/var/cpanel/userdata/<user>/` when it differs from the domain. On the test
server that is the case for addon domains: the addon domain is served by
the virtual host of a subdomain of the main domain, and that subdomain is
the service name ([cpanel-source.md](cpanel-source.md#domains)). The
fixture source takes it as `service_name`.

When cPanel's data of a blocked domain is only partly readable (its
address or certificate file), the domain is still rendered blocked, with a
warning; without the certificate it is blocked over HTTP only, and HTTPS
connections to it are refused by the default server. Unblocking such a
domain fails until the data is fixed, so it stays blocked.

### Known bypass (U-17)

A blocked site can still be reached on Apache's own ports if they are open
from outside. On the test server, port 9443 answered from outside. U-17
(Apache listens only on an internal address, or its ports are closed from
outside) is not implemented yet: the customer has not chosen a method.

The same holds for the request limit and the firewall through nginx: a
domain is configured only on its own addresses (the shared ones, or its
dedicated ones), so a request for it sent to any other address of the
server goes through that address's default server to Apache, unlimited.
This applies to shared and dedicated domains alike. Blocking does not have
this gap (see above).

## Request limit (decision 29)

`state/http.conf` (http level, common) defines two zones
([limit_req_zone](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req_zone)):

- `fngx_limit_ip`, keyed by the visitor address alone. As in the customer's
  profile, one address shares one counter across all limited domains.
- `fngx_limit_host`, keyed by `$server_name` (the domain's primary name).

A limited domain gets `domains/<domain>/limit.conf`:

```
limit_req zone=fngx_limit_ip burst=1 nodelay;
limit_req zone=fngx_limit_host burst=10;
limit_req_status 445;
```

**Where it applies.** The customer's template on the test server includes
its `limit.conf` only in `location /`, which passes requests to Apache;
files nginx serves itself are not limited (read during development, the
template is the customer's own). fngx does the same in every mode: the
file is included in every location that passes requests to Apache or
PHP-FPM (`location /` and `@backend` in proxy and hybrid mode, the PHP
location in nginx mode), through the `limit` helper of the templates. A
custom template (T-3) whose location passes requests without it is
refused for a limited domain ([templates.md](templates.md)). An
application template (T-2) is common to all domains and cannot include a
domain's file, so one that passes requests itself (`fastcgi_pass`,
`proxy_pass` and so on) is refused for a limited domain; templates that
only send requests to the PHP location with `try_files` work.

- Files nginx serves itself (hybrid static files, nginx-mode files) do not
  count.
- Everything that reaches Apache or PHP-FPM counts, whatever its name: a
  missing `/x.css` that falls through to Apache, `/index.php/x.css`, a
  pretty URL that `try_files` sends to `index.php`.

nginx applies `limit_req` only in the first location of a request that has
any. With nginx 1.27, after `try_files` from a location with `limit_req` to
another location, the `limit_req` of the second did not apply; the live
test checks this case. So while a domain is limited, the firewall's own
request limits of the domain (`fw_req_ip`, `fw_req_host`, S-6 row 15) move
from its server-level firewall file into `limit.conf`. Static files that
nginx serves are then not subject to them. `limit_req_status 445` also
applies to them, so they answer 445 instead of 429. Client rules cannot
contain `limit_*` directives. Admin includes (T-6) are trusted and not
checked: a `limit_req` there would interfere in the same way.

**Blocked and limited.** The block wins. The limit stays in the settings
and is in effect again once the block is lifted.

## Tests

- `internal/model`: state keys, on/off restores the file byte for byte,
  client and layer restrictions, the profile and its limits, technical
  domain names.
- `internal/render`: golden files `proxy-blocked-tls`,
  `proxy-blocked-page`, `nginx-blocked-dedicated`, `hybrid-limited-firewall`,
  `nginx-limited-custom-profile` and `main-state-profile`, all checked with
  `nginx -t`. Unit tests: blocking ignores invalid mode input, a custom
  template without the `limit` helper is refused, service names.
- `TestDomainStateLive` runs a real nginx (Linux, in CI). Blocking: 444 on
  the domain, `www.` and the service name over HTTP and HTTPS and through a
  dedicated address, with no request reaching Apache. Limit: 445 above the
  limit for `/`, a missing `.css` and `/index.php/x.css` in hybrid mode and
  for a pretty URL sent to PHP by `try_files` in nginx mode with the
  firewall's request limit on; static files nginx serves are still served,
  and another address is not affected. After both states are switched off,
  everything answers as before.
- `TestBlockedPageLive` runs a real nginx with `blocked_page`: 403 with
  the page on the domain, `www.`, the service name and a service
  subdomain (`cpanel.`), over HTTP, HTTPS with HTTP/1.1 and HTTP/2 and
  through a dedicated address, for GET, HEAD, POST, PUT, DELETE and
  OPTIONS, for static files, PHP, `/.well-known/` and
  `/.fngx-blocked.html`; no request reaches Apache.
- `internal/pipeline`: the lock, idempotence (also when the rebuild
  fails), unknown domains, undo on failure that keeps other changes, a
  broken user layer, and the service name rules. The checks of
  `blocked_page` (links, owners, modes, size, UTF-8); an accepted page
  that reaches the domain's configuration, and a refused one that leaves
  the domain blocked with `444` and a warning.
- `internal/cli`: the commands end to end, the JSON output and the exit
  codes.
