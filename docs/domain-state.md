# Domain states: block and request limit (U-14, U-15, U-16)

The billing system blocks a domain, limits its requests and lifts either
again. It calls a command over SSH and reads a JSON answer (customer
decision 27). Both are **states** on top of the domain's mode:

- **blocked**: every name the site opens under answers `444`. nginx
  closes the connection without a response (decision 28).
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
`limit` need `-source` until the reader of the real cPanel data exists.
`state` reads only the settings.

`block` and `limit` do the following:

1. Take the settings lock, so that no other operation runs in between (A-6).
2. Check that the domain is in the cPanel data and has a settings file.
   Otherwise they stop with exit code 3 and change nothing. A rebuild of
   such a domain would remove its configuration.
3. Change only the `blocked` or `request_limited` key of the domain's
   settings file. `on` when the state is already on (or `off` when it is
   already off) changes nothing and succeeds.
4. Rebuild the domain as `rebuild domain DOMAIN` does: `nginx -t`, an atomic
   switch, a reload, and a rollback on failure (A-5). The rebuild also runs
   when nothing changed, so a configuration that is out of date for any
   reason is brought in line.
5. If the domain was not applied, undo the settings change. The stored
   state then still matches the live configuration. The exception is the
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
| `rebuild` | The rebuild report, as printed by `rebuild -json` (`block`/`limit` only). |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done, including a repeated `on` or `off`. |
| 1 | Not applied (the change was undone unless `rebuild.rollback_failed`), or another error. |
| 2 | Usage error. Only a message on standard error, no JSON. |
| 3 | Unknown domain: not in the cPanel data, or no settings file. Nothing was changed. |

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

The server file `server.json` holds the request limit profile and the
suffixes of the shared technical domains in `domain_state`:

| Key | Default | Meaning |
| --- | --- | --- |
| `limit_ip_rate`, `limit_ip_burst` | `5r/s`, `1` | Per visitor address (`nodelay`). |
| `limit_host_rate`, `limit_host_burst` | `10r/s`, `10` | Per domain (excess requests are delayed, not `nodelay`). |
| `limit_status` | `445` | Status of a rejected request (400–599). |
| `limit_zone_size_mb` | `10` | Size of each of the two zones. |
| `account_tech_suffixes` | empty | See "Names of a blocked domain". |

The defaults are the values of the customer's current `limit.conf`
(decision 29). A burst must be at least 1, because nginx refuses
`burst=0`.

## Blocking (U-16, decision 28)

A blocked domain is rendered from the built-in template
`state/blocked.conf.tmpl` instead of the template of its mode. Its HTTP
server, and its HTTPS server if it has a certificate, contain only `listen`,
`server_name`, the certificate and `return 444;`
([return](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return)).
Nothing of the mode, the firewall or the admin and client rules is
rendered. So:

- no request for the domain's names reaches Apache or PHP-FPM through nginx;
- a custom template (T-3) cannot leave a way open;
- blocking works even if the domain cannot be rendered in its mode, for
  example when the PHP-FPM socket of an nginx-mode domain is missing or
  nginx refuses its rules.

Over HTTP/1.1, nginx closes the connection. Over HTTP/2, nginx resets the
stream: curl reports `PROTOCOL_ERROR` (seen with nginx 1.27 during
development). Certificate validation (`/.well-known/`) is blocked too.
Assumption: AutoSSL cannot renew the certificate of a blocked domain.

### Names of a blocked domain

All of the following answer 444:

- the domain itself and its aliases as cPanel reports them (`www.`, parked
  domains, aliases);
- the cPanel **service name** of the domain (the `servername` of its cPanel
  data). Without fngx, requests for it go through the default server to
  Apache. An attack once bypassed a block this way.

The service name is left out, and the domain is still blocked, when:

- it is the **shared technical domain of the account**: exactly one label
  under one of the suffixes in `account_tech_suffixes`. For example, with
  the suffix `host01.example.net`, the name `alice.host01.example.net` is
  left out, but `site.alice.host01.example.net` is blocked. The suffixes
  are the hoster's own, so none are built in.
- it is a name of another domain of the same account. That domain keeps its
  own configuration. The rebuild report has a warning, and that domain has
  to be blocked separately.

Assumption, to be confirmed when the cPanel reader is written: the service
name is `data.userdata.servername` in the output of
`whmapi1 domainuserdata domain=<domain>`. This was seen in the customer's
billing task, not in the cPanel documentation. Until the reader exists,
the fixture source takes it as `service_name`.

### Known bypass (U-17)

A blocked site can still be reached on Apache's own ports if they are open
from outside. On the test server, port 9443 answered from outside. U-17
(Apache listens only on an internal address, or its ports are closed from
outside) is not implemented yet: the customer has not chosen a method.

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

This file is one of the firewall includes of every server block (see
[firewall.md](firewall.md) and [templates.md](templates.md)). A custom
template that leaves out the `firewall` helper is therefore refused for a
limited domain. The directives are at server level. Every location
inherits them, because no built-in location and no client rule has a
`limit_req` of its own (client rules cannot contain `limit_*` directives).
Admin includes (T-6) are trusted. A `limit_req` there would replace these
in its location.

**What counts.** In the customer's template the limit is in `location /`,
which passes requests to Apache. Static files that nginx serves itself are
not limited. fngx does the same in every mode: a request whose `$uri` ends
in one of the static extensions (M-7, the hybrid list) has an empty key,
and nginx does not count requests with an empty key. A missing static file
that falls through to Apache does not count either, as in the customer's
template. Everything else counts. In proxy mode, where Apache serves the
static files too, requests for them are not counted either.

**Firewall limits.** While a domain is limited, `limit_req_status 445` also
applies to the firewall's own request limits on that domain (S-6 row 15).
They then answer 445 instead of 429.

**Blocked and limited.** The block wins. The limit stays in the settings
and is in effect again once the block is lifted.

## Tests

- `internal/model`: state keys, on/off restores the file byte for byte,
  client and layer restrictions, the profile and its limits, technical
  domain names.
- `internal/render`: golden files `proxy-blocked-tls`,
  `nginx-blocked-dedicated`, `hybrid-limited-firewall`,
  `nginx-limited-custom-profile` and `main-state-profile`, all checked with
  `nginx -t`. Unit tests: blocking ignores invalid mode input, a limited
  domain needs the firewall helper, service names.
- `TestDomainStateLive` runs a real nginx (Linux, in CI). It checks 444 on
  the domain, `www.`, and the service name over HTTP and HTTPS, with no
  request reaching Apache. It checks 445 above the limit while static files
  are still served and another address is not affected. After both states
  are switched off, everything answers as before.
- `internal/pipeline`: the lock, idempotence, unknown domains, undo on
  failure, and the service name rules.
- `internal/cli`: the commands end to end, the JSON output and the exit
  codes.
