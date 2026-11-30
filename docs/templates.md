# Vhost templates

This page describes how the nginx configuration of a server is generated, how
an administrator replaces the built-in vhost templates (T-3), and every
variable a template can use (T-5). The generator is the Go package
`internal/render`.

## Generated files

The generator produces one complete configuration set. The apply engine
(`internal/apply`) tests it with `nginx -t`, switches it live atomically and
reloads nginx (A-5). Every include uses a path relative to the main file.

| File | Content |
| --- | --- |
| `nginx.conf` | Main file: `pid`, logs, SSL protocols, default servers, `include vhosts/*.conf`. Built-in only. |
| `snippets/proxy.conf` | Request headers for Apache in proxy and hybrid mode, HTTP/1.1 and WebSocket upgrade. |
| `snippets/fastcgi.conf` | FastCGI parameters for PHP-FPM in nginx mode. |
| `snippets/fastcgi-userdir.conf` | The same for userdir locations, which map the URI with `alias`: `SCRIPT_FILENAME` is `$request_filename` (U-5). |
| `apps/<name>.conf` | Application templates (T-2), one per template the admin configured. |
| `hostname.conf` | Server blocks of the server's own name, passed to Apache (M-2, [below](#cpanel-service-names-and-the-hostname-m-2)). Built-in only; written only when there is a hostname to serve. |
| `vhosts/<domain>.conf` | The domain's server blocks, rendered from the template of its mode, followed by the block of its cPanel service subdomains, if any (built-in `services.conf.tmpl`). |
| `domains/<domain>/http-rewrite.conf` | Admin rewrite rules for HTTP (T-6). |
| `domains/<domain>/http-include.conf` | Admin include for HTTP (T-6). |
| `domains/<domain>/https-rewrite.conf` | Admin rewrite rules for HTTPS (T-6). |
| `domains/<domain>/https-include.conf` | Admin include for HTTPS (T-6). |
| `domains/<domain>/client.conf` | Client rules (T-7), normalized by `internal/userrules`. |
| `state/http.conf` | Request limit zones of the domain states (U-14, [domain-state.md](domain-state.md)). Built-in only. |
| `domains/<domain>/limit.conf` | Request limit of a request-limited domain, included in every location that passes requests to Apache or PHP-FPM. |
| `domains/<domain>/redirect-http.conf`, `redirect-https.conf` | Redirects of the HTTP and HTTPS server: HTTP to HTTPS, www (U-8). See [Site features](#site-features-u-5-u-8). |
| `domains/<domain>/site.conf` | Hotlink protection, directory listing and the userdir location of the domain (U-5). |
| `domains/<domain>/tuning-http.conf`, `tuning-https.conf` | Body limit and proxy values of the HTTP and HTTPS server where they differ from the server's (U-2). |

A per-domain file exists only when its text is not empty. The files of one
domain form one apply unit, so a broken domain does not block the others
(N-4). The per-domain include files live outside `vhosts/` so that the
`vhosts/*.conf` mask never matches a directory.

## Built-in templates

There is one template per mode (T-1). They were written for this project from
the nginx documentation; the templates link the pages they rely on.

- `proxy.conf.tmpl`: every request goes to Apache (M-6).
- `hybrid.conf.tmpl`: files whose extension is in the static list are served by
  nginx; other requests, and static files that do not exist, go to Apache
  (M-7, [below](#static-files-in-hybrid-mode-m-7)). The fallback uses `try_files $uri @backend`
  ([try_files](https://nginx.org/en/docs/http/ngx_http_core_module.html#try_files)).
- `nginx.conf.tmpl`: nginx serves files and passes `.php` to the domain's
  PHP-FPM socket (M-9). If the domain selects an application template, it is
  included in place of the default `location /`.
- `common.tmpl`: helper templates the others call: `listen`, `tls`,
  `firewall`, `firewall_http`, `cache`, `cache_http`, `site`,
  `modsecurity`, `media`, `media_nested`, `includes`, `proxy`, `limit`.
- `state/blocked.conf.tmpl`: a blocked domain (U-16) whatever its mode:
  every name answers 444 ([domain-state.md](domain-state.md)). It cannot be
  replaced by a custom template.

All modes set `root` to the document root and `disable_symlinks if_not_owner`
([disable_symlinks](https://nginx.org/en/docs/http/ngx_http_core_module.html#disable_symlinks)):
nginx does not follow a symbolic link whose owner differs from the owner of
its target, so a client cannot make nginx serve another account's files
(Q-6). Every component of the path is checked, including the document root
itself: a client who replaces `public_html` with a link to another account's
directory gets nothing. A `from=` part is deliberately not used, because
nginx skips the check for that part. Links owned by root to directories
owned by root (for example `/home` pointing to another disk) still work.
Hard links are not covered; they rely on the kernel's `protected_hardlinks`.

In hybrid and nginx mode, requests for hidden files (`/.htaccess`,
`/.user.ini`, `/.git/...`) get 403, except `/.well-known/`, which
certificate validation needs (M-2). The check is an `if` on `$uri` at server
level, so it runs before any location is chosen and no admin or client
location can bypass it, including a `^~` prefix location, which would skip
a regex location. It does not apply after an internal rewrite of the
client's own, and proxy mode leaves hidden files to Apache, as without
nginx.

To get the text of a built-in template as a starting point, use
`render.Builtin("<name>")`; the WHM page and the CLI will expose it (U-4).

## Custom templates (T-3)

Custom templates are kept in their own directory, separate from the built-in
ones, which are compiled into the program. The directory is passed to the
generator as `render.Config.Custom`; the installer will create it (proposed:
`/etc/<product>/templates/`).

- A file named `<mode>.conf.tmpl` (`proxy`, `hybrid` or `nginx`) replaces the
  built-in template of that mode for every domain in that mode.
- Other files with the `.conf.tmpl` suffix are an error; files with other
  suffixes are ignored.
- Templates use Go [text/template](https://pkg.go.dev/text/template) syntax.
  The helper templates of `common.tmpl` are available with
  `{{template "listen" .}}` and so on.
- A custom template must call `{{template "firewall_http" .}}` outside the
  server blocks and `{{template "firewall" .}}` in every server block, before
  other `if`, `return`, `rewrite` and `set` directives (S-5, S-6;
  [firewall.md](firewall.md)). Rendering fails for the domains in that mode
  if any server block lacks the firewall, if the firewall comes after the
  admin or client includes, or if `firewall_http` comes after the first
  server block. A template written before the firewall therefore can never
  turn it off silently.
- Likewise `{{template "cache_http" .}}` outside the server blocks and
  `{{template "cache" .}}` in every server block (C-1 to C-9;
  [cache.md](cache.md)). Rendering fails for a domain whose cache or browser
  expiry is on if either is missing.
- Likewise `{{template "site" .}}` in every server block, after `cache` and
  before the admin and client includes (U-5, U-8, U-2). Rendering fails for
  a domain with a redirect, hotlink protection or listing, or with body
  limit or proxy values that differ from the server's (migrated Cpnginx
  domains with their own values in its admin file, for example), if a
  server block lacks it. `{{template "media" $}}` (server level, hybrid) or
  `{{template "media_nested" $}}` (inside `location /`, nginx mode) adds
  the MP4 and FLV streaming locations; it is not enforced, because without it the files are still
  served, only without seeking.
- For a request-limited domain (U-14, [domain-state.md](domain-state.md)),
  every block with `proxy_pass`, `fastcgi_pass` (or another `*_pass`) must
  call `{{template "limit" .}}` directly in it (an `if` inside it does not
  count). The `proxy` helper does this. Rendering fails otherwise.
- A syntax error stops the generator when it loads templates. An unknown
  variable fails rendering of the domains in that mode. The generated file
  is then checked with `nginx -t` before it can go live (T-9).

The main file is not replaceable: the apply engine depends on its `pid`
directive and its relative includes.

## Safety of values (N-6)

Every variable that prints text has the type `render.Arg`. An `Arg` prints as
exactly one nginx parameter: bare if it contains only letters, digits and
`/._-:@+,=%~[]`, otherwise in double quotes with `"` and `\` escaped. Values
that cannot be made inert are refused before rendering: control characters,
line breaks, non-ASCII bytes and `$` (nginx expands variables inside quotes
too and has no escape for `$`). Paths are checked more strictly still: clean,
absolute, and only letters, digits and `/._-+@,=~`. Domain and user names are
checked by `internal/model`.

Template functions:

| Function | Meaning |
| --- | --- |
| `q "text"` | Makes a literal string from the template an `Arg`; rendering fails if it contains a refused character. |
| `join .List " "` | Prints a list of `Arg` values separated by the given string. |

Admin texts (T-6) and application templates are trusted and are not checked
beyond being UTF-8 without NUL bytes. Each goes into its own file that the
server block includes. nginx parses an included file on its own, so a stray
`}` in it is a syntax error instead of closing the server block. Client rules
reach the configuration only as the output of `userrules.Rules.Format` (T-7).

## Include order and why

Inside each server block the built-in templates place the includes in this
order:

1. `nginx` mode only: the location that denies hidden files.
2. Admin rewrite file. Rewrite-module directives at server level run in the
   order they appear
   ([rewrite module](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html)),
   so the admin's rules run before the client's.
3. Admin include file. `allow` and `deny` are checked in order until the first
   match ([access module](https://nginx.org/en/docs/http/ngx_http_access_module.html)),
   so an admin `deny` here wins over a client `allow all`.
4. Client rules.
5. The application template (nginx mode) and the template's own locations.

Location order matters only among regular-expression locations: they are
checked in order of appearance and the first match wins
([location](https://nginx.org/en/docs/http/ngx_http_core_module.html#location)).
Prefix and exact locations do not depend on order. So:

- a client or admin location cannot expose hidden files in hybrid and nginx
  mode (see above);
- a client regex location (nginx mode only) comes before the template's
  `\.php$` location, so the client can refine it for own paths. Shadowing it
  affects only the client's own site (assumption 5 of the client rules). An
  admin regex location also comes before the static extension location of
  hybrid mode, for example to add `expires` for images;
- a client `location /` (or `location ^~ /`) would duplicate the template's
  `location /`, which nginx rejects; the generator refuses such client rules
  with a clear error instead of letting the domain's `nginx -t` fail.

Things to know when writing rules:

- `proxy_set_header`, `fastcgi_param` and `add_header` are inherited from the
  enclosing level only when the current level defines none
  ([proxy_set_header](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header),
  [fastcgi_param](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_param),
  [add_header](https://nginx.org/en/docs/http/ngx_http_headers_module.html#add_header)).
  A location with its own `add_header` loses the server-level headers such as
  `Alt-Svc`; a location that proxies with extra headers must include
  `snippets/proxy.conf` itself.
- The template's locations are not `internal`-protected from the domain owner:
  a client `rewrite ... last` can reach them (assumption 4 of the client
  rules).
- `.htaccess` has no effect on what nginx serves in hybrid and nginx mode
  (M-8). Directories protected by `.htaccess` (for example cPanel Directory
  Privacy) are not protected for files nginx serves itself.
- **Client `location` blocks are allowed only in nginx mode** (T-8, customer
  decision). In proxy and hybrid mode a client may use only simple
  directives (`rewrite`, `return`, `add_header`, `expires`, `allow`, `deny`
  and the administrator's additions). The reason: the client whitelist has no
  `proxy_pass`, so a client location such as `location /app/ { expires 1h; }`
  would make nginx answer requests under `/app/` from the document root
  instead of passing them to Apache, sending PHP files as source and ignoring
  `.htaccess`. `userrules.Rules.CheckNoLocation` reports the first location
  block with a message for the client; the generator runs it for every
  domain outside nginx mode and refuses to render the domain, naming the
  domain and its mode, so rules accepted in nginx mode cannot reach a domain
  that was later switched to proxy or hybrid.
- **Requirement for the mode switch (U-9, not implemented yet):** switching a
  domain to proxy or hybrid mode must be refused, with the same message,
  while its client rules contain a `location` block; the client removes the
  blocks first. Accepting or editing client rules for a proxy or hybrid
  domain must run the same check.
- **Admin locations (T-6) in proxy and hybrid mode are not restricted.** An
  admin include with a location that does not pass the request to Apache
  (`proxy_pass` with `snippets/proxy.conf`, see above) has the same effect:
  nginx serves that path from disk, PHP is sent as source and `.htaccess` does
  not apply. This is a warning for the administrator, who is trusted to write
  such locations deliberately.
- Client rules apply to both the HTTP and the HTTPS server; a client
  `return 301 https://...` without a scheme check loops on HTTPS.

## Default servers

For every address nginx listens on (the shared addresses and each dedicated
address) the main file defines a default server
([listen](https://nginx.org/en/docs/http/ngx_http_core_module.html#listen),
[request processing](https://nginx.org/en/docs/http/request_processing.html)).

- HTTP: requests for unknown names go to Apache if there is one (so names
  that only Apache knows keep working), otherwise nginx closes the
  connection (`return 444`).
- HTTPS: the handshake is rejected (`ssl_reject_handshake on`,
  [ssl module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_reject_handshake)),
  so no domain's certificate is shown for a foreign name.
- With HTTP/3 the HTTPS default server also carries `listen ... quic
  reuseport`. `reuseport` may appear only once per address and port, and the
  QUIC documentation recommends it for several worker processes
  ([quic](https://nginx.org/en/docs/quic.html)).
- The server's own name and cPanel's service subdomains have server blocks
  of their own ([below](#cpanel-service-names-and-the-hostname-m-2)); every
  other unknown name keeps the refusal.

## cPanel service names and the hostname (M-2)

Before nginx, Apache answered two kinds of names on 443 that are not
domains of an account; without a server block nginx refused their HTTPS
handshake (defect D4 of the test server run). Customer decision 45: both
get server blocks that pass every request to Apache, whatever the
domain's mode, with the original `Host`, so that cPanel's own virtual
hosts and rewrite rules in Apache answer them as before. Passing unknown
names to Apache without decrypting them was rejected.

- **The server's own name** (the kernel's host name,
  `/proc/sys/kernel/hostname`): `hostname.conf`, included by the main file
  after the default servers. HTTP and HTTPS on every address nginx
  listens on. HTTPS uses the certificate cPanel installed for its
  services, `/var/cpanel/ssl/cpanel/mycpanel.pem` (else `cpanel.pem`),
  which holds the key and the chain and which Apache's virtual host for
  the hostname used. Without either file HTTPS for the name stays refused.
  When the name is a domain of an account, that domain's own server block
  serves it and no hostname block is written. It is a named server, not a
  default one: other unknown names are still refused.
- **Service subdomains** (`cpanel.`, `webmail.`, `webdisk.`, `cpcalendars.`,
  `cpcontacts.`, and `autodiscover.`, `autoconfig.`): a second server block
  in the domain's vhost file, after the block of the mode, written from the
  built-in `services.conf.tmpl` (not replaceable). It listens on the
  domain's addresses, uses the domain's certificate, includes only the
  common firewall file and passes everything to Apache; in the domain's own
  block the names would get its mode (PHP-FPM in nginx mode) and its
  firewall (method limits would break Web Disk). Which names a domain has
  follows what cPanel 134 writes into Apache's SSL virtual hosts (observed
  on the test server, [cpanel-source.md](cpanel-source.md#service-subdomains-and-the-hostname)):
  - only while the Tweak Setting "Service subdomains" (`proxysubdomains`)
    is on; `autodiscover.` and `autoconfig.` only while
    `autodiscover_proxy_subdomains` is on as well;
  - for a main domain and an addon domain, of their own name; none for a
    subdomain, and none over HTTPS for a parked domain, which Apache
    answered with the hostname's certificate (customer, 30.11.2026: a
    service name without a certificate of its domain is refused);
  - not `whm.`, which cPanel serves on its own certificate only to
    resellers (there are none on the customer's servers);
  - a name that is a domain, subdomain or alias of an account
    (`/etc/userdomains`) is that site, not a service name.
- A domain without a certificate has no HTTPS block, so HTTPS for its
  service names stays refused (customer, 30.11.2026).
- Plain HTTP for the service names that have no block (`whm.` and those of
  parked domains, of a domain that is not blocked) reaches Apache through
  the HTTP default server, as before. Certificate validation (DCV) for
  AutoSSL, which cPanel's Apache answers for these names, works over HTTP
  for all of them.
- The hostname is never a service subdomain (cPanel's rewrite rules exclude
  it too). When it is a site's name (in `/etc/userdomains`, or `www.` or
  `mail.` of one), the site serves it and there is no `hostname.conf`; a
  name both blocks would have is reported as a warning of `rebuild`.
- `mycpanel.pem` is used only when it holds a certificate and its key;
  otherwise `cpanel.pem`, otherwise the hostname is served over HTTP only,
  with a warning. A broken file would otherwise fail every apply, since
  `hostname.conf` is common to all domains.
- Service names are checked against `/etc/userdomains` when the owning
  account is rebuilt. When another account creates a subdomain with such a
  name (for example `webmail.example.com` for someone else's
  `example.com`), the owner of `example.com` keeps the name until the next
  reconcile, within a quarter of an hour. When `/etc/userdomains` cannot be
  read, domains get no service names in that operation.
- A blocked domain (U-16) answers 444 for its service subdomains too, and
  for `whm.` and the service names of its parked domains (customer,
  30.11.2026).
- Changes are followed by the `TweakSettings::Main` and `upcp` hooks and the
  periodic reconcile, within a quarter of an hour ([hooks.md](hooks.md)): a
  change of the Tweak Settings through `whmapi1 set_tweaksetting` fired no
  hook on the test server and was picked up by the reconcile.

## Requests to Apache (M-6)

`snippets/proxy.conf` sets `Host` to the requested name, `X-Real-IP` to the
connection address, `X-Forwarded-For` as described below, and sets
`X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-Port` from nginx's
own values. `Forwarded`, `X-Forwarded-Server`, `X-Forwarded-Ssl` and `Proxy`
from the visitor are removed, so a visitor cannot spoof them. Apache
trusts `X-Forwarded-For` only from nginx's address through mod_remoteip,
which the installer sets up ([install.md](install.md), "Visitor address in
Apache"); `X-Real-IP` is not read by Apache.

`X-Forwarded-For` comes from a `geo` block and a `map` in the main file,
by the connection address:

- an address of this server (`Local`: the loopback networks, the
  server's addresses in cPanel and Apache's address): only that address.
  Such a request comes from a program on the server, such as an account's
  script or cron job; nginx's address is trusted by Apache, so the header
  the program sent would otherwise pass for the visitor;
- a Cloudflare range (`Cloudflare`: the ranges cPanel trusts for Apache in
  `includes/cloudflare.conf`): `CF-Connecting-IP`, then the connection
  address. Cloudflare sets `CF-Connecting-IP` to the address that
  connected to it, and appends to the `X-Forwarded-For` it was sent
  ([Cloudflare HTTP headers](https://developers.cloudflare.com/fundamentals/reference/http-headers/)),
  so the client's own value would come first, followed by this server's
  address when a program on the server goes through Cloudflare;
- any other address: the header the client sent with the connection
  address appended (`$proxy_add_x_forwarded_for`). Apache reads the list
  from the right and stops at the first address it does not trust.

This, and the firewall rule that lets only nginx's account reach Apache's
internal ports, rely on account owners not being able to make nginx
connect anywhere or set request headers: client rules may not use
`proxy_*`, `fastcgi_*`, `set`, `map` or `geo` (hard deny list). Rules the
administrator adds are trusted.

If Apache has no TLS port for nginx (`Apache.HTTPS` unset), requests that
came over HTTPS reach Apache as plain HTTP with `X-Forwarded-Proto: https`.
Applications that force HTTPS then redirect in a loop unless Apache sets
`HTTPS=on` from that header. With `Apache.HTTPS` set, nginx connects to
Apache over TLS with the requested name in SNI.

### Body limit and proxy tuning (U-2)

Settings with admin access, on the server, user and domain layers (Cpnginx
keeps them in the admin's file of the domain). Built-in values as the
customer decided on 29.11.2026: a body size of 2000m and proxy timeouts of
300 seconds, as in Cpnginx; the buffers keep the nginx defaults.

| Setting | Directive | Built-in |
| --- | --- | --- |
| `max_body_size` | [`client_max_body_size`](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size); larger bodies get 413, `0` is no limit | `2000m` |
| `body_buffer_size` | [`client_body_buffer_size`](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_buffer_size) | nginx default |
| `proxy_buffering` | [`proxy_buffering`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering); off also turns the proxy cache off | on |
| `proxy_connect_timeout`, `proxy_send_timeout`, `proxy_read_timeout` | seconds | 300 |
| `proxy_buffer_size`, `proxy_busy_buffers_size`, `proxy_temp_file_write_size` | sizes such as `64k` | nginx default |
| `proxy_buffers` | count and size, `"32 64k"` | nginx default |
| `proxy_http_version` | `1.0` or `1.1`; WebSocket needs `1.1` | `1.1` |

The server's values are written once, in the `http` block of the main
file; `proxy_http_version` moved there from `snippets/proxy.conf` so that a
domain can override it. A domain whose value differs gets the directive at
server level in `domains/<domain>/tuning-http.conf` and
`tuning-https.conf`, one per server block, included by the `site` helper;
locations inherit it. A directive the admin's rules (T-6) of that block
already set at server level is left out of the block's file, since nginx
refuses a directive twice in one block; the admin's value applies there.
The admin's rules are per scheme, so the two files can differ. The buffer sizes must fit together as nginx
requires (`proxy_busy_buffers_size` at least `proxy_buffer_size` and one
buffer, at most all buffers minus one; `proxy_temp_file_write_size` at
least `proxy_buffer_size` and one buffer; a buffer at most
`proxy_max_temp_file_size`, 1024m). The model checks this on the resolved
values, taking nginx's defaults for the values that are not set (8 buffers
of 4k, the page size on x86_64; the busy and temp-file sizes twice the
larger buffer): setting only `proxy_buffer_size 64k` is refused, because
nginx would refuse it. A buffer is limited to 16m and all of
`proxy_buffers` to 256m, since nginx allocates them for every request. `proxy_buffering off` also turns the proxy cache off; the
migration warns about it. nginx's own default body size of 1m would refuse uploads
that Apache accepts.

## Protocols (M-1)

- HTTPS servers listen with `ssl` and enable HTTP/2 with the `http2`
  directive ([http2](https://nginx.org/en/docs/http/ngx_http_v2_module.html#http2),
  nginx 1.25.1 or later).
- With HTTP/3 on, HTTPS servers also `listen ... quic` and send
  `Alt-Svc: h3=":443"; ma=86400` (with `always`, so also on error
  responses), as in the
  [HTTP/3 module example](https://nginx.org/en/docs/http/ngx_http_v3_module.html#example).
  HTTP/3 needs nginx built with `--with-http_v3_module` and TLSv1.3.
- `ssl_protocols` is set once in the `http` block from the server setting
  `tls.protocols` (built-in TLSv1.2 and TLSv1.3). With TLS 1.0 and 1.1 the
  server file can only be one list for every domain: nginx chooses the
  protocols by the default server of the address, before it knows the name.
- TLS 1.0 and 1.1: OpenSSL 3 refuses them at security level 1 and above
  ([SSL_CTX_set_security_level](https://docs.openssl.org/3.5/man3/SSL_CTX_set_security_level/)),
  so with either in the list the main file also sets
  `ssl_ciphers "HIGH:!aNULL:!MD5:@SECLEVEL=0"`: nginx's default cipher list
  at level 0 (checked with OpenSSL 3.3: a TLS 1.0 handshake fails without
  `@SECLEVEL=0` and succeeds with it). Level 0 also allows weaker keys and
  SHA-1 signatures for every protocol; the customer accepted this on
  29.11.2026.
- Without TLSv1.3 in the list HTTP/3 is left out (it needs TLSv1.3), with a
  warning in the journal.

## Site features (U-5, U-8)

Domain settings, each open to the client unless the admin changes its
access (they are in the client's file in Cpnginx), built-in values as the
customer decided on 29.11.2026: everything off except MP4.

| Setting | Values | Built-in | What nginx does |
| --- | --- | --- | --- |
| `https_redirect` | bool | off | HTTP requests get `301` to `https://` with the same name and URI, when the domain has a certificate; without one nothing is redirected. |
| `www_redirect` | `none`, `to_bare`, `to_www` | `none` | `www.<name>` redirects to `<name>` (or the reverse), for each pair of names the domain has: the primary name, its aliases and parked domains. A name whose pair is missing is not redirected, so a redirect never leaves the domain's names. |
| `hotlink` | bool | off | A request for a file with one of the hotlink extensions gets `403` when its `Referer` names a site other than the domain's own names. No `Referer` passes. |
| `autoindex` | bool | off | nginx mode: a directory without an index file is listed ([autoindex](https://nginx.org/en/docs/http/ngx_http_autoindex_module.html)); otherwise it answers 403. In proxy and hybrid mode Apache answers for directories, as with Cpnginx in hybrid ([behaviour](discovery/cpnginx-behaviour.md)). |
| `mp4`, `flv` | bool | on, off | `.mp4` and `.flv` files that nginx serves support seeking with the `start` argument ([mp4](https://nginx.org/en/docs/http/ngx_http_mp4_module.html), [flv](https://nginx.org/en/docs/http/ngx_http_flv_module.html)): in hybrid mode when the extension is in the static list (a missing file goes to Apache), in nginx mode under the default `location /`. In nginx mode the locations are nested in `location /`, where nginx checks them before the server's regex locations; they are therefore left out for a domain with an application template (it replaces `location /`) or with any `location` block in its client or admin rules (an `include` in admin rules counts, since the included file may hold one), which could be meant to control such files (a `deny`, for example). Such a domain serves the files without seeking. In hybrid mode they are at server level, like the static location, so that they do not inherit the request limit of `location /` (U-14). Proxy mode leaves the files to Apache. |
| `userdir` | bool | off | nginx mode: `/~<owner>/` serves the domain owner's `public_html` (from cPanel's `homedir`), PHP through the domain's pool; `/~<owner>` redirects to it; other accounts' `/~<user>/` are not served, since their PHP would run in this owner's pool (customer, 29.11.2026). In proxy and hybrid mode Apache's mod_userdir decides, as before. Admin access (Cpnginx keeps it in its admin file). A client location with the same path is refused while userdir is on. PHP gets `SCRIPT_FILENAME` as the real file and `DOCUMENT_ROOT` as the `public_html/` path; a pool with `doc_root` set (for example through `php_admin_ini`) would look for the script under `doc_root` + `/~<owner>/...` and fail, so userdir PHP needs pools without `doc_root`, as the built-in pool template is. |
| `fw_xss_header` | bool | off | Sends `X-XSS-Protection: 1; mode=block` unless the response already has the header; part of the firewall file (S-6 row 22, [firewall.md](firewall.md)). |

The hotlink extensions are a server setting, `site.hotlink_extensions` in
the server file; the built-in list is avif, bmp, flv, gif, ico, jpeg, jpg,
mp3, mp4, ogg, png, svg, webm and webp (customer, 29.11.2026).

How it is built:

- Redirects and hotlink protection are `if` blocks at server level, so they
  run before a location is chosen, in every mode, and before the admin and
  client rules (rewrite-module directives at server level run in order).
  They come after the firewall's request filters (addresses, methods,
  signatures), so a request those refuse is not redirected. The firewall's
  request and connection limits run in a later phase, so a request over a
  limit is still redirected.
- The redirect target is collected in a variable, `$<product>_redirect`, and
  the redirect happens once: `http://www.example.com/x` with both redirects
  on goes straight to `https://example.com/x`. `/.well-known/` is never
  redirected, so AutoSSL and other certificate checks over plain HTTP keep
  working ([cpanel.md](discovery/cpanel.md), section 8); the check looks at
  `$request_uri` as well, because server-level directives run again after
  an internal redirect.
- The HTTPS redirect sends every name of the block to HTTPS, unless the
  caller passes the certificate's names (`render.TLS.Names`): then only the
  names the certificate covers (exact or one-label wildcard) are
  redirected, so a parked domain or `mail.` name that AutoSSL left out keeps
  working over HTTP. The cPanel adapter does not pass them yet. cPanel's service
  subdomains (`cpanel.`, `webmail.` ...) are separate Apache virtual hosts,
  not names of the domain's server block, so they are never redirected.
- Hotlink protection uses `valid_referers none blocked server_names`
  ([referer module](https://nginx.org/en/docs/http/ngx_http_referer_module.html)):
  `server_names` is every name of the server block.
- A non-default port (tests) is kept in the redirect target.

## Static files in hybrid mode (M-7)

The extensions nginx serves itself in hybrid mode are a server setting,
`site.static_extensions` in the server file (row 11 of the parity list):

```json
{"version": 1, "site": {"static_extensions": ["css", "js", "png", "jpg"]}}
```

- Each extension is 1 to 16 lower-case letters and digits, without the dot,
  listed once; at most 200. A file with any other value is refused when it
  is loaded, with the bad entry named.
- Without the key the built-in list applies: 7z, avif, bmp, css, csv, doc,
  docx, eot, flv, gif, gz, ico, jpeg, jpg, js, json, map, mp3, mp4, ogg,
  otf, pdf, png, ppt, pptx, rar, svg, svgz, tar, tgz, tif, tiff, ttf, txt,
  wav, webm, webp, woff, woff2, xls, xlsx, xml, zip (a proposal of the
  developer).
- An empty list (`[]`) makes nginx serve no file itself: a hybrid domain
  then sends every request to Apache, like a proxy domain, and no file gets
  the browser expiry of `static_expires`.
- Matching ignores case (`location ~*`), so `PNG` files are served too.
- The list also decides which files get the browser expiry of
  `static_expires` in every mode ([cache.md](cache.md)) and which files can
  be streamed in hybrid mode (`mp4`, `flv` above).
- It applies to every hybrid domain; there is no per-domain list (Cpnginx
  has one list for the server too). `fngx migrate cpnginx` carries
  Cpnginx's `STATIC_FILES` over ([migrate.md](migrate.md)).
- The change takes effect with `fngx rebuild all`, which rewrites every
  hybrid domain's configuration.

## Variables of vhost templates

The root object is a `render.VhostData`. Optional values are `nil` when they
do not apply; test them with `{{with ...}}` or `{{if ...}}`.

| Variable | Type | Meaning |
| --- | --- | --- |
| `.Product` | Arg | Product name. |
| `.Domain` | Arg | Primary server name. |
| `.Names[]` | list of Arg | All server names: primary first, then aliases sorted. |
| `.User` | Arg | Owner account. |
| `.Kind` | Arg | `main`, `sub` or `addon`. |
| `.Mode` | Arg | `proxy`, `hybrid` or `nginx`. |
| `.Root` | Arg | Document root. |
| `.Servers[]` | list | The HTTP server and, with a certificate, the HTTPS server. |
| `.Servers[].Scheme` | Arg | `http` or `https`. |
| `.Servers[].TLS` | bool | This is the HTTPS server. |
| `.Servers[].Listen[]` | list of Arg | `address:port` (or `port` for all addresses) for `listen`. |
| `.Servers[].QUIC[]` | list of Arg | The same for `listen ... quic`; empty unless HTTP/3 is on. |
| `.Servers[].AltSvc` | Arg or nil | Alt-Svc header value advertising HTTP/3. |
| `.Servers[].HTTP2` | bool | HTTP/2 is on (HTTPS only). |
| `.Servers[].Cert` | Arg or nil | Certificate file (HTTPS only). |
| `.Servers[].Key` | Arg or nil | Private key file (HTTPS only). |
| `.Servers[].CertVersion` | string | Hash of the certificate file, empty when unknown (HTTPS only). The `tls` helper writes it as a comment, so a renewed certificate changes the configuration and nginx reloads. A custom template that does not call `tls` should write it too. |
| `.Servers[].Backend` | Arg or nil | Apache URL for `proxy_pass` (proxy and hybrid). |
| `.Servers[].BackendTLS` | bool | The backend URL is `https://`; needs `proxy_ssl_server_name on` and `proxy_ssl_name $host`. |
| `.Servers[].AdminRewrite` | Arg or nil | Include path of the admin rewrite file for this scheme. |
| `.Servers[].AdminInclude` | Arg or nil | Include path of the admin include file for this scheme. |
| `.Servers[].ClientRules` | Arg or nil | Include path of the client rules (same file for both schemes). |
| `.Servers[].Firewall[]` | list of Arg | Firewall include paths for this server block: the common file first, then the domain's own if it turns any feature on (S-6). Use the `firewall` helper. |
| `.Servers[].Cache` | Arg or nil | Include path of the domain's server-level cache file, when its cache or browser expiry is on (C-1 to C-9). Use the `cache` helper. |
| `.Servers[].Limit` | Arg or nil | Include path of the request limit file of a request-limited domain (U-14). Use the `limit` helper in every location that passes requests to a backend. |
| `.Servers[].Redirect` | Arg or nil | Include path of this server block's redirect file (U-8). Use the `site` helper. |
| `.Servers[].Site` | Arg or nil | Include path of the domain's hotlink protection and listing file (U-5). Use the `site` helper. |
| `.Servers[].Tuning` | Arg or nil | Include path of this block's body limit and proxy values that differ from the server's (U-2). Use the `site` helper. |
| `.Servers[].ModSecurity` | Arg or nil | Include path of the domain's ModSecurity file, when ModSecurity is on for the domain (S-2, S-4, [modsecurity.md](modsecurity.md)). Use the `modsecurity` helper; a template without it is refused for such a domain. |
| `.Apache` | object or nil | Backend, in proxy and hybrid mode. |
| `.Apache.HTTP` | Arg | `http://address:port`. |
| `.Apache.HTTPS` | Arg or nil | `https://address:port`, if Apache has a TLS port for nginx. |
| `.Static` | object or nil | Hybrid mode with a non-empty extension list. |
| `.Static.Extensions[]` | list of Arg | Extensions nginx serves itself, sorted. |
| `.Static.Regex` | Arg | Case-insensitive regex for them, for `location ~* {{.Static.Regex}}`. |
| `.PHP` | object or nil | nginx mode. |
| `.PHP.Pass` | Arg | `fastcgi_pass` target, `unix:/path/to/socket`. |
| `.PHP.ReadTimeout` | Arg or nil | `fastcgi_read_timeout` value such as `60s`, from the setting `fcgi_read_timeout` (PHP-5). |
| `.App` | Arg or nil | Include path of the selected application template (nginx mode). |
| `.FirewallHTTP` | Arg or nil | Include path of the domain's http-level firewall file (its own address list); goes outside the server blocks. Use the `firewall_http` helper. |
| `.CacheHTTP` | Arg or nil | Include path of the domain's http-level cache file (cache directory and keys zone, browser expiry map); goes outside the server blocks. Use the `cache_http` helper. |
| `.Media` | object or nil | MP4 and FLV streaming, in hybrid mode for extensions of the static list and in nginx mode without an application template and without client or admin location blocks, when either is on (U-5). Use the `media` helper (hybrid) or `media_nested` inside `location /` (nginx). |
| `.Media.Locations[].Regex` | Arg | Location regex, for `location ~* {{.Regex}}`. |
| `.Media.Locations[].Directive` | Arg | `mp4` or `flv`. |
| `.Media.Fallback` | Arg | Last `try_files` parameter: `@backend` in hybrid mode, `=404` in nginx mode. |

Inside `{{range .Servers}}`, `.` is the server and `$` is the root object, as
in the built-in templates (`{{$.Root}}`).

## Variables of the main file

The main file is built-in only; its data is `render.MainData`.

| Variable | Type | Meaning |
| --- | --- | --- |
| `.Product` | Arg | Product name. |
| `.User` | Arg or nil | Worker user (`user` directive). |
| `.Group` | Arg or nil | Worker group, the second argument of `user`. |
| `.PIDFile` | Arg | Must match the PID file the apply engine uses. |
| `.ErrorLog` | Arg | Main error log. |
| `.AccessLog` | Arg or nil | http-level access log; nil turns it off. |
| `.MimeTypes` | Arg | MIME types file installed with nginx. |
| `.Temp` | object or nil | Temporary directories, when the server sets one. |
| `.Temp.ClientBody` | Arg | `client_body_temp_path`. |
| `.Temp.Proxy` | Arg | `proxy_temp_path`. |
| `.Temp.FastCGI` | Arg | `fastcgi_temp_path`. |
| `.Temp.UWSGI` | Arg | `uwsgi_temp_path`. |
| `.Temp.SCGI` | Arg | `scgi_temp_path`. |
| `.WorkerConnections` | int | `worker_connections`. |
| `.WorkerNoFile` | int | `worker_rlimit_nofile`, twice the connections. |
| `.Tuning[]` | list | The server's body limit and proxy directives (U-2), in a fixed order; a value left at the nginx default has none. |
| `.Tuning[].Name` | Arg | Directive name, such as `proxy_read_timeout`. |
| `.Tuning[].Args[]` | list of Arg | Its parameters. |
| `.SSLProtocols[]` | list of Arg | `ssl_protocols`. |
| `.SSLCiphers` | Arg or nil | `ssl_ciphers` with security level 0, when the protocols include TLSv1 or TLSv1.1. |
| `.Defaults[]` | list | One default server per address and scheme. |
| `.Defaults[].TLS` | bool | HTTPS default server. |
| `.Defaults[].Listen` | Arg | `address:port`. |
| `.Defaults[].QUIC` | Arg or nil | Same address for `listen ... quic reuseport`. |
| `.Apache` | Arg or nil | Apache URL for the HTTP default servers. |
| `.Local[]` | list of Arg | Networks of this server, Apache's addresses included (M-6). |
| `.Cloudflare[]` | list of Arg | Cloudflare networks Apache trusts (M-6). |
| `.ModSecModule` | Arg or nil | ModSecurity module for `load_module`, while the server allows ModSecurity and a rule set is installed (S-1, S-3). |
| `.ModSecHTTP` | Arg or nil | Include path of the http-level ModSecurity file, set with `.ModSecModule`. |
| `.Hostname` | Arg or nil | Include path of `hostname.conf`, the server blocks of the server's own name, passed to Apache (M-2, [cPanel service names](#cpanel-service-names-and-the-hostname-m-2)); nil without Apache, or when the name is a domain of an account. |

## Testing

`go test ./internal/render` compares the output for representative inputs
with the golden files in `internal/render/testdata/golden` (Q-1). After an
intended change, regenerate them with
`go test ./internal/render -update` and review the diff. The integration
tests run the real `nginx -t` on every golden case and, on Linux, start nginx
and send it requests; see the comments in `integration_test.go` and
`live_test.go` for what they do and do not cover.
