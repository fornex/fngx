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
| `nginx.conf` | Main file: `pid`, logs, SSL protocols, `include vhosts/*.conf`. Built-in only. |
| `snippets/proxy.conf` | Request headers for Apache in proxy and hybrid mode, HTTP/1.1 and WebSocket upgrade. |
| `snippets/fastcgi.conf` | FastCGI parameters for PHP-FPM in nginx mode. |
| `snippets/fastcgi-userdir.conf` | The same for userdir locations, which map the URI with `alias`: `SCRIPT_FILENAME` is `$request_filename` (U-5). |
| `apps/<name>.conf` | Application templates (T-2): the built-in ones and the admin's. See [Application templates](#application-templates-t-2). |
| `hostname.conf` | Server blocks of the server's own name, passed to Apache (M-2, [below](#cpanel-service-names-and-the-hostname-m-2)), from `hostname.conf.tmpl`; written only when there is a hostname to serve. |
| `default.conf` | [Default servers](#default-servers), from `default.conf.tmpl`. |
| `http/<name>.conf` | The admin's http-level files ([below](#default-server-hostname-and-http-level-files)). |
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
  included in place of the default `location /`
  ([Application templates](#application-templates-t-2)).
- `default.conf.tmpl` and `hostname.conf.tmpl`: the default servers and the
  server's own name
  ([below](#default-server-hostname-and-http-level-files)).
- `common.tmpl`: helper templates the others call: `listen`, `tls`,
  `firewall`, `firewall_http`, `cache`, `cache_http`, `site`,
  `modsecurity`, `media`, `media_nested`, `includes`, `proxy`, `limit`.
- `state/blocked.conf.tmpl`: a blocked domain (U-16) whatever its mode:
  every name answers 444, or 403 with the admin's page
  ([domain-state.md](domain-state.md)). It cannot be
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
a regex location. It does not run again after an internal rewrite, so
client rules may not rewrite internally to a hidden path either
(`internal/userrules` refuses the target; a redirect is fine, since it
comes back as a new request). Proxy mode leaves hidden files to Apache,
as without nginx.

To get the text of a built-in template as a starting point, use
`fngx templates show -builtin <name>` or the WHM templates page
([Changing templates](#changing-templates-u-4)).

## Custom templates (T-3)

Custom templates are kept in their own directory, separate from the built-in
ones, which are compiled into the program. The directory is passed to the
generator as `render.Config.Custom`. install creates `/etc/fngx/templates`
(mode 0700) and records it when no other directory is given with
`install -templates DIR`; `-templates none` keeps the built-in templates
only ([install.md](install.md)).

- A file named `<mode>.conf.tmpl` (`proxy`, `hybrid` or `nginx`) replaces the
  built-in template of that mode for every domain in that mode.
- `default.conf.tmpl`, `hostname.conf.tmpl` and `http/<name>.conf` apply to
  the whole server
  ([below](#default-server-hostname-and-http-level-files)).
- Other files with the `.conf.tmpl` suffix are an error; files with other
  suffixes are ignored.
- Templates use Go [text/template](https://pkg.go.dev/text/template) syntax.
  The helper templates of `common.tmpl` are available with
  `{{template "listen" .}}` and so on.
- A custom template must call `{{template "firewall_http" .}}` outside the
  server blocks and `{{template "firewall" .}}` in every server block, before
  other `if`, `return`, `rewrite` and `set` directives except `domlog`'s (S-5, S-6;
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
- `{{template "domlog" .}}` goes first in every server block, before the
  firewall and any other `set`, `return`, `rewrite`, `break` or `include`
  (N-8, [domlogs.md](domlogs.md)). It names the domain's cPanel access log
  for the requests nginx answers itself; a request answered before it is
  not logged. A template without it keeps working, but the rebuild warns
  that the domain's requests miss cPanel's access logs (bandwidth and
  statistics).
- A syntax error stops the generator when it loads templates. An unknown
  variable fails rendering of the domains in that mode. The generated file
  is then checked with `nginx -t` before it can go live (T-9).

The main file is not replaceable: the apply engine depends on its `pid`
directive and its relative includes.

## Changing templates (U-4)

The WHM templates page ([whm.md](whm.md#templates-u-4)) and the command

```
fngx templates list
fngx templates show NAME [-builtin]
fngx templates set NAME FILE      # FILE "-" reads standard input
fngx templates remove NAME
```

change the admin's templates in the recorded directory (`-templates DIR`
names another). NAME is `<mode>.conf.tmpl`, `default.conf.tmpl`,
`hostname.conf.tmpl`, `apps/<name>.conf` or `http/<name>.conf`. A text
must be UTF-8 without NUL bytes, at most 256 KB, and accepted by the
generator together with the other custom templates; it is then saved
and every domain is rebuilt in the same operation, which reads the
templates again under the operation lock.

A rebuild of every domain keeps a domain that fails on its own on its
live configuration (N-4). A template change therefore rebuilds once
before it to learn which domains fail already; when the change makes
other domains fail, the previous file is put back with another rebuild
and the change fails with those domains and the first error (A-5). A
domain that failed before the change does not stop it. Only failures at
the render and `nginx -t` stages count, and for a mode template only
domains in that mode. The rebuilds take the operation lock one after the
other, so a domain that starts failing for another reason between them
(a cPanel event, a missing certificate) is counted against the template
and the change is put back; it can simply be made again. When the
template was changed again before the previous text could be put back,
the newer text stays and the change says so. A job that is stopped still
puts the previous text back.

The check before saving reads every file of the directory, as the
generator does: a file put there by hand that the generator refuses (a
wrong name such as `other.conf.tmpl`, or a syntax error) fails every
change and every rebuild until it is fixed or removed by hand. The files
of the next section are the exception.

## Default server, hostname and http-level files

These files of the templates directory apply to the whole server (customer
decision 95). They are changed like the other templates, with `fngx
templates` or in WHM.

| Name | What it does |
| --- | --- |
| `default.conf.tmpl` | Replaces the [default servers](#default-servers): what a visitor gets for a name no domain has. |
| `hostname.conf.tmpl` | Replaces the server blocks of [the server's own name](#cpanel-service-names-and-the-hostname-m-2). |
| `http/<name>.conf` | An addition at the http level: a `map`, a `log_format`, a server block of your own. Plain nginx text, not a template. Included after fngx's own http-level files and before the domains, in the order of the names. |

### Example: a landing page and error pages

The example serves `/var/www/landings` for unknown names, over HTTP and
HTTPS, and the pages `/403/`, `/404/` and `/503/` on the server's own name.
The second part matters when Apache's `ErrorDocument` proxies to
`http://<hostname>/404/`: nginx then answers it, and Apache does not call
itself in a loop.

1. Put the pages in place. nginx's workers must be able to read them:

   ```
   /var/www/landings/index.html
   /var/www/landings/403/index.html
   /var/www/landings/404/index.html
   /var/www/landings/503/index.html
   ```

2. Save this as `default.conf.tmpl`:

<!-- example: default.conf.tmpl -->

```nginx
{{- range .Servers}}
server {
    listen {{.Listen}}{{if .TLS}} ssl{{end}} default_server;
{{- with .QUIC}}
    listen {{.}} quic reuseport default_server;
{{- end}}
{{- if and .TLS (not $.Cert)}}
    ssl_reject_handshake on;
{{- else}}
{{- if .TLS}}
{{- template "tls" $.Cert}}
{{- end}}
    include firewall/server.conf;
    root /var/www/landings;
    index index.html;
    location / {
        try_files $uri $uri/ /index.html;
    }
{{- end}}
}
{{- end}}
```

3. Save this as `hostname.conf.tmpl`:

<!-- example: hostname.conf.tmpl -->

```nginx
{{- range .Servers}}
server {
{{- template "listen" .}}
    server_name {{$.Name}};
{{- template "tls" .}}
{{- template "firewall" .}}
    location ~ ^/(403|404|503)/ {
        root /var/www/landings;
        index index.html;
    }
    location / {
{{- template "proxy" .}}
    }
}
{{- end}}
```

4. Apply both. Each command prints `applied`:

   ```
   fngx templates set default.conf.tmpl default.conf.tmpl
   fngx templates set hostname.conf.tmpl hostname.conf.tmpl
   ```

5. Check. ADDRESS is an address of the server; the answers are the
   landing page and the 404 page:

   ```
   curl -H 'Host: unknown.example' http://ADDRESS/
   curl http://$(hostname)/404/
   ```

Things to know:

- Over HTTPS the example shows the certificate of the server's own name,
  so a browser warns before it opens the page of another name. To refuse
  such connections, as the built-in template does, keep
  `ssl_reject_handshake on` in the HTTPS blocks.
- With this example unknown names no longer reach Apache. Names only Apache
  knows, such as those of cPanel's certificate checks for service names
  without a server block, need a `location` with `proxy_pass {{.Apache}}`
  and `include snippets/proxy.conf`, as in the built-in template.
- Serve the pages from disk. nginx resolves a host name in `proxy_pass
  https://pages.example.com/` when it reads the configuration. While DNS
  does not answer, every change fails, blocking a domain included.
- Use the addresses of `.Servers`, not fixed ones: every address nginx
  listens on needs a block with `default_server`, or nginx would answer
  unknown names there with some domain's site. fngx refuses a template that
  leaves one out.
- Every server block needs `include firewall/server.conf` (the `firewall`
  helper in `hostname.conf.tmpl`). The exception is a block that only
  refuses HTTPS connections. fngx does not check the server blocks of
  `http/<name>.conf`.

### Variables

`default.conf.tmpl` gets `render.DefaultsData`:

| Variable | Type | Meaning |
| --- | --- | --- |
| `.Product` | Arg | Product name. |
| `.Servers[]` | list | One default server per address and scheme. |
| `.Servers[].TLS` | bool | HTTPS default server. |
| `.Servers[].Listen` | Arg | `address:port`. |
| `.Servers[].QUIC` | Arg or nil | Same address for `listen ... quic reuseport`. |
| `.Servers[].Apache` | Arg or nil | Apache URL of an HTTP default server; for a dedicated address Apache on that address when Apache listens there. |
| `.Servers[].Bind` | Arg or nil | `proxy_bind` address for `.Servers[].Apache`, set when it is a dedicated address. |
| `.Cert` | object or nil | Certificate of the server's own name, for `{{template "tls" $.Cert}}`. |

`hostname.conf.tmpl` gets `render.HostnameData`: `.Product`, `.Name` and
`.Servers[]`, whose fields are those of `.Servers[]` of the
[vhost templates](#variables-of-vhost-templates).

### When a file is broken

`fngx templates set` and WHM put the previous text back when nginx refuses
the new one. A file broken by hand does not stop the changes of the domains
either: nginx keeps the text that worked last, the change is applied, and
its report has a warning:

```
template default.conf.tmpl cannot be used, nginx keeps its last working text: ...
```

The same happens when you delete an http-level file the rest of the
configuration still needs.

nginx can also accept the file in `nginx -t` and then fail to reload with
it, for example because another program holds a port the file listens on.
The change is applied in this case too, but the first one takes 5 minutes
longer: that is how long fngx waits for the reload. fngx then records the
text in `/etc/fngx/settings/.refused-templates.json` and does not try it
again until you change it or run `fngx rebuild all`. If several files changed
at once, all of them are recorded, since nginx does not name the one at
fault. After you free the port, run `fngx rebuild all`.

The built-in template is used when there is no earlier text, when nginx
refuses that one too, and when the server got an address the earlier text
does not cover. An http-level file without a working text is left out. The
warning says which of these happened. It repeats until the file is fixed or
removed, or a deleted file is put back. A file your text includes from elsewhere is not kept: when that one
breaks, every change fails until it is fixed.

## Application templates (T-2)

An application template holds the rewrite rules of one kind of site for
nginx mode (M-9), where `.htaccess` does not apply (M-8). A domain selects
one with the setting `app_template` (T-4); `none`, the built-in value,
keeps the default `location /` of the nginx template. In proxy and hybrid
mode the setting has no effect: Apache and the site's `.htaccess` route
the requests.

### Built-in templates

Written for this project from each application's own documentation or
distribution files, which every template links in its header; nothing is
taken from Cpnginx.

| Template | Application | Front controller | Refused (403 or 404) | Sources |
| --- | --- | --- | --- | --- |
| `wordpress` | WordPress, one site | `try_files $uri $uri/ /index.php?$args` | PHP under `uploads/` and `files/`, `/wp-config.php`; backup copies of PHP files, `.log` and `.sql` files | [WordPress: Nginx](https://developer.wordpress.org/advanced-administration/server/web-server/nginx/) |
| `wordpress-multisite` | WordPress network, subdirectories or subdomains, activated with 3.5 or later | As `wordpress`, plus the documented server-level rewrites of `/<site>/wp-*` and `/<site>/*.php` for paths that do not exist (two deviations, see below) | As `wordpress` | [WordPress: Nginx, multisite](https://developer.wordpress.org/advanced-administration/server/web-server/nginx/#wordpress-multisite) |
| `joomla` | Joomla 3 to 5 | `try_files $uri $uri/ /index.php?$args`; `/api/` to `api/index.php` (Joomla 4 and later) | Scripts under `images/`, `media/`, `cache/`, `tmp/` and the log directories (assumption from Joomla's layout); `/logs/`, `/tmp/`, `/administrator/logs/`; `/configuration.php`; backup copies of PHP files, `.log` and `.sql` files | [`htaccess.txt`](https://github.com/joomla/joomla-cms/blob/HEAD/htaccess.txt) |
| `drupal` | Drupal 8 and later | `try_files $uri /index.php?$query_string`; missing generated files (image styles, aggregated CSS/JS) and `/system/files/` to Drupal; `/update.php/<step>` to `update.php` | PHP outside the root and `core/*.php` except the scripts core's `.htaccess` allows (statistics counter, test scripts), `autoload.php`, `vendor/`, `sites/*/private/`; existing source and backup files as in core's `.htaccess` | [core `.htaccess`](https://github.com/drupal/drupal/blob/11.x/.htaccess), [nginx wiki recipe](https://github.com/nginxinc/nginx-wiki/blob/master/source/start/topics/recipes/drupal.rst) |
| `drupal7` | Drupal 7 | As `drupal`, without the `update.php` rule | PHP under `sites/*/files/`, `sites/*/private/`; existing source and backup files as in Drupal 7's `.htaccess` | [Drupal 7 `.htaccess`](https://github.com/drupal/drupal/blob/7.x/.htaccess), nginx wiki recipe |
| `laravel` | Laravel; the document root is the project's `public/` | `try_files $uri $uri/ /index.php?$query_string` | Every PHP file but `/index.php`; every request but `/.well-known/` when the document root holds `artisan` (the project root) | [Laravel: Deployment, Nginx](https://laravel.com/docs/12.x/deployment#nginx) |
| `react` | Single-page application built to static files | `try_files $uri $uri/ /index.html =404`, `index.html` as the only directory index | Missing scripts, styles, images and fonts (404 instead of `index.html`); all PHP (404); every route when `index.html` is missing (404) | [Create React App: client-side routing](https://create-react-app.dev/docs/deployment/#serving-apps-with-client-side-routing) |
| `opencart` | OpenCart 3 and 4 | Paths that are not files or directories to `index.php?_route_=<path>` with the request's arguments; `/sitemap.xml`, `/googlebase.xml` to the OpenCart 3 feeds unless the file exists | `/system/`, `.tpl`, `.twig`, `.ini`, `.log` and `.txt` files except `robots.txt` and those under `/.well-known/`, PHP under `image/` | `.htaccess.txt` of [3.0](https://github.com/opencart/opencart/blob/3.0.x.x/upload/.htaccess.txt) and [master](https://github.com/opencart/opencart/blob/master/upload/.htaccess.txt) |

Rules beyond the sources (the developer's hardening): the backup, log and
dump files of WordPress and Joomla, PHP under OpenCart's `image/`, the
404 for missing static files, the Laravel project-root guard, and
`vendor/` of Drupal (protected by its own `.htaccess` under Apache).

Common to all of them:

- PHP runs in the domain's own PHP-FPM pool. The template never names a
  socket: it sends requests to the PHP location of the nginx template
  (`location ~ \.php$`, after the template), which carries the domain's
  pool, the FastCGI read timeout (PHP-5), the request limit (U-14) and
  the FastCGI cache (C-1). The template's own regex locations come before
  it, so they can refuse PHP in upload directories.
- Hidden files (`.env`, `.git`, `.htaccess` ...) are refused at server
  level before any location (see [Built-in templates](#built-in-templates)),
  so the templates do not repeat it.
- In the WordPress, Joomla, OpenCart and React templates a missing image,
  style sheet, script or font gets a plain 404 instead of starting the
  application. Drupal builds some of them on request and Laravel may
  route such paths, so their templates pass them on.
- `/.well-known/` keeps working for certificate validation (M-2): no
  template refuses it.
- The templates set no `expires` and no `add_header`: browser expiry of
  static files is the domain's cache setting (C-6), and a location with
  its own `add_header` would lose the server's headers (`X-Cache-Status`,
  `Alt-Svc`, the firewall's headers).
- `xmlrpc.php` of WordPress is not refused: Jetpack and the mobile apps
  use it. The firewall (S-6) or an admin rule (T-6) can refuse it.

Notes per application:

- **Laravel** (customer decision, 30 November 2026): the document root
  must be the project's `public/` directory, as Laravel's deployment
  guide requires. In cPanel the document root of an addon domain or
  subdomain is chosen when it is created; for the main domain,
  `public_html` can be a symbolic link to the project's `public/`
  (owned by the account, so `disable_symlinks if_not_owner` follows it).
  CMS detection suggests `public` for a project root (T-10). If the
  document root is the project root, every request gets 403, so
  `storage/logs`, the database files and the rest of the project are
  never served. The default `public/storage` link of `php artisan
  storage:link` keeps working.
- **WordPress multisite** (customer decision, 30 November 2026):
  subdomain sites need their names on the domain (aliases, or a wildcard
  subdomain in cPanel). Networks activated before WordPress 3.5 serve
  uploads through `ms-files.php` and are not covered. Two deviations
  from WordPress's rules: `/<site>/wp-admin` is redirected with an escaped
  capture (`rewrite ^(.*/wp-admin)$ $1/ permanent`) instead of
  `$request_uri/`, which repeats the query string, and the `.php` rule is
  anchored at the end, so `/<site>/x.php/junk` is not cut to `/x.php`.
  The rewrites run at server level after the admin's and the client's
  rules, so a server-level rule of theirs that tests `$uri` sees the
  requested path (`/blog/xmlrpc.php`), not the rewritten one
  (`/xmlrpc.php`); location rules see the rewritten one.
- **Drupal**: the source and backup file names of core's `.htaccess` are
  matched on the URI; since Apache matches them on files, only existing
  files are refused and other such paths (a clean URL ending in
  `/Template` or `.yml`) go to Drupal.
  The document root is the directory that holds `index.php`
  and `core/` (`web/` of a Composer project; CMS detection suggests it).
  `update.php/<step>` is passed to `update.php` with the original
  `REQUEST_URI`; assumption: Drupal's request object takes the step from
  `REQUEST_URI` and `SCRIPT_NAME`, not from `PATH_INFO`.
- **Joomla**: the query string filters of `htaccess.txt` are left to the
  firewall (S-6). On Joomla 3, which has no `api/` directory, a menu
  alias `api` gets 404. URLs with `/index.php/<path>` (URL rewriting off) reach
  `index.php`, which reads the path from `REQUEST_URI`.
- **React**: the domain still gets a PHP-FPM pool, as every nginx-mode
  domain does, but no request reaches it. Only `index.html` is a
  directory index, so a stray `index.php` is never one.
- **MP4 and FLV streaming** (U-5) are left out for a domain with an
  application template, because the template replaces `location /`
  ([Site features](#site-features-u-5-u-8)); such files are served
  without seeking.
- **Cache** (C-7): the built-in session cookies cover logged-in users of
  WordPress and Joomla's site, WooCommerce carts, and the sessions of
  OpenCart and of Laravel with the default application name
  ([cache.md](cache.md)). Joomla, OpenCart and Laravel start a session
  for every visitor and send `Set-Cookie`, so the cache stores almost
  nothing for them: safe, but of little use (Joomla checked on the test
  server, [testing/app-templates.md](testing/app-templates.md)).

### Where the template goes and what it may contain

An application template is plain nginx configuration, not a Go template:
it is written to `apps/<name>.conf` as it is, so it has no variables or
functions. Everything that differs per domain (the socket, the request
limit, the cache) comes from the nginx template around it.

The nginx template includes `apps/<name>.conf` inside each server block,
after the firewall, the cache, the site features (redirects, hotlink
protection), ModSecurity, the hidden-file check and the admin and client
rules, in place of `location /`. So:

- Server-level `if`, `rewrite` and `return` of the template run after the
  firewall's filters, the redirects and hotlink protection, and after the
  admin's and the client's rewrite rules.
- A client or admin regex location comes before the template's, so it
  wins for its own paths (nginx mode only; assumption 5 of the client
  rules). A client location with the path or name of one of the
  template's other locations (`location /`, Joomla's `/api/`,
  `= /wp-config.php`, `@drupal` ...) is refused with a clear error, since
  nginx would refuse the duplicate. An admin location (T-6) is not
  checked; a duplicate fails `nginx -t` for that domain only (N-4).
- The template should define `location /` (otherwise requests no
  location matches are served by the server block's defaults) and may
  define other locations and server-level rewrite directives. These rules
  are not checked for the admin's templates, apart from the backend
  directives below and `nginx -t`. It must not set `root` (the server
  block sets it; a second one is an error), must not pass requests to a
  backend (`fastcgi_pass`, `proxy_pass` and the like: the template is
  common to all domains, so it could neither name the domain's socket nor
  include its request limit; such a template is refused for a limited
  domain), and should not use `add_header` or `expires` (see above).
- Named locations share the server block's namespace with the admin's
  and client's rules; the built-in templates use `@drupal` and
  `@opencart`.

### The admin's templates (T-3)

The admin's own application templates are files
`apps/<name>.conf` in the custom template directory
(`/etc/<product>/templates/apps/`). A file with a built-in name replaces
that built-in template; another name adds a template. Names follow the
template name rules of the settings (lower-case letters, digits, `_` and
`-`), and `none` is reserved; a file with an invalid name stops the
renderer from loading, like a misnamed vhost template. Files with other
suffixes are ignored. The text is trusted admin input: it is checked for
UTF-8 without NUL bytes, written to `apps/<name>.conf` and checked with
`nginx -t` with every domain that uses it before it goes live (T-9, A-5).

To start from a built-in template, copy its text with
`fngx templates show -builtin apps/wordpress.conf` or on the WHM
templates page ([Changing templates](#changing-templates-u-4)). `Renderer.AppTemplates()` lists the templates a domain
can select, and `Renderer.IsCustomApp(name)` tells the admin's from the
built-in ones.

### Who selects a template (T-4)

The domain's owner selects any built-in template and any of the admin's
in cPanel, and the administrator on the WHM domain page (tab General) or
as the server default; the administrator can take the client's choice away with the access
level of the `app_template` setting, as for other settings (proposal of
the developer; not decided by the customer). CMS detection (T-10) only
suggests a template; it never sets one ([cms-detection.md](cms-detection.md)).

### Moving from Cpnginx

`fngx migrate cpnginx` maps Cpnginx's application templates to these
([migrate.md](migrate.md)).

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
| `burst .N` | The `burst=` parameter of a `limit_req` directive, with its leading space, for a pointer to a number; nothing for nil or 0, since nginx refuses `burst=0`. The built-in firewall and request limit files use it; vhost data has no value for it. |

### Helper templates

`common.tmpl` defines these helpers; custom templates call them with
`{{template "NAME" .}}` (or `$` for the root object). Inside
`{{range .Servers}}` the dot is one server block (`.Servers[]` above).

| Helper | Called with | Writes | Required |
| --- | --- | --- | --- |
| `listen` | server | `listen` lines, with `ssl` for HTTPS, and the `quic` lines | no |
| `tls` | server | certificate, key, `http2` and `Alt-Svc` of the HTTPS block, and the certificate hash as a comment | no, but see `.Servers[].CertVersion` |
| `domlog` | server | `set` of the cPanel access log name of the block (N-8) | first in every server block, or the rebuild warns |
| `firewall` | server | the firewall includes of the block | in every server block, before other rewrite directives |
| `firewall_http` | root | the domain's http-level firewall include | outside the server blocks, before the first one |
| `cache` | server | the domain's server-level cache include | in every server block while the cache or browser expiry is on |
| `cache_http` | root | the domain's http-level cache include | outside the server blocks while the cache or browser expiry is on |
| `site` | server | the redirect, hotlink and listing, and tuning includes | in every server block while one of them applies |
| `modsecurity` | server | the domain's ModSecurity include | in every server block while ModSecurity is on |
| `media` | root | MP4 and FLV locations at server level (hybrid mode) | no |
| `media_nested` | root | the same, nested in `location /` (nginx mode) | no |
| `includes` | server | the admin rewrite, admin include and client rules, in that order | no, but without it those rules are not used |
| `proxy` | server | `proxy_pass` to Apache with `proxy_bind`, the proxy snippet, the TLS options and the request limit | no, but see `.Servers[].BackendBind` and `limit` |
| `limit` | server | the request limit include | in every location that passes requests to a backend, while the domain is limited |

The rules for the required ones are in [Custom templates](#custom-templates-t-3).

Admin texts (T-6) and application templates are trusted and are not checked
beyond being UTF-8 without NUL bytes. Each goes into its own file that the
server block includes. nginx parses an included file on its own, so a stray
`}` in it is a syntax error instead of closing the server block. Client rules
reach the configuration only as the output of `userrules.Rules.Format` (T-7).

## Include order and why

Inside each server block the built-in templates place the includes in this
order:

1. Hybrid and `nginx` mode: the server-level check that denies hidden files.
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
- **The mode switch (U-9, customer decision 26):** the client's change of
  the mode in cPanel to proxy or hybrid is refused, next to the mode field,
  while the domain's client rules contain a `location` block; the client
  removes the blocks first. Saving rules for a proxy or hybrid domain runs
  the same check ([cpanel.md](cpanel.md#own-rules-t-7)). A mode change by the
  admin is not refused beforehand: the domain is built without the client's
  rules, with a warning in the operation's report.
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
address) `default.conf` defines a default server
([listen](https://nginx.org/en/docs/http/ngx_http_core_module.html#listen),
[request processing](https://nginx.org/en/docs/http/request_processing.html)).

- HTTP: requests for unknown names go to Apache if there is one (so names
  that only Apache knows keep working), otherwise nginx closes the
  connection (`return 444`). On a dedicated address they go to Apache on
  that address, with `proxy_bind` to Apache's main address, when Apache
  listens there ([install.md](install.md), "Visitor address in
  Apache").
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
- The admin can replace all of this
  ([Default server, hostname and http-level files](#default-server-hostname-and-http-level-files)).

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
- A blocked domain (U-16) answers 444, or 403 with the admin's page, for
  its service subdomains too, and for `whm.` and the service names of its
  parked domains (customer, 30.11.2026).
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
  `server_names` is every name of the server block. nginx keeps these
  names in a hash table whose default bucket of 64 bytes holds a name of
  at most 46 characters (nginx 1.30, 64-bit). A longer name fails
  `nginx -t` with `could not build referer_hash, you should increase
  referer_hash_bucket_size: 64`. So `site.conf` sets
  `referer_hash_max_size 131072` and `referer_hash_bucket_size 512`, the
  sizes of `server_names_hash_*` in the main file. Do not set
  `referer_hash_*` in your own templates or in the admin's rules of a
  domain (T-6), including the rules moved from Cpnginx: nginx refuses the
  same directive twice in one server block (`"referer_hash_max_size"
  directive is duplicate`, or the same for `referer_hash_bucket_size`), and
  the domains with hotlink protection then fail `nginx -t`. Lines added for
  an older version are removed after the upgrade
  ([admin-guide.md](admin-guide.md#upgrade)).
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
| `.Servers[].BackendBind` | Arg or nil | Source address for `proxy_bind`. Set when the backend is the address of the domain's Apache virtual host and not Apache's main address (a dedicated address, a reseller's shared address): cPanel binds the virtual host to it, and Apache trusts `X-Forwarded-For` only from its main address. A block that passes requests to such a backend without this `proxy_bind` in effect is refused. The check follows nginx's inheritance: a `proxy_bind` in the enclosing location or at server level counts, unless a block in between sets another one (`proxy_bind off` included); a `proxy_bind` in an included file is not seen. The `proxy` helper writes it. |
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
| `.Servers[].DomLog` | object or nil | cPanel access log of the requests nginx answers itself (N-8, [domlogs.md](domlogs.md)); nil when the relay is not installed, the domain is blocked, or cPanel's data names no usable log. Use the `domlog` helper first in the block. |
| `.Servers[].DomLog.Prefix` | Arg | Name of the log variable, without `$`. |
| `.Servers[].DomLog.Name` | Arg | The domain's log name, the file name of its access log in the domlogs directory. |
| `.Servers[].DomLog.All` | bool | nginx mode: every request is logged, also those passed to a backend (PHP-FPM). Otherwise only those that reached no upstream. |
| `.Apache` | object or nil | Backend, in proxy and hybrid mode. |
| `.Apache.HTTP` | Arg | `http://address:port`. |
| `.Apache.HTTPS` | Arg or nil | `https://address:port`, if Apache has a TLS port for nginx. |
| `.Apache.HTTPBind`, `.Apache.HTTPSBind` | Arg or nil | `proxy_bind` address for each URL (see `.Servers[].BackendBind`). |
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
| `.AccessLog` | Arg or nil | http-level access log; nil turns it off unless `.DomLog` is set. |
| `.DomLog` | object or nil | The access log of the requests nginx answers itself, sent to the relay (N-8, [domlogs.md](domlogs.md)). |
| `.DomLog.Prefix` | Arg | Prefix of its variables, log format and syslog tag. |
| `.DomLog.Socket` | Arg | Datagram socket of `fngx domlog`. |
| `.MimeTypes` | Arg | MIME types file installed with nginx. |
| `.Temp` | object or nil | Temporary directories, when the server sets one. |
| `.Temp.ClientBody` | Arg | `client_body_temp_path`. |
| `.Temp.Proxy` | Arg | `proxy_temp_path`. |
| `.Temp.FastCGI` | Arg | `fastcgi_temp_path`. |
| `.Temp.UWSGI` | Arg | `uwsgi_temp_path`. |
| `.Temp.SCGI` | Arg | `scgi_temp_path`. |
| `.WorkerConnections` | int | `worker_connections`. |
| `.WorkerNoFile` | int | `worker_rlimit_nofile`, twice the connections. |
| `.NameHash.MaxSize` | int | `server_names_hash_max_size`; hotlink protection uses the same value for `referer_hash_max_size`. |
| `.NameHash.BucketSize` | int | `server_names_hash_bucket_size`; hotlink protection uses the same value for `referer_hash_bucket_size`. |
| `.Tuning[]` | list | The server's body limit and proxy directives (U-2), in a fixed order; a value left at the nginx default has none. |
| `.Tuning[].Name` | Arg | Directive name, such as `proxy_read_timeout`. |
| `.Tuning[].Args[]` | list of Arg | Its parameters. |
| `.SSLProtocols[]` | list of Arg | `ssl_protocols`. |
| `.SSLCiphers` | Arg or nil | `ssl_ciphers` with security level 0, when the protocols include TLSv1 or TLSv1.1. |
| `.Defaults` | Arg | Include path of `default.conf`, the [default servers](#default-servers). |
| `.Inserts[]` | list of Arg | Include paths of the admin's http-level files, by name. |
| `.Local[]` | list of Arg | Networks of this server, Apache's addresses included (M-6). |
| `.Cloudflare[]` | list of Arg | Cloudflare networks Apache trusts (M-6). |
| `.ModSecModule` | Arg or nil | ModSecurity module for `load_module`, while the server allows ModSecurity and a rule set is installed (S-1, S-3). |
| `.ModSecHTTP` | Arg or nil | Include path of the http-level ModSecurity file, set with `.ModSecModule`. |
| `.Hostname` | Arg or nil | Include path of `hostname.conf`, the server blocks of the server's own name, passed to Apache (M-2, [cPanel service names](#cpanel-service-names-and-the-hostname-m-2)); nil without Apache, or when the name is a domain of an account. |

## Testing

`go test ./internal/render` compares the output for representative inputs
with the golden files in `internal/render/testdata/golden` (Q-1), among
them every built-in application template alone (`nginx-app-<name>`) and
with TLS, the FastCGI cache, the request limit, redirects, hotlink
protection and admin and client rules (`nginx-app-<name>-full`).
`TestAppsLive` runs nginx with every application template in front of a
fake PHP-FPM and checks the routing of each. After an
intended change, regenerate them with
`go test ./internal/render -update` and review the diff. The integration
tests run the real `nginx -t` on every golden case and, on Linux, start nginx
and send it requests; see the comments in `integration_test.go` and
`live_test.go` for what they do and do not cover.
