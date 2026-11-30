# PHP-FPM in nginx mode

In nginx (standalone) mode PHP runs in PHP-FPM (M-9). This page describes
the pools fngx runs for such domains: requirements PHP-1 to PHP-8 and
decisions 35 to 37 of the requirements. Proxy and hybrid domains are not
affected: Apache runs their PHP as before.

## Own pools, not cPanel's

fngx runs PHP-FPM masters and pools of its own. cPanel's pools, MultiPHP
Manager and the PHP handlers Apache uses are left as they are (decision 35).
The reason is how cPanel manages its pools (cPanel documentation, see
[discovery/cpanel.md](discovery/cpanel.md), section 9):

- the pool files in `/opt/cpanel/ea-phpNN/root/etc/php-fpm.d/` are generated
  from YAML files, and "The system removes any existing conf files that do
  not contain a corresponding domain.yaml file"
  ([PHP-FPM Domain Pools](https://docs.cpanel.net/knowledge-base/php-fpm/php-fpm-domain-pools/));
- cPanel documents no hook and no template for pools, only the YAML keys
  ([Configuration Values of PHP-FPM](https://docs.cpanel.net/knowledge-base/php-fpm/configuration-values-of-php-fpm/));
- the socket of a cPanel pool is named after an undocumented hash, and a
  client switching PHP-FPM off in MultiPHP Manager would remove the pool
  nginx depends on.

Each PHP version that is set up gets a master of its own, run by the
systemd template unit `fngx-php-fpm@<version>.service`, with one pool per
domain (decision 36):

| Path | What |
| --- | --- |
| `/etc/fngx/php-fpm/<version>/php-fpm.conf` | Global settings: pid file, log, `include` of `pool.d/`. |
| `/etc/fngx/php-fpm/<version>/php-fpm` | Link to the package's php-fpm binary. |
| `/etc/fngx/php-fpm/<version>/pool.d/<domain>.conf` | Pool of one domain. |
| `/etc/fngx/php-fpm/pool.conf.tmpl` | The admin's pool template, if any (PHP-4). |
| `/etc/systemd/system/fngx-php-fpm@.service` | Template unit. |
| `/run/fngx-php-fpm/<version>/<domain>.sock` | Socket of the pool (`RuntimeDirectory`, removed when the master stops). A name too long for a Unix socket (107 bytes) is replaced with a hash. |
| `/var/log/fngx/php-fpm-<version>.log` | Log of the master, with the workers' output. Rotated weekly by `/etc/logrotate.d/fngx-php-fpm`, which sends `USR1` to the masters to reopen it, as the EasyApache 4 packages' logrotate files do. |
| `<home>/logs/<domain with _>.php.error.log` | PHP error log of the domain, the place cPanel's pools use. |

The global values of `php-fpm.conf` are the defaults cPanel documents for
its own masters (`system.yaml` on the configuration values page). The unit
follows the units of the EasyApache 4 and alt-php packages on the test
server: `Type=notify`, reload with `USR2`, `PrivateTmp=true`.

PHP sessions go where the package's `php.ini` puts them, as for cPanel's
other PHP handlers: `/var/cpanel/php/sessions/ea-php83` (mode 1733, like
`/tmp`) and `/opt/alt/php83/var/lib/php/session` on the test server.

The cost: one more php-fpm master per version in use. Its pools use
`pm = ondemand`, so a domain without traffic has no PHP processes.

## PHP versions (PHP-2)

A version is an EasyApache 4 package or, on CloudLinux, an alt-php package,
named as cPanel's MultiPHP names them:

| Version | Binary | Observed |
| --- | --- | --- |
| `ea-phpNN` | `/opt/cpanel/ea-phpNN/root/usr/sbin/php-fpm` | test server; cPanel's [file system layout](https://docs.cpanel.net/knowledge-base/php-fpm/php-fpm-code-and-filesystem-layout-for-easyapache-4/) |
| `alt-phpNN` | `/opt/alt/phpNN/usr/sbin/php-fpm` | test server, `rpm -ql alt-php83-php-fpm`; the TuxCare page for alt-php does not give the path |

After installing alt-php83-fpm on the test server, WHM API 1
`php_get_installed_versions` listed `alt-php83` next to the `ea-php*`
versions, so the same names work in MultiPHP and in fngx.

Each binary reads the `php.ini` of its own package (`php-fpm -i` on the test
server): `/opt/cpanel/ea-php83/root/etc/php.ini` with
`/opt/cpanel/ea-php83/root/etc/php.d`, and `/opt/alt/php83/etc/php.ini` with
`/opt/alt/php83/link/conf`. Changes made with WHM's MultiPHP INI Editor,
which writes the package's `php.ini`, therefore apply to fngx's pools too.

Commands:

```sh
fngx php list                 # installed and set-up versions, pools, running
fngx php add ea-php84         # after installing the package
fngx php add -installed       # every installed version
fngx php remove ea-php56      # refused while domains use it (-force)
```

`add` writes the version's `php-fpm.conf`, the link and the unit, and then
runs `rebuild all`, so that domains that waited for the version get their
pools (`-no-rebuild` skips that); when several versions are given and one
fails, the rebuild still runs for the others. A changed unit restarts the
running masters. The master starts with the first pool of
the version; a master without pools is stopped, since php-fpm refuses to
start without one. `remove` stops the master and deletes the directory;
with `-force` the domains still using the version answer 502 to PHP
requests until they get another one.

## Which version a domain uses (PHP-1)

The setting `php_version` chooses the version per server, user or domain.
Without it (the built-in default) the domain uses the version cPanel's
MultiPHP assigns to its virtual host, read once per operation from WHM API 1
[`php_get_vhost_versions`](https://api.docs.cpanel.net/openapi/whm/operation/php_get_vhost_versions/),
which resolves inheritance (observed: `"version":"ea-php83"` with
`"phpversion_source":{"system_default":1}`). An addon domain's virtual host
is its service subdomain, so that name is looked up second.
A change in MultiPHP reaches the domain through the cPanel hooks
([hooks.md](hooks.md)), so the pool follows within seconds when the new
version is set up (on the test server: 3 s for a change in WHM, 4 s for
one made by the account).

A domain whose version is not set up fails with
`PHP version ea-php74 is not set up; run "fngx php add ea-php74"` and keeps
its live configuration (N-4).

## php.ini values (PHP-3)

Two lists, each settable on the server, the user and the domain layer of
the settings ([rebuild.md](rebuild.md) for the settings files):

| Setting | Pool directive | Who | Directives |
| --- | --- | --- | --- |
| `php_admin_ini` | `php_admin_value` | admin | any |
| `php_ini` | `php_value` | client and admin | only those on the server's list `php.client_ini` |

Entries are written `"name=value"`:

```json
{
  "version": 1,
  "php_admin_ini": ["disable_functions=exec,passthru,shell_exec,system"],
  "php_ini": ["memory_limit=256M", "upload_max_filesize=64M"]
}
```

- The lists are merged per directive: a directive on the domain overrides
  the same directive of the user or the server; directives set only above
  are kept. A directive cannot be unset below, only overridden.
- A directive in the admin list is never taken from the client list.
  `php_admin_value` also keeps the site from changing it with `ini_set`.
- Client entries on the user and domain layers whose directive is not on
  `php.client_ini` are ignored, and a client cannot save them (decision 37).
  The server layer is the admin's and is not filtered.
- Values are written unquoted, as in `php.ini`, so expressions such as
  `E_ALL & ~E_NOTICE` work; an empty value is written `""`. A value may
  hold printable ASCII except `"'\$;={}[]`, which the ini parser would
  read as quotes, escapes, variables, comments or sections
  ([parse_ini_file](https://www.php.net/manual/en/function.parse-ini-file.php)).
- Without an admin `error_log` and `log_errors`, the pool sets
  `error_log` to the domain's log above and `log_errors=on`, as cPanel's
  pools do.

The built-in `php.client_ini` (developer's proposal; the admin replaces it
in `server.json` as `"php": {"client_ini": [...]}`): `date.timezone`,
`default_charset`, `display_errors`, `error_reporting`,
`max_execution_time`, `max_input_time`, `max_input_vars`, `memory_limit`,
`output_buffering`, `post_max_size`, `session.gc_maxlifetime`,
`short_open_tag`, `upload_max_filesize`, `zlib.output_compression`. All of
them are changeable per directory in PHP (`PHP_INI_PERDIR` or `PHP_INI_ALL`
in the [list of php.ini directives](https://www.php.net/manual/en/ini.list.php))
and affect only the client's own scripts.

## Pool and FastCGI parameters (PHP-5)

Settings with an access level each, admin-only by default:

| Setting | Directive | Built-in | Source of the default |
| --- | --- | --- | --- |
| `fpm_max_children` | `pm.max_children` | 5 | cPanel's pool default |
| `fpm_max_requests` | `pm.max_requests` | 20 | cPanel's pool default |
| `fpm_idle_timeout` | `pm.process_idle_timeout` (s) | 10 | cPanel's pool default |
| `fpm_request_timeout` | `request_terminate_timeout` (s, 0 none) | 0 | PHP-FPM default; cPanel sets none |
| `fcgi_read_timeout` | nginx `fastcgi_read_timeout` (s) | 60 | [nginx default](https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_read_timeout) |

Anything else goes into a custom pool template.

## The pool template (PHP-4)

The built-in template is `internal/phpfpm/pool.conf.tmpl`. It runs the pool
as the domain owner with the owner's primary group (PHP-6; cPanel's own
pools use the group `nobody`), gives the socket to the group of nginx's
worker processes (`nobody`, the group of the account `fngx-nginx`) with
mode 0660, and uses `pm = ondemand`.

To replace it, put a Go [text/template](https://pkg.go.dev/text/template)
in `/etc/fngx/php-fpm/pool.conf.tmpl` and run `fngx rebuild all`. Its data:

| Field | Value |
| --- | --- |
| `.Product` | `fngx` |
| `.Name` | pool name (the domain) |
| `.Domain`, `.Version` | domain and PHP version |
| `.User`, `.Group`, `.Home` | owner, primary group, home directory |
| `.DocRoot` | document root of the domain |
| `.Socket`, `.ListenGroup` | socket path, group of nginx |
| `.MaxChildren`, `.MaxRequests`, `.IdleTimeout`, `.RequestTimeout` | PHP-5 values (seconds for the timeouts) |
| `.AdminINI`, `.INI` | lists of `{Name, Value}`, values already in pool syntax |

A template that cannot be parsed, or a reference to a field that does not
exist, fails the domains in nginx mode instead of writing an empty value;
proxy and hybrid domains are rebuilt as usual. The output must have exactly one section header,
`[{{.Name}}]`: a template cannot add pools. Every pool is checked with
`php-fpm -t` before the master reloads.

## When pools change (PHP-4, PHP-8)

`fngx rebuild` handles the pools around the nginx change:

1. Before generating the nginx configuration, it writes the pool of every
   domain in nginx mode that changed, runs `php-fpm -t` once per version,
   and starts or reloads the version's master. If the test fails, the pools
   are added one at a time to find the ones at fault; those are put back as
   they were and their domains fail with the php-fpm message, while the
   others go on (N-4). When no change passes (for example because a pool
   already on disk fails the test), the master is left running as it is.
   A stopped master is started even when no pool changed.
2. nginx is tested and reloaded.
3. Only after nginx runs the new configuration are the pools it no longer
   uses removed, so a domain changing version or mode never loses its pool
   early: pools of domains that left nginx mode, changed version, were
   blocked (U-16), removed from cPanel, or whose account is suspended
   (PHP-8). A master left without pools is stopped. If the nginx change
   failed, nothing is removed. `rebuild all` also removes pools of domains
   it does not know; a failed domain keeps its pools, unless it needs none
   (blocked, or its account is suspended).

A changed pool is live from step 1. If the domain then fails in nginx, or
the nginx reload fails and is rolled back, nginx keeps the domain's
previous configuration while PHP already runs the new pool; the next
successful rebuild brings both in line. "Keeps its live configuration"
(N-4) applies to nginx only.

Suspension and removal take effect with the next rebuild of the account:
the cPanel hooks (A-2, separate work) run it; until they are in place,
run `fngx rebuild user USER`. A suspended account's domains get no pool,
and their PHP requests answer 502.

## CloudLinux: CageFS and LVE (PHP-7)

CloudLinux's documentation marks "NGINX / PHP-FPM" as supported by CageFS
and LVE limits (except entry processes) and says PHP binaries from other
sources need its patches
([compatibility matrix](https://docs.cloudlinux.com/cloudlinuxos/limits/#compatibility-matrix)).
It documents no pool option for this.

The php-fpm binaries of ea-php83 and alt-php83 on the test server
(CloudLinux 9.9) are CloudLinux builds linked against `liblve.so.0`, with
the messages `[pool %s] Entered CageFS successfully` and `Entered LVE
successfully` and a check of `/etc/cagefs/cagefs.min.uid` (from
`strings`). So fngx's pools need nothing extra: each pool enters the owner's
LVE and CageFS by itself.

Observed with an fngx pool on the test server (28.11.2026, CloudLinux 9.9,
cPanel 134, account with CageFS enabled):

- `lveps -p` listed the pool's worker (`php-fpm: pool <domain>`) inside the
  owner's LVE.
- The worker ran in its own mount namespace whose root is
  `/home/cagefs-skeleton` (`/proc/<pid>/mountinfo`); PHP saw 25 lines of
  `/etc/passwd` against 57 on the host, and not `/var/cpanel/users`.
- The same for alt-php83: 25 lines of `/etc/passwd`, its own `php.ini`.

The rest of the check on the same server: PHP answered through nginx as the
owner (`sapi fpm-fcgi`); the socket was `owner:nobody` 0660; the domain's
`php_ini` overrode the user's, a directive not on the client list was
dropped, admin entries arrived as `php_admin_value`, and
`error_reporting=E_ALL & ~E_NOTICE` gave 32759; switching the domain to
alt-php83 moved the pool and stopped the ea-php83 master; suspending the
account removed the pool and stopped the master (PHP answered 502), and
unsuspending brought it back; a custom template with an unknown pool
directive failed the domain with php-fpm's message and left the old pool
and the site as they were.

## Known gaps

- With this change alone, a domain of a suspended account in nginx mode
  still serves static files; only PHP stops (502). cPanel itself changes
  the Apache configuration on suspension; how nginx serves suspended
  accounts belongs to the work on cPanel's hooks (A-2).
- Application templates (T-2, [templates.md](templates.md#application-templates-t-2))
  send PHP to the domain's pool through the PHP location of the nginx
  template; they never name a socket. The client's rules (T-7) are not
  part of this. The admin's rules (T-6) are combined with the pools.
- `.user.ini` files in the site's directories are read by PHP itself: PHP
  processes them under the CGI/FastCGI SAPI, which PHP-FPM is
  ([.user.ini files](https://www.php.net/manual/en/configuration.file.per-user.php)).
  fngx neither adds nor blocks this; `php_admin_value` entries cannot be
  overridden there.
