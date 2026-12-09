# Cpnginx settings files: what is on a server

Stage 0 discovery for the migration from Cpnginx (I-8, I-9). This file lists
the settings files Cpnginx keeps, their fields and the values observed on a
test server, and maps each field to a requirement. It is the input for the
future `internal/migrate/cpnginx` package.

Observed behaviour of the modes, cache, admin rules and logging is in
[cpnginx-behaviour.md](cpnginx-behaviour.md).

## How this was collected

- Test server, 2026-11-28: CloudLinux 9, cPanel & WHM 134 (LTS),
  Cpnginx 13.6 (`/etc/cpnginx/version`) with its own nginx build.
  One cPanel account with one main domain, no addon, parked or sub domains.
- Only data files were read. Program code of Cpnginx, its built-in templates
  (`/etc/cpnginx/templates/{vhost,apps,fpm,mods}`), the templates in
  `templates/custom/`, the nginx configs it generates and its licence file
  were **not opened**. Where such files matter, only their names, sizes,
  owners and modes are given.
- Values are copied from the server; names of the host, domain and account
  are replaced by `example.com` and `user1`.
- "Documented" means the [Cpnginx 13.0 documentation][cpn-files] says so.
  "Assumption" marks a meaning inferred from the field name or value alone.
- Commands are listed at the end; each table names the command that
  produced it.

## Summary

| # | Finding | Effect on migration |
| --- | --- | --- |
| 1 | Per-domain settings live in **two** files: `/etc/cpnginx/domains/<domain>.json` (owned by root) and `/home/<user>/.cpnginx/<domain>.json` (owned by the cPanel user). Only the first is in the documentation. The mode (`WEB_SERVER`), PHP version, modules (except userdir), cache switches, firewall switches and redirects are in the second. | I-8 and I-9 must read both. The I-9 list of sources in SPEC needs the second path added (customer decision). |
| 2 | Neither file existed until the domain was saved once in WHM (whether a save from the client's cPanel interface creates them was not tested). Before that the domain follows the server defaults in `/etc/cpnginx/data/settings.json` and `firewall.json`, and Cpnginx WHM shows the server default mode for it. | A missing file means "server defaults", not "no settings". |
| 3 | The mode field holds a **template name**, not one of three modes: the same list offers the three vhost templates, eleven app templates and two admin templates (`req_limit`, `suspend`) from `templates.json`. | Map `hybrid`, `proxy`, `nginx` to modes; an app template means mode nginx plus that app template (T-2); custom templates need a decision (T-3). |
| 4 | In `settings.json`, `firewall.json`, `fpmini.json` and both domain files every value is wrapped in a one-element JSON array (the other data files use longer arrays, described below): `"KEY": ["value"]`. Most values are strings; a few are numbers or `null` (`GOOGLE_PAGE_SPEED: [0]`, `HTTP3: [null]`). | The reader must accept string, number and null inside the array. |
| 5 | The user-owned file can be edited by the user outside Cpnginx. | Treat its values as untrusted input and validate them (N-6), like client rules. |
| 6 | Saving a form in Cpnginx WHM writes values the admin did not choose: the domain form stored `PHP_FPM: ea-php56` (first entry of the list) for a domain that never had a PHP version set; the settings form changed `PHP_FPM` from `php73` to `ea-php83` and added `HTTP3`. | Values in these files may be form defaults rather than admin intent. The migration report (I-10) should flag values equal to "first in list". |
| 7 | `settings.json` uses `php73` while `fpm.json`, the domain file and the settings form use `ea-php73`-style names. | Normalise PHP version names when reading. |

## Directory layout

Command: `ls -la /etc/cpnginx/ /etc/cpnginx/data /etc/cpnginx/domains
/etc/cpnginx/templates /etc/cpnginx/templates/custom`.

| Path | Kind | Owner, mode | Opened | Notes |
| --- | --- | --- | --- | --- |
| `/etc/cpnginx/data/` | directory of JSON files | root, 0755; files 0644 | yes | Server-wide settings. Documented as "data for the interfaces" ([file structure][cpn-files]). |
| `/etc/cpnginx/domains/` | directory of JSON files | root, 0755; files 0644 | yes | Empty on the fresh server; one file per domain after a save in WHM. Documented. |
| `/home/<user>/.cpnginx/` | directory of JSON files | user, 0755; files 0644 | yes | Created by the first save of a domain of that user in WHM (cPanel side not tested). **Not documented.** |
| `/etc/cpnginx/templates/custom/` | admin templates | root, 0644 | no | Holds `hybrid.conf` (38 KB), `proxy.conf` (37 KB), `req_limit.conf` (38 KB), `suspend.conf` (3 KB). Documented as the place for custom templates: a custom template starts as a copy of a built-in one ([custom templates][cpn-custom]). `templates.json` registers only `req_limit` and `suspend` in group `custom`; assumption: `hybrid.conf` and `proxy.conf` here override the built-in vhost templates of the same name (their `templates.json` entries carry revision `5.0`, the built-in `nginx` `4.0`). Contents are the server owner's data and were not opened. |
| `/etc/cpnginx/templates/{vhost,apps,fpm,mods}` | built-in templates | root | no | Not opened. |
| `/etc/cpnginx/version` | text | root, 0644 | yes | `13.6`. |
| `/etc/cpnginx/status` | text | root, 0644 | yes | One line about the licence state. |
| `/etc/cpnginx/disablemultiprocessing` | empty file | root, 0644 | yes (size 0) | Assumption: a flag file. |
| `/etc/cpnginx/cpnginx-cron` | cron file | root, 0644 | no | Not opened; not a settings file. |
| `/etc/cpnginx/build/` | build scripts and templates | root | no | Not opened. |
| `/etc/cpnginx/key`, `updatecpnginx.py` | licence, program | root | no | Not opened by rule. |
| `/usr/local/nginx/conf/vhost.d/<domain>.conf`, `vhost.ssl.d/<domain>.conf` | generated vhosts | root, 0644 | no | HTTP and HTTPS vhost per domain. Documented location for `<domain>.rewrite` and `<domain>.include` ([rewrite][cpn-rewrite], [include][cpn-include]). |
| `/usr/local/nginx/conf/ssl.cert.d/<domain>_cert`, `ssl.key.d/<domain>_key`, `ssl.ca.d/<domain>_ca-bundle` | certificate, key and chain copied from cPanel | root | no | Written on every vhost rebuild (`nginxctl rebuildvhost` output). |
| `/usr/local/nginx/conf/conf.d/*.conf` | generated http-level snippets | root, 0644 | no | 18 files, among them `domlogs.conf`, `cache.conf`, `limit_req_zone.conf`, `badbot.conf`. Names only. |

## `/etc/cpnginx/data/settings.json` — server defaults

Command: `python3 -m json.tool /etc/cpnginx/data/settings.json`. One object;
each value is a one-element array of a string.

| Key | Observed | Meaning | SPEC |
| --- | --- | --- | --- |
| `WEB_SERVER` | `hybrid` | Default mode for domains without their own file. Documented: the WHM settings page offers hybrid, proxy and nginx. | M-3, M-4, I-8 |
| `PHP_FPM` | `php73` | Default PHP version for mode nginx. The settings form showed `ea-php83` and wrote that back when saved (summary, item 6). | PHP-1, I-8 |
| `MAX_BODY_SIZE` | `2000m` | Assumption: `client_max_body_size`. The settings form labels it so. | I-8 |
| `BODY_BUFFER_SIZE` | `512k` | Assumption: `client_body_buffer_size` (same form). | I-8 |
| `USERDIR_STATUS` | `0` | Userdir module off. | U-5 |
| `DIRECTORY_LIST` | `1` | Directory listing on. | U-5, U-8 |
| `HOT_LINK_PROTECTION` | `1` | Hotlink protection on. | U-5, U-8 |
| `MOD_FLV` | `0` | FLV streaming off. | U-5 |
| `MOD_MP4` | `1` | MP4 streaming on. | U-5 |
| `PROXY_BUFFERING` | `on` | Assumption: `proxy_buffering`. | U-2 |
| `PROXY_SEND_TIMEOUT` | `300s` | Assumption: `proxy_send_timeout`. | U-2 |
| `PROXY_READ_TIMEOUT` | `300s` | Assumption: `proxy_read_timeout`. | U-2 |
| `PROXY_BUFFER_SIZE` | `64k` | Assumption: `proxy_buffer_size`. | U-2 |
| `PROXY_BUFFERS` | `32 64k` | Assumption: `proxy_buffers`. | U-2 |
| `PROXY_BUSY_BUFFERS_SIZE` | `128k` | Assumption: `proxy_busy_buffers_size`. | U-2 |
| `PROXY_TEMP_FILE_WRITE_SIZE` | `128k` | Assumption: `proxy_temp_file_write_size`. | U-2 |
| `PROXY_CONNECT_TIMEOUT` | `300s` | Assumption: `proxy_connect_timeout`. | U-2 |
| `PROXY_HTTP_VERSION` | `1.1` | Assumption: `proxy_http_version`. | U-2 |
| `PROXY_SET_HEADER_CONNECTION` | `0` | Assumption: whether a `Connection` header is set towards Apache. | U-2 |
| `PROXY_CACHE` | `0` | Proxy cache allowed on the server. Set to `1` by the settings form (observed during the cache test). | C-1, C-2, C-3 |
| `PROXY_CACHE_REVALIDATE` | `off` | Assumption: `proxy_cache_revalidate`. | C-5 |
| `PROXY_CACHE_MIN_USES` | `5` | Assumption: `proxy_cache_min_uses`. Consistent with the cache test: the sixth identical request was the first `HIT` ([behaviour][beh-cache]). | C-5 |
| `PROXY_CACHE_LOCK` | `off` | Assumption: `proxy_cache_lock`. | C-5 |
| `PROXY_CACHE_VALID` | `1m` | Assumption: `proxy_cache_valid` time. | C-5 |
| `PROXY_CACHE_USE_STALE` | `1` | Assumption: serve stale copies when Apache fails. | C-4 |
| `FASTCGI_CACHE` | `0` | FCGI cache allowed on the server. | C-1, C-2 |
| `FASTCGI_CACHE_REVALIDATE` | `0` | Assumption: `fastcgi_cache_revalidate`. | C-5 |
| `FASTCGI_CACHE_VALID` | `30m` | Assumption: `fastcgi_cache_valid` time. | C-5 |
| `FASTCGI_CACHE_MIN_USES` | `3` | Assumption: `fastcgi_cache_min_uses`. | C-5 |
| `FASTCGI_CACHE_LOCK` | `1` | Assumption: `fastcgi_cache_lock`. | C-5 |
| `FASTCGI_CACHE_USE_STALE` | `1` | Assumption: serve stale FCGI copies. | C-4 |
| `APACHE_HTTP_PORT` | `9080` | Apache port behind nginx; matches `apache_port=0.0.0.0:9080` in `/var/cpanel/cpanel.config`. | M-6 |
| `APACHE_HTTPS_PORT` | `9443` | Apache TLS port; matches `apache_ssl_port`. | M-6 |
| `STATIC_FILES` | 45 extensions joined by `\|`, from `jpg` to `ttf` (images, archives, office files, `txt`, audio, video, `js`, `css`, `svg`, `webp`, fonts) | Extensions nginx serves itself in hybrid. Confirmed: `.css` and `.txt` were served by nginx in hybrid ([behaviour][beh-modes]). | M-7 |
| `SSL_PROTOCOLS` | `TLSv1 TLSv1.1 TLSv1.2 TLSv1.3` | Assumption: `ssl_protocols`. | M-1 |
| `HTTP2` | `1` | HTTP/2 on. | M-1 |
| `HTTP3` | absent; `["1"]` after the settings form was saved | HTTP/3 on. | M-1 |
| `HTTPS_REDIRECTION` | `0` | Redirect HTTP to HTTPS off. | U-8 |
| `WWW_REDIRECTION` | `none` | No www redirect. Domain form offers three values, stored as `none`, `wwwtonon` (www to bare domain) and `nontowww` (bare domain to www); the last two observed with Cpnginx 13.7 on 9 December 2026. | U-8 |
| `GOOGLE_PAGE_SPEED` | `0` (number `0` after a save) | PageSpeed off. Not migrated (SPEC section 8). | — |
| `APPS` | `none` | Assumption: default app template. | T-2, T-4 |
| `MOD_SECURITY` | `0` | ModSecurity off. | S-2, S-3 |

## `/etc/cpnginx/data/firewall.json` — server firewall defaults

Command: `python3 -m json.tool /etc/cpnginx/data/firewall.json`. Same
array-of-one-string format. Meanings marked "assumption" come from the key
names; the parity list rows are in SPEC section 17.

| Key | Observed | Meaning | SPEC |
| --- | --- | --- | --- |
| `LIMIT_CONN` | `0` | Assumption: connection limits off. | S-6 (rows 13–15) |
| `LIMIT_CONN_PERCLIENTIP` | `10` | Assumption: connections per client IP. | S-6 (row 13) |
| `LIMIT_CONN_PERVIRTUALSERVER` | `100` | Assumption: connections per vhost. | S-6 (row 14) |
| `REQ_MODULE` | `0` | Assumption: request-rate limits off. | S-6 (row 15) |
| `LIMIT_REQ_PERCLIENTIP` | `5` | Assumption: requests per second per IP. | S-6 (row 15) |
| `LIMIT_REQ_PERVIRTUALSERVER` | `10` | Assumption: requests per second per vhost. | S-6 (row 15) |
| `SLOWLORIS_DOS` | `0` | Slowloris protection off. | S-6 (row 16) |
| `CLIENT_HEADER_TIMEOUT` | `5s` | Assumption: `client_header_timeout`. | S-6 (rows 16–17) |
| `CLIENT_BODY_TIMEOUT` | `180s` | Assumption: `client_body_timeout`. | S-6 (rows 16–17) |
| `RANGE_PROTECTION` | `1` | Range-request protection on. | S-6 (row 18) |
| `HTTP_METHOD_ENABLE` | `1` | HTTP method limits on. | S-6 (row 19) |
| `USER_AGENT_ATTACK_PROTECTION` | `1` | Bad user-agent blocking on. | S-6 (row 20) |
| `SCANNER_ATTACK_PROTECTION` | `1` | Scanner blocking on. | S-6 (row 21) |
| `XSS_PROTECTION` | `1` | Assumption: adds an `X-XSS-Protection` header; the header was seen on responses ([behaviour][beh-modes]). | S-6 (row 22) |
| `XFRAME_ATTACK_PROTECTION` | `1` | Assumption: adds `X-Frame-Options`; header seen on responses. | S-6 (row 23) |
| `PROTECT_SQL_INJECTION` | `0` | SQL injection filter off. | S-6 (row 22) |
| `PROTECT_FILE_INJECT` | `0` | File injection filter off. | S-6 (row 22) |
| `PROTECT_COMMON_EXPLOITS` | `0` | Common exploit filter off. | S-6 (row 22) |
| `REFERRER_SPAM_PROTECHTION` | `0` | Referrer spam filter off. The key is spelled this way in the file. | S-6 (row 24) |
| `KEEPALIVE_REQUEST` | `100` | Assumption: `keepalive_requests`. | S-6 (row 17) |
| `KEEPALIVE_TIMEOUT` | `60s` | Assumption: `keepalive_timeout`. | S-6 (row 17) |
| `SYMLINK_ATTACK` | `off` | Symlink protection off. Note the `on`/`off` value, unlike the `0`/`1` of its neighbours. | S-6 (row 25) |

## `/etc/cpnginx/data/deny.json` — blocked IPs

Command: `cat /etc/cpnginx/data/deny.json`. Observed `[]` (empty array). The
element format is unknown until an IP is blocked in WHM; not tested.
Requirement: U-3, S-6 (row 26), I-8.

## `/etc/cpnginx/data/fpm.json` — PHP-FPM versions

Command: `python3 -m json.tool /etc/cpnginx/data/fpm.json`. Object keyed by
EA4 package name (`ea-php56` … `ea-php83`, ten versions, matching WHM API 1
`php_get_installed_versions`). Each value is an eight-element array:

| Index | Example (`ea-php83`) | Meaning |
| --- | --- | --- |
| 0 | `"8"` | Major version. |
| 1 | `"3"` | Minor version. |
| 2 | `"37"` | Assumption: patch level of the installed package. |
| 3 | `/opt/cpanel/ea-php83/root/usr/sbin/php-fpm` | FPM binary. |
| 4 | `/opt/cpanel/ea-php83/root/etc/php-fpm.conf` | Main FPM config. |
| 5 | `/opt/cpanel/ea-php83/root/etc/php-fpm.d` | Pool directory. |
| 6 | `ea-php83-php-fpm.service` | systemd unit. |
| 7 | `1` (number; `0` for the other nine) | Assumption: version in use or set up by Cpnginx. Only the server's default PHP (`ea-php83`, WHM API 1 `php_get_system_default_version`) has `1`. |

No alt-php entries on this server. Requirements: PHP-1, PHP-2, PHP-5. Not
migrated as such: fngx detects installed versions itself (PHP-2).

## `/etc/cpnginx/data/fpmini.json` — server `php.ini` values

Command: `python3 -m json.tool /etc/cpnginx/data/fpmini.json`. Object of
`php.ini` directive names to one-element string arrays. Observed keys and
values: `log_errors` `on`, `allow_url_fopen` `off`, `short_open_tag` `on`,
`file_uploads` `on`, `disable_functions` (a comma-separated list of seven
functions), `error_reporting` `E_ALL & ~E_NOTICE`, `memory_limit` `512M`,
`max_execution_time` `60`, `max_input_time` `120`, `post_max_size` `100M`,
`upload_max_filesize` `100M`, `max_file_uploads` `200`.
Documented as the server level of the PHP-FPM ini settings
([php.ini templates][cpn-phpini]). Requirement: PHP-3 (server level), I-8.
Per-user `php.ini` values (WHM, Cpnginx, Module, User Custom PHP-FPM INI)
are stored in `/etc/cpnginx/domains/<user>.fpm.json`, next to the domain
files, in the same format with the same twelve keys (root, 0644; observed
with Cpnginx 13.7 on 9 December 2026). With these values saved and the page
showing the user's status as on, a PHP page of that user's domain in mode
nginx still showed the server values, also after restarting PHP-FPM and
`nginxctl rebuilduservhost`; the server values could not be changed with
`ini_set`.

## `/etc/cpnginx/data/templates.json` — template registry

Command: `python3 -m json.tool /etc/cpnginx/data/templates.json`. Object
keyed by template name; each value is a five-element array:

| Index | Example | Meaning |
| --- | --- | --- |
| 0 | `"wordpress"` | Template name, equal to the key. |
| 1 | free text | Description shown in WHM. Cpnginx text; not reproduced here. |
| 2 | `"apps"`, `"vhost"` or `"custom"` | Template group; matches the template directories. |
| 3 | `"4.0"`, `"5.0"`, `"3.1"` | Assumption: template format or revision. |
| 4 | `"0"`; `"1"` only for `hybrid` | Assumption: the server default template (`WEB_SERVER` is `hybrid`). |

Observed names: group `vhost` — `nginx`, `hybrid`, `proxy`; group `apps` —
`JoomlaSEF`, `magento2`, `XenForo`, `Codeigniter`, `OpenCart`, `Drupal7`,
`laravel`, `yii`, `Prestashop`, `moodle`, `wordpress`; group `custom` —
`req_limit`, `suspend`. Requirements: T-1, T-2, T-3, T-4, I-8.

The app list is longer than T-2 (WordPress, Joomla, Drupal, Laravel, React,
OpenCart): Magento 2, XenForo, CodeIgniter, Yii, PrestaShop and Moodle are
present, React is not. Whether T-2 should follow this server is a customer
decision.

## `/etc/cpnginx/data/languages.json`

Command: `cat /etc/cpnginx/data/languages.json`. `[["english","en",1]]`:
array of `[name, code, flag]`. Assumption: the flag marks the active
language. Requirement: U-13. Not migrated (fngx ships English only).

## `/etc/cpnginx/domains/<domain>.json` — admin part of domain settings

Commands: save the domain in WHM, Cpnginx, Domains, Edit, then
`python3 -m json.tool /etc/cpnginx/domains/example.com.json`. Copies taken
after the first save (hybrid) and after the save in proxy mode were
identical (`diff`: no output); after the later saves (cache enabled, back
to hybrid) the file still showed the same values, including `HTTP3: null`
although the server settings had meanwhile gained `HTTP3: ["1"]`. So the
values are copied when the file is first written and not refreshed from
later server changes (observed for `HTTP3` only).

| Key | Observed | Meaning | SPEC |
| --- | --- | --- | --- |
| `MAX_BODY_SIZE` | `2000m` | Equal to the server default at the first save. | I-8 |
| `BODY_BUFFER_SIZE` | `512k` | Same. | I-8 |
| `USERDIR_STATUS` | `0` | Same. | U-5 |
| `PROXY_BUFFERING` | `on` | Same. | U-2 |
| `PROXY_SEND_TIMEOUT` | `300s` | Same. | U-2 |
| `PROXY_READ_TIMEOUT` | `300s` | Same. | U-2 |
| `PROXY_BUFFER_SIZE` | `64k` | Same. | U-2 |
| `PROXY_BUFFERS` | `32 64k` | Same. | U-2 |
| `PROXY_BUSY_BUFFERS_SIZE` | `128k` | Same. | U-2 |
| `PROXY_TEMP_FILE_WRITE_SIZE` | `128k` | Same. | U-2 |
| `PROXY_CONNECT_TIMEOUT` | `300s` | Same. | U-2 |
| `FASTCGI_CACHE_USE_STALE` | `1` | Same. | C-4 |
| `HTTP2` | `1` | Same. | M-1 |
| `HTTP3` | `null` | Assumption: not set for the domain (the server had no `HTTP3` key at the first save; see above). | M-1 |

Assumption from the split: this file holds the values only the admin can
change, and the user file holds the values the client may change in cPanel
([user manual][cpn-user] lists mode, PHP, app template, cache, firewall,
listing, hotlink, HTTPS and www redirects for clients).

## `/home/<user>/.cpnginx/<domain>.json` — client part of domain settings

Command: as above, then `python3 -m json.tool
/home/user1/.cpnginx/example.com.json`. Created on the first save; owner is
the cPanel user, mode 0644, directory 0755. The only fields that changed
between the saves were `WEB_SERVER` (`hybrid` → `proxy` → `hybrid`) and
`PROXY_CACHE` (`0` → `1`).

| Key | Observed | Meaning | SPEC |
| --- | --- | --- | --- |
| `WEB_SERVER` | `hybrid`, `proxy` | Template name from `templates.json` (summary, item 3). `nginxctl rebuildvhost` kept `proxy` after it was set, so this file is the stored mode. | M-3, T-4, I-8 |
| `PHP_FPM` | `ea-php56` | PHP version for mode nginx; here the form's first entry (summary, item 6). | PHP-1, I-8 |
| `DIRECTORY_LIST` | `1` | Directory listing. | U-5, U-8 |
| `HOT_LINK_PROTECTION` | `1` | Hotlink protection. | U-5, U-8 |
| `MOD_FLV` | `0` | FLV streaming. | U-5 |
| `MOD_MP4` | `1` | MP4 streaming. | U-5 |
| `GOOGLE_PAGE_SPEED` | `0` (number) | Not migrated. | — |
| `MOD_SECURITY` | `0` | ModSecurity for the domain. | S-2 |
| `PROXY_CACHE` | `0`, `1` | Proxy cache for the domain; only offered when the server allows it. | C-1, C-2 |
| `FASTCGI_CACHE` | `0` | FCGI cache for the domain. | C-1, C-2 |
| `HTTPS_REDIRECTION` | `0` | HTTP to HTTPS redirect. | U-8 |
| `WWW_REDIRECTION` | `none` | www redirect. | U-8 |
| `RANGE_PROTECTION`, `HTTP_METHOD_ENABLE`, `USER_AGENT_ATTACK_PROTECTION`, `SCANNER_ATTACK_PROTECTION`, `XSS_PROTECTION`, `XFRAME_ATTACK_PROTECTION` | `1` | Firewall switches, same keys as `firewall.json`. | S-5, S-6 |
| `REFERRER_SPAM_PROTECHTION`, `PROTECT_SQL_INJECTION`, `PROTECT_FILE_INJECT`, `PROTECT_COMMON_EXPLOITS` | `0` | Same. | S-5, S-6 |
| `SYMLINK_ATTACK` | `off` | Same. | S-5, S-6 |

Not in either domain file: the numeric firewall limits (`LIMIT_*`,
timeouts, keep-alive) and the cache tuning values. Assumption: they are
server-wide only. Not tested: whether the client cPanel interface writes the
same file, and what a domain with an app template looks like.

## Admin rules: `<domain>.rewrite` and `<domain>.include`

Documented location: `/usr/local/nginx/conf/vhost.d/` for HTTP and
`/usr/local/nginx/conf/vhost.ssl.d/` for HTTPS, applied with
`nginxctl rebuildvhost <domain>` ([rewrite][cpn-rewrite],
[include][cpn-include]). None existed on the server. Test files created for
the behaviour check showed that each file only affects its own scheme
([behaviour][beh-admin]). Requirement: T-6, I-8, I-9.

## Mapping for the migration (I-8)

Inference from the tables above; to be confirmed when the migration is
designed.

| fngx setting | Cpnginx source, in order of precedence |
| --- | --- |
| Domain mode | `~/.cpnginx/<domain>.json` `WEB_SERVER` → `settings.json` `WEB_SERVER`. `hybrid`/`proxy`/`nginx` map directly; an `apps` template → mode nginx + app template; `custom` templates → report for manual decision. |
| PHP version | `~/.cpnginx` `PHP_FPM` → `settings.json` `PHP_FPM` (normalise `php73` to `ea-php73`). |
| Modules (listing, hotlink, FLV, MP4, userdir) | `~/.cpnginx` → `/etc/cpnginx/domains` (`USERDIR_STATUS`) → `settings.json`. |
| Cache on/off | `~/.cpnginx` `PROXY_CACHE`/`FASTCGI_CACHE`, effective only if `settings.json` allows it. |
| Proxy tuning, body size, HTTP/2, HTTP/3 | `/etc/cpnginx/domains` → `settings.json`. |
| Firewall switches | `~/.cpnginx` → `firewall.json`. |
| Firewall limits, cache tuning | `firewall.json`, `settings.json` (server only). |
| Blocked IPs | `deny.json`. |
| Server `php.ini` | `fpmini.json`. |
| Admin rules | `vhost.d/<domain>.{rewrite,include}`, `vhost.ssl.d/<domain>.{rewrite,include}`. |
| Custom templates | `templates/custom/` (all files, including those named like built-in vhost templates) + `templates.json` group `custom`. |

## Commands

Run as root on the test server, read-only unless marked.

```sh
ls -la /etc/cpnginx/ /etc/cpnginx/data /etc/cpnginx/domains \
  /etc/cpnginx/templates /etc/cpnginx/templates/custom
cd /etc/cpnginx/data && for f in *.json; do python3 -m json.tool "$f"; done
cat /etc/cpnginx/version
nginxctl version; nginxctl status; nginxctl help
# after a save in WHM (change, approved by the customer):
python3 -m json.tool /etc/cpnginx/domains/example.com.json
python3 -m json.tool /home/user1/.cpnginx/example.com.json
# find what a save changed:
find / -xdev -newer <marker> -type f   # filtered; found ~/.cpnginx
stat -c '%a %U:%G %n' /home/user1/.cpnginx /home/user1/.cpnginx/* \
  /etc/cpnginx/domains/*
/usr/local/cpanel/bin/whmapi1 --output=json php_get_installed_versions
/usr/local/cpanel/bin/whmapi1 --output=json php_get_system_default_version
```

<!-- Links -->

[cpn-files]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/cpnginx-file-structure
[cpn-rewrite]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/domain-specific-rewrite-rules
[cpn-include]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/domain-specific-nginx-includes
[cpn-phpini]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/php-fpm-ini-templates
[cpn-user]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/user-manual
[cpn-custom]: https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/default-and-custom-templates
[beh-modes]: cpnginx-behaviour.md#what-nginx-and-apache-serve
[beh-cache]: cpnginx-behaviour.md#proxy-cache-in-proxy-and-hybrid-c-1
[beh-admin]: cpnginx-behaviour.md#admin-rewrite-and-include-files-t-6
