# Moving from Cpnginx

`fngx migrate cpnginx` moves the settings of Cpnginx into the plugin
(requirements U-12 and I-8 to I-10). It reads Cpnginx's data files, writes
the plugin's settings and prints a report of everything it could not move
or that will behave differently.

## Switching a server from Cpnginx

The order chosen by the customer (28 November 2026): save Cpnginx's
settings, remove Cpnginx with its own documented command, then install the
plugin. The sites are served by Apache alone for the time between the two
steps, and there are two short interruptions of a few seconds while Apache
and then nginx restart (on the test server 3 s at the removal of Cpnginx
and about 10 s at the installation).

As root:

```sh
# 0. The list of domains (WHM API 1 get_domain_info) and the server address.
whmapi1 --output=json get_domain_info \
  | python3 -c 'import json,sys; [print(d["domain"]) for d in json.load(sys.stdin)["data"]["domains"]]' > domains.txt

# 1. Record how every site answers with Cpnginx (I-11). Cpnginx's request
#    limits may answer the snapshot itself (445 on the test server); then
#    record Apache alone right after step 4 instead.
fngx respdiff snapshot -server SERVER_IP -targets domains.txt -out before.json

# 2. Read the report; fix what it lists, or accept it.
fngx migrate -dry-run cpnginx

# 3. Back up Cpnginx's settings and write the plugin's.
fngx migrate cpnginx

# 4. Remove Cpnginx with its documented command
#    (https://docs.cpnginx.com/books/cpnginx-documentation-vol-130/page/uninstallation).
#    Apache goes back to ports 80 and 443.
cd /home/cpnginx-VERSION && python3 install.py remove

# 5. Install the plugin (builds nginx, moves Apache, starts nginx).
#    The migrated modes are kept: install gives proxy mode only to domains
#    without settings.
./install.sh -- -clean-cpnginx

# 5a. Set up the PHP versions that domains in nginx mode use (php add
#     applies the configuration afterwards).
fngx php add VERSION...

# 6. Record again and compare.
fngx respdiff snapshot -server SERVER_IP -targets domains.txt -out after.json
fngx respdiff compare -json report.json before.json after.json
```

`fngx` in steps 1 to 3 is the program from the release archive
(`./fngx`), since the plugin is not installed yet. To get it, download
and unpack the release without installing it
(`bash get.sh --download-only`, step 2 of
[Installing](../README.md#installing)), and run these steps in the folder
it names. Step 5 is the
installation described in [install.md](install.md).

If step 6 shows differences that cannot be fixed at once, `fngx disable`
puts the sites on Apache alone while they are looked at. Going back to
Cpnginx (checked on the test server,
[testing/server-checks-2.md](testing/server-checks-2.md)):

```sh
fngx uninstall                    # Apache back on 80 and 443
cd /home/cpnginx-VERSION && python3 install.py install
# Cpnginx's server settings and admin domain files, from the archive of step 3:
tar xzf /root/fngx-cpnginx-backup-TIME.tar.gz -C / etc/cpnginx
nginxctl rebuildvhost DOMAIN      # for each domain
nginxctl restart
nginxctl nginxbuild --enable-modsec   # only if ModSecurity was used
```

The domain modes come back without the archive: the clients' files in
`/home/<user>/.cpnginx/` stay through the switch. A fresh `/etc/cpnginx`
has the default server settings and no admin domain files, so keep the
backup archive of step 3. Settings changed in the plugin after the switch
are not carried back.

## Commands

```sh
fngx migrate -dry-run cpnginx     # report only, changes nothing
fngx migrate cpnginx              # back up, then write the settings
fngx rebuild all                  # apply them to nginx
```

Options go before `cpnginx`:

| Option | Default | Meaning |
| --- | --- | --- |
| `-dry-run` | off | Print the report, write nothing. Exit code 1 if it has errors. |
| `-from DIR` | `/` | Read the Cpnginx files under `DIR` instead of the server's root, for example an unpacked copy of another server or the backup archive below. |
| `-force` | off | Write the settings although the report has errors (the items with errors are left out). Errors come only from root's files; problems in a user's own `.cpnginx` files are warnings for that user's domain, so no user can stop the migration. |
| `-backup-dir DIR` | `/root` | Where the backup archive goes. |
| `-json` | off | Print the report as JSON. |
| `-settings`, `-root`, `-source` | as `rebuild` | See [rebuild.md](rebuild.md). |

The cPanel accounts and domains come from cPanel's own data, as for
`rebuild`. Only domains that exist in cPanel are migrated. Settings of other
names are reported once each; settings Cpnginx keeps for an addon domain's
service name (the subdomain behind it) are reported as such and not moved:
the addon domain's own settings are.

The report also names every PHP version that domains in nginx mode get from
the migrated settings and their accounts' existing settings, as `rebuild`
resolves them, but that `rebuild` cannot use, with those domains: a version
not set up for nginx mode yet, which `fngx php add VERSION` sets up
([php-fpm.md](php-fpm.md)), or a name that is no PHP version of nginx mode.
A domain without a version on any layer uses the one MultiPHP gives it,
which the migration does not check. When the versions cannot be checked at
all, the report says so.

Before writing, the command saves into
`/root/fngx-cpnginx-backup-TIME.tar.gz` (mode 0600, I-10) the Cpnginx files
it read — `/etc/cpnginx/data/`, `/etc/cpnginx/domains/`, the custom
templates of `/etc/cpnginx/templates/custom/`, the client files it used and
the `.rewrite` and `.include` files — and the plugin's current settings
directory, so the settings the migration replaces can be restored. The
archive keeps the paths, so it can be unpacked into a directory and read
again with `-from`, for example after Cpnginx was removed. A second run
within the same second gets `TIME-2.tar.gz`, and so on.

When a domain already has settings in the plugin, the migration replaces
them and says so, except a block or request limit set by the billing
(U-14), which stays.

The migration does not read nginx files outside these directories, such as
a landing page in `/usr/local/nginx/conf/conf.d/000_default.conf`. Move it by
hand into `default.conf.tmpl` and `hostname.conf.tmpl`
([example](templates.md#example-a-landing-page-and-error-pages)).

## What is read

The formats were observed on a test server
([discovery/cpnginx-settings.md](discovery/cpnginx-settings.md)). Every
value is a one-element JSON array.

| File | What the plugin takes from it |
| --- | --- |
| `/etc/cpnginx/data/settings.json` | Default mode of domains without their own file; cache switches and cache values; the rest is reported. |
| `/etc/cpnginx/data/firewall.json` | Request rates, timeouts, keep-alive, the on/off switches. |
| `/etc/cpnginx/data/deny.json` | Blocked addresses and networks. |
| `/etc/cpnginx/data/templates.json` | Which template names are application or custom templates. |
| `/etc/cpnginx/data/fpm.json` | Only the list of PHP versions, to flag a version that may be a form default. |
| `/etc/cpnginx/data/fpmini.json` | The server's `php.ini` values. |
| `/etc/cpnginx/domains/<user>.fpm.json` | A user's `php.ini` values (Cpnginx's "User Custom PHP-FPM INI" page). |
| `/etc/cpnginx/domains/<domain>.json` | Admin part of a domain: values that differ from `settings.json` are reported (proxy tuning, body size, HTTP/2). |
| `/home/<user>/.cpnginx/<domain>.json` | Client part of a domain: mode, PHP version, cache, firewall switches, modules. |
| `vhost.d/<domain>.{rewrite,include}`, `vhost.ssl.d/...` | The admin's rules (T-6), moved as they are. |

The client part is owned by the cPanel user, who can change it outside
Cpnginx, even while the migration reads it. So (N-6):

- a file is read only for a domain of the account whose home it is in;
  files for other domains are not even opened;
- files are opened without following symbolic links and without blocking,
  and checked on the open file (a regular file of at most 1 MiB); a
  `.cpnginx` directory that is a link is not read;
- at most 100,000 files of each kind are read;
- every value is checked like client input; a bad file or value only makes
  its own domain fall back to the server's values, with a warning;
- text from files cannot add lines to the report (control characters are
  replaced).

## How settings are mapped

| Cpnginx | Plugin |
| --- | --- |
| `WEB_SERVER` `proxy`, `hybrid`, `nginx` | The same mode, written into the domain's settings. A domain without its own file gets Cpnginx's server default (`WEB_SERVER` of `settings.json`). The plugin's default for *new* domains stays its own (M-4). |
| `WEB_SERVER` = an application template (group `apps`) | `wordpress`, `JoomlaSEF`, `Drupal7`, `laravel`, `OpenCart`: mode nginx with the built-in template `wordpress`, `joomla`, `drupal7`, `laravel`, `opencart` (T-2); the domain needs its PHP version set up. Others (`magento2`, `XenForo`, `Codeigniter`, `yii`, `Prestashop`, `moodle`): hybrid mode, so Apache and the site's `.htaccess` keep serving it, with a warning (customer decision, 30 November 2026). |
| `WEB_SERVER` = `req_limit` / `suspend` | Hybrid mode with the request limit / the block on (U-14 to U-16). Cpnginx does not keep the mode under them; hybrid is what the billing sets when it lifts them (customer decision, 28 November 2026). |
| `WEB_SERVER` = another custom template | Hybrid mode, reported as an error: decide by hand (T-3). |
| `PHP_FPM` | The domain's PHP version, in nginx mode only; without its own, the server's. `php73` is read as `ea-php73`. A version equal to the first of `fpm.json` is flagged: Cpnginx's form stores it when nothing was chosen. |
| `PROXY_CACHE`, `FASTCGI_CACHE` (server) | `cache.proxy`, `cache.fastcgi` of the server. |
| `PROXY_CACHE` / `FASTCGI_CACHE` (domain) | The domain's `cache`, by its mode. |
| `PROXY_CACHE_VALID`, `_MIN_USES`, `_LOCK`, `_REVALIDATE`, `_USE_STALE` | The server's cache defaults. The plugin has one set for both caches; differing `FASTCGI_CACHE_*` values are reported. |
| `LIMIT_REQ_PERCLIENTIP`, `LIMIT_REQ_PERVIRTUALSERVER` | `req_ip_rate`, `req_host_rate` as requests per second (assumption from Cpnginx's form). |
| `REQ_MODULE` | `fw_req_ip` and `fw_req_host`. |
| `LIMIT_CONN` with `LIMIT_CONN_PERCLIENTIP`, `_PERVIRTUALSERVER` | `fw_conn_ip`, `fw_conn_host` (0 when off). |
| `CLIENT_HEADER_TIMEOUT`, `CLIENT_BODY_TIMEOUT`, `KEEPALIVE_TIMEOUT`, `KEEPALIVE_REQUEST` | The server's timeouts and keep-alive. |
| `USER_AGENT_ATTACK_PROTECTION`, `SCANNER_ATTACK_PROTECTION`, `PROTECT_SQL_INJECTION`, `PROTECT_FILE_INJECT`, `REFERRER_SPAM_PROTECHTION` | `fw_bad_ua`, `fw_scanners`, `fw_sqli`, `fw_file_injection`, `fw_referer_spam`. The plugin's own signature lists are used. |
| `XFRAME_ATTACK_PROTECTION` | `fw_frame_options` `sameorigin` (Cpnginx sends `X-Frame-Options: SAMEORIGIN`) or `off`. |
| `XSS_PROTECTION` | `fw_xss_header` (Cpnginx sends `X-XSS-Protection: 1; mode=block`). |
| `USERDIR_STATUS` | `userdir` (server from `settings.json`, domain from its admin file). In proxy and hybrid mode Apache's mod_userdir decides as before; in nginx mode only the owner's `/~<user>/` is served. |
| `DIRECTORY_LIST`, `HOT_LINK_PROTECTION`, `MOD_MP4`, `MOD_FLV`, `HTTPS_REDIRECTION` | `autoindex`, `hotlink`, `mp4`, `flv`, `https_redirect` ([templates.md](templates.md#site-features-u-5-u-8)). Hotlink protection is reported once with the plugin's extension list: Cpnginx's list is not documented. |
| `WWW_REDIRECTION` | `www_redirect`: `none` → `none`, `nontowww` → `to_www`, `wwwtonon` → `to_bare` (the three values of Cpnginx's form; with Cpnginx 13.7 `nontowww` redirected the bare name to `www.` and `wwwtonon` the reverse). Any other value, including another spelling of these, is reported as an error (a warning in a client's file) and must be set by hand. The plugin redirects every name pair of the domain (aliases and parked domains too); whether Cpnginx did so for parked domains was not checked. |
| `deny.json` | The server's `deny` list. |
| `php.ini` values of `fpmini.json` | The server's `php_admin_ini` ([php-fpm.md](php-fpm.md#phpini-values-php-3)): with Cpnginx 13.7 a site could not change them with `ini_set`, which is what `php_admin_ini` does. An entry of the plugin's list for another directive stays. A value the plugin cannot write (a quote, `;`, `$` and the like) is reported as an error. |
| `php.ini` values of `<user>.fpm.json` | The user's `php_admin_ini`, merged per directive into the user's layer when the migration is written (the report and `-json` show only the values moved, not the resulting layer). The page saves its whole form, so values equal to those of `fpmini.json` are left to the server layer. Reported as a warning: on the test server Cpnginx 13.7 showed the page's values as active but its pools did not use them, so PHP of that user's domains in nginx mode may change. They are moved anyway, since the admin set them for that user (customer decision 89, 9 December 2026). A file of a name that is not a cPanel account is skipped; an unreadable file or a value the plugin cannot write is a warning, not an error. When `php_admin_ini` is locked to the server layer the values have no effect, which is reported. |
| `MAX_BODY_SIZE`, `BODY_BUFFER_SIZE`, `PROXY_BUFFERING`, `PROXY_CONNECT_TIMEOUT`, `PROXY_SEND_TIMEOUT`, `PROXY_READ_TIMEOUT`, `PROXY_BUFFER_SIZE`, `PROXY_BUFFERS`, `PROXY_BUSY_BUFFERS_SIZE`, `PROXY_TEMP_FILE_WRITE_SIZE`, `PROXY_HTTP_VERSION` | `max_body_size`, `body_buffer_size`, `proxy_*` ([templates.md](templates.md#body-limit-and-proxy-tuning-u-2)): server values from `settings.json`, a domain's from its file in `/etc/cpnginx/domains/` where they differ. Buffer sizes that nginx would refuse together are reported. |
| `PROXY_SET_HEADER_CONNECTION` | Not moved; reported when not `0`: the plugin always sets `Connection` for the WebSocket upgrade. |
| `MOD_SECURITY` | On in `settings.json`: ModSecurity allowed on the server (`modsecurity.enabled`) and on by default (`defaults.modsecurity`). On or off for a domain where it differs from the server: the domain's `modsecurity`; a domain with it on also allows it on the server. Cpnginx's rule set and rule exclusions are not moved: install the OWASP CRS with `fngx modsecurity crs install` ([modsecurity.md](modsecurity.md)); until then ModSecurity stays off, and the report says so. |
| `STATIC_FILES` | The server's `site.static_extensions` ([templates.md](templates.md#static-files-in-hybrid-mode-m-7)), replacing the plugin's list; see below. |
| `SSL_PROTOCOLS` | The server's `tls.protocols`. With TLS 1.0 or 1.1 a warning: the plugin then lowers OpenSSL's security level for the whole server (customer, 29.11.2026). Without TLSv1.3, HTTP/3 is off. |

Server values become the server defaults; a domain's switch is written into
the domain only when it differs from the server, so later changes on the
server still reach it.

Reported and not moved, because the plugin has no equivalent yet:
`PROTECT_COMMON_EXPLOITS`,
`RANGE_PROTECTION` and `HTTP_METHOD_ENABLE` (Cpnginx's limits are not
documented), `SLOWLORIS_DOS`, `SYMLINK_ATTACK`. PageSpeed is not migrated
(SPEC section 8).

`STATIC_FILES` of the server settings, the extensions nginx serves itself
in hybrid mode (M-7), becomes the server's `site.static_extensions` and
replaces the plugin's list. Letters are lower-cased and a leading dot is
removed; an extension the plugin cannot take (anything but 1 to 16 letters
and digits) is left out with an error. A list with nothing usable or with
more than 200 extensions is not moved, and an empty one is reported, since
what Cpnginx does with it is not documented; the plugin's list stays in
these cases. A `STATIC_FILES` in a domain's file is reported: the plugin has
one list for the server.

The admin's rules are stored in `/etc/fngx/settings/admin-rules/<domain>/`
(`http-rewrite.conf`, `http-include.conf`, `https-rewrite.conf`,
`https-include.conf`) and included into the domain's server blocks. Like
every change, they are tested with `nginx -t` before they are applied. A
rule that mentions Cpnginx's files (`/usr/local/nginx`, `cpnginx`) is
flagged: those files go away with Cpnginx.

## The report

Each line has a level:

| Level | Meaning |
| --- | --- |
| `error` | A setting could not be moved (bad value, unknown template, unreadable file). `migrate` writes nothing unless `-force`. |
| `warning` | The site may answer differently after the switch. |
| `info` | What was done or left out without visible effect. |

## Checked

Unit tests on files in the observed format (`internal/migrate/cpnginx`),
including hostile client files. On the test server the dry run read the
server files of Cpnginx 13.6 saved before its removal: 0 errors, the
expected warnings (directory listing and hotlink protection on, TLS 1.0/1.1,
the `X-XSS-Protection` header, a body size of 2000m). Per-domain files did
not survive Cpnginx's removal there, so the domain part was only tested with
fixtures; a copy of a production server's files is needed (Q-5).

On 9 December 2026 the whole switch was run on the test server against a
fresh Cpnginx 13.7 with every setting the migration reads, and compared with
Apache's answers ([testing/cpnginx-migrate.md](testing/cpnginx-migrate.md)).
The settings were the developer's, so Q-5 stays open.

On 10 December 2026 the documented order above was run with Cpnginx's
ModSecurity switches (moved and in effect with the CRS), and then the way
back to Cpnginx ([testing/server-checks-2.md](testing/server-checks-2.md)).
