# Command-line reference

`fngx` is the program behind the plugin. The WHM and cPanel pages, the
cPanel hooks and the systemd units all run it; the administrator can run
it too. This page lists every command and option (requirement N-10). The
pages linked from each command explain the behaviour in detail.

Run the commands as root. They change files in `/etc/fngx`, `/var/lib/fngx`
and the nginx configuration, and most of them reload nginx.

```sh
fngx help                 # list the commands
fngx COMMAND -h           # usage and options of one command
fngx respdiff snapshot -h # options of a subcommand that has its own
fngx version              # or: fngx -v, fngx --version
```

`respdiff` and `hook` have different options per subcommand, so they list
them only for a subcommand, as in the last line. The program's own help is
the final word. A test
(`internal/cli/docs_test.go`) compares this page with it and fails when a
command or option is missing here, or when a section names an option its
command does not take; the subcommands it checks are listed in the test.

## How options are written

Options start with one dash: `-json`, `-domain example.com`. Two dashes
(`--json`) work too. Where an option goes depends on the command; its help
says it:

- "Options go before the target": `fngx rebuild -json domain example.com`,
  not `fngx rebuild domain example.com -json`.
- "Options may also come before or between the arguments": anywhere, for
  example `fngx domain block on example.com -json`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done, or nothing to do |
| 1 | error, or the change was not applied (it was undone) |
| 2 | usage error: unknown command, wrong arguments or options |
| 3 | `domain`, `modsecurity`, `firewall`, `rules`, `client-rules`: unknown domain. `respdiff compare`: significant differences found |

`rebuild` returns 1 when at least one domain failed, even though the other
domains were applied ([rebuild.md](rebuild.md#exit-codes)).

## Common options

Many commands share these options. A command takes only the ones its help
lists; the defaults are those of a normal installation, so you rarely need
them.

| Option | Default | Meaning |
| --- | --- | --- |
| `-settings DIR` | `/etc/fngx/settings` | settings of the server, accounts and domains |
| `-root DIR` | `/etc/fngx/nginx` | generated nginx configuration; nginx runs with `-c ROOT/live/nginx.conf` |
| `-nginx FILE` | `/opt/fngx/nginx/sbin/nginx` | nginx binary |
| `-pid FILE` | `/run/fngx/nginx.pid` | nginx PID file |
| `-log FILE` | `/var/log/fngx/apply.log` | operation journal, one JSON record per line |
| `-templates DIR` | the directory given to `install` | the admin's own templates; `none` uses the built-in ones only ([templates.md](templates.md#custom-templates-t-3)) |
| `-crs-dir DIR` | `/opt/fngx/crs` | releases of the OWASP Core Rule Set |
| `-modsec-module FILE` | `../modules/ngx_http_modsecurity_module.so` next to the nginx binary | ModSecurity module |
| `-modsec-log FILE` | `/var/log/fngx/modsecurity/audit.log` | ModSecurity audit log |
| `-state DIR` | `/var/lib/fngx` | installer state |
| `-source FILE` | none | read the cPanel data from a fixture JSON file instead of cPanel; for tests only |
| `-json` | off | print the result as JSON instead of text |

The defaults are built into the program. If the plugin was installed with
other `-settings` or `-root` directories, give the same options to every
command you run by hand. The default paths are proposals of the developer
([install.md](install.md#sources-and-assumptions)).

## Commands at a glance

| Command | What it does | Details |
| --- | --- | --- |
| [`help`](#fngx-help) | list the commands | |
| [`version`](#fngx-version) | print the version | |
| [`install`](#fngx-install) | check the server, install, enable nginx | [install.md](install.md) |
| [`enable`](#fngx-enable) | put nginx in front of Apache | [install.md](install.md#enabling-and-disabling-i-6) |
| [`disable`](#fngx-disable) | serve the sites with Apache alone | [install.md](install.md#enabling-and-disabling-i-6) |
| [`uninstall`](#fngx-uninstall) | remove the plugin, keep a backup | [install.md](install.md#removing-i-7) |
| [`rebuild`](#fngx-rebuild) | regenerate and apply the nginx configuration | [rebuild.md](rebuild.md) |
| [`status`](#fngx-status) | show the state of the configuration and nginx | [rebuild.md](rebuild.md#commands) |
| [`service`](#fngx-service) | reload or restart nginx, restart PHP-FPM | [rebuild.md](rebuild.md#services-and-logs-u-6-u-7) |
| [`logs`](#fngx-logs) | show the last lines of a log | [rebuild.md](rebuild.md#services-and-logs-u-6-u-7) |
| [`domain`](#fngx-domain) | block a domain or limit its requests | [domain-state.md](domain-state.md) |
| [`php`](#fngx-php) | set up PHP versions for nginx mode | [php-fpm.md](php-fpm.md) |
| [`cache`](#fngx-cache) | purge the cache of domains | [cache.md](cache.md) |
| [`firewall`](#fngx-firewall) | list, add or remove blocked addresses | [firewall.md](firewall.md) |
| [`modsecurity`](#fngx-modsecurity) | ModSecurity and the OWASP Core Rule Set | [modsecurity.md](modsecurity.md) |
| [`rules`](#fngx-rules) | the admin's own nginx rules of a domain | [rebuild.md](rebuild.md) |
| [`client-rules`](#fngx-client-rules) | the nginx rules a client wrote in cPanel | [cpanel.md](cpanel.md#own-rules-t-7) |
| [`templates`](#fngx-templates) | the admin's own templates | [templates.md](templates.md#changing-templates-u-4) |
| [`migrate`](#fngx-migrate) | move the settings of Cpnginx | [migrate.md](migrate.md) |
| [`respdiff`](#fngx-respdiff) | record and compare how domains answer | [respdiff.md](respdiff.md) |
| [`bench`](#fngx-bench) | measure rebuilds on a synthetic server | [scale.md](scale.md) |
| [`hook`](#fngx-hook) | follow cPanel changes (run by cPanel and systemd) | [hooks.md](hooks.md) |
| [`domlog`](#fngx-domlog) | write the requests nginx answers into cPanel's access logs (run by systemd) | [domlogs.md](domlogs.md) |
| [`guard`](#fngx-guard) | firewall rule for Apache's internal ports (run by systemd and CSF) | [install.md](install.md#programs-on-the-server) |
| [`whm`](#fngx-whm) | the WHM pages (run by WHM) | [whm.md](whm.md) |
| [`cpanel`](#fngx-cpanel) | the client's pages (run by cPanel) | [cpanel.md](cpanel.md) |

## `fngx help`

```
fngx help
fngx -h
fngx --help
```

Prints the list of commands. It takes no arguments.

## `fngx version`

```
fngx version
fngx -v
fngx --version
```

Prints the version and the commit it was built from. It takes no
arguments.

## `fngx install`

```
fngx install [options]
```

Checks the server, gives every existing site proxy mode (only at the first
installation), installs the service `fngx-nginx.service`, the cPanel hooks,
the WHM plugin and the cPanel section, and enables nginx. Running it again
is safe; it is also how the program is upgraded. On failure everything the
run did is undone. Usually `install.sh` or `get.sh` from the release runs
it ([install.md](install.md)).

| Option | Meaning |
| --- | --- |
| `-check` | only run the checks; change nothing |
| `-json` | with `-check`: print the check results as JSON |
| `-skip-nginx-check` | with `-check`: do not check that nginx is built (`install.sh` builds it after the checks) |
| `-no-enable` | install without enabling nginx |
| `-clean-cpnginx` | move leftovers of a removed Cpnginx aside and disable its `nginx.service` |
| `-apache-http-port PORT` | Apache's HTTP port while nginx is enabled (default: the last one used, else 9080) |
| `-apache-https-port PORT` | Apache's HTTPS port while nginx is enabled (default: the last one used, else 9443) |
| `-templates DIR` | the directory of the admin's templates, recorded for later commands; `none` keeps the built-in ones only |

It also takes the common options `-settings`, `-root`, `-nginx`, `-pid`,
`-log`, `-crs-dir`, `-modsec-module`, `-modsec-log` and `-source`.

## `fngx enable`

```
fngx enable [options]
```

Moves Apache to its internal ports, rebuilds every site and starts nginx on
ports 80 and 443. The sites do not answer for a few seconds while Apache
restarts.

| Option | Meaning |
| --- | --- |
| `-apache-http-port PORT` | Apache's HTTP port while nginx is enabled (default: the last one used, else 9080) |
| `-apache-https-port PORT` | Apache's HTTPS port while nginx is enabled (default: the last one used, else 9443) |

The internal ports change only while nginx is disabled: run `fngx disable`
first. Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`,
`-templates`, `-crs-dir`, `-modsec-module`, `-modsec-log`, `-source`.

## `fngx disable`

```
fngx disable [options]
```

Stops nginx and moves Apache back to ports 80 and 443: the sites are served
by Apache alone. The plugin, its settings and the cPanel hooks stay, so
`fngx enable` brings everything back. Common options: `-settings`, `-root`,
`-nginx`, `-pid`, `-log`, `-crs-dir`, `-modsec-module`, `-modsec-log`.

## `fngx uninstall`

```
fngx uninstall [options]
```

Disables the plugin, saves the settings and the generated configuration in
`/root/fngx-backup-TIME.tar.gz` and removes the plugin's files and services.
The operation journal in `/var/log/fngx/` stays. `./install.sh --uninstall`
from the release also deletes `/usr/local/sbin/fngx`. Common options:
`-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`.

## `fngx rebuild`

```
fngx rebuild [options] all
fngx rebuild [options] user USER...
fngx rebuild [options] domain DOMAIN...
```

Regenerates the nginx configuration of every domain, of the domains of the
given cPanel accounts, or of the given domains, tests it with `nginx -t` and
reloads nginx once. A domain that fails keeps its current configuration;
the others are applied. A domain that is configured but no longer in cPanel
is removed by `all` and by naming it with `domain`. Options go before the
target.

| Option | Meaning |
| --- | --- |
| `-json` | print the report as JSON |
| `-force` | let `all` remove more than half of the configured domains (a safety stop against a broken read of the cPanel data) |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`,
`-templates`, `-crs-dir`, `-modsec-module`, `-modsec-log`, `-source`.

## `fngx status`

```
fngx status [options]
```

Shows the live configuration generation, whether a reload is pending,
whether nginx runs and how many domains have settings. Changes nothing.
Exits with 1 when the state cannot be read or a reload is pending.

| Option | Meaning |
| --- | --- |
| `-json` | print the status as JSON |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`.

## `fngx service`

```
fngx service reload nginx [options]
fngx service restart nginx [options]
fngx service restart php-fpm [options] [VERSION...]
```

Reloads or restarts the plugin's nginx, or restarts the PHP-FPM masters of
nginx mode. Each waits for a running operation to finish and tests first
(`nginx -t`, or `php-fpm -t` for a PHP version); when the test fails, the
service keeps running as it is. A reload keeps open connections; a restart
ends them. Without a version, `restart php-fpm` restarts every version that
has domains.

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`.

## `fngx logs`

```
fngx logs [options]                     # list the server's logs
fngx logs [options] ID                  # last lines of one log
fngx logs -domain DOMAIN [options] [ID] # the logs of one domain
```

Shows the last lines of the logs the WHM page shows. Only the last 2 MB of
a file are read. The server's log IDs are `nginx-error`, `nginx-access`,
`journal`, `apache-error` and `php-fpm:VERSION`; a domain's are
`access:N` (its cPanel access logs), `nginx-error` (the lines for its
names) and `php` (its PHP error log in nginx mode). Run without an ID to
see the list.

| Option | Meaning |
| --- | --- |
| `-domain DOMAIN` | the logs of this domain |
| `-n N` | number of lines (default 200) |
| `-grep TEXT` | only lines that contain this text, ignoring case |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx domain`

```
fngx domain block on|off DOMAIN [options]
fngx domain limit on|off DOMAIN [options]
fngx domain state DOMAIN [options]
fngx domain ssh
```

`block` makes every name of the domain answer 444: nginx closes the
connection without sending a response
([return](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return)).
With `domain_state.blocked_page` in `server.json`, they answer 403 with
that page instead.
`limit` limits the requests of the domain; requests over the limit get
445. `state` shows both. A change rebuilds the domain and
is undone when the rebuild does not apply. Switching on a state that is on
succeeds without a change. Exit code 3: unknown domain. These are meant for
billing systems; the JSON output is described in
[domain-state.md](domain-state.md).

`ssh` is the forced command of an SSH key that may run only these
commands, set in root's `authorized_keys`. It takes no arguments: it runs
the command in `SSH_ORIGINAL_COMMAND` with `-json` and the default paths,
and refuses everything else with exit code 2. See
[domain-ssh.md](domain-ssh.md).

| Option | Meaning |
| --- | --- |
| `-json` | print the result as JSON |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`,
`-templates`, `-crs-dir`, `-modsec-module`, `-modsec-log`, `-source`.

## `fngx php`

```
fngx php list [options]
fngx php add [options] VERSION...
fngx php add [options] -installed
fngx php remove [options] VERSION...
```

Manages the PHP versions that domains in nginx mode can use. A version is an
EasyApache 4 package (`ea-php83`) or, on CloudLinux, an alt-php package
(`alt-php83`); install the package first. `list` shows the installed and
set-up versions, their pools and whether their PHP-FPM master runs. `add`
sets a version up and then runs `rebuild all`. `remove` stops a version and
removes its configuration. Options go before the versions.

| Option | Meaning |
| --- | --- |
| `-installed` | `add`: every installed version |
| `-no-rebuild` | `add`: do not run `rebuild all` afterwards |
| `-force` | `remove`: remove versions that domains still use; those domains then answer 502 to PHP requests |
| `-json` | `list`: print the result as JSON |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`.

## `fngx cache`

```
fngx cache purge [options] DOMAIN...
```

Removes every cached response of the given domains. Other domains keep
their cache; nginx keeps running and needs no reload. Options go before the
domains.

| Option | Meaning |
| --- | --- |
| `-cache-dir DIR` | cache root directory (default `/var/cache/fngx`) |
| `-json` | print the result as JSON |

## `fngx firewall`

```
fngx firewall deny list [-domain DOMAIN] [-search TEXT] [options]
fngx firewall deny add [-domain DOMAIN] ADDRESS... [options]
fngx firewall deny remove [-domain DOMAIN] ADDRESS... [options]
```

Lists, adds or removes blocked addresses and networks, such as
`192.0.2.7` or `198.51.100.0/24`. Without `-domain` the server's list,
which blocks on every domain; with it the domain's own list. A change
rebuilds the domains it concerns and is undone when the rebuild does not
apply. Addresses are stored in canonical form (`192.0.2.7/24` becomes
`192.0.2.0/24`).

| Option | Meaning |
| --- | --- |
| `-domain DOMAIN` | use the domain's own list |
| `-search TEXT` | `list`: only entries that contain the text or, for an address, the networks that hold it |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx modsecurity`

```
fngx modsecurity status [DOMAIN] [options]
fngx modsecurity allow on|off [options]
fngx modsecurity set on|off|inherit server|DOMAIN [options]
fngx modsecurity engine on|detection_only|inherit server|DOMAIN [options]
fngx modsecurity rules remove|restore server|DOMAIN ID... [options]
fngx modsecurity crs install [-version X.Y.Z] [-archive FILE -signature FILE] [-sha256 HEX] [options]
fngx modsecurity crs update|rollback|list [options]
fngx modsecurity crs remove VERSION|all [options]
```

ModSecurity 3 with the OWASP Core Rule Set. `allow` allows it on the server
(it is forbidden after installation); `set` switches it per domain or sets
the server default; `engine on` blocks what the rules find,
`detection_only` only logs it; `rules` removes rules by ID (`942100`) or
range (`942100-942199`); `crs` installs, updates, rolls back, lists or
removes rule set releases. Every change is tested with `nginx -t` and undone
when it fails. Exit code 3: unknown domain. Quick start and settings:
[modsecurity.md](modsecurity.md).

| Option | Meaning |
| --- | --- |
| `-version X.Y.Z` | `crs install`: the release to install (default: the one this fngx version pins) |
| `-archive FILE` | `crs install`: a local `coreruleset-X.Y.Z-minimal.tar.gz` instead of downloading |
| `-signature FILE` | `crs install`: the archive's `.asc` signature |
| `-sha256 HEX` | `crs install`: the expected SHA-256 of the archive |
| `-crs-url URL` | base URL of the CRS releases (default: the CRS project's GitHub releases) |
| `-logrotate FILE` | logrotate file of the audit log (default `/etc/logrotate.d/fngx-modsecurity`) |
| `-json` | print the result as JSON |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`,
`-templates`, `-crs-dir`, `-modsec-module`, `-modsec-log`, `-source`.

## `fngx rules`

```
fngx rules show DOMAIN [PART] [options]
fngx rules set DOMAIN PART FILE [options]
```

Shows or replaces the administrator's own nginx rules of a domain. PART is
`http-rewrite`, `http-include`, `https-rewrite` or `https-include`. FILE
`-` reads standard input; an empty file removes the part. `set` rebuilds
the domain; rules nginx refuses are put back as they were. The HTTPS parts
are used only while the domain has a certificate. The rules are trusted:
they go into the configuration as written.

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx client-rules`

```
fngx client-rules show DOMAIN [options]
fngx client-rules clear DOMAIN [options]
```

Shows or removes the nginx rules the domain's owner wrote on the cPanel
page. `clear` rebuilds the domain. Whether clients may write rules, and the
limits, are WHM server settings ([whm.md](whm.md#server-settings-u-1)).

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx templates`

```
fngx templates list [options]
fngx templates show NAME [-builtin] [options]
fngx templates set NAME FILE [options]
fngx templates remove NAME [options]
```

Lists, shows, replaces or removes the administrator's own templates. NAME
is `proxy.conf.tmpl`, `hybrid.conf.tmpl`, `nginx.conf.tmpl`,
`default.conf.tmpl`, `hostname.conf.tmpl`, `apps/NAME.conf` or
`http/NAME.conf` ([templates.md](templates.md#default-server-hostname-and-http-level-files)). `show` prints the template in use. `set` checks the text,
saves it and rebuilds every domain; `remove` goes back to the built-in
template. When the rebuild makes domains fail or nginx refuses the text, the
previous text is put back. FILE `-` reads standard input.

| Option | Meaning |
| --- | --- |
| `-builtin` | `show`: the built-in template, to copy as a starting point |
| `-templates DIR` | the directory of the admin's templates (default: the one given to `install`) |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx migrate`

```
fngx migrate [options] cpnginx
```

Moves the settings of Cpnginx into the plugin: the mode, PHP version,
application template, cache and firewall switches of every domain, the
server defaults, blocked addresses and the admin's rewrite and include
files. What has no equivalent is listed in the report. Before writing, the
Cpnginx files are copied into a backup archive. Run `fngx rebuild all` (or
`fngx install`) afterwards. The order of a whole move:
[migrate.md](migrate.md).

| Option | Meaning |
| --- | --- |
| `-dry-run` | only print the report; change nothing |
| `-force` | write the settings although the report has errors (the items with errors are left out) |
| `-from DIR` | read the Cpnginx files under DIR instead of `/`, for example an unpacked backup |
| `-backup-dir DIR` | where the backup archive goes (default `/root`) |
| `-json` | print the report as JSON |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx respdiff`

```
fngx respdiff snapshot -server IP -targets FILE -out FILE [options]
fngx respdiff compare [-rules FILE] [-json FILE] [-fail-on LEVEL] [-v] BEFORE AFTER
fngx respdiff rules
```

Records how domains answer and compares two records, for example before and
after a change ([respdiff.md](respdiff.md)). `snapshot` requests every
target from one IP address; `compare` exits with 3 when it finds
significant differences; `rules` prints the default normalization rules.

`snapshot` options:

| Option | Meaning |
| --- | --- |
| `-server IP` | address to send every request to (required; DNS is not used) |
| `-targets FILE` | one target per line: `domain` or `domain/path` (required) |
| `-out FILE` | snapshot file to write (required) |
| `-force` | overwrite the output file if it exists |
| `-schemes LIST` | schemes to request (default `http,https`) |
| `-http-port N`, `-https-port N` | ports (default 80 and 443) |
| `-method M` | `GET` or `HEAD` (default `GET`) |
| `-repeat N` | requests per target and scheme (default 2); 2 or more finds dynamic pages |
| `-rate N` | requests started per second (default 10) |
| `-concurrency N` | requests in flight (default 8) |
| `-timeout D` | time limit per request (default `15s`) |
| `-retries N` | extra attempts after a network error (default 1) |
| `-max-body N` | body bytes read per response (default 1048576) |
| `-tls MODE` | `strict` (an invalid certificate is an error) or `record` |
| `-rules FILE` | rules merged over the defaults |
| `-quiet` | do not report progress |

`compare` options:

| Option | Meaning |
| --- | --- |
| `-rules FILE` | rules merged over the defaults |
| `-json FILE` | also write the report as JSON to FILE (`-` for standard output instead of text) |
| `-fail-on LEVEL` | lowest severity that gives exit code 3: `info`, `warning` or `critical` (default) |
| `-v` | list info-level differences too |

## `fngx bench`

```
fngx bench [options]
```

Measures full rebuilds, the change of one domain, `nginx -t`, reloads,
memory and the domain lists of WHM and cPanel on a synthetic server with
many domains ([scale.md](scale.md)). Everything is written inside a work
directory; no account, setting or running nginx of the server is touched.
It starts its own nginx on 127.0.0.1.

| Option | Meaning |
| --- | --- |
| `-domains N` | number of domains (default 10000) |
| `-dir DIR` | work directory, absolute, absent or empty (default: a new directory in `/var/tmp`) |
| `-keep` | keep the work directory |
| `-repeat N` | runs of each repeatable step (default 3) |
| `-rules-every N` | give client rules to every N-th domain in nginx mode; 0 for none (default 10) |
| `-http-port N`, `-https-port N` | ports of the benchmark's nginx (default 18080 and 18443) |
| `-http3` | add QUIC listeners, as in production |
| `-worker-user USER` | user of the nginx workers when run as root (default `nobody`) |
| `-force` | run even when the available memory looks too small |
| `-nginx FILE` | nginx binary |
| `-json` | print the result as JSON |

## `fngx hook`

```
fngx hook event [options]       # run by cPanel; reads the event on standard input
fngx hook drain [options]       # run by fngx-queue.service
fngx hook reconcile [options]   # run by fngx-reconcile.service
```

Keeps the nginx configuration in line with cPanel. You do not need to run
these by hand. `event` queues a cPanel hook event; `drain` applies the
queued events; `reconcile` checks every account, which also removes the
domains no longer in cPanel. `reconcile` can be run by hand to bring
everything in line at once ([hooks.md](hooks.md)).

| Option | Meaning |
| --- | --- |
| `-queue DIR` | `event`, `drain`: queue directory (default `/var/lib/fngx/queue`) |
| `-queue-tmp DIR` | `event`, `drain`: directory for queue files being written, on the same file system (default `/var/lib/fngx/queue.tmp`) |
| `-settle D` | `drain`: wait this long before the first batch (default `2s`) |
| `-force` | `reconcile`: let it remove more than half of the configured domains |
| `-json` | `drain`, `reconcile`: print the reports as JSON |
| `-state DIR` | installer state; nothing runs unless the plugin is installed |

`drain` and `reconcile` also take `-settings`, `-root`, `-nginx`, `-pid`,
`-log`, `-templates`, `-crs-dir`, `-modsec-module`, `-modsec-log` and
`-source`; `event` takes `-log`.

## `fngx domlog`

```
fngx domlog [options]
```

Writes the requests nginx answers itself into the domains' cPanel access
logs and bytes logs (N-8, [domlogs.md](domlogs.md)). It reads the lines
nginx sends to a datagram socket and hands them to two `splitlogs`
processes of cPanel, as Apache does. `fngx-domlog.service` runs it with the
socket of `fngx-domlog.socket`; it runs until stopped. Not for hand use.

| Option | Meaning |
| --- | --- |
| `-socket FILE` | socket to create when systemd passes none (default `/run/fngx/domlog.sock`) |
| `-splitlogs FILE` | cPanel's `splitlogs` (default `/usr/local/cpanel/bin/splitlogs`) |
| `-dir DIR` | directory of the access logs (default `/etc/apache2/logs/domlogs`) |
| `-user NAME` | account of nginx's worker processes; only its lines and root's are taken (default `fngx-nginx`) |

## `fngx guard`

```
fngx guard [options] apply|remove
```

`apply` lets only nginx's worker processes and root connect to Apache's
internal ports on this server's addresses (iptables and ip6tables); while
the plugin is disabled it removes the rule instead. `remove` removes it.
`fngx-nginx.service` and CSF's `csfpost.sh` run `apply`; `enable` and
`disable` handle the rest ([install.md](install.md#programs-on-the-server)).

Options: `-state` and the common `-settings`, `-root`, `-nginx`, `-pid`,
`-log`, `-crs-dir`, `-modsec-module`, `-modsec-log`.

## `fngx whm`

```
fngx whm cgi [options]
fngx whm job [options] ID
```

The WHM pages ([whm.md](whm.md)). WHM runs `cgi` through the plugin's
wrapper for each request; a page runs `job` in the background for a change
of the server settings or a rebuild of every domain. Not for hand use.

| Option | Meaning |
| --- | --- |
| `-jobs DIR` | directory of the background jobs (default `/var/lib/fngx/whm/jobs`) |
| `-locale DIR` | the admin's language files (default `/etc/fngx/locale`) |
| `-resellers FILE` | cPanel's file of WHM users and their privileges (default `/var/cpanel/resellers`) |
| `-secret FILE` | key of the form tokens, created on first use (default `/var/lib/fngx/whm/secret`) |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.

## `fngx cpanel`

```
fngx cpanel serve -user ACCOUNT [options]
```

The client's pages in cPanel ([cpanel.md](cpanel.md)). cPanel's admin
module runs it as root for each request, with the account from the cPanel
session. Not for hand use.

| Option | Meaning |
| --- | --- |
| `-user ACCOUNT` | the cPanel account, as the admin module gives it |
| `-locale DIR` | the admin's language files (default `/etc/fngx/locale`) |
| `-secret FILE` | key of the client's form tokens (default `/var/lib/fngx/cpanel/secret`) |
| `-slots DIR` | locks that bound concurrent requests (default `/var/lib/fngx/cpanel/slots`) |

Common options: `-settings`, `-root`, `-nginx`, `-pid`, `-log`, `-crs-dir`,
`-modsec-module`, `-modsec-log`, `-source`.
