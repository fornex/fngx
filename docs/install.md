# Installing, enabling and removing

This page is for the administrator of a cPanel & WHM server. It explains how
to install the plugin, how to switch nginx on and off, and how to remove it
(requirements I-1 and I-4 to I-7).

> **Early development.** Servers with Cpnginx cannot be switched yet:
> moving its settings (U-12) is not implemented, and `install` refuses to
> run while Cpnginx is installed.

## In short

```sh
tar xzf fngx-VERSION-linux-amd64.tar.gz
cd fngx-VERSION-linux-amd64
./install.sh -- -check             # only checks the server, changes nothing
./install.sh                       # checks, builds nginx, installs, enables
```

Afterwards, as root:

```sh
fngx disable          # sites served by Apache alone; nginx stopped
fngx enable
fngx install -check   # checks again, for example the firewall
fngx uninstall        # removes the plugin, keeps a backup
```

## What you need

- AlmaLinux 8, 9 or 10, CloudLinux 8, 9 or 10, or Ubuntu 22.04 or 24.04, on
  x86_64 (SPEC section 3).
- cPanel & WHM 134 or later with EasyApache 4 and Apache 2.4
  (`ea-apache24`). An older cPanel gets a warning: it was not tested.
- Apache on ports 80 and 443, as cPanel sets it up.
- None of: ea-nginx, Engintron, LiteSpeed Web Server, Cpnginx, another nginx
  on ports 80 and 443.
- A firewall that keeps Apache's internal ports closed from outside (see
  [Ports and the firewall](#ports-and-the-firewall)).

## Installing

`install.sh` (in the release archive) does three things:

1. runs `fngx install -check -skip-nginx-check` with the options given
   after `--`: the checks below, without changing anything. If a check
   fails, the script stops here. With `-- -check` it only runs the checks;
2. builds nginx with ModSecurity from source with `build/nginx/build.sh`
   (several minutes; [build.md](build.md)). `--skip-build` leaves this out,
   for example when only the program is upgraded;
3. copies the program to `/usr/local/sbin/fngx` and runs `fngx install`
   with the options given after `--`.

Why the build runs in the script and not in the program: the build takes
minutes, installs a compiler and downloads sources, and has its own checks
and log. Keeping it apart lets `fngx install` be repeated (for example after
a failed step) without building again, and keeps the program testable.
`fngx install` only checks that nginx is built and runs.

The cPanel data (accounts, domains, Apache's address) is read from cPanel's
files, as `fngx rebuild` does ([rebuild.md](rebuild.md)). `-source FILE`
replaces it with a fixture file, for tests; such a file must name Apache's
internal ports for `fngx rebuild`, while `install` and `enable` replace the
ports themselves.

### The checks (I-4)

| Check | Result if it fails |
| --- | --- |
| Operating system and version from `/etc/os-release` | error |
| cPanel version from `/usr/local/cpanel/version` | error if missing; warning below 134 |
| `ea-apache24` among the EasyApache 4 packages (`whmapi1 ea4_get_currently_installed_packages`) | error |
| ea-nginx (package `ea-nginx*` or `/etc/nginx/conf.d/ea-nginx.conf`) | error |
| Engintron (`/opt/engintron`, its WHM page, `/usr/local/sbin/engintron`) | error |
| LiteSpeed Web Server (`/usr/local/lsws`) | error |
| Cpnginx (`/etc/cpnginx`, `/usr/bin/nginxctl`, its cPanel scripts) | error |
| Another nginx in `/usr/local/nginx` or running as `nginx.service` | error |
| Leftovers of a removed Cpnginx (see below) | warning or info |
| nginx built at `/opt/fngx/nginx/sbin/nginx` | error |
| Ports 80 and 443 used by anything but Apache | error |
| Apache's planned internal ports used by anything but Apache | error |
| Apache not on ports 80 and 443 in Tweak Settings (another proxy moved it) | error |
| Apache's internal ports open in the firewall | warning |

The PHP packages `ea-phpNN-php-litespeed` and `mod_lsapi` are not
LiteSpeed Web Server and are not reported.

### Leftovers of a removed Cpnginx

Cpnginx's own removal (`install.py remove`) leaves files behind. On the test
server it left an enabled `nginx.service` whose program no longer exists,
`/etc/cron.d/cpnginx-cron`, `/etc/logrotate.d/cpnginx`,
`/etc/ld.so.conf.d/cpnginx-quictls.conf`, `/opt/cpnginx`, `/var/cache/nginx`,
`/var/log/cpnginx.*` and its source directories `/home/cpnginx-*`. The
plugin does not need any of them removed: its nginx runs as
`fngx-nginx.service`, so the name `nginx.service` does not matter.

`install` lists them and touches nothing. With `-clean-cpnginx` it disables
the stale `nginx.service` and moves the cron and logrotate files to
`/var/lib/fngx/cpnginx-leftovers/`. Everything else is only listed; remove it
by hand if you do not need it.

### What install changes

In this order; each step is skipped when it is already done:

1. With `-clean-cpnginx`: the leftovers above.
2. `/etc/tmpfiles.d/fngx.conf`, which creates `/run/fngx` at boot.
3. `/etc/systemd/system/fngx-nginx.service`, then `systemctl daemon-reload`.
4. Every domain that exists now gets **proxy** mode (M-5, I-5): nginx passes
   all its requests to Apache, so the sites keep working as before,
   `.htaccess` included. This happens once, at the first installation;
   domains created later get the default mode (M-4).
5. `/var/lib/fngx/install.json`: what the installer must remember, such as
   Apache's original ports.
6. The cPanel hooks that keep the configuration in line with cPanel (A-2,
   [hooks.md](hooks.md)), with the custom templates directory of
   `-templates` (kept for later installs): the script
   `/usr/local/cpanel/3rdparty/bin/fngx-hook`, the units
   `fngx-queue.path`, `fngx-queue.service`, `fngx-reconcile.timer` and
   `fngx-reconcile.service` (the path unit and the timer are enabled and
   started), and the registrations with `manage_hooks`. This comes after
   step 5, because the hooks do nothing until the state says the existing
   sites have their proxy mode.
7. Enable, described next. `-no-enable` stops before it.

Running `install` again is safe. It is also how to upgrade: it rewrites the
unit if it changed and restarts nginx if its program changed.

## Enabling and disabling (I-6)

`fngx enable`:

1. builds and applies the nginx configuration of every site (nginx is not
   running yet, so nothing changes for visitors; on a large server this
   is the longest step);
2. writes `/etc/apache2/conf.d/fngx-remoteip.conf`, so that Apache takes
   the visitor's address from nginx (see "Visitor address in Apache"
   below), and checks Apache's configuration with `httpd -t`;
3. sets Apache's ports in WHM's Tweak Settings to the internal ports
   (`apache_port`, `apache_ssl_port`) with `whmapi1 set_tweaksetting` and
   rebuilds `httpd.conf` with `/usr/local/cpanel/scripts/rebuildhttpdconf`.
   Apache keeps running on 80 and 443: that script does not restart it;
4. restarts Apache with `/usr/local/cpanel/scripts/restartsrv_httpd`; it now
   listens on the internal ports;
5. starts `fngx-nginx.service` on ports 80 and 443 and enables it at boot;
6. adds nginx to cPanel's service monitor (chkservd).

Between steps 4 and 5 the sites do not answer for a moment: Apache's
restart stops it before it starts on the new ports, then nginx starts. On
the test server (one site, CloudLinux 9) this took 7.6 seconds, measured
with a request every 0.2 s; `disable` took 10 s in all.

`fngx disable` does the reverse: removes nginx from the monitor, stops and
disables `fngx-nginx.service`, removes `fngx-remoteip.conf`, sets Apache's
original ports back and restarts Apache. The sites are then served by Apache alone, as without the
plugin. Settings and generated configuration stay, so `enable` brings
everything back. The cPanel hooks stay too: new domains still get their
settings and configuration, which `enable` puts in front. `enable` uses the internal ports of the last enable unless
`-apache-http-port` or `-apache-https-port` is given. To change them,
`disable` first: while nginx runs, they cannot change.

The operations ignore a lost SSH connection (SIGHUP) and go on to the end.
Ctrl+C stops them and undoes what was done. For long operations on large
servers, `screen` or `tmux` is still a good idea, to see the output.

## Visitor address in Apache (M-6)

Behind nginx every connection to Apache comes from nginx. Without more
configuration Apache's logs (the domlogs, from which cPanel counts
bandwidth and statistics), `REMOTE_ADDR` in scripts and `Require ip` or
`Allow from` in `.htaccess` would all see the server's own address.
`enable` therefore writes `/etc/apache2/conf.d/fngx-remoteip.conf`:

```apache
<IfModule remoteip_module>
    RemoteIPHeader X-Forwarded-For
    RemoteIPInternalProxy 192.0.2.10
</IfModule>
```

- [mod_remoteip](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html)
  replaces the connection's address with the one in the header, but only
  for connections from a trusted proxy. EasyApache 4 installs it with
  Apache, and it cannot be removed
  ([Advanced Apache configuration](https://docs.cpanel.net/ea4/apache/advanced-apache-configuration/)).
- The trusted proxy is Apache's address from the cPanel data, the address
  nginx connects to. A connection to a local address leaves from that same
  address: on the test server, a request sent to nginx from 127.0.0.1 was
  logged by Apache with the main address before this file existed. No
  other host can hand Apache an address, but programs of the accounts on
  the same server can (see "Limits" below).
- The header is `X-Forwarded-For`. nginx appends the address it sees to
  the one the visitor sent ([templates.md](templates.md), "Requests to
  Apache"), and mod_remoteip reads the list from the right and stops at
  the first address that is not a trusted proxy, so a visitor cannot pass
  off another address. A visitor behind Cloudflare is still found: the
  Cloudflare ranges cPanel trusts in `includes/cloudflare.conf` stay
  trusted, and the address before Cloudflare's is taken.
- cPanel's log formats already use `%a` (the visitor address after
  mod_remoteip) in the `httpd.conf` it writes (test server), so the
  domlogs need no change.
- The file is the plugin's own, in the directory EasyApache 4 documents
  for custom configuration (owned by root, mode 0600, `.conf`; same page
  as above). Nothing of the administrator's is edited, and `disable` and
  `uninstall` delete it and restart Apache. The installer state records
  when the file changed and Apache has not been restarted yet, so a run
  killed in between restarts Apache when it is run again.

Checked on the test server (proxy mode, requests to nginx from the server
itself): the domlog and `REMOTE_ADDR` showed `127.0.0.1` and `::1`
instead of the main address; a `.htaccess` with `Require not ip
127.0.0.1` refused the request from 127.0.0.1 and let the one from `::1`
through; `X-Real-IP` and `CF-Connecting-IP` sent by the client were
ignored (so the plugin's header replaces the one in `cloudflare.conf`).

Limits:

- **Accounts on the same server can set any address.** Their scripts,
  cron jobs and CGI programs connect from the server's own addresses too,
  including the trusted one, either straight to Apache's internal port or
  through nginx (whose own address is then trusted as well, so mod_remoteip
  takes the address before it in `X-Forwarded-For`). Such a request can
  pass `Require ip` in another account's `.htaccess`, an application's IP
  allow-list, and write a chosen address into that site's domlog. Before
  `enable` such requests showed the server's address. Cpnginx has the same
  exposure (its leftover file on the test server trusts the main address
  and 127.0.0.1 for `X-Real-IP`). Closing it needs two measures, neither
  of which the plugin takes yet: a firewall rule that lets only nginx's
  user connect to Apache's internal ports (`iptables -m owner`), for the
  direct path; and, for the path through nginx, either a single-value
  header for Apache (`X-Real-IP`, which loses the Cloudflare visitor
  address) or nginx dropping the incoming `X-Forwarded-For` when the
  connection comes from a local address.
- The address is written by `enable`. If the server's main address (or
  Apache's address in Tweak Settings) changes, run `fngx enable` again:
  `rebuild` updates nginx but not this file, and until then Apache logs
  the server's address instead of the visitor's.

Other ways cPanel's documentation describes, and why they were not taken:
a support article for a custom proxy touches `/var/cpanel/no_apache_cloudflare`
and puts the directives in the global Pre VirtualHost include
([support: mod_remoteip](https://support.cpanel.net/hc/en-us/articles/360051107513-How-to-restore-visitors-IP-with-mod-remoteip),
summarised in [discovery/cpanel.md](discovery/cpanel.md), section 6). That
edits a file the administrator owns (WHM > Include Editor) and turns off
cPanel's Cloudflare support; ea-nginx changes cPanel's Apache templates,
which only cPanel's own package can do.

mod_remoteip adds up the trusted proxies of every file, and the last
`RemoteIPHeader` read wins. `install -check`, `install` and `enable`
therefore warn about mod_remoteip directives in the other files of
`/etc/apache2/conf.modules.d/`, `/etc/apache2/conf.d/` and its
`includes/`: trusted proxies (each can give Apache any address) and a
`RemoteIPHeader` that Apache reads after the plugin's file. The test server
has two such files left from before (`380_mod_remoteip.conf` and
`900_mod_cpgninx.conf` in `conf.modules.d`, owned by no package; the second
was created during the Cpnginx installation). They trust 127.0.0.1, `::1`
and the main address, so requests from the server itself could set any
address there; visitors from outside could not.

## Ports and the firewall

While nginx is enabled Apache listens on **9080** (HTTP) and **9443**
(HTTPS) by default, the same ports Cpnginx uses, so a firewall prepared for
Cpnginx already keeps them closed. Apache keeps the addresses cPanel gave it
(`0.0.0.0` by default); only the port changes.

These ports must not be reachable from outside: a request sent straight to
Apache skips nginx, including the blocking of a domain (U-17, decision 30).
The plugin does not change firewall rules. It checks them after `enable` and
on `install -check` and warns:

- **CSF**: the ports must not be in `TCP_IN` and `TCP6_IN` of
  `/etc/csf/csf.conf`. Rules in the `INPUT` and `ALLOWIN` chains of
  `iptables -S` and `ip6tables -S` that accept the ports from any source
  are reported as well, since they open them whatever `TCP_IN` says: a rule
  that accepts everything (the test server has `-A ALLOWIN -j ACCEPT`), a
  rule for a whole interface, or a `--dport`/`--dports` rule covering the
  ports. Rules limited to a source address (`-s`) and other chains are not
  reported. CSF in testing mode (`TESTING = "1"`) is reported.
- **firewalld**: `firewall-cmd --query-port=9080/tcp` must say `no`. Services
  and rich rules are not checked.
- **ufw**: no `ALLOW` rule for the ports or a range containing them in
  `ufw status`.
- No active firewall: a warning that the ports are probably open.

To close them in CSF, remove the ports from `TCP_IN` and `TCP6_IN` and run
`csf -r`.

### Error pages that proxy to the server itself

An Apache include such as

```apache
ErrorDocument 404 /404-custom
ProxyPass /404-custom http://<this server's hostname>/404/
```

sends every 404 back into the same server. It can only work while
something in front of Apache answers that URL itself. With Apache alone on
port 80 (after `disable` or `uninstall`, or after removing another nginx)
each 404 becomes a request to Apache, which answers 404 again, and so on
until every Apache worker waits for itself and no site answers. On the
test server this also happened with this plugin's nginx in front, since
nginx passes the hostname to Apache. Serve such error pages from a local
file (`ErrorDocument 404 /404.html`) or from another host.

## Service and monitoring

nginx runs as `fngx-nginx.service`. The unit tests the configuration before
each start (`nginx -t`), restarts nginx if it crashes and reloads it with
`HUP`; `fngx rebuild` reloads it itself. Logs: `journalctl -u
fngx-nginx.service` and `/var/log/fngx/nginx/`.

cPanel's chkservd watches it too: `/etc/chkserv.d/fngx-nginx` and the line
`fngx-nginx:1` in `/etc/chkserv.d/chkservd.conf`, in the form cPanel
documents for process checks. chkservd restarts nginx with `systemctl` if
its master process is missing and notifies the administrator.

## Removing (I-7)

`fngx uninstall` (or `./install.sh --uninstall`, which also deletes
`/usr/local/sbin/fngx`):

1. disables the plugin as above: the sites are served by Apache on 80 and
   443;
2. removes the cPanel hook registrations, the hook units and script
   ([hooks.md](hooks.md)), so nothing changes the files while they are
   saved;
3. saves `/etc/fngx` (settings and generated configuration) and
   `/var/lib/fngx` (installer state and moved Cpnginx leftovers) in
   `/root/fngx-backup-TIME.tar.gz`, readable by root only;
4. stops and disables the PHP-FPM masters of nginx mode
   (`fngx-php-fpm@<version>.service`, [php-fpm.md](php-fpm.md)) and removes
   their template unit and `/etc/logrotate.d/fngx-php-fpm`; removes the
   chkservd entry, the unit, `/etc/tmpfiles.d/fngx.conf`,
   `/etc/apache2/conf.d/fngx-remoteip.conf` (if disable left it),
   `/run/fngx`, `/var/cache/fngx`, `/opt/fngx`, `/etc/fngx` and
   `/var/lib/fngx`.

What stays: the backup archive, the operation journal `/var/log/fngx/`, and
the compiler and libraries that `build.sh` installed. Cpnginx leftovers
moved by `-clean-cpnginx` are not put back (they are in the archive) and
`nginx.service` stays disabled.

If step 1 fails, nothing is removed. `uninstall` also refuses while Apache
is not on its original ports (or, when the installer state is lost, not on
80 and 443): removing nginx would then leave the sites on no port. If a
removal in step 2 or 4 fails, run `uninstall` again: each removal is repeatable.
While it runs, `rebuild` waits (it takes the same lock).

Settings or configuration moved with `-settings` or `-root` at
installation are saved and removed as well: install records them in
`/var/lib/fngx/install.json`, and uninstall removes only those, never
directories named on its own command line. Such directories must have a
path element `fngx` or `fngx-...` (for example `/srv/fngx-settings`), so a
system directory or an account's home can never become one. The PID file stays in `/run/fngx`
(`-pid` must point there): that is the directory the service creates.

## When something fails

Every operation is a list of steps. When a step fails, the steps already
done are undone in reverse order: Apache gets its ports back, files written
are restored or removed, nginx is stopped. The output shows each step
(`==>`), each undo (`<==`) and the error. If an undo fails too, the message
says so; fix the cause and run the same command again.

Two things are not undone, because they do not affect the sites: the
settings of the existing sites (step 4 of install) and the generated nginx
configuration. A later run reuses them. Apache's original ports stay
recorded in `/var/lib/fngx/install.json` when an undo fails, so `disable`
can still restore them.

Upgrade: the new nginx tests the configuration before it is restarted; if
it rejects it, the old nginx keeps running. If the restart itself fails, the
old binary is already gone, so the sites go back to Apache (as with
`disable`) and the plugin is marked disabled; fix the cause and run
`fngx enable`.

Every step, its result and every undo are written to the journal
`/var/log/fngx/apply.log` (one JSON object per line, `"component":"install"`),
next to the records of `rebuild`.

| Problem | What to do |
| --- | --- |
| `port 80 is used by ...` | Another web server or proxy runs. Remove it or move it. |
| `Apache is set to ... instead of ports 80 and 443` | Something else moved Apache (another proxy). Remove it, or set the ports back in WHM > Tweak Settings. |
| `fngx-nginx.service did not start` | `journalctl -u fngx-nginx.service`; then `fngx rebuild all`. |
| Firewall warning | Close Apache's ports in the firewall. The plugin works, but blocked domains can be reached through Apache. |

## Files

| Path | Content |
| --- | --- |
| `/usr/local/sbin/fngx` | the program |
| `/opt/fngx/` | nginx and libmodsecurity ([build.md](build.md)) |
| `/etc/fngx/settings/` | settings of the server, accounts and domains |
| `/etc/fngx/nginx/` | generated nginx configuration ([rebuild.md](rebuild.md)) |
| `/etc/systemd/system/fngx-nginx.service` | the service |
| `/etc/tmpfiles.d/fngx.conf` | creates `/run/fngx` at boot |
| `/etc/chkserv.d/fngx-nginx` | chkservd service definition |
| `/etc/apache2/conf.d/fngx-remoteip.conf` | mod_remoteip: Apache takes the visitor address from nginx (while enabled) |
| `/var/lib/fngx/install.json` | installer state: installed, enabled, Apache's original and internal ports |
| `/usr/local/cpanel/3rdparty/bin/fngx-hook` | script cPanel runs on account and domain events ([hooks.md](hooks.md)) |
| `/etc/systemd/system/fngx-queue.*`, `fngx-reconcile.*` | queue of hook events and the periodic reconcile |
| `/var/lib/fngx/queue/` | queued hook events |
| `/var/log/fngx/` | operation journal and nginx logs |
| `/var/cache/fngx/` | nginx cache |

## Sources and assumptions

Checked in the cPanel documentation or on the test server (CloudLinux 9.9,
cPanel 134):

- Apache's ports are the Tweak Settings keys `apache_port` and
  `apache_ssl_port`, default `0.0.0.0:80` and `0.0.0.0:443`
  ([Tweak Settings: System](https://docs.cpanel.net/whm/server-configuration/tweak-settings/system/),
  [cpanel.config](https://docs.cpanel.net/knowledge-base/cpanel-product/the-cpanel-config-file/));
  [`set_tweaksetting`](https://api.docs.cpanel.net/specifications/whm.openapi/configurations/cpanel-set_tweaksetting)
  stores a key in `/var/cpanel/cpanel.config`. `whmapi1 get_tweaksetting
  key=apache_port` returns the value (test server).
- `rebuildhttpdconf` rebuilds `httpd.conf` and does not restart Apache;
  `restartsrv_httpd` restarts it (their `--help` on the test server).
  Engintron moves Apache the same way (`set_tweaksetting`, then
  `rebuildhttpdconf`).
- chkservd: a service file in `/etc/chkserv.d/` and a `name:1` line in
  `chkservd.conf` ([TailWatch](https://docs.cpanel.net/knowledge-base/cpanel-product/tailwatch/));
  the process-check form is the one `lfd` and `apache_php_fpm` use on the
  test server.
- The systemd unit follows the
  [nginx wiki example](https://www.nginx.com/resources/wiki/start/topics/examples/systemd/).

Observed on the test server (install, disable, enable, uninstall and
install again, 28 November 2026):

- `set_tweaksetting` and `rebuildhttpdconf` do not restart Apache: the
  systemd journal shows only the restart by `restartsrv_httpd`;
- after `restartsrv_chkservd`, chkservd lists `fngx-nginx` and its process
  check passes (`fngx-nginx [[check command:+]...]` in
  `/var/log/chkservd.log`);
- each `rebuildhttpdconf` may order the DCV rules in `httpd.conf`
  differently, so its checksum changes without a change in meaning.

Assumptions, not yet verified:

- that `restartsrv_httpd` may return before Apache listens: the installer
  waits up to 15 seconds for the new ports;
- that chkservd does not reread `chkservd.conf` without
  `restartsrv_chkservd`;
- that Apache's process is called `apache2` on Ubuntu (it is `httpd` on
  CloudLinux);
- Ubuntu as a whole: the installer was only run against the CloudLinux test
  server;
- the default internal ports, the state directory `/var/lib/fngx`, the
  backup location `/root` and `LimitNOFILE=131072` are proposals of the
  developer.
