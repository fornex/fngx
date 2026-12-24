# Installing, enabling and removing

This page is for the administrator of a cPanel & WHM server. It explains how
to install the plugin, how to switch nginx on and off, and how to remove it
(requirements I-1 and I-4 to I-7).

> **Servers with Cpnginx.** `install` refuses to run while Cpnginx is
> installed. Move its settings and remove it first, in the order of
> [migrate.md](migrate.md).

## In short

As root, with the latest stable release:

```sh
curl -fsSLO https://github.com/fornex/fngx/releases/latest/download/get.sh
bash get.sh -- -check   # only checks the server, changes nothing
bash get.sh             # checks, builds nginx, installs, enables
```

For one exact version from the
[releases page](https://github.com/fornex/fngx/releases), add it to both
commands: `bash get.sh --version v0.1.0 -- -check`, then
`bash get.sh --version v0.1.0`.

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

## Getting a release (I-1, I-3)

Each release on GitHub has these files (VERSION is the tag, for example
`v0.1.0` or `v0.1.0-rc.1`):

| File | Content |
| --- | --- |
| `fngx-VERSION-linux-amd64.tar.gz` | the program, `install.sh`, the nginx build scripts, `README.md` and all of `docs/` |
| `fngx-VERSION-linux-amd64` | the program alone |
| `get.sh` | downloads, checks and installs a release |
| `SHA256SUMS` | SHA-256 checksums of the files above |
| `fngx-VERSION.sigstore.json` | build attestation: proof that the release workflow of this repository built the files from the tag |

The program comes ready-built; only nginx is compiled on the server.

`get.sh` downloads the archive to `/usr/local/src`, checks its SHA-256,
unpacks it there and runs `install.sh`. Its options:

| Option | Meaning |
| --- | --- |
| `--version VERSION` | release to install; without it, the latest release. Pre-releases (`-rc.N`) are never "latest" and need this option. |
| `--dir DIR` | unpack into DIR instead of `/usr/local/src` |
| `--download-only` | download, check and unpack; do not install |
| `--require-attestation` | stop if the attestation cannot be checked |

Everything else goes to `install.sh` unchanged, for example
`bash get.sh --version VERSION --skip-build` or `-- -check`.

If the [GitHub CLI](https://cli.github.com/) (`gh`) is installed, `get.sh`
also checks the attestation with `gh attestation verify`; no GitHub login is
needed. Without `gh` only the checksum is checked, which catches a damaged
download but not files replaced in the release itself. To check the
attestation on another computer, download the archive and
`fngx-VERSION.sigstore.json` there and run:

```sh
gh attestation verify fngx-VERSION-linux-amd64.tar.gz --repo fornex/fngx \
  --bundle fngx-VERSION.sigstore.json --source-ref refs/tags/VERSION \
  --signer-workflow fornex/fngx/.github/workflows/release.yml
```

Without `get.sh`, by hand:

```sh
curl -fsSLO https://github.com/fornex/fngx/releases/download/VERSION/fngx-VERSION-linux-amd64.tar.gz
curl -fsSLO https://github.com/fornex/fngx/releases/download/VERSION/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar xzf fngx-VERSION-linux-amd64.tar.gz
cd fngx-VERSION-linux-amd64
./install.sh -- -check
./install.sh
```

### Upgrading

Run `get.sh` again, the same way as for the first installation: without
`--version` it takes the latest stable release. `install.sh` builds nginx again; `--skip-build` keeps the
nginx already built, for example when the new release does not change
`build/nginx/`. The settings and sites stay as they are (see "What install changes").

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
`/var/log/cpnginx.*` and its source directories `/home/cpnginx-*`. It also
leaves the clients' settings directories `/home/<user>/.cpnginx/`, which
`install` does not list. The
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
   `-templates` (kept for later installs; without it, install creates
   `/etc/fngx/templates` with mode 0700 and records it, and
   `-templates none` keeps the built-in templates only, also for later
   installs; an installation made before this recorded nothing for
   `none`, so its next install creates the directory, which changes
   nothing while it is empty,
   [templates.md](templates.md#custom-templates-t-3)): the script
   `/usr/local/cpanel/3rdparty/bin/fngx-hook`, the units
   `fngx-queue.path`, `fngx-queue.service`, `fngx-reconcile.timer` and
   `fngx-reconcile.service` (the path unit and the timer are enabled and
   started), and the registrations with `manage_hooks`. This comes after
   step 5, because the hooks do nothing until the state says the existing
   sites have their proxy mode.
7. The relay of the requests nginx answers itself into cPanel's access
   logs (N-8, [domlogs.md](domlogs.md)): `fngx-domlog.socket` and
   `fngx-domlog.service`, enabled and started. It is restarted only when
   its units changed or the program was replaced.
8. The WHM plugin ([whm.md](whm.md)): its CGI, template and icon under
   `/usr/local/cpanel/whostmgr/docroot/`, the AppConfig file
   `/var/lib/fngx/whm/fngx.conf`, and `register_appconfig`, which copies it
   to `/var/cpanel/apps/` and reloads cpsrvd. It registers again only when
   a file changed or the registration is missing.
9. The client's section in cPanel ([cpanel.md](cpanel.md)): the admin
   module and the UAPI module of the root path, the page and its styles
   in `/usr/local/cpanel/base/frontend/jupiter/fngx/`, `install.json` and
   the icon in `/var/lib/fngx/cpanel-plugin/`, and `install_plugin` on
   that directory. It registers again only when a file changed.
10. Enable, described next. `-no-enable` stops before it.

Running `install` again is safe. It is also how to upgrade: it rewrites the
unit if it changed and restarts nginx if its program changed.

## Enabling and disabling (I-6)

`fngx enable`:

1. creates the system account `fngx-nginx` (group `nobody`, no home, no
   shell) for nginx's worker processes, if it does not exist (see
   "Programs on the server" below);
2. builds and applies the nginx configuration of every site (nginx is not
   running yet, so nothing changes for visitors; on a large server this
   is the longest step), and gives `/var/cache/fngx` to `fngx-nginx`;
3. writes `/etc/apache2/conf.d/fngx-remoteip.conf`, so that Apache takes
   the visitor's address from nginx (see "Visitor address in Apache"
   below), and checks Apache's configuration with `httpd -t`;
4. sets Apache's ports in WHM's Tweak Settings to the internal ports
   (`apache_port`, `apache_ssl_port`) with `whmapi1 set_tweaksetting` and
   rebuilds `httpd.conf` with `/usr/local/cpanel/scripts/rebuildhttpdconf`.
   cPanel answers the change by queueing its own rebuild of `httpd.conf`
   and a forced restart of Apache (`build_apache_conf` and
   `apache_restart` in queueprocd's queue,
   `/var/cpanel/taskqueue/servers_queue.json`);
5. waits for that restart, until the queue holds no `apache_restart` and
   Apache listens on the internal ports. It restarts Apache itself with
   `/usr/local/cpanel/scripts/restartsrv_httpd` only when the queue cannot
   be read, when the queue is done but Apache is not on the internal
   ports 15 s later, or when the task is still queued after 5 minutes. A
   rollback waits for a queued restart in the same way. A restart of
   its own at the same time as cPanel's raced with it: with 401 domains,
   2 of 6 moves took more than 2 minutes, and in one of them ports 80 and
   443 had no web server all that time (docs/scale.md);
6. starts `fngx-nginx.service` on ports 80 and 443 and enables it at boot;
7. adds the firewall rule that lets only nginx and root connect to Apache's
   internal ports, and with CSF a block in `csfpost.sh` that puts it back
   after `csf -r` (see "Programs on the server");
8. adds nginx to cPanel's service monitor (chkservd).

Between steps 5 and 6 the sites do not answer for a moment: Apache's
restart stops it before it starts on the new ports, then nginx starts. On
the test server (one site, CloudLinux 9) this took 7.6 seconds, measured
with a request every 0.2 s; `disable` took 10 s in all. With 401 domains
port 80 had no web server for 11–14 s at each move (docs/scale.md).

`fngx disable` does the reverse: removes nginx from the monitor, stops and
disables `fngx-nginx.service`, removes the block of `csfpost.sh`, the
firewall rule and `fngx-remoteip.conf`, sets Apache's
original ports back and lets cPanel restart Apache, as in step 5. The sites are then served by Apache alone, as without the
plugin. Settings and generated configuration stay, so `enable` brings
everything back. The cPanel hooks stay too: new domains still get their
settings and configuration, which `enable` puts in front. (On the test
server this did not hold: while disabled, reconcile failed on every run,
defect D4 of [testing/cpnginx-migrate.md](testing/cpnginx-migrate.md), fixed in #75.) `enable` uses the internal ports of the last enable unless
`-apache-http-port` or `-apache-https-port` is given. To change them,
`disable` first: while nginx runs, they cannot change.

While the plugin is disabled, cPanel lists Apache on 80 and 443 again,
the ports nginx takes once enabled. The hooks, the periodic reconcile,
`fngx rebuild`, `fngx domain`, `fngx modsecurity` and the WHM and cPanel
pages therefore render for the internal ports instead, reading the state
when the rebuild starts under its lock: those of the last enable, recorded in
`/var/lib/fngx/install.json` (`apache_internal`), or 9080 and 9443 if
the plugin was never enabled. Apache's `Listen` directives are read with
the same ports moved. The configuration on disk is then the one `enable`
will start nginx with; nginx is stopped, so nothing reloads. `enable`
rebuilds every site with the ports it sets in any case, so a different
`-apache-http-port` or `-apache-https-port` given to it is covered too.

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
  other host can hand Apache an address; the programs of the accounts on
  the same server are kept from it as described in "Programs on the
  server" below.
- A domain on another address than the main one (a dedicated address,
  or a reseller's shared address) has its Apache virtual host on that
  address, so nginx passes it there, with Apache's port. With only the
  destination changed, the connection would leave from that address,
  which Apache does not trust; the vhost therefore sets `proxy_bind` to
  Apache's address, and the trusted proxy stays one address whatever
  addresses WHM adds later. The default server of a dedicated address (a
  request by bare address or an unknown name) passes to Apache on that
  address in the same way, so the visitor gets what Apache answered there
  before nginx: the first virtual host on it. The shared default server
  still passes to the main address: nginx listens on every shared address
  with one socket, and a default server for one of them would take that
  address away from the shared domains' server blocks
  ([request processing](https://nginx.org/en/docs/http/request_processing.html)).
- This needs Apache to listen on the domain's address. With
  `apache_port` set to the main address instead of `0.0.0.0`, cPanel has
  Apache listen on that address and `127.0.0.1` only, while the virtual
  hosts of other addresses stay bound to them, so Apache cannot serve
  those domains at all (on the test server nginx got "connection
  refused", 502). fngx reads the `Listen` lines: for such a domain it
  keeps Apache's own address, where Apache answers with its default page,
  and reports a warning that names the domain and the address
  (`rebuild` output, the log) when the domain is passed to Apache: in
  proxy and hybrid mode, or for its service subdomains, and for HTTPS
  only with a certificate. The same for the default server of such a
  dedicated address. The fix is in Tweak Settings: `0.0.0.0` for the
  Apache ports.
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

### Programs on the server

The programs of the accounts (PHP scripts, cron jobs, CGI) connect from the
server's own addresses, including the one Apache trusts. Without more
measures they could give Apache any visitor address in two ways, pass
`Require ip` in another account's `.htaccess` or an application's IP
allow-list, and write a chosen address into that site's domlog:

- **straight to Apache's internal ports**, with their own
  `X-Forwarded-For`. `enable` adds a firewall rule (chain `FNGX-APACHE`,
  reached from `OUTPUT`, in `iptables` and `ip6tables`) that refuses new
  connections to Apache's internal ports on the server's own addresses
  with a TCP reset, except from root and from `fngx-nginx`, the account
  of nginx's worker processes. The owner match sees who opened the socket
  only for packets of the server's own programs
  ([iptables-extensions](https://ipset.netfilter.org/iptables-extensions.man.html),
  `owner`), which is exactly this traffic. nginx needs an account of its
  own because Apache and nginx both ran as `nobody`, so a rule for
  `nobody` would let through Apache itself (for example a
  `RewriteRule ... [P]` in `.htaccess`) and scripts that run as `nobody`.
  `fngx-nginx` has the group `nobody`, which cPanel gives read access to
  the document roots and which owns the PHP-FPM sockets
  ([php-fpm.md](php-fpm.md)). Root stays allowed: cPanel's chkservd checks
  Apache on its internal port as root. Rules from outside are the server
  firewall's job (see "Ports and the firewall").
- **through nginx**, with their own `X-Forwarded-For`, which nginx used to
  pass on with the connection address appended; that address is trusted,
  so Apache took the one before it. nginx now gives Apache only the
  connection address when it is one of the server's own (the loopback
  networks, the addresses `whmapi1 listips` lists and Apache's address),
  and, for a connection from a Cloudflare range that cPanel trusts in
  `includes/cloudflare.conf`, `CF-Connecting-IP` followed by Cloudflare's
  address instead of the header Cloudflare passed on. Cloudflare appends
  to the `X-Forwarded-For` it is sent, so without this an account could go
  through a Cloudflare zone of its own and have the server's address
  trusted in the middle of the list. Details: [templates.md](templates.md),
  "Requests to Apache".

CSF flushes all rules when it starts or restarts (`csf -r`) and then runs
one `csfpost.sh`: `/usr/local/csf/bin/csfpost.sh` if it exists, else
`/etc/csf/csfpost.sh` (CSF's `readme.txt`, section 17, and `/usr/sbin/csf`
v14.24 on the test server). `enable` adds a block between
`# BEGIN fngx (M-6) ...` and `# END fngx` to the one CSF runs (and removes
one left in the other), or creates `/usr/local/csf/bin/csfpost.sh` with
only that block. The block runs `fngx guard apply`, which puts the rule
back, as the first rule of `OUTPUT`, for the ports of the last enable.
`fngx-nginx.service` runs it too before nginx starts (its failure does not
stop nginx), which covers a reboot on servers without CSF. While the
plugin is disabled, `guard apply` removes the rule instead. `disable` and
`uninstall` remove the rule and the block from both files (and a file if
nothing else is in it); a block whose `# END` line was deleted stops them
with an error instead of removing the lines after it. `uninstall` also
removes `fngx-nginx` if `enable` created it. `fngx guard remove` removes
the rule by hand.

`enable` adds the rule only after nginx runs with `fngx-nginx`: after the
reload it waits up to 30 seconds for the workers that still run as
`nobody` to finish (long downloads or WebSocket connections may keep one
longer; its open connections to Apache are not affected), then gives
`/var/cache/fngx` to `fngx-nginx`. `fngx guard apply` refuses while the
live nginx configuration does not run its workers as `fngx-nginx`, since
the rule would then cut nginx off from Apache. `rebuild` uses `fngx-nginx`
once the account exists and `nobody` before. When the kernel has IPv6,
`ip6tables` is required. `install -check` warns when the rule (or its
place at the top of `OUTPUT`) or the block is missing while nginx is
enabled.

Checked on the test server (CloudLinux 9.9, CSF v14.24, iptables 1.8.10
nf_tables, proxy mode), with requests sent as a cPanel account to a page
showing `REMOTE_ADDR`. Before: straight to `main-address:9080` with
`X-Forwarded-For: 198.51.100.7`, and through nginx on the main address,
127.0.0.1 and `::1`, the forged address was taken. After `enable`: the
connections to 9080 on the main address, 127.0.0.1 and `::1` were refused
(curl exit code 7), also as `nobody`, while root and chkservd still
reached Apache; through nginx `REMOTE_ADDR` was the address the account
connected from (main address, 127.0.0.1, `::1`), also with a forged
Cloudflare-style list or `CF-Connecting-IP`. A visitor from outside with
forged `X-Forwarded-For` or `CF-Connecting-IP` was recorded with its own
address. After `fngx guard remove`, running `csfpost.sh` put the rule back
as the first `OUTPUT` rule in iptables and ip6tables.

The server's addresses and the Cloudflare ranges are read at every
rebuild; the periodic reconcile ([hooks.md](hooks.md)) brings in a change
of `includes/cloudflare.conf` within about a quarter of an hour. Entries of that file that
are not addresses or ranges (mod_remoteip also takes host names) are left
out.

## Ports and the firewall

While nginx is enabled Apache listens on **9080** (HTTP) and **9443**
(HTTPS) by default, the same ports Cpnginx uses, so a firewall prepared for
Cpnginx already keeps them closed. Apache keeps the addresses cPanel gave it
(`0.0.0.0` by default); only the port changes.

These ports must not be reachable from outside: a request sent straight to
Apache skips nginx, including the blocking of a domain (U-17, decision 30).
The plugin does not change the rules for incoming traffic (its own rule
covers only connections from programs on the server, see "Programs on the
server"). It checks them after `enable` and on `install -check` and warns:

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
nginx passes the hostname to Apache. While this plugin's nginx is in front,
your own `hostname.conf.tmpl` can answer these URLs
([templates.md](templates.md#example-a-landing-page-and-error-pages)); after
`disable` or `uninstall` the loop comes back. To rule it out, serve such error pages from a local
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
   saved, then the units of the access log relay
   ([domlogs.md](domlogs.md)), then unregisters the WHM plugin (`unregister_appconfig`) and
   removes its files ([whm.md](whm.md)), then the cPanel section
   (`uninstall_plugin`, [cpanel.md](cpanel.md));
3. saves `/etc/fngx` (settings and generated configuration) and
   `/var/lib/fngx` (installer state and moved Cpnginx leftovers) in
   `/root/fngx-backup-TIME.tar.gz`, readable by root only;
4. stops and disables the PHP-FPM masters of nginx mode
   (`fngx-php-fpm@<version>.service`, [php-fpm.md](php-fpm.md)) and removes
   their template unit and `/etc/logrotate.d/fngx-php-fpm`; removes the
   chkservd entry, the unit, `/etc/tmpfiles.d/fngx.conf`,
   `/etc/apache2/conf.d/fngx-remoteip.conf`, the firewall rule and the block
   of `csfpost.sh` (if disable left them), the account `fngx-nginx` (if
   `enable` created it),
   `/run/fngx`, `/var/cache/fngx`, `/opt/fngx`, `/etc/fngx` and
   `/var/lib/fngx`.

A removed unit that had failed (for example a reconcile that failed
while the plugin was disabled) keeps systemd's "failed" state until the
next boot; uninstall clears it with `systemctl reset-failed`, so
`systemctl --failed` does not list units that no longer exist.

What stays: the backup archive, `/var/log/fngx/` (the operation journal and
the logs of nginx, ModSecurity and the PHP-FPM masters of nginx mode), and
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
are restored or removed (with the directories the run created for them,
while they are empty), nginx is stopped. When an upgrade registered the
changed files of the WHM plugin or of the cPanel section again, the undo
puts the old files back and registers them again, so WHM and cPanel keep
the plugin of the version left installed. The output shows each step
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
| `/etc/systemd/system/fngx-domlog.socket`, `fngx-domlog.service`, `/run/fngx/domlog.sock` | the relay into cPanel's access logs ([domlogs.md](domlogs.md)) |
| `/var/lib/fngx/queue/` | queued hook events |
| `/usr/local/cpanel/whostmgr/docroot/cgi/fngx/`, `templates/fngx/`, `addon_plugins/fngx.png` | the WHM plugin ([whm.md](whm.md)) |
| `/var/lib/fngx/whm/` | its AppConfig file, the key of its form tokens and its background jobs |
| `/var/cpanel/perl/Cpanel/Admin/Modules/Fngx/Client.pm`, `/usr/local/cpanel/Cpanel/API/Fngx.pm`, `/usr/local/cpanel/base/frontend/jupiter/fngx/` | the client's section in cPanel ([cpanel.md](cpanel.md)) |
| `/var/lib/fngx/cpanel-plugin/` | its `install.json` and icon, given to `install_plugin` |
| `/var/lib/fngx/cpanel/` | the key of its form tokens and the locks of concurrent requests |
| `/var/log/fngx/` | operation journal and nginx logs |
| `/var/cache/fngx/` | nginx cache, owned by `fngx-nginx` |
| `/usr/local/csf/bin/csfpost.sh` or `/etc/csf/csfpost.sh` | with CSF: the block that puts back the rule for Apache's internal ports (while enabled) |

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

- `rebuildhttpdconf` does not restart Apache. `set_tweaksetting` of
  `apache_port` does, through queueprocd: right after the call,
  `servers_queue.json` holds `build_apache_conf` and
  `apache_restart --force`; queueprocd started the restart about 6 s
  later, and Apache listened on the new ports about 13 s after the change
  (8 December 2026, with 401 domains). The note of 28 November said that
  it did not;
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
