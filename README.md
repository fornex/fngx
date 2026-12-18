# fngx: nginx for cPanel/WHM, a free Cpnginx alternative

fngx is a free, open-source nginx plugin for cPanel/WHM servers and an
alternative to the commercial Cpnginx plugin. It runs nginx on a cPanel
server in three modes per domain (reverse proxy, hybrid, or nginx with
PHP-FPM) and adds a cache, a firewall and ModSecurity. On a server that
runs Cpnginx it moves most settings over and reports what it could not
move.

- [What it does](#what-it-does)
- [fngx as a Cpnginx alternative](#fngx-as-a-cpnginx-alternative)
- [Requirements](#requirements)
- [Installing](#installing): nginx on a cPanel/WHM server, step by step
- [Questions and answers](#questions-and-answers)
- [Documentation](#documentation)

## What it does

fngx puts [nginx](https://nginx.org/) in front of the Apache web server on
a cPanel/WHM server. nginx takes ports 80 and 443, where visitors connect.
Apache moves to internal ports (9080 and 9443 by default) that only nginx
uses. Each domain runs in one of three modes:

| Mode | Static files (images, CSS, JS) | PHP and other dynamic pages | `.htaccess` |
| --- | --- | --- | --- |
| **proxy** | Apache | Apache | works |
| **hybrid** | nginx | Apache | ignored for static files |
| **nginx** | nginx | PHP-FPM | ignored |

- **proxy**: nginx passes every request to Apache. Sites behave as before.
  After installation every existing domain is in this mode.
- **hybrid**: nginx serves static files itself. `.htaccess` rules (deny,
  password protection, rewrites) do not apply to those files.
- **nginx**: Apache is not used. PHP runs in PHP-FPM (a separate PHP
  service) as the domain owner. Each domain picks its PHP version from the
  PHP versions installed with EasyApache 4, or alt-php on CloudLinux.
  Rewrite rules come from an application template (WordPress, WordPress
  multisite, Joomla, Drupal, Laravel, React, OpenCart, or your own), not
  from `.htaccess`.

Apache and its logs still see the visitor's real address, also behind
Cloudflare. Scripts of other accounts on the server cannot fake it.

Also included:

- **Cache**: nginx keeps copies of pages and serves them without asking
  Apache or PHP again. Off until the admin allows it ([docs/cache.md](docs/cache.md)).
- **Firewall**: request and connection limits, filters for common attacks,
  blocked addresses per server or per domain
  ([docs/firewall.md](docs/firewall.md)).
- **ModSecurity 3** with the [OWASP Core Rule Set](https://coreruleset.org/),
  per domain, off after installation
  ([docs/modsecurity.md](docs/modsecurity.md)).
- **WHM pages** for the admin: server defaults, what clients may change,
  every domain's settings, templates, services and logs
  ([docs/whm.md](docs/whm.md)).
- **cPanel page** for clients: the settings of their own domains that the
  admin leaves to them ([docs/cpanel.md](docs/cpanel.md)).
- **Command-line tool** `fngx` for everything above and more
  ([docs/cli.md](docs/cli.md)).
- **Follows cPanel**: new, changed and removed accounts, domains and
  certificates are applied automatically (cPanel tells fngx through hooks)
  ([docs/hooks.md](docs/hooks.md)).
- **Migration from Cpnginx**: its settings move into fngx
  ([docs/migrate.md](docs/migrate.md)).

Not done yet: buttons to purge the cache in WHM and cPanel (the command
line does it), and WHM pages for account settings, php.ini lists and
domain states.

## fngx as a Cpnginx alternative

fngx was written as an alternative to Cpnginx on cPanel/WHM servers.

- **Free and open source.** Cpnginx is a commercial product. fngx costs
  nothing, and its source is in this repository under GPL-3.0-or-later.
- **The same three modes.** proxy, hybrid and nginx work per domain, as
  the Cpnginx documentation describes them.
- **What fngx covers.** A PHP version per domain with PHP-FPM, cache,
  firewall, application templates, WHM pages for the admin and a cPanel
  page for clients.
- **Migration.** `fngx migrate cpnginx` reads the settings of Cpnginx,
  writes them as fngx settings, and prints a report of everything it
  could not move or that will behave differently. Some settings are not
  moved; [docs/migrate.md](docs/migrate.md) lists them. Run
  `fngx migrate -dry-run cpnginx` first to see the report without
  changing anything.
- **Independent code.** fngx is written independently, from public
  documentation and from the behaviour and data files observed on a test
  server. It contains no Cpnginx code or templates.

fngx and Cpnginx cannot run on one server at the same time. How to switch
a server, with the downtime measured on a test server:
[Moving from Cpnginx](docs/migrate.md).

## Requirements

- AlmaLinux 8, 9 or 10, CloudLinux 8, 9 or 10, or Ubuntu 22.04 or 24.04,
  on x86_64.
- cPanel & WHM 134 or later, with EasyApache 4 and Apache 2.4.
- Apache on ports 80 and 443, as cPanel sets it up.
- No other web server or proxy in front of Apache: not ea-nginx,
  Engintron, LiteSpeed Web Server, Cpnginx or another nginx.
- A firewall that keeps Apache's internal ports (9080 and 9443 by
  default) closed from outside.

Details: [What you need](docs/install.md#what-you-need). Test reports:
[docs/testing](docs/testing).

## Installing

All commands run as root on the server. Installation takes several
minutes, because nginx is built on the server. The sites keep working;
they stop answering for a few seconds when Apache moves to its internal
ports. Make a backup or snapshot of the server first, as before any
large change. Run the commands inside `screen` or `tmux`, so you can see
the output again if the SSH connection drops.

**1. Log in as root over SSH.**

```sh
ssh root@192.0.2.10
```

Put your server's address in place of `192.0.2.10`.

**2. Know what is already on the server.** fngx cannot run next to
another nginx or proxy. The check in step 4 finds ea-nginx, Engintron,
LiteSpeed Web Server and Cpnginx; remove them before you install.

If the server runs Cpnginx, move its settings first. Do step 3, then
download and unpack the release without installing it:

```sh
bash get.sh --download-only
```

The last line names the folder with the program. Go there with `cd` and
follow [docs/migrate.md](docs/migrate.md) instead of steps 4 to 7.

**3. Download `get.sh`.**

```sh
cd /root
curl -fsSLO https://github.com/fornex/fngx/releases/latest/download/get.sh
```

`get.sh` downloads a release and checks its SHA-256 checksum. Then it
unpacks it into `/usr/local/src` and runs the installer.

Without options it takes the latest stable release. Test versions
(pre-releases, such as `v0.1.0-rc.1`) are never taken unless you name
them.

To install one exact version, add `--version` with its tag from the
[releases page](https://github.com/fornex/fngx/releases). For example:
`bash get.sh --version v0.1.0`. Use the same tag in both commands of
step 4. Without it, a release published between the two commands would
be installed without being checked.

**4. Check the server, then install.** The check changes nothing:

```sh
bash get.sh -- -check
```

`get.sh` first prints its own steps, each starting with `==>`. Then comes
the check: a line `installed: false, enabled: false`, and one line per
finding, starting with a level:

- `error`: installation would stop. Fix it first; a `fix:` line under it
  often says how.
- `warning`: installation goes on, but read it. A common one: Apache's
  internal ports are open in the firewall. Close them, or visitors can
  reach Apache directly and skip nginx (including a blocked domain).
  How: [Ports and the firewall](docs/install.md#ports-and-the-firewall).
- `info`: only a description of the server.

When there are no errors, install:

```sh
bash get.sh
```

This builds nginx, gives every existing domain proxy mode, moves Apache to
its internal ports and starts nginx. The last line is
`fngx install: done`. If a step fails, the error is printed and Apache
goes back to ports 80 and 443. Fix the cause and run the same command
again.

**5. See that it works.**

```sh
fngx status                          # the state of fngx and nginx
systemctl status fngx-nginx.service  # the nginx service: "active (running)"
fngx install -check                  # the checks again, for example the firewall
```

In the output of `fngx status`, the `nginx:` line should say
`running (pid ...)`, and the `pending:` line `no` (no change is waiting
to be applied).

Then open a few of your sites in a browser. They should look as before.

**6. Open the pages.**

- WHM: **Plugins » Fornex NGX**. Here you set server defaults, the mode of
  each domain, and what clients may change.
- cPanel: group **Domains**, item **nginx**. Each client sees the settings
  of their own domains. The item is the feature **nginx** in **WHM »
  Packages » Feature Manager**.

Next steps (modes, PHP versions, cache, security): the administrator's
guide under [Documentation](#documentation).

**7. Switch it off, or remove it.**

```sh
fngx disable    # Apache alone on ports 80 and 443; nginx stopped; settings kept
fngx enable     # nginx in front again
fngx uninstall  # removes the plugin; settings saved in /root/fngx-backup-*.tar.gz
```

`disable` is also the quickest way back to Apache alone if nginx causes a
problem. Both `disable` and `uninstall` restart Apache, so the sites do not
answer for a few seconds. `uninstall` keeps the program
`/usr/local/sbin/fngx` and the logs in `/var/log/fngx/`; delete them by
hand if you no longer need them.

To upgrade later, run steps 3 and 4 again: they take the newest stable
release. Settings and sites stay as they are. All options, checks and
files: [docs/install.md](docs/install.md).

## Questions and answers

### Is fngx a free alternative to Cpnginx?

Yes. fngx is free and open source (GPL-3.0-or-later). It has the same
three modes per domain and moves most settings of a server that runs
Cpnginx, with a report of what it could not move. See [fngx as a Cpnginx alternative](#fngx-as-a-cpnginx-alternative).

### How do I move a server from Cpnginx to fngx?

Download the fngx release without installing it
(`bash get.sh --download-only`). Run `./fngx migrate cpnginx` there: it
backs up the Cpnginx settings and writes them as fngx settings. Then
remove Cpnginx and install fngx. Every step:
[Moving from Cpnginx](docs/migrate.md).

### How do I install nginx on a cPanel/WHM server?

Download `get.sh`, check the server with `bash get.sh -- -check`, then
run `bash get.sh`. See [Installing](#installing).

### Will my sites change after nginx is installed on cPanel?

The sites stop answering for a few seconds during installation. After
that they behave as before: on a server without earlier fngx settings
every existing domain starts in proxy mode, where nginx passes each
request to Apache and `.htaccess` works as before. You move domains to
hybrid or nginx mode one by one, when you choose to. On a server moved
from Cpnginx the domains keep the modes they had there.

### Does it work on CloudLinux?

Yes: CloudLinux 8, 9 and 10. In nginx mode a domain can use alt-php
versions. Other systems: [Requirements](#requirements).

### Can fngx run together with ea-nginx, Engintron or LiteSpeed Web Server?

No. fngx needs to be the only web server or proxy in front of Apache.
Remove the other one first; the check before installation finds it.

### How do I go back to Apache alone?

`fngx disable` stops nginx and puts Apache back on ports 80 and 443; the
settings are kept. `fngx uninstall` removes the plugin.

## Documentation

- [Administrator's guide](docs/admin-guide.md): everyday tasks, upgrade,
  logs, troubleshooting.
- [Guide for website owners](docs/user-guide.md): the cPanel page and what
  each mode means for a site.
- Reference: [templates](docs/templates.md), [rebuild](docs/rebuild.md),
  [PHP-FPM](docs/php-fpm.md), [domain states](docs/domain-state.md),
  [billing SSH key](docs/domain-ssh.md), [access logs](docs/domlogs.md), [respdiff](docs/respdiff.md),
  [scale](docs/scale.md), [building nginx](docs/build.md),
  [releases](docs/releases.md).

## Building from source

You need [Go](https://go.dev/dl/) (the version in `go.mod`) and `make`.
`make check` also needs [golangci-lint](https://golangci-lint.run/), the
version that `.github/workflows/ci.yml` installs.

```sh
make check        # formatting, go vet, golangci-lint, tests; CI runs the same
make fmt          # format the Go files with gofmt; hidden directories are skipped
make test         # run tests only
make build-linux  # build bin/fngx-linux-amd64
```

## License

[GNU General Public License v3.0](LICENSE) or (at your option) any
later version. SPDX identifier: `GPL-3.0-or-later`.

This project is not affiliated with or endorsed by the nginx, cPanel,
or Cpnginx projects or their owners. Their names are used only to
describe what this software works with.
