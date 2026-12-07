# fngx

Free, open-source nginx plugin for cPanel/WHM servers.

> **Status: early development. Do not install it on production servers.**
> Nothing here is ready to use yet.

## What it does

fngx puts [nginx](https://nginx.org/) in front of your websites on a
cPanel/WHM server. Each domain can run in one of three modes:

| Mode | Static files (images, CSS, JS) | PHP and other dynamic pages | `.htaccess` |
| --- | --- | --- | --- |
| **proxy** | Apache | Apache | works |
| **hybrid** | nginx | Apache | ignored for static files |
| **nginx** | nginx | PHP-FPM | ignored |

- **proxy** changes the least: nginx passes every request to Apache, so
  your sites behave as before.
- **hybrid**: nginx serves static files itself. `.htaccess` rules
  (deny, password protection, rewrites) do not apply to those files.
- **nginx**: Apache is not used for the domain. PHP runs in a PHP-FPM
  pool of the domain owner, with the PHP version chosen per domain
  (EasyApache 4 packages, and alt-php on CloudLinux).
  Rewrite rules come from an application template (WordPress,
  WordPress multisite, Joomla, Drupal, Laravel, React, OpenCart, or the
  administrator's own), not from `.htaccess`.

Apache and its logs see the visitor's real address, also behind
Cloudflare, and scripts of other accounts on the same server cannot
pass off another one.

ModSecurity 3 with the [OWASP Core Rule Set](https://coreruleset.org/)
can be switched on per domain; it is off after installation, and the rule
set is downloaded and verified by `fngx modsecurity crs install` or from
the WHM ModSecurity page ([docs/modsecurity.md](docs/modsecurity.md)).

In WHM, the admin sets the server defaults, the firewall and ModSecurity
(with its rule set and audit log), decides
which settings accounts and clients may change, blocks addresses, changes
the mode, PHP version, cache, proxy values, firewall, modules and own
nginx rules of each domain, rebuilds every domain, reloads or restarts
nginx and PHP-FPM, edits the vhost and application templates, and reads
the server's and each domain's logs ([docs/whm.md](docs/whm.md)).

Planned features: request limits and blocking, proxy and FastCGI caching,
the rest of the WHM pages and the cPanel pages, a command-line tool, and
automatic migration from Cpnginx.

## Planned targets

- cPanel & WHM with EasyApache 4
- AlmaLinux, CloudLinux, or Ubuntu on x86_64

Tested versions will be listed with the first release.

## Installing

As root on the server, with a version from the
[releases page](https://github.com/fornex/fngx/releases):

```sh
curl -fsSLO https://github.com/fornex/fngx/releases/download/VERSION/get.sh
bash get.sh --version VERSION -- -check   # only checks the server
bash get.sh --version VERSION             # installs or upgrades
```

Details: [docs/install.md](docs/install.md). How releases are made and
checked: [docs/releases.md](docs/releases.md). How long rebuilds take with
10 000 domains, and `fngx bench` to measure it on a server:
[docs/scale.md](docs/scale.md).

## Building from source

You need [Go](https://go.dev/dl/) (the version in `go.mod`) and `make`.

```sh
make test         # run tests
make build-linux  # build bin/fngx-linux-amd64
```

## License

[GNU General Public License v3.0](LICENSE) or (at your option) any
later version. SPDX identifier: `GPL-3.0-or-later`.

This project is not affiliated with or endorsed by the nginx, cPanel,
or Cpnginx projects or their owners. Their names are used only to
describe what this software works with.
