# fngx

Free, open-source nginx plugin for cPanel/WHM servers.

> **Status: early development. Do not install it on production servers.**
> The features below work and were checked on a cPanel test server and in
> containers ([docs/testing](docs/testing)).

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

Also included:

- **Cache**: proxy cache for proxy and hybrid mode, FastCGI cache for
  nginx mode, off until the admin allows it
  ([docs/cache.md](docs/cache.md)).
- **Firewall**: request and connection limits, filters for common attacks,
  and blocked addresses per server or per domain
  ([docs/firewall.md](docs/firewall.md)).
- **ModSecurity 3** with the [OWASP Core Rule Set](https://coreruleset.org/),
  per domain, off after installation
  ([docs/modsecurity.md](docs/modsecurity.md)).
- **WHM pages** for the admin: server defaults and which settings clients
  may change, every domain's settings, templates, services and logs
  ([docs/whm.md](docs/whm.md)).
- **cPanel page** for clients: the settings of their own domains that the
  admin leaves to them ([docs/cpanel.md](docs/cpanel.md)).
- **Command-line tool** `fngx`: install, enable and disable, rebuild,
  PHP versions, cache purge, ModSecurity, blocked addresses, templates,
  logs and more ([docs/cli.md](docs/cli.md)).
- **Automatic updates from cPanel**: new, changed and removed accounts,
  domains and certificates are applied through cPanel hooks
  ([docs/hooks.md](docs/hooks.md)).
- **Migration from Cpnginx**: its settings move into fngx
  ([docs/migrate.md](docs/migrate.md)).

Not done yet, among others: buttons to purge the cache in WHM and cPanel
(the command line does it), choosing a domain's application template in
WHM (the client does it in cPanel), WHM pages for account settings,
php.ini lists and domain states, and requests nginx answers itself in
cPanel's access logs.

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

## Documentation

- [Administrator's guide](docs/admin-guide.md): install, choose modes,
  PHP, cache, security, clients' rights, upgrade, remove, troubleshooting.
- [Guide for website owners](docs/user-guide.md): the cPanel page and what
  each mode means for a site.
- [Command-line reference](docs/cli.md): every `fngx` command and option.
- [Templates](docs/templates.md): how the nginx configuration is
  generated, and the variables and helpers of custom templates.
- Reference pages for each part: [install](docs/install.md),
  [WHM](docs/whm.md), [cPanel](docs/cpanel.md), [rebuild](docs/rebuild.md),
  [PHP-FPM](docs/php-fpm.md), [cache](docs/cache.md),
  [firewall](docs/firewall.md), [ModSecurity](docs/modsecurity.md),
  [domain states](docs/domain-state.md), [cPanel hooks](docs/hooks.md),
  [migration from Cpnginx](docs/migrate.md), [respdiff](docs/respdiff.md),
  [scale](docs/scale.md), [building nginx](docs/build.md),
  [releases](docs/releases.md).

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
