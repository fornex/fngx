# Administrator's guide

This guide is for the administrator of a cPanel & WHM server with fngx. It
goes through the usual tasks in short steps and links the pages with the
details. Every command runs as root. All commands and options:
[cli.md](cli.md).

## What fngx does

fngx puts nginx in front of Apache. nginx takes ports 80 and 443, and
Apache moves to internal ports (9080 and 9443 by default). Each domain has
one of three modes:

| Mode | Static files | PHP and other dynamic pages | `.htaccess` |
| --- | --- | --- | --- |
| **proxy** | Apache | Apache | works as before |
| **hybrid** | nginx | Apache | not used for static files |
| **nginx** | nginx | PHP-FPM, without Apache | not used at all |

The settings are kept in three layers: server, account and domain. A value
set on a lower layer wins, unless the server locks it. For each setting the
server also says who may change it: only you, or the client too
([whm.md](whm.md#server-settings-u-1)).

Every change, from WHM, cPanel or the command line, goes the same way: the
new configuration is generated, tested with `nginx -t`, switched in, and
nginx reloads. When the test fails, the change is undone and the old
configuration keeps running ([rebuild.md](rebuild.md)).

## Install and check

1. Read [install.md](install.md#what-you-need): supported systems, and what
   must not be installed (ea-nginx, Engintron, LiteSpeed, Cpnginx). On a
   server with Cpnginx, follow [Move from Cpnginx](#move-from-cpnginx)
   instead.
2. Check the server; this changes nothing:

   ```sh
   curl -fsSLO https://github.com/fornex/fngx/releases/latest/download/get.sh
   bash get.sh -- -check
   ```

3. Install. This builds nginx (several minutes), gives every existing site
   proxy mode, so the sites behave as before, and starts nginx:

   ```sh
   bash get.sh
   ```

4. Check the result:

   ```sh
   fngx status                         # nginx runs, no reload pending
   fngx install -check                 # the checks again, e.g. the firewall
   systemctl status fngx-nginx.service
   ```

5. Close Apache's internal ports (9080, 9443) to the outside in your
   firewall, if `install -check` warns about them. A request sent straight
   to Apache skips nginx, including the blocking of a domain
   ([install.md](install.md#ports-and-the-firewall)).

The plugin appears in WHM under **Plugins** as **Fornex NGX**, and in
cPanel as **nginx** in the **Domains** group.

## Switch nginx off and on

```sh
fngx disable    # Apache alone on ports 80 and 443; nginx stopped
fngx enable     # nginx in front again
```

The settings stay while the plugin is disabled. Both commands restart
Apache, so the sites do not answer for some seconds
([install.md](install.md#enabling-and-disabling-i-6)). `fngx disable` is
also the quickest way back to Apache alone when nginx causes a problem.

## Choose the mode of a domain

In WHM: **Plugins » Fornex NGX**, page **Domains**, open the domain, tab **General**,
field **Mode**. The change is applied at once.

- **proxy** is the safe choice: the site works as without nginx.
- **hybrid** makes static files faster. Rules in `.htaccess` (password
  protection, `deny`, rewrites) do not apply to the files nginx serves.
  Which extensions count as static is a server setting
  ([templates.md](templates.md#static-files-in-hybrid-mode-m-7)).
- **nginx** does not use Apache for the domain. `.htaccess` is ignored
  completely; rewrite rules come from an application template
  (WordPress, Joomla, Drupal, Laravel, OpenCart, React, or your own),
  chosen in the field **Application template** on the same tab
  ([templates.md](templates.md#application-templates-t-2)). The domain's
  PHP version must be set up first (next section).

Before you switch a site to hybrid or nginx, check what its `.htaccess`
does. To compare how a site answers before and after, use
`fngx respdiff` ([respdiff.md](respdiff.md)).

New domains get the server's default mode when cPanel creates them. The
default is in **Server settings**; changing it does not switch existing
domains.

## PHP versions for nginx mode

In nginx mode PHP runs in a PHP-FPM pool of the domain's owner. Each PHP
version a domain uses must be set up once:

```sh
fngx php list                # installed and set-up versions
fngx php add ea-php83        # one version (install the package first)
fngx php add -installed      # every installed version
```

Without a choice of its own, a domain uses the version cPanel's MultiPHP
gives it. A domain whose version is not set up is not changed: it keeps its
current configuration and the rebuild reports
`PHP version ... is not set up`. php.ini values, pool sizes and CloudLinux
details: [php-fpm.md](php-fpm.md).

## Cache

The cache is off after installation.

1. In **Server settings**, group **Cache**, allow the kinds you want: **Allow
   the proxy cache** (proxy and hybrid mode) and **Allow the FastCGI
   cache** (nginx mode).
2. Switch **Cache of the domain** on per domain, or let clients do it on
   their cPanel page (they may by default).

Requests with a login or session cookie of common applications
(WordPress, WooCommerce, Joomla, Drupal, OpenCart, Laravel) are never
cached. Do not switch the cache on for sites that show different pages
to different visitors without such a cookie, for example pages protected
by `.htaccess` with `Require ip` ([cache.md](cache.md#what-is-never-cached-c-7)).

To empty the cache of a domain:

```sh
fngx cache purge example.com
```

There is no purge button in WHM or cPanel yet. Responses show
`X-Cache-Status` (`HIT`, `MISS`, `BYPASS` ...), which helps to check that
the cache works.

## ModSecurity

ModSecurity with the OWASP Core Rule Set is off after installation:

```sh
fngx modsecurity crs install          # download, verify and test the rule set
fngx modsecurity allow on             # allow ModSecurity on the server
fngx modsecurity set on example.com   # switch it on for one domain
```

Start with `fngx modsecurity engine detection_only server` if you want to
see what the rules find before they block anything. The WHM page
**ModSecurity** does the same and shows the audit log, with a button to
remove a rule that blocks a good request. Details:
[modsecurity.md](modsecurity.md).

## Firewall and blocking

- **Request limits and filters** (requests per visitor, methods, bad user
  agents, SQL injection signatures ...): WHM page **Firewall** for the
  server defaults, tab **Firewall** of a domain for its own values. All
  are off after installation ([firewall.md](firewall.md)).
- **Block addresses** on every domain, or on one domain:

  ```sh
  fngx firewall deny add 192.0.2.7 198.51.100.0/24
  fngx firewall deny add -domain example.com 203.0.113.9
  fngx firewall deny list -search 192.0.2.7
  ```

  or the page **Blocked addresses** in WHM.
- **Block a whole domain** (for example an unpaid one) or limit its
  requests; this is meant for billing systems:

  ```sh
  fngx domain block on example.com
  fngx domain limit on example.com
  fngx domain state example.com
  ```

  See [domain-state.md](domain-state.md). To give the billing system an
  SSH key that can run only these commands, see
  [domain-ssh.md](domain-ssh.md).

These are nginx rules for HTTP requests. They do not replace a firewall
such as CSF for the server's other ports.

## Decide what clients may change

- **Who sees the cPanel page**: WHM » Packages »
  [Feature Manager](https://docs.cpanel.net/whm/packages/feature-manager/),
  feature **nginx** (`fngx`). It is on for every package after
  installation ([cpanel.md](cpanel.md#feature-manager-u-10)).
- **What they may change**: on the WHM pages each setting has **Who may
  change it**: "Locked: server value", "Admin per account or domain" or
  "Client too"; values that exist only for the whole server show "Server
  only". By default clients may change the mode, PHP version, application
  template, cache switch, browser cache of static files, firewall
  switches, site features such as the HTTPS redirect, ModSecurity on or
  off and its removed rules for their domains, and the php.ini values you
  list for them. Yours by default: among others the cache tuning, the
  PHP-FPM pools, the values of requests to Apache, user directories and
  the ModSecurity engine. Lock or restrict what clients should not touch,
  for example ModSecurity.
- **Clients' own nginx rules**: off or on, with limits, in **Server
  settings**, group **Clients' own nginx rules**. Only a short list of safe
  directives is allowed. `fngx client-rules show example.com` shows what a
  client wrote, `fngx client-rules clear example.com` removes it.

What clients see: [user-guide.md](user-guide.md).

## Your own templates and rules

- **Rules for one domain** (redirects, headers, access rules) go into the
  domain's own nginx rules: tab **Modules** of the domain page in WHM, or

  ```sh
  fngx rules show example.com
  fngx rules set example.com https-include rules.conf
  ```

  They are written into the configuration as they are; when nginx refuses
  them, the previous rules are put back.
- **Templates** decide the configuration of every domain. Copy a built-in
  one, change it and save it under the same name:

  ```sh
  fngx templates list
  fngx templates show -builtin nginx.conf.tmpl > nginx.conf.tmpl
  fngx templates set nginx.conf.tmpl nginx.conf.tmpl
  fngx templates remove nginx.conf.tmpl   # back to the built-in one
  ```

  A template must keep certain helpers (firewall, cache, site features),
  or it is refused. When it makes domains fail, the previous text is put
  back. The WHM page **Templates** has an editor for the same files.
  Variables and rules: [templates.md](templates.md#custom-templates-t-3).
- **A landing page** for names no domain has, **error pages** on the
  server's own name, and additions at nginx's http level are templates too:
  `default.conf.tmpl`, `hostname.conf.tmpl` and `http/NAME.conf`. A ready
  example: [templates.md](templates.md#default-server-hostname-and-http-level-files).

## Move from Cpnginx

`fngx install` refuses to run while Cpnginx is installed. The order is:
record how the sites answer, move the settings with
`fngx migrate cpnginx` (try `-dry-run` first), remove Cpnginx with its own
command, install fngx, set up the PHP versions, and compare the answers
again. Follow the steps in [migrate.md](migrate.md#switching-a-server-from-cpnginx).

## Upgrade

Download `get.sh` and run it again, as for the first installation. It
takes the latest stable release; `--version` picks another one
([install.md](install.md#in-short)):

```sh
curl -fsSLO https://github.com/fornex/fngx/releases/latest/download/get.sh
bash get.sh
```

Settings and sites stay. `--skip-build` keeps the nginx already built
([install.md](install.md#upgrading)). If the new nginx refuses the
configuration, the old one keeps running.

Versions after 0.1.1 set `referer_hash_max_size` and
`referer_hash_bucket_size` for domains with hotlink protection
([templates.md](templates.md#site-features-u-5-u-8)). If you added these
directives to your own templates or to the admin's rules of a domain,
remove them after the upgrade, not before. Before it, they are what keeps domains
with names of 47 characters or more working, and fngx puts a template or a
rule back when the change makes a domain fail.

1. Upgrade as above. From then on, the next rebuild of a domain with
   hotlink protection whose template or rules still have such a line (a
   cPanel hook, the reconcile every 15 minutes, `fngx rebuild all`) fails
   with `"referer_hash_max_size" directive is duplicate` (or
   `"referer_hash_bucket_size" ...`, whichever comes first). The domain
   keeps its current configuration and the other domains are applied
   ([rebuild.md](rebuild.md)).
2. Find the lines. The admin's templates are in `/etc/fngx/templates`,
   unless `install` was given another directory with `-templates`:

   ```sh
   grep -rns referer_hash_ /etc/fngx/templates /etc/fngx/settings/admin-rules
   ```

   No output means there is nothing to remove. `-s` hides the message
   about a directory that does not exist: `admin-rules` appears only when
   the first admin rule is saved.
3. Remove the lines from a copy of the file and save it with
   `fngx templates set NAME FILE` (a file in the templates directory; NAME
   is its name there, such as `hybrid.conf.tmpl`) or
   `fngx rules set DOMAIN PART FILE` (a file
   `admin-rules/DOMAIN/PART.conf`) ([cli.md](cli.md#fngx-templates),
   [cli.md](cli.md#fngx-rules)), or in WHM: the Templates page and the
   domain's page ([whm.md](whm.md#templates-u-4),
   [whm.md](whm.md#domains-u-2)). Each change rebuilds the domains.
4. Run `fngx rebuild all`. No domain fails with `directive is duplicate`
   any more.

## Remove

```sh
fngx uninstall
```

The sites go back to Apache on ports 80 and 443. The settings and the
generated configuration are saved in `/root/fngx-backup-TIME.tar.gz`
before anything is removed ([install.md](install.md#removing-i-7)).

## Logs

| What | Where |
| --- | --- |
| Every operation: rebuilds, changes, rollbacks, who asked | `/var/log/fngx/apply.log` (JSON, one line per record) |
| nginx errors and requests | `/var/log/fngx/nginx/error.log`, `access.log` |
| nginx service | `journalctl -u fngx-nginx.service` |
| cPanel hooks and the periodic reconcile | `journalctl -u fngx-queue.service`, `journalctl -u fngx-reconcile.service` |
| PHP-FPM masters of nginx mode | `/var/log/fngx/php-fpm-VERSION.log` |
| PHP errors of a domain in nginx mode | `HOME/logs/DOMAIN.php.error.log` in the owner's home, with every `.` of the domain written as `_` (`example_com.php.error.log`) |
| ModSecurity | `/var/log/fngx/modsecurity/audit.log` |

`fngx logs` and the WHM page **Logs** show the same files without a path:

```sh
fngx logs                          # list the logs
fngx logs -n 50 journal            # last 50 lines of the journal
fngx logs -domain example.com      # the logs of one domain
```

cPanel's access logs of a domain hold every request: Apache writes those
it answers, and nginx those it answers itself (nginx mode, static files in
hybrid mode, cache hits), so bandwidth and statistics count both
([domlogs.md](domlogs.md)). Lines reach the files with a delay, when
cPanel processes the logs.

## When something goes wrong

**First steps.** `fngx status` shows whether nginx runs and whether a
reload is pending. `fngx logs journal` shows the last operations and their
errors.

**A change or rebuild failed, "nginx -t" refused the configuration.** The
change was not applied; the domain keeps the configuration that worked.
The output (and the journal) names the domain, the stage and nginx's
message with the file and line. Usual causes:

- your own rules or template: fix them and save again;
- a missing certificate file or a PHP version that is not set up
  (`fngx php add VERSION`);
- a file put into the templates directory by hand that the generator
  refuses: it fails every rebuild until you fix or remove it. For
  `default.conf.tmpl`, `hostname.conf.tmpl` and `http/NAME.conf` the
  rebuild only warns, and nginx keeps their last working text.

Then `fngx rebuild domain example.com`, or `fngx rebuild all`.

**Apache is stopped.** Domains in proxy mode answer 502; in hybrid mode
nginx still serves the existing static files, and everything else gets
502. Pages of a domain with the cache on may still come from the cache.
Domains in nginx mode keep working. Start Apache again with
`/usr/local/cpanel/scripts/restartsrv_httpd`, the script the installer
uses too ([install.md](install.md#enabling-and-disabling-i-6)). cPanel's service monitor
restarts nginx itself when it stops.

**A domain does not answer, or answers wrongly.**

1. `fngx domain state example.com`: is it blocked or limited?
2. In WHM » Domains: does it say "no settings"? A new domain gets its
   settings from the cPanel hooks within seconds, or from the periodic
   reconcile within a quarter of an hour; `fngx hook reconcile` does it at
   once.
3. Is the visitor's address blocked? `fngx firewall deny list -search ADDRESS`.
4. ModSecurity: look for the request in the audit log (WHM page
   **ModSecurity**).
5. `fngx logs -domain example.com` and `fngx rebuild domain example.com`,
   which prints the error if the domain fails.
6. In nginx mode, `502` can mean that its PHP-FPM pool does not run:
   check `fngx php list`, then `fngx service restart php-fpm VERSION`.

**nginx does not start.** `journalctl -u fngx-nginx.service`, then
`fngx rebuild all`. Until it is fixed, `fngx disable` serves the sites with
Apache alone.

**Scripts on the server cannot connect to Apache's internal ports.**
That is intended: only nginx and root may connect to them, so that no
account can pass off a visitor address ([install.md](install.md#programs-on-the-server)).

More cases with their messages: [install.md](install.md#when-something-fails).
