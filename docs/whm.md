# WHM pages

The plugin adds a section to WHM for the server admin, with these pages:

- **Server settings** (U-1): the defaults of every domain, and for each
  setting who may change it below the server. What the admin locks, a
  client cannot switch on.
- **Firewall** (U-3): the defaults of the nginx firewall with their access
  levels, the server's limits and signature lists, and the addresses
  blocked on every domain.
- **ModSecurity** (S-1 to S-4): the switch that allows it, the defaults
  with their access levels, the rules removed for every domain, the
  rule set (install, update, roll back) and the audit log.
- **Domains** (U-2): every domain, subdomain and addon domain with its
  parked domains, account, mode, PHP version, cache and state; a page per
  domain, in tabs, changes its mode, PHP version, cache and proxy values,
  its firewall and blocked addresses (U-3), its nginx modules and the
  admin's own nginx rules (U-5, T-6), and its ModSecurity settings.
- **Templates** (U-4): the templates every domain's configuration is
  generated from, built-in and the admin's own; view, copy, edit, upload
  and remove.
- **Services** (U-6): rebuild every domain, reload or restart nginx,
  restart PHP-FPM.
- **Logs** (U-7): the last lines of the server's logs and of each
  domain's.

The clients' pages in cPanel (U-8, U-9, A-7) and Feature Manager (U-10)
are described in [cpanel.md](cpanel.md): which accounts see the section is
set in Feature Manager (feature `fngx`), and what they
may change inside it is the access level of each setting on the pages
here.

The interface is in English; other languages are files
([Languages](#languages-u-13)). A Russian translation is included.

## How it runs

```
browser ──> cpsrvd (WHM, port 2087)
              │  checks the login, the session token in the URL and the
              │  AppConfig ACL "all"
              ▼
            cgi/fngx/index.cgi          (Perl, written by fngx install)
              │  checks the ACL again with Whostmgr::ACLS::checkacl
              │  sets the WHM user's language
              ▼
            fngx whm cgi                (Go: the pages, the checks, the pipeline)
              │  checks the ACL a third time, serves the request
              ▼
            index.cgi puts the HTML into WHM's header and footer
            (master_templates/master.tmpl) and prints it
```

The wrapper is short Perl because cPanel documents its ACL check and its
page template for Perl (customer decision W1); everything else is in the
program. A page the program returns with the `X-Fngx-Title` header is
wrapped; a redirect, a style sheet or a plain error is passed on as it is.
Without the wrapper (for example in tests) the program writes a whole HTML
page.

Every change goes through the same code as the command line: package `ops`
turns a form into the JSON of a settings file and package `model` parses
it, so the pages accept exactly what the settings files accept (N-6); the
pipeline then tests the result with `nginx -t`, switches it atomically and
reloads nginx, and undoes the change if it does not apply (A-5).

## Who may use it

Only root and WHM users with the privilege `all` (customer decision W2).
The check happens three times:

1. cpsrvd lets only users with the AppConfig ACL `acls=all` open the
   plugin's URL
   ([AppConfig configuration file](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-appconfig-configuration-file)).
2. The wrapper calls `Whostmgr::ACLS::init_acls()` and
   `Whostmgr::ACLS::checkacl('all')`, as the plugin guide shows
   ([Access control lists](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-access-control-lists)).
3. The program reads `REMOTE_USER` and allows `root` or a user whose line
   in `/var/cpanel/resellers` lists `all`, the way the guide's PHP example
   reads it.

## Forms and requests

- Pages that change something accept only POST. GET never changes
  anything.
- Every URL carries cPanel's session token (`/cpsess…/`), which cPanel
  gives the CGI in `cp_security_token`. A link from another site does not
  know it.
- Every form carries a token of its own: an HMAC-SHA256 of the WHM user and
  the session token with a key in `/var/lib/fngx/whm/secret` (created on
  first use, root only). It does not rely on cPanel's referrer checks,
  which are off on the test server (`referrersafety=0`). A request with an
  `Origin` header of another host is refused.
- Each form also carries the version of the settings it was built from. If
  someone else changed them in the meantime, the change is refused and the
  page asks to reload.
- Responses are `Cache-Control: no-store` and `X-Content-Type-Options:
  nosniff`. The pages load no script or style from another site; the one
  script only reloads the page of a running job, and the pages work
  without it.

## Server settings (U-1)

The page shows the settings in groups: mode and PHP, cache, site features,
PHP-FPM pools, and request limits with the values of requests to Apache.
For each per-domain setting it shows:

- **Default for domains**: the server value, or "not set", in which case
  the built-in value shown in brackets applies;
- **Who may change it**: the access level.

| Access level | Meaning |
| --- | --- |
| Locked: server value | Every domain gets the server value; values set for accounts or domains are ignored but kept. |
| Admin per account or domain | The admin may set a value per account and per domain; the client may not. |
| Client too | The client may also change it for own domains (the cPanel pages, U-8). What the server does not allow, such as a cache kind that is off, the client still cannot switch on. |

Values that exist only on the server (the cache kinds the server allows,
cache sizes, the session cookies, the static extensions of hybrid mode,
the hotlink extensions, the SSL protocols) have no access level. While
one is not set, its field shows the built-in value in brackets (a long
list: its first entries and its length); the timeouts and keep-alive
values that nginx's own defaults decide, and the lists that are empty
unless set, show "Not set (built-in)" without a value.

The group **Clients' own nginx rules** (T-7, customer decision 72) switches
the cPanel **Rules** tab on or off and sets its limits: at most 16 KiB,
100 directives, location blocks 3 deep and 50 regular expressions per
domain unless set, and the directives added to the built-in list
(`add_header`, `allow`, `deny`, `expires`, `location`, `return`,
`rewrite`). Directives that read files, reach other servers or change
server-wide behaviour cannot be added (T-8), nor `modsecurity*` (a client
could turn the engine off for a location) and directives that size
per-request memory or disk in the workers every site shares (`*_buffers`,
`*_buffer_size`, `client_body_in_file_only`, `client_max_body_size`), nor
the firewall's timeouts (`client_header_timeout`, `client_body_timeout`,
`send_timeout`, `keepalive_*`, `lingering_*`). The limits apply when a
client saves; rules saved before stay in force. Switching client rules
off leaves the saved rules out of the configuration; rules that use a
directive taken off the list are left out too, with a warning in the
operation's report, until the client changes them. `fngx client-rules
show DOMAIN` prints a domain's rules and `fngx client-rules clear DOMAIN`
removes them.

A new domain gets the default mode when it is created and keeps it:
changing the default mode does not switch existing sites (M-4).

Saving checks every value first and shows the model's message next to the
field. A valid change goes to a **background job** (customer decision W3),
because rebuilding every domain of a large server can take longer than a
web request may: the browser goes to the job's page, which follows it until
it ends and then shows the result. The job runs `fngx whm job ID` in a
process of its own: under the operation lock it saves the change, rebuilds
every domain with one `nginx -t` and one reload, and undoes the change if
nginx refused it. While a job is queued or running, the form is read-only.
The last 20 jobs are kept in `/var/lib/fngx/whm/jobs/`.

The firewall and ModSecurity have pages of their own. Not in WHM yet: the
php.ini lists (U-9), the domain states and the request limit profile (U-14), the
settings of accounts.

## Domains (U-2)

The list shows every domain of every account, 50 per page, sorted by name,
with a search (part of the domain, a parked domain or the account) and
filters by type and mode. Parked domains are shown with the domain they are
parked on, without the `www.` and `mail.` names cPanel adds. A domain
without a settings file ("no settings") is not served by nginx yet; the
hooks or the periodic reconcile give it one ([hooks.md](hooks.md)).

The page of a domain shows, for each setting, the value in effect and where
it comes from (domain, account, server or built-in), and the domain's own
value. A registered domain always keeps a mode of its own (M-4), so the
mode has no "not set" choice. Saving rebuilds only that domain, at once; the
page shows the result, and the message of `nginx -t` if nginx refused it.
If another operation (a rebuild, a cPanel hook, another change) holds the
lock for more than 20 seconds, nothing is changed and the page says to try
again.

The domain page has tabs (customer decision 64), each a form of its own:

- **General**: mode, PHP version, application template (the built-in
  ones and the admin's), cache, request limits and Apache.
- **Firewall** (U-3): the domain's switches of the nginx firewall
  ([firewall.md](firewall.md)) and a link to its blocked addresses. The
  rates and the signature lists are the server's.
- **Modules** (U-5): directory listing, hotlink protection, redirects,
  MP4 and FLV streaming and user directories; below them the admin's own
  nginx rules of the domain (T-6): a rewrite and an include part for
  HTTP and for HTTPS, as `fngx rules` shows and sets them. The rules are
  trusted text: they go into the domain's configuration as they are, and
  `nginx -t` decides. Rules nginx refuses are not applied and the
  previous rules are put back (A-5); the page shows nginx's message and
  keeps the text that was refused in the form.
- **Logs**: the logs page of the domain.

Blocking a domain and limiting its requests (U-14) are shown on the list
and the domain page; they are set with `fngx domain block|limit`
([domain-state.md](domain-state.md)).

## Firewall (U-3)

The firewall page works like the server settings page: the defaults of
the per-domain switches with an access level each, and the values nginx
takes once for the server (the request rates, the zone size, the
timeouts and keep-alive, the signature lists and the good user agents).
A change is applied by a background job that rebuilds every domain.
Everything is off after installation ([firewall.md](firewall.md)).

**Blocked addresses** (row 26, customer decision 65) has a page of its
own, for the server's list and, from a domain's firewall tab, for the
domain's own list. It adds addresses and networks (several at once, one
per line or separated by spaces or commas), removes the chosen ones and
searches: by text, or by an address, which finds the networks that hold
it. The list is shown 500 entries per page. Entries are stored in
canonical form, so `192.0.2.7/24` becomes `192.0.2.0/24`. The server's
list (up to 20,000 entries) blocks on every domain and is changed by a
background job; a domain's list (up to 500) is changed at once and
rebuilds that domain.

A domain's own list replaces the one it inherits (lists are not merged,
[firewall.md](firewall.md#settings)), so its first change starts from
the inherited entries, and emptying it keeps an empty list of its own.
While the server locks `fw_deny`, a domain's list has no effect and the
page refuses changes; when the list in effect comes from another level,
the page says so. The same changes are made by `fngx firewall deny`
([firewall.md](firewall.md#command-line)).

## ModSecurity (S-1 to S-4)

The page works like the server settings page
([modsecurity.md](modsecurity.md#settings)): **Allowed on the server**
(decision 42; nginx loads the module only then), the defaults of
**ModSecurity on**, **Engine** (on, or detection only; decision 41) and
**Removed rules** with their access levels, and the server's own values:
the rules removed for every domain, the paranoia level, the anomaly
thresholds and the audit log switch. A change is a background job that
rebuilds every domain; allowing ModSecurity also writes the audit log's
directory and logrotate file, as `fngx modsecurity allow on` does.

**Rule set** (decision 66) shows whether ModSecurity is ready (the module
is built and a rule set is active, or why not), the active and the
previous OWASP CRS release, and offers **Install** (no release yet),
**Update** (an older release than the default of this version) and
**Roll back** (to the previous release); none of them while nginx is
built without the module. Each runs as a background job with the same
steps as `fngx modsecurity crs install|update|rollback`: download,
SHA-256 and PGP check, `nginx -t`, then activation with a rebuild of
every domain; a release that fails is not activated. Removing releases
stays on the command line.

**Audit log** (decisions 44, 67) shows the newest 200 requests
ModSecurity logged, newest first, from the last 2 MB of the log: those
that triggered a rule and those that got an error status other than 404
(`SecAuditLogRelevantStatus`), with time, host, client, request, status
and the rules with their messages, and a search over all of these. A
request's host is matched to the registered domain that serves it: the
domain, its aliases (parked, www. and mail. names) and its service name;
wildcard subdomains are not matched. Each rule of a request for a known
domain has **Remove for DOMAIN**, which adds the rule to that domain's
removed rules at once and rebuilds the domain, like a domain page
change. A domain without a list of its own starts from the one it
inherits, and the list is then the domain's own: later changes of the
inherited list no longer reach it. A rule removed already, alone or in a
range, for the domain or for every domain, changes nothing and is shown
as "Removed for DOMAIN" instead of the button (not for a rule ID that may
come from the request itself). Not offered:

- while the server locks the removed rules of domains;
- for the rules that decide the blocking (the anomaly evaluation rules
  949xxx, 959xxx and 980xxx, the CRS set-up rules and the local rules
  below 100000, the rules a client may not remove either): removing them
  would stop ModSecurity blocking anything on the domain, so the page
  points to the rule that raised the score instead;
- for a message that names more than one rule ID: the value that
  matched is the client's and is written into the message, so a request
  can carry a text that looks like another rule's ID.

A domain's **ModSecurity** tab has its own settings and links to its
entries.

## Templates (U-4)

The page lists the templates of the three modes, of the default servers
and of the server's own name, the application templates and the admin's
http-level files, with which are built-in and which are the admin's own
([templates.md](templates.md)). A template's page shows its text in an
editor: the admin's text, or a copy of the built-in one to start from;
when the admin's text replaces a built-in one, the built-in text is shown
below it and can be copied into the editor. A new application template
starts empty or from a copy of a built-in one (customer decision 60). A new
http-level file is made with the same form (customer decision 95).

**Save** (the editor) and **Upload** (a file of at most 256 KB) check
the text with the generator first: a text it refuses is not queued, and
the editor keeps it with the error. The change is then a background job
that saves the file and rebuilds every domain. A rebuild of every domain
keeps a domain that fails on its own on its live configuration (N-4),
so the job compares the failed domains with those that failed before
the change: when the new text makes other domains fail (nginx refuses
it, for example), the previous text is put back and the job reports the
domains and the error. **Remove** deletes the admin's text, after a
confirmation: the built-in one applies again, and an application
template only the admin had is gone. A stale form (the template changed
since the page was opened) and a text that changes nothing are refused
at once, without a job.

The texts are saved in the custom templates directory install records,
`/etc/fngx/templates` unless `install -templates` names another
([install.md](install.md)). Without one the page only shows the
templates. The same changes are made by `fngx templates`
([templates.md](templates.md#changing-templates-u-4)).

## Services (U-6)

The page shows whether nginx runs, the live configuration generation, and
each PHP version set up for nginx mode with the number of its domains
(customer decision 63):

- **Rebuild every domain** runs `rebuild all` as a background job, like a
  change of the server settings: the browser goes to the job's page. Only
  one job runs at a time.
- **Reload nginx** tests the live configuration and makes nginx re-read
  it; open connections are kept (N-5).
- **Restart nginx** and **Restart PHP-FPM** (one version or every version
  with domains) first show a confirmation, because a restart cuts the
  connections and requests in progress. nginx is tested with `nginx -t`
  and PHP-FPM with `php-fpm -t` first; a failed test is shown and the
  service keeps running.

Each action waits at most 20 seconds for a running operation, like a
domain change, and is the same code as `fngx service`
([rebuild.md](rebuild.md#services-and-logs-u-6-u-7)).

## Logs (U-7)

The page shows the last lines of one log, newest at the bottom: 200 by
default, or 100, 500 or 2000, with an optional filter by text that ignores
case (customer decision 61). Only the last 2 MB of a file are searched.
The logs are a fixed list; a request names a log by its ID, never by a
path. The server's logs: nginx's errors and requests, the operation
journal, Apache's errors and each PHP-FPM master. From a domain's page,
**Logs of this domain**: its cPanel access logs (HTTP and HTTPS, from
cPanel's virtual host files), the lines of nginx's error log for its
names, and its PHP error log in nginx mode (decision 62). The same lists
are printed by `fngx logs` ([rebuild.md](rebuild.md#services-and-logs-u-6-u-7)).

cPanel's access logs hold the requests Apache answers and those nginx
answers itself (every request in nginx mode, static files in hybrid mode,
cache hits; N-8, [domlogs.md](domlogs.md)). The lines arrive in batches,
as Apache's do.

A log is opened without following a symbolic link and must be a regular
file. The PHP error log, which is in a directory the account owns, must
also have a single link, so that a hard link the account made to another
file is not read. The other logs are in directories no account can
write (root's, or for nginx's and ModSecurity's logs also nginx's user);
cPanel 134 keeps a second hard link of each access log in
`domlogs/<user>/`, which is expected.

## Languages (U-13)

English is built into the program. The program also includes Russian. The
language is the WHM user's language in cPanel: the wrapper asks
`Cpanel::Locale` for it. A language without a file, or a text missing in
it, falls back to English.

To add a language or change texts, put a file `<language>.json` in
`/etc/fngx/locale/`, for example `de.json` or `pt_br.json`. It is one JSON
object of texts by key; the keys are those of
[`internal/i18n/locales/en.json`](https://github.com/fornex/fngx/blob/main/internal/i18n/locales/en.json). A
file for a bundled language overrides only the texts it has. Keep the `%s`
and `%d` placeholders in the same order. Keys starting with `_` are notes
for translators. A file that cannot be read is skipped and logged in the
operation journal.

## Installing and removing

`fngx install` writes the plugin's files and registers it; `fngx uninstall`
unregisters it and removes them ([install.md](install.md)). Both are safe
to run again.

| Path | Content |
| --- | --- |
| `/usr/local/cpanel/whostmgr/docroot/cgi/fngx/index.cgi` | the wrapper (mode 0755) |
| `/usr/local/cpanel/whostmgr/docroot/templates/fngx/page.tmpl` | the page template: WHM's header, footer and breadcrumbs |
| `/usr/local/cpanel/whostmgr/docroot/addon_plugins/fngx.png` | the icon, 48×48 PNG |
| `/var/lib/fngx/whm/fngx.conf` | the AppConfig file the installer registers |
| `/var/cpanel/apps/fngx.conf` | cPanel's copy, written by `register_appconfig` |
| `/var/lib/fngx/whm/secret` | the key of the form tokens |
| `/var/lib/fngx/whm/jobs/` | background jobs (server settings, firewall, blocked addresses, rebuilds) |
| `/etc/fngx/locale/` | the admin's language files (optional) |

`register_appconfig` copies the file into `/var/cpanel/apps/` and reloads
cpsrvd (seen in the code of cPanel 134); the plugin then appears in WHM
under Plugins.

The pages log to the operation journal (`/var/log/fngx/apply.log`) with
`"component":"whm"`: changes, who asked for them, and errors.

## Sources and checks

From the cPanel developer documentation, read 30.11.2026:

- AppConfig keys (`service=whostmgr`, `url`, `acls`, `entryurl`,
  `displayname`, `icon`, `target`, `searchtext`), `register_appconfig` and
  `unregister_appconfig`, the CGI directory and the icon directory and size:
  [Guide to WHM plugins](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/).
- The ACL check in Perl and the PHP example reading
  `/var/cpanel/resellers`:
  [Access control lists](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-access-control-lists).
- `WRAPPER 'master_templates/master.tmpl'` with `header`, `theme`,
  `breadcrumbdata`:
  [Interfaces](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-plugin-files/guide-to-whm-plugins-interfaces).
- The backend may be in any language:
  [Tutorial: create a WHM plugin](https://api.docs.cpanel.net/guides/quickstart-development-guide/tutorial-create-a-whm-plugin).

Observed on the test server (cPanel 134.0.78, read only):

- cPanel's own `live_tail_log.cgi` in the CGI directory is an ELF binary,
  so cpsrvd runs compiled CGIs.
- cPanel modules build links from `$ENV{cp_security_token}`; WHM.php reads
  `REMOTE_USER` and `cp_security_token`.
- `referrersafety=0` and `referrerblanksafety=0` in `cpanel.config`.
- Other plugins use `entryurl` relative to `cgi/` and `target=_self`;
  ConfigServer's CGI wraps its page with `Cpanel::Template::process_template`
  and a template with `WRAPPER 'master_templates/master.tmpl'`.
- `register_appconfig` writes the file into `/var/cpanel/apps/` and sends
  cpsrvd a HUP.

Checked on the test server (cPanel 134.0.78, CloudLinux 9, 01.12.2026),
with the plugin registered by hand from a build of this branch, then
removed:

- `register_appconfig` printed "fngx registered"; the plugin appeared in
  WHM's Plugins menu with its icon and opened inside WHM with WHM's
  navigation; `unregister_appconfig fngx` removed it.
- The wrapper's ACL check refused a cPanel user (403), and so did the
  program on its own.
- Russian text passes through `Cpanel::Template` unchanged (UTF-8).
- WHM 134 shows `header` only in the window title and did not show the
  breadcrumbs, so each page prints its own heading.
- A domain change applied with one `nginx -t` and a reload; an invalid
  value came back with the model's message next to the field; a change of
  the server settings ran as a background job and its page refreshed when
  it ended.

The exact list of environment variables cpsrvd passes to a CGI is not
documented; the pages need only `REMOTE_USER`, `cp_security_token` and
the standard CGI ones.

## Next parts

What the next parts of the interfaces need, and where it goes:

- **More WHM pages.** A page is a handler in
  `internal/whm` (a `case` in `Handler.ServeHTTP`, a template, a link in
  the `top` template) and, for settings, a list of fields in
  `internal/ops` (`ops.Group`); a server page reuses `serverSettings`, a
  domain tab is a case of `ops.DomainTab`. A server-wide operation is a
  kind of `ops.Job`.
- **Accounts.** The model has an account layer; a page for it would use
  `ops.EditSettings` on `store.LoadUser`/`SaveUser` and rebuild the
  account's domains.
