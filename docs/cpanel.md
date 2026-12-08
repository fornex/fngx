# cPanel pages for clients

The plugin adds a section to cPanel (the Jupiter theme) where the owner of
a hosting account manages the nginx settings of their own domains:

- **Domains** (U-8): every domain, subdomain and addon domain of the
  account with its parked domains, mode and state; a page per domain
  changes the settings the admin left to clients: mode, PHP version, app
  template, cache, firewall limits and filters, directory listing,
  hotlink protection, forced HTTPS and the www redirect.
- **ModSecurity and php.ini** (U-9): ModSecurity on or off when the
  server allows it, the php.ini directives the admin lists for clients and
  the client's own nginx rules (T-7).
- **Feature Manager** (U-10): the section is the feature `fngx`; a package
  without it hides the section and refuses its requests.

## The section in Jupiter

`fngx install` registers the section with cPanel's `install_plugin`
([The install_plugin Script](https://docs.cpanel.net/whm/scripts/the-install_plugin-script/),
[Add plugins](https://api.docs.cpanel.net/guides/guide-to-cpanel-plugins/guide-to-cpanel-plugins-add-plugins)):

- `/var/lib/fngx/cpanel-plugin/install.json` has one item, `nginx` in the
  existing **Domains** group, id and feature `fngx`, which links to
  `fngx/index.live.cgi`; the icon `fngx.png` is next to it;
- the page and its styles are in
  `/usr/local/cpanel/base/frontend/jupiter/fngx/` (`index.live.cgi`, mode
  0755, and `app.css`); `install_plugin` does not place them, the
  installer does.

`install_plugin` writes cPanel's own record of the item,
`/usr/local/cpanel/base/frontend/jupiter/dynamicui/dynamicui_fngx.conf`
(seen on cPanel 134). The admin module refuses every request without it
(see [Feature Manager](#feature-manager-u-10)), so a first `fngx install`
fails, and undoes its changes, when that file is not there afterwards; a
later install only warns and keeps the section closed until the record is
back. `upcp` keeps it, the page and the modules: an update from cPanel
134.0.78 to 134.0.86 with `upcp --force` left every file of the section
and of the WHM plugin unchanged (same checksums and modes) and the item
registered.
`fngx install` runs `install_plugin` again when a file of the section
changed or the record is gone, for example after a manual
`uninstall_plugin`.

`fngx uninstall` runs `uninstall_plugin` on the same directory and
removes the files. Only Jupiter is supported: cPanel says third-party
plugins are not yet shown in the Meridian theme
([discovery](discovery/cpanel.md)).

The page asks cPanel for the user's language (UAPI
`Locale::get_attributes`) and shows the pages in it (English or Russian,
U-13); it puts the program's page between cPanel's own header and footer
(LiveAPI `header` and `footer`). The header shows the page's title as its
heading, so the program's page has no heading of its own.

### Domain page (U-8)

A page per domain in tabs, as in WHM (customer decision 64): **General**
(mode, PHP version, app template; cache), **Firewall** (limits and
filters) and **Modules** (directory listing, hotlink protection, forced
HTTPS, www redirect and the other site features). A tab shows only the
fields whose access level is "client" (customer decision 73); a tab
without any is left out. Each row shows the value in force, where it
comes from, and the domain's own value. The PHP versions are the ones set
up on the server; the app templates are the built-in ones and the
admin's.

Two more tabs (U-9):

- **ModSecurity**: on or off for the domain and the rules removed for it,
  when the admin left those fields to clients. The tab is shown only while
  ModSecurity is enabled on the server (decision 42). The client removes
  single rules by number, not ranges, and not the protected ones (decision
  43): the server's own rules (below 100000), the rule set's setup
  (900000–901999) and its anomaly evaluation and blocking (949xxx, 959xxx,
  980xxx); the form names the field that was refused.
- **PHP** (customer decision 71): a table of the php.ini directives the
  admin lists for clients (`php.client_ini`, else a built-in list), each
  with the value in force and the domain's own value; the tab is left out
  when the list is empty. An empty value drops the directive; a value that
  php.ini cannot hold is refused with the row marked. A directive the
  admin's own php.ini list sets is marked "set by your hosting provider",
  without its value. The admin's directives are neither shown nor changed,
  and entries of the domain's list for directives off the client's list
  (written by the admin, or taken off the list later) stay as they are when
  the client saves.

### ModSecurity log (U-9)

While ModSecurity is enabled on the server, the domain list and the
ModSecurity tab link to the log of the account's domains (customer
decision 74): the table of the WHM page (decision 67), newest first, at
most 200 entries, for one domain or all, with a search. An entry is shown
only when its host is a name of one of the account's own domains: the
domain and its `www.`/`mail.` names, and its parked domains (with theirs)
and service name when cPanel's index of names (`/etc/userdomains`) gives
this account for them. A name whose account cannot be told is left out;
entries of other accounts and of unknown hosts are never shown. Host
names are compared with only ASCII letters lowercased, as nginx does. The
log is the end of the server's audit log (at most 2 MiB), so on a busy
server older entries of a quiet domain may not be in it.

Each rule of an entry has a "Remove for DOMAIN" button while the admin
leaves the removed rules to clients (access level "client"); protected
rules (decision 43) and rule IDs that may come from the request itself
have none; a rule the domain's own list removes already (alone or in a
range) shows "Removed for DOMAIN" instead. A rule the admin removed for
every domain is not marked: the page does not tell clients the server's
list. The removal goes through the same checks as the ModSecurity
tab and rebuilds the domain at once. A domain without its own list starts
from the list it inherits (the account's or the defaults'), as on the WHM
page; from then on the domain keeps its own list.

The form carries a keyed hash of the domain's settings, not the plain one,
which covers the admin's fields too; a form made from older settings is
refused, and the page shows the current ones.

Saving applies the change to the domain at once. When nginx refuses the
new configuration, the change is undone and the page says so; the
details (the nginx error) go to the operation journal only.

### Own rules (T-7)

The **Rules** tab of a domain page holds the client's own nginx rules:
directives nginx adds to the domain's server block, such as redirects,
headers and access rules. The tab is shown while the admin lets clients
write rules (WHM server settings, [whm.md](whm.md#server-settings-u-1)).

- Only the directives of the list are accepted: `add_header`, `allow`,
  `deny`, `expires`, `location`, `return`, `rewrite` and those the admin
  adds; the page lists them with the limits (customer decision 72: 16 KiB,
  100 directives, location blocks 3 deep, 50 regular expressions unless
  the admin sets others). Every value is checked by `internal/userrules`
  ([templates.md](templates.md)); a problem is shown with its line and
  column and nothing is saved.
- Regular expressions (`location ~`, `location ~*`, `rewrite`) are run
  by every nginx worker, which all sites share, so constructs that can
  make matching take seconds are refused (Q-6): a repeated group that
  contains a quantifier or `|`, such as `(a+)+`, `(a|aa)*` or
  `(a{1,9}){1,9}`; backreferences, recursion and conditional groups.
  `(jpg|png)` without repetition is fine; so is a repeated path written
  as one class, `^/[a-z0-9/-]*index\.php$` instead of
  `^/(?:[a-z0-9-]+/)*index\.php$`. Extended mode `(?x)` is refused too.
  In the configuration each client regex starts with
  `(*LIMIT_MATCH=100000)`: a match that needs more steps fails and the
  request gets 500, instead of holding a worker for up to half a second
  (measured with nginx 1.29 and PCRE2). The limit is per regex: a request
  that runs all of a domain's regexes, 50 by default, can still take about
  5 ms for each one that reaches it. Ordinary patterns stay below the limit
  on long URIs, with one exception measured: two greedy groups split by a
  separator, `^/(.+)/(.+)\.php$`, reach it on a URI of about 1000
  characters and 250 segments that does not match, and that request gets
  500 instead of the next location. `^/([^/]+)/([^/]+)$` does not.
- `location` blocks only in nginx mode (customer decision 26). For a
  domain in proxy or hybrid mode they are refused; while the rules have
  one, the client cannot switch the domain to proxy or hybrid.
- The rules are stored as written in
  `/etc/fngx/settings/client-rules/ACCOUNT/DOMAIN.conf` (mode 0600): they
  belong to the account that wrote them, and a domain added again by
  another account starts without them. The configuration gets only the
  text `userrules` prints from them, checked again on every rebuild; rules
  that no longer pass (a directive the admin took off the list, a location
  after the admin switched the mode) are left out with a warning in the
  operation's report, and the domain is built without them. Saving
  applies them at once; when nginx refuses them the previous rules are put
  back. An empty field removes them.
- The admin reads and removes them with `fngx client-rules show|clear
  DOMAIN`.

## Feature Manager (U-10)

The whole section is one feature (customer decision 70): `fngx`, the id of
the `install.json` item, which `install_plugin` registers in **WHM »
Packages » Feature Manager** (`featuremanager` is 1; [Add plugins](https://api.docs.cpanel.net/guides/guide-to-cpanel-plugins/guide-to-cpanel-plugins-add-plugins)).
The admin turns it off for some packages with a feature list without it,
or for every account at once by turning it off in the `disabled` list,
which overrides the other lists ([Feature Manager](https://docs.cpanel.net/whm/packages/feature-manager/)).

- `fngx` is on wherever a feature list does not mention it. After
  `fngx install` every account has the section, including accounts on the
  `default` list. Feature Manager names it **nginx**.
- Without the feature, cPanel hides the **nginx** item, and the section's
  requests are refused twice: by the UAPI function (`hasfeature`) and by
  the admin module (`cpuser_has_feature`), before the program runs. A
  client who keeps an old link gets a cPanel page (HTTP 403) that says, in
  the client's language, that the section is not enabled for the account.
  A change to the feature lists may take a few minutes to
  reach a cPanel session that is already open.
- cPanel grants a feature it does not know to every account whose list
  does not mention it (checked on cPanel 134). So the admin module, as
  root, first checks that the item is registered (its `dynamicui_fngx.conf`
  exists) and refuses every request while it is not: with the registration gone
  (`uninstall_plugin` run by hand) but the page and modules still in
  place, the section stays closed, and the page says it is not fully
  installed. `fngx install` registers it again. `uninstall_plugin` leaves
  the `fngx=0` lines in the feature lists, so the admin's choices still
  apply after a reinstall.
- What a client may change inside the section is not a feature: it is
  the access level of each setting on the WHM pages ("client too",
  [whm.md](whm.md#server-settings-u-1)), the switch of the client rules and
  the php.ini directives the admin lists for clients (`php.client_ini`).
- Turning the feature off closes the section (it is hidden and its
  requests are refused); it does not change the configuration. The
  settings and rules the client saved stay in force: the admin changes the
  domain's settings in WHM, removes a domain's own rules with `fngx
  client-rules clear DOMAIN` (or turns client rules off for the whole
  server), and changes the domain's php.ini list in its settings file.

## How a request reaches the program (A-7)

cPanel runs a plugin page as the account's own system user. Settings
change only as root, so every request goes through cPanel's admin module
mechanism, the documented way to run code as root for a cPanel user
([Guide to API privilege escalation](https://api.docs.cpanel.net/guides/guide-to-api-privilege-escalation)):

```
index.live.cgi          as the client, in Jupiter (LiveAPI)
  -> UAPI Fngx::request  as the client, in cPanel's own process
  -> admin module Fngx::Client, action REQUEST, as root
  -> fngx cpanel serve --user ACCOUNT
```

- The admin module is
  `/var/cpanel/perl/Cpanel/Admin/Modules/Fngx/Client.pm` (mode 0600), a
  subclass of `Cpanel::Admin::Base`. cPanel lets only its own compiled
  programs call an admin module, not the Perl of a page, so the page calls
  a UAPI function, `/usr/local/cpanel/Cpanel/API/Fngx.pm` (mode 0644),
  which calls the module, as cPanel's own modules do.
- The UAPI function refuses Team Manager users first: cPanel marks the
  process of a team user's session with `TEAM_USER` and
  `TEAM_LOGIN_DOMAIN`, and its own code treats either as a team session
  (`Cpanel/Admin/Base.pm`, `Cpanel/API/Tokens.pm`, cPanel 134).
- The account name comes from cPanel's session (`get_caller_username`),
  never from the request. The module refuses every request while the item
  is not registered, then Team Manager users (customer decision 76; cPanel
  takes the team user from the server-side session, but only when
  `TEAM_USER` or `TEAM_LOGIN_DOMAIN` is set, `Cpanel/Admin/Base.pm`; so
  both refusals rest on cpsrvd setting those variables, which could not
  be seen on the test server, see "Other ways into cPanel"),
  accounts without the feature and demo accounts, checks the
  request's size and shape, and runs the program with a fixed list of
  arguments and an environment with nothing but `PATH`.
- The request and the page are base64 of JSON, so nothing on the way
  changes the bytes of a form. `fngx cpanel serve` reads the request from
  standard input and writes the page to standard output; it refuses to run
  except as root. A request of the wrong shape gets a "bad request" page.
- Forms carry a token tied to the account and the cPanel session, made
  with a key of its own (`/var/lib/fngx/cpanel/secret`, not the WHM one).
  The token only stops forged forms from other sites; it never decides
  what an account may do.
- At most 8 requests run at once on the server and 2 per account
  (flock(2) on files in `/var/lib/fngx/cpanel/slots/`); more get a "busy"
  page and run nothing.
- A request ends its work after 4 minutes; a change cut short is undone
  by the pipeline. The admin module waits for the program at most 5
  minutes, below cPanel's 350-second bound of an admin call.
- The program answers only with a known status and type, a title of one
  line and a redirect only to a page of the section in the same session;
  anything else becomes an internal error.

Errors that are not about the request show a generic message; the details
go to the operation journal. When the modules refuse a request or the
program cannot answer, the page itself shows that inside cPanel's page:
a refusal (feature off, demo account, Team Manager user, section not
registered) as HTTP 403 and anything else as HTTP 500 with a generic
message, in the client's language (the bundled English and Russian texts,
not the admin's own language files). A request the page cannot pass on
(wrong method, a form too large, cut short or of another type) gets a
plain text answer. Other error text of the modules is
never shown: it may name files of the server.

## What a client may see and change

The program checks every request again, whatever the page offered:

- The account sees only the domains cPanel lists for it. A domain of
  another account and a domain that does not exist give the same answer.
  Ownership is checked before a change and again under the lock of the
  change.
- A suspended account changes nothing.
- A field the admin locked or kept for admins (U-1) is neither shown nor
  accepted; a change that names one, names a field twice or has more
  edits than there are fields is refused whole.
- A domain cPanel lists for two accounts is nobody's to change from
  cPanel, and the refusal does not say whose it is.
- A PHP version or app template must be one the server offers; the
  current value may stay. Cache needs a cache kind on the server; the mode
  cannot be removed.
- Changes go through the same rebuild as every other change: `nginx -t`,
  an atomic switch and a rollback on failure. A change waits at most 20
  seconds for another operation and then reports that the server is busy.

## Checked on a server

Checked in a browser as a test account on cPanel 134 (Jupiter):

- the page, the domain list and the domain tabs work through LiveAPI, the
  UAPI function and the admin module; forms post with the page's token;
- the page follows the user's locale: with the account in Russian the
  section is shown in Russian;
- cpsrvd passes the program's status: a domain of another account answers
  404, refused rules 422;
- a saved setting and the client's rules are applied at once (the header
  the rules add is in the domain's answers), a php.ini value is saved; a
  directive off the list is refused with its line and column;
- Feature Manager: see the section above;
- refusals: with the feature off the page answers 403 inside cPanel's
  page, in the client's language; with the item unregistered by a manual
  `uninstall_plugin` the admin module refuses every request (UAPI returns
  its text unchanged), and `fngx install` registers the item again;
- the title is shown once, as cPanel's page heading;
- moving an account to another package sets the account's language to the
  package's, so a client may see the section in another language after a
  package change.

## Other ways into cPanel

Checked on cPanel 134.0.86 (8 December 2026):

- **API tokens** of the account (`Authorization: cpanel USER:TOKEN`) reach
  `Fngx::request` with the owner's rights, as the owner's session does;
  with the feature off the call is refused ("The fngx feature is not
  enabled for this account."). UAPI in cPanel 134 creates only
  full-access tokens (`Tokens::create_full_access`); cPanel still stores
  per-token feature lists, and whether a limited token made another way
  (or carried over from an older server) is held to its list here was not
  checked. A token holder can ask for any page with any session
  string, so the form token does not stop them; it is not meant to: the
  token is the owner's credential.
- **Webmail**: cPanel refuses the call itself ("Execution of Fngx::request
  (api version:3) is not permitted inside of webmail"), for a mailbox's
  session and for the owner's session on the webmail port alike; the page
  does not exist in the webmail theme (404).
- **Team Manager** could not be tried: the test server's licence does not
  have the `teams` feature, so cPanel takes `team_manager` out of every
  feature list, refuses `Team::add_team_user`, and stops any call made
  with `TEAM_USER` set before the plugin's code runs. The refusals above
  are checked by the tests of the modules only.

## Not yet checked on a server

- whether cPanel sets `cp_security_token` in the page's environment (the
  session in the URL works);
- whether accounts without a package have the feature;
- cpsrvd honours the `Location:` header a `live.cgi` prints (the pages do
  not redirect yet);
- Team Manager sessions (see above), including whether cpsrvd always
  sets `TEAM_USER` or `TEAM_LOGIN_DOMAIN` for them;
- API tokens with a limited feature list;
- which of the two feature checks refuses first: the page shows the same
  text for both.

## Command

```
fngx cpanel serve -user ACCOUNT [-secret FILE] [-locale DIR] [-slots DIR]
```

Only the admin module runs it, and it refuses to run except as root;
`-source` reads the cPanel data from a fixture file in tests.
