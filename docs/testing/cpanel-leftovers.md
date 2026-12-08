# cPanel integration: remaining checks (8 December 2026)

The open items of the cPanel integration, checked on the test server
(cPanel 11.134, CloudLinux 9, Apache on its internal ports behind nginx, the
plugin built from main at 83cfedd, later with the fixes below). The server
was put back afterwards (see "Rollback"). Test accounts, domains and
addresses are left out on purpose.

| Item | Result |
| --- | --- |
| Plugin files and registrations after `upcp` | Checked, they survive |
| Webmail | Checked: cPanel refuses the plugin |
| cPanel API tokens | Checked: owner's rights, feature check applies |
| Team Manager | Not checked: the licence has no `teams` feature; the UAPI module now refuses team users too (PR #64) |
| `Accounts::Modify` | Checked; account rename fixed in PR #65, main domain change documented |
| `Accounts::SiteIP::set` | Checked; the site broke behind nginx, fixed in PR #66 |
| `ParkAdmin::*` | Checked: does not fire in cPanel 134; parking is caught by other events |
| `AutoSSL::installssl` | Not checked: no public DNS for test accounts; other certificate events checked |
| `fngx=0` after `uninstall_plugin` | Kept by design |
| Old version and the new hooks on rollback | Checked at the rollback (see there) |
| Empty directory after rolling back a first install | Fixed in PR #62 |
| New registration after rolling back an upgrade | Fixed in PR #62 |
| Newlines in part H of the audit log | Checked: escaped by ModSecurity, no forged entries |
| "Not set (built-in)" without the value | Fixed in PR #63 |
| Audit log button after the rule is removed | Fixed in PR #63 |

## upcp

`/usr/local/cpanel/scripts/upcp --force` moved cPanel from 11.134.0.78 to
11.134.0.86 and updated 224 EasyApache 4 packages in about 7 minutes.

- The ten files the installer writes kept their MD5 sums and modes: for
  WHM the CGI, the template, the icon and the AppConfig; for cPanel the
  admin module, `Cpanel/API/Fngx.pm`, `index.live.cgi`, `app.css`,
  `install.json` and the icon.
- The 24 hook registrations, the AppConfig of the WHM page and the
  dynamicui record of the Jupiter section were kept.
- The `System::upcp` hook fired at the end; the reconcile it started left
  the configuration unchanged.
- Apache kept its internal ports. `httpd.conf` changed (the EasyApache
  update rewrote it).
- `upcp` rewrote the "Mail Only" feature list: it dropped the lines of
  features no plugin registers and wrote `fngx=0`.
- The owner's section worked end to end afterwards.

## Other ways into cPanel

- Webmail, as a mailbox and as the account owner on the webmail port:
  cPanel refuses the call itself ("Execution of Fngx::request ... is not
  permitted inside of webmail").
- API token of the account: the same answers as the owner's session. With
  the `fngx` feature off for the account, the call is refused with the
  feature message. cPanel 134 creates full-access tokens only.
- Team Manager: the test licence (STANDARD) has no `teams` feature. cPanel
  filters `team_manager` out, refuses `add_team_user`, and a UAPI call with
  `TEAM_USER` set dies during initialisation. The refusal could therefore
  not be seen through cPanel. The admin module already refused team
  sessions; PR #64 adds the same refusal to the UAPI module, before it
  calls the admin module. That is tested by the module's unit tests, which
  run it under Perl with `TEAM_USER` or `TEAM_LOGIN_DOMAIN` set, not
  through cPanel.
- A feature list made with `create_featurelist` has every feature at 0,
  `fngx` included.

## Hook events

Times are from the command to the new configuration being live.

- `Accounts::Modify` (observed). Post data: `user`, `newuser`, `DNS`,
  `LOCALE`, `account_enhancements`; the old domain is not given. A main
  domain change was live in about 3 seconds. After a rename the account's
  settings and client rules stayed under the old name and no longer
  applied: fixed in PR #65 (the drain moves them before the rebuild). The
  settings of a changed main domain still stay under the old domain name;
  carrying them over would need the old name, which the `pre` stage may
  give (not checked); left as a proposal.
- `Accounts::SiteIP::set` (observed). Data: `user`, `original_address`,
  `new_address`. The configuration was rebuilt in about 2 seconds and nginx
  listened on the new address, but it still passed the site to Apache on
  the main address, while cPanel had moved the Apache virtual host to the
  dedicated address: every page answered 404 from Apache's default host.
  Fixed in PR #66 (backend on the dedicated address with `proxy_bind` to
  the main one). After the fix the page came through nginx, and PHP saw
  the connecting address (loopback, main address) as the visitor, so
  Apache's trust of nginx's `X-Forwarded-For` is intact.
- `ParkAdmin::park` and `ParkAdmin::unpark` did not fire for
  `whmapi1 create_parked_domain_for_user`, `cpapi2 Park park` or
  `cpapi2 Park unpark`. Those fire `Whostmgr` `Domain::park` and `Cpanel`
  `Api2::Park::unpark`, which the plugin handles: the alias appeared in and
  left the `server_name` in 2 to 3 seconds.
- `AutoSSL::installssl` could not be triggered: the test accounts' domains
  have no public DNS, so AutoSSL cannot issue for them. A certificate
  installed with `uapi SSL install_ssl` fired `Cpanel`
  `UAPI::SSL::install_ssl` and nginx served it about 2 seconds later. A
  certificate AutoSSL installs without its event would be picked up by the
  reconcile (every 15 minutes), which compares the certificate's version.

## Small items

- `fngx=0` lines after `uninstall_plugin`: cPanel writes them into every
  feature list when the plugin is registered and leaves them after it is
  unregistered; harmless and documented (they keep the admin's choices
  for a reinstall). Not observed: whether a `upcp` while the plugin is
  unregistered drops them; with the plugin registered, `upcp` rewrote
  "Mail Only" and wrote `fngx=0` there.
- The previous version and the new hook events: the previous version's
  `fngx install` removes hook registrations of events it does not know
  (seen at the rollback below). Replacing only the binary keeps them until
  that install runs.
- Rolling back a first install left the empty directories of the WHM
  plugin and the cPanel section; rolling back an upgrade that had
  registered the section or the plugin again kept the new registration.
  Both fixed in PR #62.
- Newlines in part H: a request whose argument held encoded newlines, a
  forged part boundary and a forged `[id "..."]` was blocked; ModSecurity
  wrote the matched value with `\x0a` in place of each newline, and the
  WHM audit page showed one entry with the real rules only.
- "Not set (built-in)" now shows the built-in value of server-only fields,
  and a rule already removed for the domain shows "Removed for DOMAIN" in
  place of the button (PR #63).
- A file in `/etc/fngx/settings/users/` with a `.json` suffix makes
  `fngx status` fail; account files have no suffix. Left as a follow-up.

## Follow-ups

- Settings of a changed main domain stay under the old domain name; the
  `Accounts::Modify` `pre` stage may give the old name (not checked).
- Dedicated addresses (PR #66): the default server of a dedicated address
  and domains on shared addresses other than the main one still go to
  Apache's main address; with an Apache whose `apache_port` names one
  address, a dedicated domain gets 502 (404 before).
- Team Manager and limited API tokens, on a licence with `teams`.
- `AutoSSL::installssl`, on a domain with public DNS.

## Rollback

The state was recorded before the first change (plugin binary, `/etc/fngx`,
`/var/lib/fngx`, feature lists, hook registrations, nginx configuration,
plugin files, `fngx respdiff` snapshot of the sites). Afterwards:

1. The test hooks that recorded event data were removed, the test account
   moved back to the main address, the extra address removed, and the
   test account, its package and feature list deleted.
2. The WHM plugin and the cPanel section of the new build were
   unregistered (`unregister_appconfig`, `uninstall_plugin`) and their
   files removed; the version installed before had none.
3. The previous binary was put back and its `fngx install` run: it
   removed the two hook registrations it does not know (22 left, as
   before).
4. The settings of the test domains were removed and the installer state,
   `server.json` and the "Mail Only" feature list restored from the
   record.

Compared with the record: the live nginx configuration (MD5 of every
file), the plugin's hook registrations (22, same events and stages), every
feature list, the plugin files (none), the AppConfig and dynamicui
listings, the account list and `userdomains` were the same;
`fngx respdiff compare` reported 4 of 4 answers identical. The record and
the test files on the server were deleted.

What a rollback cannot undo: the cPanel and EasyApache 4 update by
`upcp` and the `httpd.conf` that came with it. The ModSecurity audit log
keeps the entry of the part H test.
