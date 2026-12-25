# Following cPanel changes

When an account or a domain is created, changed, suspended or removed in
cPanel, or a certificate is installed or removed, the nginx configuration
follows on its own (requirement A-2). Nothing has to be run by hand.

## How it works

```
cPanel action ──> hook event ──> fngx hook event ──> queue file
                                 (returns at once)       │
                                                         ▼
                  fngx-queue.path (queue not empty) ──> fngx hook drain
                                                         │ one batch
                                                         ▼
                      register new domains (M-4), rebuild, one reload
```

1. cPanel runs `/usr/local/cpanel/3rdparty/bin/fngx-hook` for each
   registered event, with the event as JSON on standard input. The script
   runs `fngx hook event`, which reads the account (or domain) the event
   names, writes one small file into `/var/lib/fngx/queue/` and answers
   cPanel at once. It rebuilds nothing, so the cPanel action is not slowed
   down.
2. `fngx-queue.path` starts `fngx-queue.service` whenever the queue is
   not empty. The service runs `fngx hook drain`: it waits two seconds,
   so the several events of one action land together, takes every queued
   event and handles them as one batch:
   - every domain of the accounts concerned that has no settings yet is
     registered with the default mode for new domains (M-4);
   - those accounts are rebuilt as by `fngx rebuild user`, with one
     `nginx -t` and one reload for the whole batch (A-6).
   Events that arrive meanwhile make the next batch.
3. `fngx-reconcile.timer` runs `fngx hook reconcile` every quarter of an
   hour (`OnCalendar=*:00/15`, up to a minute later at random): the same
   for every account, as by `fngx rebuild all`. It catches changes no hook
   reported and removes domains that no longer exist in cPanel. A run that
   lasts longer than 15 minutes is not started twice. The timer does not
   count from its start (`OnActiveSec=`): such a timer starts counting
   again at every `systemctl daemon-reload` until it first runs, and
   cPanel reloads systemd on account changes (22 times in 90 minutes on
   the test server), so the first reconcile after an installation or a
   boot could be put off for hours.

Drains and reconciles wait while `install`, `enable`, `disable` or
`uninstall` runs (they take its lock, `/var/lib/fngx/install.lock`): an
enable rebuilds the configuration before it moves Apache to its internal
ports, and a rebuild in between would read Apache's old ports from cPanel
and send nginx's requests back to nginx. Waiting also means a run reads
the installer state as the operation left it: enabled, the ports cPanel
lists are Apache's internal ones; disabled, the run takes the internal
ports from the state (see "Registration"). A hook run that waited through an
uninstall stops with an error and leaves its events, which the next drain
drops.

A batch that may have removed domains, or whose event could not be read
as expected, is reconciled like the timer does: every account. A change is
therefore never lost because an event looked different than expected; it
only costs a full reconcile.

Every step is written to the operation journal `/var/log/fngx/apply.log`
(`"component":"hooks"` for the queue, `"component":"pipeline"` for the
rebuilds). The output of the services is in `journalctl -u
fngx-queue.service` and `journalctl -u fngx-reconcile.service`.

## What happens to a domain

| Change in cPanel | Effect in nginx |
| --- | --- |
| Account, subdomain or addon domain created | The new domains get the default mode for new domains (M-4) and are served. |
| Parked domain (alias) added or removed | The `server_name` of the domain it is parked on changes. |
| Document root changed | The domain is rebuilt with the new root. |
| PHP version changed in MultiPHP (for a virtual host or the system default) | The domains are rebuilt; a domain in nginx mode without a `php_version` setting of its own moves to the new version's pool if that version is set up with `fngx php add`, and otherwise fails and keeps its configuration ([php-fpm.md](php-fpm.md)). |
| Certificate installed, replaced or removed (by the client, the admin or AutoSSL) | The domain is rebuilt and nginx reloads with the new certificate. |
| Account suspended | Every domain of the account is passed to Apache, uncached, whatever its mode; Apache answers with cPanel's suspension page. The domain's admin and client rules are left out with the mode, so that no rule serves the site past the suspension page. A blocked domain (U-16) stays blocked. |
| Account unsuspended | The domains are served in their own modes again. |
| Account, subdomain or addon domain removed | The domain's configuration is removed. Its settings file is kept: a domain created again under the same name gets back its mode and states. |
| Account renamed (WHM » Modify an Account, `whmapi1 modifyacct newuser=`) | The account's own settings (`/etc/fngx/settings/users/NAME`) and its clients' nginx rules (`/etc/fngx/settings/client-rules/NAME/`) move to the new name before the rebuild, under the settings lock. Settings or rules the new name has already were left by a removed account of that name (cPanel renames only to a free name): they are moved aside to `.NAME.replaced-TIME` in the same directory, which the plugin never reads, and the journal says so. A move that fails is logged and fails the queue service. |
| Main domain of an account changed (WHM » Modify an Account, `whmapi1 modifyacct DNS=`) | The settings of the old main domain and of each subdomain `x.OLD` that is now `x.NEW` move to the new names before the rebuild: the domain's settings file (mode, PHP, application template, cache, ModSecurity, firewall and the other keys of the domain layer), the admin's rules and the client's rules. The new names are not registered with the default mode; the old names leave nginx. See [Main domain changes](#main-domain-changes). |

Decisions of the customer (28 November 2026): suspended accounts go to
Apache; the settings of a removed domain are kept; new domains follow M-4
(see [the PHP-FPM caveat](#new-domains-and-php-fpm)).

### Main domain changes

cPanel documents two ways to change an account's main domain: WHM's
Modify an Account (the "Primary Domain" field,
<https://docs.cpanel.net/whm/account-functions/modify-an-account/>) and
the WHM API 1 function `modifyacct` with the parameter `DNS` (or its alias
`domain`, <https://api.docs.cpanel.net/openapi/whm/operation/modifyacct/>).
Their hook event is `Whostmgr` `Accounts::Modify`, with the stages `pre` and `post`
([Whostmgr functions](https://api.docs.cpanel.net/guides/guide-to-standardized-hooks/guide-to-standardized-hooks-hookable-events/guide-to-standardized-hooks-whostmgr-functions/)).
The documentation lists no other event for this change and no field for
the old or the new main domain; the observed `post` data has the new main
domain (`DNS`) and not the old one, and cPanel no longer has the old one
when the event runs (see the table of events below).

The plugin therefore keeps a record of its own:
`/etc/fngx/settings/.domain-names.json` holds, for every account, its main
domain and the subdomains of it as the last reconcile saw them. Every
reconcile, the one a hook starts and the periodic one, compares the
accounts it reads with the record, before it registers new domains:

- When an account's main domain differs from the record, the old main
  domain becomes the new one, and each recorded subdomain `x.OLD` becomes
  `x.NEW` when the account now has `x.NEW` and no longer `x.OLD`.
- A pair moves only when cPanel no longer has the old name anywhere (as a
  domain, an alias or a service name of any account) and the new name was
  not a domain or an alias of the account before (an addon or parked
  domain keeps its own data). Otherwise the old name keeps its data and
  the new name is a new domain.
- An account cPanel creates (`Accounts::Create`) loses its record in the
  drain, before the reconcile: a new account with the name of a removed one
  never takes over the removed account's domains. If both events were
  missed and the periodic reconcile is the first to see them, it cannot
  tell the two apart, and the old main domain's data would pass to the new
  account's main domain (a limit of the record, which holds names only).
- What moves: the domain's settings file
  (`/etc/fngx/settings/domains/NAME`), the admin's rules
  (`/etc/fngx/settings/admin-rules/NAME/`) and the client's rules of the
  account (`/etc/fngx/settings/client-rules/ACCOUNT/NAME.conf`). Data the
  new name has already, a removed domain's kept by the customer decision
  on removed domains, is moved aside to `.NAME.replaced-TIME` in the same
  directory, which the plugin never reads, and the journal says so.
- The moves and the rebuild run under the settings lock. When the new name
  is not applied (it fails at any stage, or the whole operation fails), its
  moves are undone (A-5), the old name's data is back, and the record stays
  as it was, so the next reconcile tries again. The report and the journal
  say so. A new name that keeps failing for a reason in the old name's data
  (its admin rules, say) is moved and moved back by every reconcile: fix
  the data under the old name; settings written for the new name meanwhile
  are moved aside by the next attempt.
- Run twice, a move finds nothing under the old name and does nothing;
  once the new name is applied, the record has the new main domain.
- A missed `Accounts::Modify` event changes nothing: the periodic reconcile
  finds the change the same way.
- When the same `modifyacct` also renames the account, the drain moves the
  account's record to the new name with its settings, before the
  reconcile. A rename the drain did not see (no event) is not followed: the
  record of the old account name is dropped, and the new main domain is a
  new domain.
- The record starts with the first reconcile after the update to this
  version; a main domain changed before that is not followed. A record
  that is not valid JSON is reported and written again; one that cannot be
  read at all is reported and left alone.

Not moved, and why:

- An addon domain keeps its name; only the subdomain behind it (its
  service name, [cpanel-source.md](cpanel-source.md)) may be named after
  the main domain, and that subdomain has no settings of its own.
- The cache of the old name (`/var/cache/fngx/NAME`) is not moved: it is
  keyed by the old host name and fills again under the new one.
- Access logs are cPanel's files (`/etc/apache2/logs/domlogs`, N-8); cPanel
  decides what happens to them.
- Whether cPanel renames the subdomains of the old main domain is not
  documented. On the test server (cPanel 134, `modifyacct DNS=`) it did:
  `sub.OLD` became `sub.NEW` in the account's userdata, and its settings
  followed as above ([testing/server-checks-2.md](testing/server-checks-2.md)).

### New domains and PHP-FPM

New domains get the default mode for new domains: **nginx** unless the
administrator changed it (M-4). A domain in nginx mode needs its PHP
version set up with `fngx php add` ([php-fpm.md](php-fpm.md)); until then
it cannot be rendered (no PHP-FPM socket) and is not served by nginx.
`fngx install` warns when the default is nginx and no version is set up
at all; it does not check that the version MultiPHP gives a new domain is
among those set up.
Set the versions up, or set the default to proxy in
`/etc/fngx/settings/server.json`:

```json
{"version": 1, "defaults": {"mode": "proxy"}}
```

The mode is written into the domain's settings when it is registered, so
changing the default later does not switch domains that already exist.

### Certificates

The configuration names the certificate file cPanel keeps
(`/var/cpanel/ssl/apache_tls/<vhost>/combined`), and nginx reads it only
when it starts or reloads. A renewed certificate lands in the same file,
so the configuration text alone would not change and nginx would keep the
old certificate. The cPanel reader therefore writes a hash of the file as
a comment next to `ssl_certificate`; a new certificate changes the
configuration, and the engine reloads nginx. This also covers renewals
that no hook reports: the next reconcile picks them up.

The server's own name gets the certificate cPanel installs for its services
(`/var/cpanel/ssl/cpanel/mycpanel.pem`, [templates.md](templates.md#cpanel-service-names-and-the-hostname-m-2)),
with the same hash. cPanel renews it during `upcp` (documented: [Automatic
Hostname SSL Certificate Replacement](https://docs.cpanel.net/knowledge-base/dns/automatic-hostname-ssl-certificate-replacement/)),
and no event reports the renewal or a change of the hostname: the
`System` `upcp` event and the reconcile pick both up. Observed on the
test server: a certificate `checkallsslcerts` got from Let's Encrypt for
the hostname, through nginx in front of Apache, was served after the next
reconcile or the next `rebuild` of any domain
([testing/server-checks-2.md](testing/server-checks-2.md)).

### Large removals

`rebuild all` refuses to remove more than half of the configured domains
([rebuild.md](rebuild.md#removing-domains)), and so do the hooks and the
reconcile: a cPanel reader returning an empty list must not take every
site down. The reconcile (and so the hooks) does not count the old names
of a main domain change (see [Main domain changes](#main-domain-changes)):
their settings move to the new names, which are served in the same
rebuild. This holds also when a move fails or the new name is not
applied; the old name then leaves nginx as any renamed domain does.
`rebuild all`, and so `install`, does not follow renames and still counts
them.
Before this was fixed, changing the main domain of an account that held
most of a small server's domains was refused on every reconcile (seen on
the test server). On a server with only a few domains, removing an account with
two of three domains is such a removal: nothing is applied, and the
services report the refusal. The administrator applies it with

```
fngx hook reconcile -force
```

## Commands

```
fngx hook event [options]       run by cPanel; reads the event on stdin
fngx hook drain [options]       run by fngx-queue.service
fngx hook reconcile [options]   run by fngx-reconcile.timer
```

`drain` and `reconcile` take the path options of `rebuild` (`-settings`,
`-root`, `-nginx`, `-pid`, `-log`), `-templates`, `-json` and `-state`
(the installer state directory, default `/var/lib/fngx`). The units pass
the paths of the installation and the custom templates directory given
to `fngx install -templates` (kept in the installer state); without it a
reconcile would render with the built-in templates and undo the custom
ones. `rebuild`, `domain`, `install` and `enable` use the same recorded
directory when they are run without `-templates`; `-templates none`
renders with the built-in templates, and `install -templates none`
clears the recorded directory. They do nothing
unless the plugin is installed and the sites that existed at installation
have their proxy mode (M-5): before that, registering domains would give
existing sites the default for new domains, so queued events are dropped.
`drain` also takes `-queue`, `-queue-tmp` and `-settle` (default `2s`);
`reconcile` takes `-force`. `event` takes `-queue`, `-queue-tmp`, `-log`
and `-state`; it ignores events while the plugin is not installed (no
state file), so an event that runs during an uninstall leaves nothing
behind.

A domain that fails is reported in the output and the journal; it does
not fail `fngx-queue.service`. An error that leaves the queue as it is
(unreadable state, journal or queue) makes the drain wait 20 seconds
before it exits with an error, so the path unit restarts it a few times
a minute instead of in a loop; the unit has `StartLimitIntervalSec=0`,
so systemd never gives up on it. (`StartLimitIntervalSec=` in `[Unit]` needs systemd
230 or later; AlmaLinux 8, CloudLinux 8 and Ubuntu 22.04 have newer.)

`event` prints one line for cPanel, `1 message` or `0 message`, and exits
with 0: the events are `post` events, which cannot be blocked. It must run
as root, which cPanel does for the `Whostmgr` events and, with
`--escalateprivs`, for the `Cpanel` events.

## Registration

`fngx install` registers the hooks with
`/usr/local/cpanel/bin/manage_hooks add script` (category, event, stage
`post`, and `--escalateprivs` for the `Cpanel` events), installs the units
and starts `fngx-queue.path` and `fngx-reconcile.timer`. Running it again
adds what is missing and repairs registrations with a wrong stage or
privilege setting; another program's hooks are not touched. `fngx disable`
keeps the hooks: the settings of new domains stay current while Apache
serves the sites, and `enable` applies them. While disabled, cPanel lists
Apache on 80 and 443, where nginx will listen; drains and reconciles
render for Apache's internal ports instead, those of the last enable
(`apache_internal` in `/var/lib/fngx/install.json`, else 9080 and 9443),
so the generated configuration is the one `enable` starts nginx with
([install.md](install.md#enabling-and-disabling-i-6)). Without that every
domain would fail with "nginx listens there itself" and the reconcile
service would fail every quarter of an hour. `fngx uninstall` removes the
registrations right after disabling, before it saves the settings, then
the units and the script, and the queue with the state directory. When
the registrations cannot be removed, the script stays (cPanel would run
a missing script on every event); running `uninstall` again finishes.

`manage_hooks add` runs the script with `--describe` (observed on the test
server). `fngx hook event --describe` answers with one line that is not a
hook description, because the plugin registers each event with explicit
options; `manage_hooks` registered the events this way on the test server.

## Events

Stage `post` for all. "Observed" means the event fired on the test server
(cPanel 134, CloudLinux 9.9, 28 November 2026) for the action named, with
the data shown (names replaced); "documented" means the event and its
fields are taken from cPanel's documentation
([Whostmgr functions](https://api.docs.cpanel.net/guides/guide-to-standardized-hooks/guide-to-standardized-hooks-hookable-events/guide-to-standardized-hooks-whostmgr-functions/))
and were not seen firing.

| Category / event | Account taken from | Handled as | Status |
| --- | --- | --- | --- |
| `Whostmgr` `Accounts::Create` | `user` | that account | observed (`whmapi1 createacct`) |
| `Whostmgr` `Accounts::Modify` | `user` (old name) and `newuser` (new name, the same when not renamed) for the rename only | every account (may rename) | observed (`whmapi1 modifyacct`, 8 December 2026): data `user`, `newuser`, `DNS` (the new main domain), `LOCALE`, `account_enhancements`; the old main domain is not in it, so the reconcile finds it in its own record ([Main domain changes](#main-domain-changes)). Domain change and rename were live within 3 seconds |
| `Whostmgr` `Accounts::Remove` | — | every account (removes domains) | observed (`whmapi1 removeacct`) |
| `Whostmgr` `Accounts::suspendacct` | `args.user` (`user` is the caller, `root`) | that account | observed (`whmapi1 suspendacct`) |
| `Whostmgr` `Accounts::unsuspendacct` | `args.user` | that account | observed (`whmapi1 unsuspendacct`) |
| `Whostmgr` `Accounts::SiteIP::set` | `user` | that account | observed (`whmapi1 setsiteip`, 8 December 2026); data `user`, `original_address`, `new_address` |
| `Whostmgr` `Domain::addsubdomain` | `user` | that account | observed, also for `uapi SubDomain addsubdomain` and `cpapi2 AddonDomain addaddondomain` |
| `Whostmgr` `Domain::delsubdomain` | `user`; `subdomain`.`rootdomain` rebuilt by name | that account | observed, also for `cpapi2 SubDomain delsubdomain` and `AddonDomain deladdondomain` |
| `Whostmgr` `Domain::park` | `user`; `target_domain` rebuilt by name | that account | observed, also for `cpapi2 Park park` and `AddonDomain addaddondomain` |
| `Whostmgr` `ParkAdmin::park` | `user`; `target_domain` | that account | documented; did **not** fire for `whmapi1 create_parked_domain_for_user` or `cpapi2 Park park` (cPanel 134), which fire `Domain::park` |
| `Whostmgr` `ParkAdmin::unpark` | `user` | that account | documented; did **not** fire for `cpapi2 Park unpark`, which fires `Api2::Park::unpark` |
| `Whostmgr` `SSL::installssl` | owner of `domain` | that account | observed (`whmapi1 installssl`) |
| `Whostmgr` `SSL::delssl` | `domainowner` | that account | observed (`whmapi1 delete_ssl_vhost`) |
| `Whostmgr` `AutoSSL::installssl` | `username` | that account | documented; not seen: the test accounts have no public DNS, so AutoSSL could not issue a certificate |
| `Whostmgr` `Lang::PHP::set_vhost_versions` | owner of `vhost`, or of each of `vhost-1`, `vhost-2`, ... when several virtual hosts change at once | those accounts | observed (`whmapi1 php_set_vhost_versions`, one and two virtual hosts) |
| `Whostmgr` `Lang::PHP::set_system_default_version` | — | every account | observed (`whmapi1 php_set_system_default_version`) |
| `Whostmgr` `TweakSettings::Main` | — (no data: which setting changed is not said) | every account: the Tweak Settings "Service subdomains" decide the service names of every domain (M-2) | documented; did **not** fire for `whmapi1 set_tweaksetting` (30 November 2026), so a change made that way waits for the reconcile; the WHM interface was not tried |
| `System` `upcp` | — | every account and the hostname: cPanel renews the certificate of the hostname and its services during `upcp`, and no event reports that | documented |
| `Cpanel` `Api2::AddonDomain::deladdondomain` | `user`; `args.domain` rebuilt by name | that account | observed (`cpapi2 AddonDomain deladdondomain`) |
| `Cpanel` `Api2::Park::unpark` | `user` | that account | observed (`cpapi2 Park unpark`) |
| `Cpanel` `Api2::SubDomain::changedocroot` | `user` | that account | observed (`cpapi2 SubDomain changedocroot`) |
| `Cpanel` `UAPI::SSL::install_ssl` | `user` | that account | observed (`uapi SSL install_ssl`); no `Whostmgr` event fired |
| `Cpanel` `UAPI::SSL::delete_ssl` | `user` | that account | observed (`uapi SSL delete_ssl`); no `Whostmgr` event fired |
| `Cpanel` `UAPI::LangPHP::php_set_vhost_versions` | `user` | that account | observed (`uapi LangPHP php_set_vhost_versions`); no `Whostmgr` event fired |

The `Whostmgr` events fire for the same actions started as the cPanel
user, so the `Cpanel` events are registered only where no `Whostmgr` event
was seen. An addon domain fires `Domain::addsubdomain` for its subdomain,
then `Domain::park` onto that subdomain; when the two land in different
batches, the first registers the subdomain as a domain of its own, and the
second removes it from nginx again (`target_domain` is rebuilt by name).
Its settings file stays. A domain "rebuilt by name" that no longer exists
is removed from nginx; one nginx never served is skipped. An addon domain
removed by the admin in WHM, where no `Cpanel` event fires, is removed by
the next reconcile.

Hook input, as observed: a JSON object with `context` (`category`,
`event`, `stage`, `point`, and `escalateprivs` for escalated hooks),
`data` (the fields above; for `Cpanel` events `args`, `user` and `output`
or `result`) and `hook` (the registration). The data of
`Accounts::Create` includes the account password in clear text and the
certificate events include the private key: the plugin keeps only the
account and domain names it needs and never writes the data anywhere.

### Not verified

- Which API the Jupiter interface calls for each action: the test used the
  command-line tools `uapi`, `cpapi2` and `whmapi1` as the account owner
  and as root. An action that fires none of the events above is caught by
  the reconcile within about a quarter of an hour.
- `ParkAdmin::*` and `AutoSSL::installssl` were not seen firing. A
  certificate AutoSSL installs without its event reaches nginx with the
  reconcile, within about a quarter of an hour.
- Whether cPanel waits for a `post` hook and with what timeout is not
  documented; the hook only writes a file and returns.

## Measured on the test server

With the account's domains in proxy mode: after the last of three cPanel
calls (subdomain, addon domain, parked domain) the new configuration was
live within 2 seconds; a certificate installed with `uapi SSL install_ssl`
was served by nginx within 6 seconds (the first check). On 8 December
2026 the configuration followed a dedicated address set with `whmapi1
setsiteip` in about 2 seconds (the site itself answered through nginx
only after PR #66), a parked domain added and removed (2 to 3 seconds), a
main domain changed with `whmapi1 modifyacct` (about 3 seconds) and a
certificate installed with `uapi SSL install_ssl` (about 2 seconds). The
registrations, like the plugin's files, survived `upcp --force` from
11.134.0.78 to 11.134.0.86, and its `System::upcp` hook fired at the end.
One server with a handful of domains says nothing about 10 000 (N-1).

## Files

| Path | Content |
| --- | --- |
| `/usr/local/cpanel/3rdparty/bin/fngx-hook` | the script registered with cPanel (root, 0755, as cPanel requires) |
| `/var/lib/fngx/queue/` | queued events, one file each |
| `/var/lib/fngx/queue.tmp/` | queue files being written; `.lock` serializes drains |
| `/etc/fngx/settings/.domain-names.json` | each account's main domain and its subdomains as the last reconcile saw them ([Main domain changes](#main-domain-changes)) |
| `/etc/fngx/settings/.refused-templates.json` | shared templates nginx could not reload with ([templates.md](templates.md#when-a-file-is-broken)) |
| `/etc/systemd/system/fngx-queue.path`, `fngx-queue.service` | the queue watcher and the drain |
| `/etc/systemd/system/fngx-reconcile.timer`, `fngx-reconcile.service` | the periodic reconcile |

The queue holds at most 1 000 events; beyond that, events are folded into
one entry that asks for a reconcile of every account. An account rename
is never folded: it is written as an entry of its own, since a reconcile
could not find the old name. The 15-minute
interval, the two-second wait, the queue limit and the paths are
proposals of the developer.
