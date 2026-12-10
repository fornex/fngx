# Rebuilding the configuration

`fngx rebuild` regenerates the nginx configuration from three inputs and
applies it (U-11):

- the cPanel data: accounts, domains, aliases, document roots, certificates
  and IP addresses (A-1);
- the settings: server, account and domain layers (A-3);
- the templates (T-1, T-3).

The result goes through the apply engine: `nginx -t`, an atomic switch and
a reload, with rollback on failure (A-5). A result equal to the live
configuration is neither tested nor reloaded: it passed `nginx -t` when it
went live, and with 10 000 domains one `nginx -t` takes seconds and over a
gigabyte of memory (N-1). So the periodic reconcile no longer notices when
something outside the configuration breaks it (a certificate file deleted
by hand, a new nginx binary): the next real change or `fngx service reload
nginx`, which tests first, reports it. See `internal/pipeline` for the
code.

The cPanel data is read from cPanel's own files; see
[cpanel-source.md](cpanel-source.md). `-source FILE` replaces it with a
JSON file in this project's own fixture format, described in
`internal/pipeline/fixture`, for tests.

The admin's rules (T-6) are read from `SETTINGS/admin-rules/<domain>/`
(`/etc/fngx/settings/admin-rules` by default), where `fngx migrate
cpnginx` puts the rules of Cpnginx ([migrate.md](migrate.md)). With
`-source`, a domain the fixture gives no admin rules gets the ones in
that directory. `fngx rules` shows and replaces them:

```
fngx rules show DOMAIN [PART] [options]
fngx rules set DOMAIN PART FILE [options]
```

PART is `http-rewrite`, `http-include`, `https-rewrite` or
`https-include`; FILE `-` is standard input, and an empty file removes
the part. `set` rebuilds the domain; when nginx refuses the rules they
are put back as they were (A-5). The HTTPS parts are used only while the
domain has a certificate. The WHM domain page edits the same files
([whm.md](whm.md#domains-u-2)).

> **Other inputs.** Client rules (T-7) come from
> `settings/client-rules/` (written by the cPanel page, [cpanel.md](cpanel.md#own-rules-t-7)).
> Application templates (T-2) are built in;
> the admin's own are read from `apps/` of the templates directory
> ([templates.md](templates.md#application-templates-t-2)). Domains in nginx mode need
> their PHP version set up with `fngx php add` ([php-fpm.md](php-fpm.md)).

## Commands

```
fngx rebuild [options] all
fngx rebuild [options] user USER...
fngx rebuild [options] domain DOMAIN...
fngx status [options]
```

Options go before the target. The path options and their defaults:

| Option | Default | Meaning |
| --- | --- | --- |
| `-settings` | `/etc/fngx/settings` | settings directory |
| `-root` | `/etc/fngx/nginx` | generated configuration; nginx runs with `-c ROOT/live/nginx.conf` |
| `-nginx` | `/opt/fngx/nginx/sbin/nginx` | nginx binary (installed by `build/nginx/build.sh`) |
| `-pid` | `/run/fngx/nginx.pid` | nginx PID file |
| `-log` | `/var/log/fngx/apply.log` | operation journal |

`rebuild` also takes `-source FILE` (fixture instead of cPanel), `-templates DIR` (custom
`<mode>.conf.tmpl` templates; default: the directory given to `fngx install
-templates`, `none` for the built-in ones), `-json` and `-force` (see below); `status`
takes `-json`. `-settings` and `-root` must differ: each holds a `.lock`.

`status` exits with an error when the settings, the live configuration or
nginx cannot be read, or an operation is pending. A file in
`settings/users` or `settings/domains` whose name is no account or domain
name (`alice.json`, an editor's backup) holds no settings, and `rebuild`
never reads it: `status` lists it as "ignored" and does not fail.
`migrate`, which reads every domain file before it writes any, still
refuses to run until such a file in `settings/domains` is removed. Names
starting with a dot are skipped silently.

All default paths are proposals awaiting a decision.

## Services and logs (U-6, U-7)

```
fngx service reload nginx [options]
fngx service restart nginx [options]
fngx service restart php-fpm [options] [VERSION...]
fngx logs [options] [ID]
fngx logs -domain DOMAIN [options] [ID]
```

`service` waits for a running operation (it takes the same lock as
`rebuild`, A-6) and tests first: `nginx -t` on the live configuration for
nginx, `php-fpm -t` on a version's pools for PHP-FPM. A configuration that
fails the test is reported with nginx's message and the running service
is left alone (A-5, N-3). `reload` keeps the open connections (N-5);
`restart` restarts the systemd unit (`fngx-nginx.service`,
`fngx-php-fpm@VERSION.service`) and ends them. Without a version,
`restart php-fpm` restarts every version that has domains; a version
without domains is stopped and is skipped. Each action is written to the
journal with `"component":"service"`.

`logs` without an ID lists the logs, with an ID prints the last lines of
one (`-n`, default 200; `-grep TEXT` keeps the lines that contain the text,
ignoring case). Only the last 2 MB of a file are read. The server's logs
are nginx's `error.log` and `access.log` in `/var/log/fngx/nginx/`, the
journal, Apache's `/etc/apache2/logs/error_log` and the log of each
PHP-FPM master. With `-domain`: the domain's access logs as cPanel's
virtual host files name them (the `combined` customlog targets, such as
`/etc/apache2/logs/domlogs/<domain>` and `<domain>-ssl_log`; a file without
customlog, which cPanel 134 writes for subdomains and for every HTTPS
file, gets the log Apache's `splitlogs` writes for that virtual host; only
files in a domlogs directory are read), the lines of nginx's error log whose
`host` is one of the domain's names, and the PHP error log of nginx mode
(`<home>/logs/<domain with _>.php.error.log`, opened inside the home
directory so that no link leads out of it). A log is opened without
following a final symbolic link and must be a regular file with a single
link; control characters in its lines are replaced.

The access logs hold the requests Apache answered and, through
`fngx-domlog.service`, those nginx answered itself (N-8,
[domlogs.md](domlogs.md)).

`fngx domain block|limit on|off DOMAIN` changes a domain state and rebuilds
the domain the same way; see [domain-state.md](domain-state.md).

Changes made in cPanel (new, changed, suspended and removed accounts and
domains, certificates) are applied on their own through cPanel hooks and a
periodic reconcile, which also give new domains their settings; see
[hooks.md](hooks.md).

## What one rebuild does

1. Takes the lock `SETTINGS/.lock`, so operations run one at a time and in
   order (A-6).
2. Reads the server settings, the cPanel data of the target and the
   settings of each account and domain.
3. Renders every domain of the target.
4. Sends everything to the apply engine as **one** change: one test run (or
   a few, to find broken domains) and **one** reload, however many domains
   changed (A-6, N-5).
5. Writes a report and journal records.

A domain that fails at any step keeps its current configuration and does
not stop the others (N-4). The report names the step:

| Stage | Meaning |
| --- | --- |
| `source` | the cPanel data of the domain is missing or inconsistent, for example two accounts list it |
| `settings` | the domain has no settings file, or a settings file is broken |
| `extras` | PHP-FPM socket or rules could not be read |
| `render` | the generator refused the input, for example nginx mode without a PHP-FPM socket |
| `nginx` | `nginx -t` refused the domain's configuration; the nginx message is shown |
| `apply` | the operation as a whole failed; the outcome is `not-applied` (nothing changed) or, if the reload and the rollback both failed, `unknown` |

`unknown` means nginx may run a different configuration than the one live
on disk, which the report names. Check nginx and run the rebuild again.

A domain without a settings file is not given the default mode silently: a
domain gets its settings when it is created (through the hooks,
[hooks.md](hooks.md)) or at the first installation (M-4, M-5).

The domains of a suspended account are served in proxy mode, without the
cache, whatever their settings say, so that Apache shows cPanel's
suspension page; the report marks them "account suspended".

## Removing domains

A domain that is configured but no longer in the cPanel data is removed by
`rebuild all` and by `rebuild domain NAME`. `rebuild user` removes nothing,
because the live configuration does not record which account a domain
belonged to. `rebuild all` removes nothing while some account cannot be
read: the list of existing domains is then incomplete.

`rebuild all` refuses, and applies nothing, when it would remove more than
half of the configured domains, so that a cPanel reader returning an empty
or partial list cannot take every site down. `-force` allows it. The
threshold is a proposal awaiting a decision.

Duplicate server names are only checked among the domains of one rebuild:
`rebuild domain` does not warn about an alias that another configured
domain already uses; `rebuild all` does.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | everything asked for was applied, or there was nothing to apply |
| 1 | an error, or at least one domain or account failed (the others were applied) |
| 2 | usage error |

`status` returns 1 if the state cannot be read or a reload is pending. It
creates and changes nothing.

## Journal

Records are JSON objects, one per line, in the file given by `-log` (N-9).
Each record of a rebuild has `"component":"pipeline"` and the operation ID
`"op"` that the report prints: `rebuild start` with the target, `domain
failed` with domain, account, stage and error, `domain removed`, and
`rebuild done` with the generation, reload state and counts. The engine
writes its own records (`"component":"apply"`) to the same file: test runs,
the switch, the reload and any rollback.
