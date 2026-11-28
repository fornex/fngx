# Rebuilding the configuration

`fngx rebuild` regenerates the nginx configuration from three inputs and
applies it (U-11):

- the cPanel data: accounts, domains, aliases, document roots, certificates
  and IP addresses (A-1);
- the settings: server, account and domain layers (A-3);
- the templates (T-1, T-3).

The result goes through the apply engine: `nginx -t`, an atomic switch and
a reload, with rollback on failure (A-5). See `internal/pipeline` for the
code.

> **Not ready for production.** Reading the real cPanel data is not
> implemented yet. Until it is, `rebuild` needs `-source FILE`: a JSON file
> in this project's own fixture format, described in
> `internal/pipeline/fixture`. PHP-FPM sockets, admin and client rules and
> application templates come from the same file for now.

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
| `-nginx` | `/usr/local/fngx/sbin/nginx` | nginx binary |
| `-pid` | `/run/fngx/nginx.pid` | nginx PID file |
| `-log` | `/var/log/fngx/apply.log` | operation journal |

`rebuild` also takes `-source FILE`, `-templates DIR` (custom
`<mode>.conf.tmpl` templates) and `-json`; `status` takes `-json`.

All default paths are proposals awaiting a decision.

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
| `apply` | the operation as a whole failed (for example the reload); nothing changed |

A domain without a settings file is not given the default mode silently: a
domain gets its settings when it is created or at the first installation
(M-4, M-5).

## Removing domains

A domain that is configured but no longer in the cPanel data is removed by
`rebuild all` and by `rebuild domain NAME`. `rebuild user` removes nothing,
because the live configuration does not record which account a domain
belonged to. `rebuild all` removes nothing while some account cannot be
read: the list of existing domains is then incomplete.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | everything asked for was applied |
| 1 | an error, or at least one domain or account failed (the others were applied) |
| 2 | usage error |

`status` returns 1 if the state cannot be read or a reload is pending.

## Journal

Records are JSON objects, one per line, in the file given by `-log` (N-9).
Each record of a rebuild has `"component":"pipeline"` and the operation ID
`"op"` that the report prints: `rebuild start` with the target, `domain
failed` with domain, account, stage and error, `domain removed`, and
`rebuild done` with the generation, reload state and counts. The engine
writes its own records (`"component":"apply"`) to the same file: test runs,
the switch, the reload and any rollback.
