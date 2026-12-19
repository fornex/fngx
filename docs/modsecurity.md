# ModSecurity

fngx runs [ModSecurity 3](https://github.com/owasp-modsecurity/ModSecurity)
(libmodsecurity) in nginx with the
[OWASP Core Rule Set](https://coreruleset.org/) (CRS). This covers
requirements S-1 to S-4 and the customer's decisions 41 to 44:

- **S-1**: libmodsecurity and its nginx connector are built with nginx
  ([build.md](build.md)); the CRS is installed, updated and removed with
  `fngx modsecurity crs`.
- **S-2**: ModSecurity is switched on per server and per domain, and by the
  client for own domains (the cPanel interface comes later, U-9; the
  settings and their access levels are in place).
- **S-3**: after installation ModSecurity is off: nginx does not even load
  the module.
- **S-4**: a rule is removed by its ID for one domain (and, decision 43, for
  every domain).
- Decision 41: once on, ModSecurity blocks (`SecRuleEngine On`); the admin
  can switch a domain or the server default to detection only.
- Decision 42: "on for the server" works like the cache: a server switch
  allows ModSecurity at all, and a server default decides for domains
  without a choice of their own.
- Decision 43: the admin and the client remove rules; the client only for
  own domains and only by rule ID; the admin can take that away with the
  access level, and has a list of rules removed for every domain.
- Decision 44: one audit log for the server, only requests that triggered
  a rule, rotated daily, 14 compressed copies.

Labels: **verified** means checked against the linked source or by a test
that runs here or in CI; **assumption** means not checked.

## Quick start

As root on the server:

```sh
fngx modsecurity crs install          # download, verify and test the CRS
fngx modsecurity allow on             # allow ModSecurity on the server
fngx modsecurity set on example.com   # switch it on for one domain
fngx modsecurity status example.com
```

Every change is applied like `fngx rebuild`: tested with `nginx -t`, then
nginx reloads; a change that is not applied is undone (A-5).

## Commands

```
fngx modsecurity status [DOMAIN]
fngx modsecurity allow on|off
fngx modsecurity set on|off|inherit server|DOMAIN
fngx modsecurity engine on|detection_only|inherit server|DOMAIN
fngx modsecurity rules remove|restore server|DOMAIN ID...
fngx modsecurity crs install [-version X.Y.Z] [-archive FILE -signature FILE] [-sha256 HEX]
fngx modsecurity crs update|rollback|list
fngx modsecurity crs remove VERSION|all
```

| Command | Changes | Rebuilds |
| --- | --- | --- |
| `allow on\|off` | `modsecurity.enabled` in `server.json`. `allow on` also creates the audit log directory and its logrotate file. | every domain |
| `set on\|off\|inherit server` | `defaults.modsecurity`: the default of domains without their own value | every domain |
| `set on\|off\|inherit DOMAIN` | the domain's `modsecurity` | the domain |
| `engine ... server\|DOMAIN` | `defaults.modsecurity_engine` or the domain's `modsecurity_engine` | every domain or the domain |
| `rules remove\|restore server ID...` | `modsecurity.disabled_rules` in `server.json`: removed for every domain | every domain |
| `rules remove\|restore DOMAIN ID...` | the domain's `modsecurity_disabled_rules` | the domain |
| `crs install` | downloads a release, tests it, makes it the active one | every domain |
| `crs update` | `crs install` of the default release of this fngx version; refused when the active release is newer | every domain |
| `crs rollback` | makes the previously active release active again | every domain |
| `crs remove VERSION` | deletes an installed release that is neither active nor included by the live configuration | — |
| `crs remove all` | deactivates the rule set, then deletes every release; ModSecurity is then off for every domain | every domain |

A rule ID is `942100` or an inclusive range `942100-942199`, the two forms
`SecRuleRemoveById` accepts. All commands take `-json`; exit codes are 0
done, 1 error or not applied (the change was undone), 2 usage error, 3
unknown domain. The paths options are those of `rebuild`, plus `-crs-dir`
(default `/opt/fngx/crs`), `-modsec-module` (default
`../modules/ngx_http_modsecurity_module.so` next to the nginx binary) and
`-modsec-log` (default `/var/log/fngx/modsecurity/audit.log`).

## Settings

Domain settings, with the usual layers server default → user → domain
(A-3) and an access level each ([model](https://github.com/fornex/fngx/blob/main/internal/model/modsecurity.go)):

| Key | Values | Built-in | Access |
| --- | --- | --- | --- |
| `modsecurity` | `true`, `false` | `false` (S-3) | client (S-2, U-9) |
| `modsecurity_engine` | `on`, `detection_only` | `on` (decision 41) | admin |
| `modsecurity_disabled_rules` | list of rule IDs, at most 200 | none | client (decision 43) |

The client cannot switch ModSecurity on while the server does not allow it
(`model.CheckClientChange`), as with the cache; switching it off is always
allowed. A rule the client removes must be a single rule, not a range, and
not one of the rules that would switch the whole rule set off for the
domain: the server's local rules below 100000 (the generator's own among
them), the CRS setup and initialization rules 900000–901999 and the anomaly
evaluation and blocking rules 949xxx, 959xxx and 980xxx
(`model.ClientMayRemove`, decision 43: "only by rule numbers"). Entries the
admin wrote into the domain's list stay when the client edits it. The
admin locks or restricts any of these keys in the `access` table of
`server.json`; as for every setting, values the client stored before stay
in the file, and take effect again if the access level is opened again. A domain's `modsecurity_disabled_rules` replaces a
list on the user or default layer; the server's own list
(`modsecurity.disabled_rules`) always applies on top.

Server-only settings, in the `modsecurity` object of `server.json`:

| Key | Meaning | Built-in |
| --- | --- | --- |
| `enabled` | ModSecurity allowed on the server (decision 42) | off (S-3) |
| `disabled_rules` | rules removed for every domain (decision 43) | none |
| `paranoia_level` | CRS paranoia level, 1 to 4 ([paranoia levels](https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/)) | 1 |
| `inbound_threshold`, `outbound_threshold` | CRS anomaly score thresholds ([anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/)) | 5 and 4 |
| `audit_log` | write the audit log (decision 44) | on |

Paranoia level 1 and the thresholds are the CRS defaults; keeping them is
the developer's proposal.

**Migration from Cpnginx** ([migrate.md](migrate.md)): `MOD_SECURITY` on in
Cpnginx's server settings allows ModSecurity and makes it the default; a
domain's own value moves where it differs. Cpnginx's rule set does not
move.

## What nginx gets

The generator writes ([templates.md](templates.md)):

- `nginx.conf`: `load_module .../ngx_http_modsecurity_module.so` and
  `include modsecurity/http.conf` — only while the server allows
  ModSecurity **and** the module and an active CRS release exist (the
  audit log directory is created when missing). Otherwise nothing of ModSecurity is generated, the
  rebuild warns, and domains that switched it on run without it: a missing
  rule set never fails a domain.
- `modsecurity/http.conf` (http level): `modsecurity off`,
  `modsecurity_transaction_id $request_id` (the same ID as in the access
  log), and one `modsecurity_rules` string with the base settings, the CRS
  setup, `Include <release>/rules/*.conf` and the server's removed rules.
  The rules are loaded once here and inherited by every server and
  location, as the connector's maintainers advise
  ([ModSecurity-nginx#181](https://github.com/owasp-modsecurity/ModSecurity-nginx/issues/181)).
- `domains/<domain>/modsecurity.conf`, included in each server block of a
  domain with ModSecurity on by the `modsecurity` helper:
  `modsecurity on;` and `SecRuleEngine On|DetectionOnly` plus the domain's
  `SecRuleRemoveById`. A custom vhost template without the helper is
  refused for such a domain.

nginx refuses a parameter of 4096 bytes or more (its configuration buffer,
`NGX_CONF_BUFFER`), so the removed rules go into `modsecurity_rules`
directives of their own, 50 IDs each, and the paths in the rules string
are limited to 512 bytes; a test renders the longest lists the model
accepts and checks every string, and the live test loads 200 ranges with
`nginx -t`.

The release directory is printed with its version
(`/opt/fngx/crs/4.25.2/rules/*.conf`), never through the `current` link,
so switching releases changes the configuration and nginx reloads.

**Verified** by the live test (`TestModSecurityLive`, see Testing): a
domain with `SecRuleEngine On` in its server block refuses an attack with
403 while a detection-only domain on the same server passes it, so the
per-server engine overrides the unset http-level one; and a domain's
`SecRuleRemoveById` at server level removes rules loaded at http level.

### Base settings

Written by fngx in `modsecurity/http.conf` (developer's proposal, after the
recommended configuration shipped with libmodsecurity,
[modsecurity.conf-recommended](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/modsecurity.conf-recommended)):

- `SecRequestBodyAccess On`, `SecRequestBodyLimit 13107200` (12.5 MB),
  `SecRequestBodyNoFilesLimit 131072`, `SecRequestBodyLimitAction
  ProcessPartial`: a larger body is inspected up to the limit and passed,
  so uploads up to the nginx body limit (2000 MB) keep working. The rest of
  such a body is not inspected.
- `SecResponseBodyAccess Off`: response bodies are not inspected (cost;
  compressed responses from Apache could not be read anyway). The CRS
  response rules that look at headers still run.
- Rules 10001 and 10002 parse XML and JSON request bodies; rule 10003
  refuses (400) a body that cannot be parsed and rule 10004 a malformed
  multipart body, except a body above the limit, which is cut at the limit
  (`INBOUND_DATA_ERROR`) and so cannot parse. IDs 10001–10004 come from
  the range 1–99,999 that the CRS leaves for local rules; **assumption**:
  the admin uses no other rules with these IDs.
- Audit log (decision 44): `SecAuditEngine RelevantOnly`,
  `SecAuditLogRelevantStatus "^(?:5|4(?!04))"`, `SecAuditLogParts ABFHZ`
  (request body, part C, is left out: it holds passwords),
  `SecAuditLogType Serial`, `SecAuditLog /var/log/fngx/modsecurity/audit.log`.
- CRS setup in place of `crs-setup.conf`: `SecDefaultAction
  "phase:N,log,auditlog,pass"` for phases 1–5 (anomaly scoring mode, as in
  the release's `crs-setup.conf.example`), rule 900000 (paranoia level),
  900110 (thresholds) and 900990 (`tx.crs_setup_version`, without which
  rule 901001 refuses every request).

CRS plugins are not loaded.

### Modes

ModSecurity runs in nginx, so in every mode it sees every request of a
domain with it on before anything else answers it: files nginx serves
itself (hybrid, nginx mode) and requests nginx passes to Apache or PHP-FPM.
**Verified** for a static file of a hybrid domain in the live test.

If Apache has its own ModSecurity 2 from EasyApache 4, requests of proxy
and hybrid domains that reach Apache are inspected a second time there;
fngx does not change Apache's ModSecurity.

### Blocking status

A refused request gets 403, the status of the CRS blocking rule 949110,
which has no status of its own (**verified** in the live test). cPanel's
documentation warns that ModSecurity 3 with nginx may answer 406
([cPanel](https://docs.cpanel.net/knowledge-base/experimental-software/modsecurity-3/));
the connector passes the status of the rule on unchanged, so 406 would come
from a `SecDefaultAction` with `status:406`, which fngx does not set
(**assumption** about cPanel's setup).

### Logs

- nginx's error log gets one line per refused or detected request
  (`ModSecurity: Access denied with code 403 ...`), with the rule and the
  host.
- The audit log has the details of requests that triggered a rule or got
  an error status other than 404. `crs install` and `allow on` write
  `/etc/logrotate.d/fngx-modsecurity`: daily, 14 copies, compressed,
  `copytruncate` (nginx keeps the file open; no reload is needed). The
  directory is `/var/log/fngx/modsecurity`, mode 0750.

## The rule set

Releases come from the CRS project's GitHub releases:
`coreruleset-X.Y.Z-minimal.tar.gz` and its `.asc`. Each download is
checked twice, like the nginx sources in [build.md](build.md):

1. **SHA-256** against the value pinned in
   [`internal/modsec/crs.go`](https://github.com/fornex/fngx/blob/main/internal/modsec/crs.go), for the pinned
   releases; `-sha256` adds a check of your own.
2. **PGP signature** with `gpg` in a temporary keyring that holds only the
   CRS signing key, `internal/modsec/crs-key.asc`; the signature's primary
   key must be `3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72`
   ("OWASP CRS <security@coreruleset.org>", as published under
   "Verifying Releases" on
   [coreruleset.org](https://coreruleset.org/docs/1-getting-started/1-1-crs-installation/);
   the key file was fetched from https://coreruleset.org/security.asc on
   29 November 2026). A release that is not pinned needs the signature; for
   a pinned one a missing `gpg` only gives a warning.

**Verified**: both pinned releases download, match their pins and verify
against the key (`TestFetchPinnedLive`, run in CI).

The archive is unpacked into `/opt/fngx/crs/<version>/`; only directories
and regular files under the archive's top directory are accepted. Before
the release is activated, `nginx -t` loads the module and the release in a
minimal configuration with the server's settings; a release that
libmodsecurity cannot load is not activated and, if it was just
downloaded, deleted again (**verified**: an unknown directive in a rule
file fails the check, `TestModSecCheckConfigLive`). Observed by hand, not
in a test: libmodsecurity 3.0.14 from Ubuntu 26.04 fails the check for CRS
4.25.2, which needs 3.0.16 or later according to the CRS 4.25.1 release
notes. Then every domain is
rebuilt with the new release; when that is not applied, the previous
release becomes active again.

| Release | Pinned | Why |
| --- | --- | --- |
| 4.25.2 | `a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e` | Latest release of the 4.25 long-term support line (2 October 2026, [LTS announcement](https://coreruleset.org/20260321/announcing-crs-v4-25-lts/)); the default of `install` and `update` (developer's proposal: fewer rule changes between updates on shared hosting). |
| 4.31.0 | `70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5` | Latest release (23 November 2026); `crs install -version 4.31.0`. |

`crs update` installs the default release of the installed fngx version;
a newer fngx version may pin newer releases. `crs rollback` switches to the
release that was active before (the `previous` link), after the same
`nginx -t` check. An offline server can install from local files:
`crs install -version X.Y.Z -archive FILE -signature FILE.asc`.

### Updating the pinned releases

1. Download `coreruleset-X.Y.Z-minimal.tar.gz` and its `.asc` from the
   release page and verify the signature with the committed key:
   `gpg --verify` in a keyring with only `internal/modsec/crs-key.asc`;
   the `VALIDSIG` line must end in the fingerprint above.
2. Compare the archive's SHA-256 with the `digest` GitHub reports for the
   asset (`gh api repos/coreruleset/coreruleset/releases/tags/vX.Y.Z`).
3. Add the release to `Pinned`, change `DefaultVersion` if it is the new
   default, and read the release notes for changes that affect the
   generated setup (rule IDs 900000, 900110, 900990, `SecDefaultAction`)
   and for the libmodsecurity version it needs.
4. The ModSecurity live tests run in the nginx build workflow on every
   supported OS with the new pins.

## Failure handling (A-5, N-3, N-4)

- Every change is tested with `nginx -t` and applied atomically; a change
  that does not apply is undone (`pipeline.Change`).
- No rule set, a release that fails the presence check (its
  `REQUEST-901` and `REQUEST-949` files) or no module: nothing of
  ModSecurity is generated and the rebuild warns. Domains keep working,
  without ModSecurity. A missing audit log directory is created again by
  the next rebuild.
- A release is deleted only under the operation lock, and never while it is
  active or the live configuration includes it; an undo puts the
  `current` and `previous` links back exactly as they were.
- A release that is damaged after it was activated (files edited by hand)
  makes `nginx -t` fail for the whole set: no change is applied, nginx keeps
  running the previous configuration, and every rebuild reports the error
  until the rule set is fixed with `crs rollback`, `crs install` of another
  release, or `allow off`. Other domains are not broken, but changes to
  them are not applied in the meantime.

## Performance

**Measured** by `TestModSecurityManyDomainsLive` in the nginx build
workflow (30 November 2026, GitHub runners, the build of `build/nginx`
with libmodsecurity 3.0.17 and connector 1.0.4, CRS 4.25.2) on 2,000
domains without TLS, half with ModSecurity on:

| Image | `nginx -t`, not allowed → allowed | master RSS, not allowed → allowed |
| --- | --- | --- |
| almalinux:8 | 0.50 s → 1.07 s | 124 MB → 342 MB |
| almalinux:9 | 0.33 s → 0.73 s | 124 MB → 341 MB |
| almalinux:10 | 0.51 s → 1.06 s | 124 MB → 340 MB |
| ubuntu:22.04 | 0.40 s → 0.75 s | 125 MB → 342 MB |
| ubuntu:24.04 | 0.35 s → 0.75 s | 124 MB → 342 MB |

The connector 1.0.4 gives every server and location block its own copy of
the list of rules loaded at http level, whether or not the block uses
ModSecurity ([ModSecurity-nginx PR #399](https://github.com/owasp-modsecurity/ModSecurity-nginx/pull/399),
open, reports 267 MB → 112 MB for 500 servers with 20 locations). So the
memory grows with the number of domains as soon as the server allows
ModSecurity, about 0.11 MB per domain here. **Assumption**: about 1.1 GB
more for the master on a server with 10,000 domains (N-1); workers share
these pages with the master until they write to them. The live test
`TestModSecurityManyDomainsLive` logs the numbers in CI on every
supported OS (`NGINX_TEST_MODSECURITY_DOMAINS` changes the count); they
must be measured on the test server before ModSecurity is allowed on a
large production server.

## Testing

- Model: `internal/model/modsecurity_test.go` (values, inheritance, server
  switch, client permissions).
- Rule set: `internal/modsec` (download, checksum, signature with a test
  key, unsafe archives, links, rollback); `TestFetchPinnedLive` downloads
  the pinned releases when `FNGX_CRS_LIVE` is set (CI sets it).
- Generator: golden files `*-modsecurity-*` and `main-modsecurity*` in
  `internal/render/testdata/golden` (Q-1), the off cases of S-3, input
  checks, custom templates.
- Pipeline and CLI: `internal/pipeline/modsecurity_test.go`,
  `internal/cli/modsecurity_test.go` (every command, undo of a refused
  change; `TestModSecurityInstallLive` installs the default release with
  `FNGX_CRS_LIVE`).
- Live: `internal/render/modsecurity_live_test.go` needs nginx with the
  module and runs with `NGINX_TEST_MODSECURITY`. The nginx build workflow
  ([nginx-build.yml](https://github.com/fornex/fngx/blob/main/.github/workflows/nginx-build.yml)) runs it after
  building nginx in each supported OS image
  (`build/nginx/run-in-container.sh` with `GO_TESTS`). It checks blocking,
  detection only, removed rules of a domain and of the server, a static
  file in hybrid mode, XML, form and JSON bodies (JSON only where
  libmodsecurity has YAJL, not on EL10), a 20 MB upload, the audit log, a
  release switch with reload, the server switch on and off with a reload,
  and the longest removed-rule list. The workflow runs on changes to
  `build/nginx`, `internal/modsec`, `internal/render`, `internal/model`,
  `internal/apply` and `internal/nginxtest`. The main CI job's
  nginx (nginx.org packages) has no ModSecurity module, so the live test is
  skipped there.

## Not done yet

- The cPanel interface for the client (U-9); the settings and
  `CheckClientChange` are ready for it. The WHM page is described in
  [whm.md](whm.md#modsecurity-s-1-to-s-4).
- Exclusions narrower than a whole domain (per location or per argument,
  `SecRuleUpdateTargetById`), CRS plugins, and a choice of rule set other
  than the OWASP CRS.
- Checks on the test server, for the PR or later: install the rule set,
  allow ModSecurity, switch it on for a domain in each mode, send an attack
  and a clean request, check the audit log and its rotation, measure the
  memory of the nginx master with all domains of the server, and check
  that cPanel's own services (AutoSSL, service subdomains) still work on a
  domain with ModSecurity on.

## Licences

The OWASP CRS, libmodsecurity and the ModSecurity-nginx connector are
Apache-2.0
([CRS](https://github.com/coreruleset/coreruleset/blob/main/LICENSE),
[libmodsecurity](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/LICENSE),
[connector](https://github.com/owasp-modsecurity/ModSecurity-nginx/blob/master/LICENSE)).
None of their code is in this repository: libmodsecurity and the connector
are downloaded when nginx is built, the CRS when `crs install` runs. Each
CRS release directory keeps the release's own `LICENSE` file.
