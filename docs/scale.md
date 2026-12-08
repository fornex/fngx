# Scale: 10 000 domains (N-1, N-2)

How long rebuilds, changes and the domain lists take, and how much memory
nginx needs, on a server with many domains. The numbers come from
`fngx bench`, which anyone can rerun.

## fngx bench

```
fngx bench [-domains 10000] [-nginx BINARY] [-repeat 3] [-dir DIR] [-keep] [-json]
```

The command builds a synthetic cPanel tree inside a work directory
(default: a new directory in `/var/tmp`, removed at the end unless
`-keep`). A directory given with `-dir` must be absent or empty; one
the run refuses is left as it is. The tree has:

- four domains per account: a main domain, two subdomains and an addon
  domain;
- a self-signed certificate for each domain;
- the modes proxy, hybrid and nginx in turn;
- client rules (T-7) on every tenth domain in nginx mode.

It then starts its own nginx, with its own configuration, on 127.0.0.1
and the ports `-http-port` and `-https-port` (default 18080 and 18443).
No cPanel account, setting or running nginx of the server is touched. The
nginx binary is the server's (`/opt/fngx/nginx/sbin/nginx`) unless
`-nginx` names another. Ports below 1024 are refused.

Reloads need at least about 0.45 MB of memory per domain: three times the peak of
`nginx -t` below. When `MemAvailable` is smaller, the run refuses to start
unless `-force` is given. If memory runs out, the kernel may kill any
process of the server, not only the benchmark's nginx.

| Step | What it times |
| --- | --- |
| cpanel read | reading every account, as `rebuild all` starts |
| WHM domain list | one page of the WHM domains page: every account and every domain's settings (U-2) |
| cPanel domain list | the domains page of one account (U-8) |
| rebuild all (first, nginx stopped) | the first full rebuild, with its `nginx -t` |
| nginx start | until the workers run |
| rebuild all (nothing changed) | a full rebuild that finds nothing to do, as the reconcile timer mostly does |
| rebuild all (every domain changed) | a full rebuild after every certificate was renewed: test, switch, reload |
| change one domain | one domain switched between proxy and hybrid, as the WHM or cPanel page does |
| nginx -t, nginx reload | nginx alone, on the same configuration |

The share of `nginx -t` and of the reload is shown for each rebuild.

Memory:

- **Master and workers:** proportional set size (PSS). PSS splits the pages that the workers share with the master among them. Where PSS cannot be read, the report says RSS. That happens in a container: root needs `CAP_SYS_PTRACE` to read a worker's `smaps_rollup`. RSS counts the shared pages in every worker, so the workers' sum is far above what they use.
- **Available memory at nginx start:** how much `MemAvailable` fell while nginx started.
- **Peaks:** the peak of the largest `nginx -t`, and the peak of the fngx process.

## Results in a container

The setup:

- Debian 12 container on an arm64 laptop, limited to 4 CPUs (`--cpuset-cpus`);
- nginx 1.29.1 built with OpenSSL 3.0.16, Debian's package, without ModSecurity;
- a Docker VM with 7.7 GB of memory;
- dates 6–7 December 2026.

Other work ran on the laptop at the same time, so the times varied between runs by up to a factor of two. Each table gives the median of three runs, except where noted.

### 5 000 domains

| Step | Median |
| --- | --- |
| cpanel read | 0.37 s |
| WHM domain list | 0.44 s |
| cPanel domain list | under 1 ms |
| rebuild all (first) | 5.9 s, of which `nginx -t` 3.8 s |
| nginx start | 3.4 s |
| rebuild all (nothing changed), before fornex/fngx#57 | 0.7 s plus `nginx -t` |
| rebuild all (every domain changed) | 8.7 s: `nginx -t` 3.2 s, reload 3.0 s |
| change one domain | 5.6 s: `nginx -t` 3.5 s, reload 1.8 s |
| `nginx -t` | 3.2 s |

The configuration is 11.3 MB. `nginx -t` peaks at 722 MB RSS.

### 10 000 domains

Two runs: one before fornex/fngx#57 on a quieter laptop, one with it
while other work ran (the read alone took 0.7 s in the first and 1.6 s in
the second).

| Step | Before #57 | With #57 |
| --- | --- | --- |
| cpanel read | 0.68 s | 1.6 s |
| WHM domain list | not measured | 1.3 s (0.8–1.4 s in three runs) |
| cPanel domain list | not measured | 1 ms |
| rebuild all (first) | 9.5 s, `nginx -t` 7.1 s | 19.4 s, `nginx -t` 10.7 s |
| nginx start | 6.4 s | 10.0 s |
| rebuild all (nothing changed) | 7.8 s, `nginx -t` 6.4 s | 2.2 s, no `nginx -t` |
| rebuild all (every domain changed) | 18.7 s: `nginx -t` 6.8 s, reload 7.4 s | 20.7 s: `nginx -t` 9.3 s, reload 7.0 s |
| change one domain | 7.1 s, `nginx -t` 6.8 s | 6.8 s, `nginx -t` 6.5 s |
| `nginx -t` | 6.7 s | 6.4 s |

"Change one domain" ran after nginx had been killed (see memory below), so
its reload is missing. With the reload of the step before, one change
takes about 14 s.

The configuration is 22.5 MB. `nginx -t` peaks at 1433 MB RSS. Available
memory fell by 1416 MB when nginx started with 14 workers (`worker_processes
auto` counts all CPUs of the VM, not the four of the container).

In the runs above, "rebuild all (every domain changed)" left the addon
domains, a quarter of all, unchanged: the certificates were renewed under
the addon names instead of their virtual hosts' names. That is fixed; the
step's time with every domain changed may be slightly higher. Also fixed
after these runs: a rebuild that should reload nginx now fails when nginx
did not reload, instead of recording a reload time of 0, and "nginx start"
now waits for the workers.

## Results on the test server

The setup:

- CloudLinux 9 with cPanel, x86_64, 4 CPUs, 5.6 GB of memory;
- fngx's own nginx build: nginx 1.30.8 with OpenSSL 3.5;
- 2 500 domains (625 accounts), three runs of each repeatable step;
- 7 December 2026, before the parallel WHM list below.

At 10 000 domains the reloads alone would need about 4.5 GB of the 5.6 GB (0.45 MB per domain, see above), so the run stayed at 2 500. The work directory, the benchmark's nginx and its ports were gone afterwards; the server's own nginx kept running throughout.

| Step | Median |
| --- | --- |
| cpanel read | 0.62 s |
| WHM domain list | 0.71 s |
| cPanel domain list | 1 ms |
| rebuild all (first) | 4.7 s, of which `nginx -t` 2.7 s |
| nginx start | 2.7 s |
| rebuild all (nothing changed) | 1.3 s, no `nginx -t` |
| rebuild all (every domain changed) | 9.4 s: `nginx -t` 2.4 s, reload 4.1 s |
| change one domain | 6.2 s: `nginx -t` 2.9 s, reload 3.0 s |
| `nginx -t` | 2.8 s |
| nginx reload | 3.0 s |

Memory, as PSS:

| | |
| --- | --- |
| master after start | 81 MB |
| master after the series of reloads | 241 MB |
| four workers after the series of reloads | 961 MB |
| available memory used by nginx start | 274 MB |
| peak of `nginx -t` | 380 MB |
| peak of fngx | 51 MB |

The configuration is 5.9 MB.

- **Per domain**, `nginx -t` takes about 1.1 ms here, against about 0.65 ms in the container. The CPUs differ, so this does not isolate the effect of OpenSSL 3.5, but the newer OpenSSL did not make the test server faster than the container.
- **Reading cPanel** is slower than in the container: 0.62 s against 0.18 s for 2 500 domains (the container runs of the parallel WHM list below). The cause is not measured.
- **Projected to 10 000 domains**, linearly: `nginx -t` about 11 s, one change about 25 s, the WHM list about 2.8 s before the change below.

## Comparison with Cpnginx (N-2)

Cpnginx 13.7 and fngx, one after the other, on the same test server and the
same accounts. Cpnginx was installed with its documented installer, set to
its proxy mode (fngx's default mode), measured and removed again with its
documented uninstaller.

The setup:

- the test server above;
- 401 domains in 30 accounts: 400 test domains in 29 accounts, plus the one
  site the server already had. The cPanel license of the test server allows
  30 accounts, so each test account has a main domain, two subdomains, an
  addon domain and ten more subdomains (four in the last account), instead
  of 100 accounts with four domains each. cPanel gave every domain a
  self-signed certificate, so every domain has an HTTPS server block in
  both;
- Cpnginx: its own nginx 1.30.7 build, in `/usr/local/nginx`, built with
  quictls (its version was not recorded);
- fngx: its own nginx 1.30.8 build with OpenSSL 3.5;
- 7 December 2026, three runs of each repeated step unless noted.

The steps are the closest each tool offers, run from the command line:

| Step | Cpnginx | fngx |
| --- | --- | --- |
| full rebuild | `nginxctl build vhosts` | `fngx rebuild all` |
| one domain | `nginxctl rebuildvhost DOMAIN` | `fngx domain block on DOMAIN` |

The two full rebuilds do different work. `nginxctl build vhosts` writes every
file again and reloads nginx once per run. `fngx rebuild all` found nothing
changed, so it neither tested nor reloaded nginx. The row below it gives
fngx's first full rebuild during `fngx enable`, with every domain new: it ran
`nginx -t` but no reload, because nginx was not running yet. Both one-domain
steps change a domain's configuration and reload nginx. fngx's runs
`nginx -t` first; whether Cpnginx's does was not checked.

| Step | Cpnginx | fngx |
| --- | --- | --- |
| full rebuild | 114 s (114–117 s) | 0.63 s, nothing changed |
| full rebuild, every domain new | — | 0.9 s (one run), with `nginx -t`, without reload |
| one domain | 2.4 s (2.4–2.6 s) | 0.86 s (0.81–0.87 s) |
| `nginx -t` | 0.64 s | 0.32 s |
| reload, until the new workers run | 0.70 s | 0.37 s |
| workers | 5 | 4 (`worker_processes auto`, 4 CPUs) |
| master and workers before the run, PSS | 274 MB | 64 MB |
| master and workers after the run, PSS | 365 MB, after 9 reloads | 121 MB, after 6 reloads |
| configuration on disk | 4.8 MB | 0.55 MB |

- **Full rebuild.** Cpnginx's took about 0.29 s per domain. Projected
  linearly to 10 000 domains, that is about 48 minutes. fngx's rebuild with
  every domain changed took 9.4 s at 2 500 domains on the same server
  (above); projected the same way, about 38 s.
- **Configuration.** Cpnginx writes a copy of each certificate and key into
  its own directory. fngx points nginx at the files cPanel keeps.
- **Memory.** Before the run, Cpnginx's master and five workers used about
  four times the memory of fngx's master and four workers; after it, three
  times. The master grows with reloads, and Cpnginx's went through more of
  them (every rebuild reloads), so the "before" row is the fairer one. The
  worker counts differ, so neither is a per-worker comparison.
- **`nginx -t` and the reload.** With the same domains, Cpnginx's nginx took
  twice as long. The two differ in nginx patch level, TLS library and
  configuration; the reload also starts five workers against four.

Side effects seen on the server:

- Cpnginx's installer ran `dnf install ea-php83-php-fpm`, which upgraded
  37 ea-php83 packages to a newer build of the same PHP version. Its
  uninstaller does not undo that.
- After the uninstaller, the server kept Cpnginx's `nginx.service`
  (enabled, its binary gone), a cron file, a logrotate file and logs.
  `fngx install -check` lists them, and `fngx install -clean-cpnginx` moves
  them aside.

## Memory for 10 000 domains

The largest production servers have 16 GB of memory or more. What nginx
needs at 10 000 domains, from the runs above. Each figure says how it was
obtained:

| | Figure | How |
| --- | --- | --- |
| peak of `nginx -t` (one parse of the configuration) | 1.4 GB RSS | measured at 10 000, in the container (Debian's nginx 1.29.1, OpenSSL 3.0) |
| configuration | 22.5 MB | measured at 10 000, in the container |
| master and four workers after a series of reloads | about 4.8 GB PSS | projected linearly from 1.2 GB at 2 500 on the test server |
| ModSecurity on every domain | about 1.1 GB more | projected from 0.11 MB per domain ([modsecurity.md](modsecurity.md)) |

RSS counts shared pages in full and PSS splits them, so the first figure
and the third are not directly comparable.

- **Steady:** about 4.8 GB for nginx after reloads, about 6 GB with
  ModSecurity on every domain.
- **During a reload:** the master parses the new configuration while the old
  one is still loaded, so the peak is the steady figure plus at least one
  more parse: about 6.2 GB, and 7.5 GB or more with ModSecurity.
- **On a 16 GB server** that leaves about 8.5–10 GB for Apache, PHP, the
  database and mail at the peak.
- `fngx bench` refuses to start below 0.45 MB of available memory per
  domain (three `nginx -t` peaks), about 4.5 GB at 10 000 domains. The
  figures above are higher, so that guard is a minimum for the benchmark,
  not a sizing figure.

None of these was measured on a 16 GB server. The series of reloads at
10 000 domains was tried only in the 7.7 GB Docker VM, where it ran out of
memory.

## Where the time and memory go

The time is in nginx, not in fngx:

- At 10 000 domains, fngx reads cPanel and renders 22.5 MB of configuration in about 1.5 s.
- Every rebuild that changes something runs `nginx -t` on the whole configuration, then a reload, which parses it again. Each takes about 6.5 s.
- So changing one domain takes as long as `nginx -t` plus the reload, whatever the domain.

Variants of the generated 10 000-domain configuration, each checked with `nginx -t`:

| Variant | `nginx -t` | Peak RSS |
| --- | --- | --- |
| as generated | 7–11 s | 1430 MB |
| HTTP server blocks only | 1.2 s | 609 MB |
| HTTPS server blocks only | 7.0 s | 834 MB |
| one minimal HTTP and one minimal HTTPS block per domain | 5.5 s | 496 MB |
| one minimal HTTP block per domain | 0.3 s | 142 MB |
| without the proxy header snippet | 6.6 s | 1249 MB |
| without the hidden-file `if` | 7.4 s | 1327 MB |
| without the firewall include | 6.8 s | 1280 MB |

- **Time:** most of it goes into the TLS server blocks. Each one loads its certificate into its own OpenSSL context, about 0.5 ms per domain with OpenSSL 3.0.
- **Memory:** it is spread over everything a server block holds, about 140 KB per domain for the two blocks.
- **Newer OpenSSL:** fngx's own nginx build uses OpenSSL 3.5. On the test server it was not faster per domain than OpenSSL 3.0 in the container (see above).

**Memory during reloads.** A reload parses the new configuration while the old one is still loaded. For a moment the master holds both copies, and the old workers keep theirs until their connections end. At 10 000 domains in the 7.7 GB Docker VM, the kernel killed nginx processes for lack of memory during the series of reloads, in every run. At 5 000 domains the runs completed. Workers share the configuration with the master: at 2 000 domains, four workers instead of one took about 24 MB more.

**ModSecurity** adds about 0.11 MB per domain once the server allows it ([modsecurity.md](modsecurity.md)). That is roughly 1.1 GB more at 10 000 domains. It is not part of these runs.

## Changes made from these measurements

- A full rebuild that changes nothing no longer runs `nginx -t` (fornex/fngx#57, [rebuild.md](rebuild.md)). At 10 000 domains, "rebuild all (nothing changed)" went from 7.8 s to 2.2 s. The reconcile timer runs such a rebuild every 15 minutes.
- The WHM domain list reads up to eight accounts at once. In the container with 4 CPUs and 2 500 domains, one page went from 0.21 s to 0.10 s (median of five runs; a second run of each version gave the same).

## Open

- **WHM domain list.** Each page request still reads every account. The parallel read halved it in the container; on the test server, projected to 10 000 domains, half of 2.8 s would still be more than a second. Keeping an index after each rebuild would remove the read; the parallel read has not been measured on the test server yet.
- **One change at 10 000 domains** takes about 14 s in the container and, projected, about 25 s on the test server, almost all of it `nginx -t` and the reload. Splitting the configuration does not help, because nginx always tests and loads all of it. Fewer TLS contexts would help. nginx can load the certificate by `$ssl_server_name` per handshake, with `ssl_certificate_cache`, but that changes how TLS is served and has to be measured first.
- **Enabling with many accounts (fixed).** `fngx enable` with the 401 domains above took 137 s, and nothing listened on ports 80 and 443 for about 2 minutes. The cause was two Apache restarts at once. A Tweak Settings change of Apache's ports makes cPanel queue its own forced restart (`apache_restart --force` in queueprocd's queue), and fngx restarted Apache with `restartsrv_httpd` as well. When both ran together, cPanel's task started Apache outside systemd while fngx's restart was stopping it. fngx's restart then waited about 120 s and failed once on "address already in use" before it started Apache. nginx starts only after that step. With the same 401 domains, 3 rounds of `disable` and `enable` hit this in 2 of 6 port moves: one `enable` with 132 s without a web server on port 80, and one `disable` that took 138 s. The other moves took 14–21 s. With one account it had not shown. fngx now waits for cPanel's restart and restarts Apache itself only when that restart does not happen (docs/install.md, step 5). With the fix, 6 rounds (12 moves) on the same server showed no restart of fngx's own; `disable` took 17–19 s, `enable` 23–29 s, and port 80 was without a web server for 11–14 s at each move. Before the fix, a move that did not hit the race left port 80 empty for 8–12 s. One `enable` took 65 s because cPanel's `whmapi1 ea4_get_currently_installed_packages`, run before any change, answered after 45 s; Apache served the sites meanwhile.
