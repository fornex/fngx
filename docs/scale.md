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

Reloads need about 0.45 MB of memory per domain: three times the peak of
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
- **Comparison with Cpnginx (N-2).** Not made: Cpnginx is no longer installed on the test server.
