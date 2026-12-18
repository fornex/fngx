# Reading the cPanel data

`fngx rebuild` and `fngx domain block|limit` read the accounts, domains,
aliases, document roots, certificates and addresses from cPanel (A-1). The
code is `internal/cpanel`; it implements `pipeline.Source`.

## Where each value comes from

cPanel documents WHM API 1 as the interface for this data
([discovery, section 1](discovery/cpanel.md#1-account-domain-and-ssl-data-a-1)).
Asking it for the aliases and service name of one domain takes one
`whmapi1 domainuserdata` call per domain, and each call starts a process,
so a full rebuild of 10 000 domains (N-1) would run 10 000 of them. The
reader therefore takes almost everything from the files cPanel keeps for
its own Apache configuration, and calls `whmapi1` once per operation.
cPanel does not publish the format of these files; what is written below
was observed on a test server (cPanel 134, CloudLinux 9) unless a link says
otherwise.

| Value | Source | Status |
| --- | --- | --- |
| List of accounts | file names in `/var/cpanel/users/` | Directory documented as the account settings files ([cPanel variables](https://api.docs.cpanel.net/guides/guide-to-cpanel-variables)); observed |
| Suspension of an account | `SUSPENDED=1` in `/var/cpanel/users/<user>`, or the file `/var/cpanel/suspended/<user>` | Observed; the API equivalent `suspended` in `listaccts` is documented ([listaccts](https://api.docs.cpanel.net/specifications/whm.openapi/account-management/accounts-listaccts)) |
| Domains of an account | `/var/cpanel/userdata/<user>/main`: `main_domain`, `sub_domains`, `addon_domains`, `parked_domains` | Observed |
| Document root, aliases, service name, address | `/var/cpanel/userdata/<user>/<vhost>`: `documentroot`, `serveralias`, `servername`, `ip` | Observed |
| Home directory (for userdir, U-5) | the same file: `homedir`; its `public_html` is served under `/~<user>/` | Observed; a missing or unclean value turns userdir off for the domain |
| HTTPS | `/var/cpanel/userdata/<user>/<vhost>_SSL` exists | Observed |
| Certificate and key | `/var/cpanel/ssl/apache_tls/<vhost>/combined` | Support article ([apache_tls](https://support.cpanel.net/hc/en-us/articles/1500003813681)); observed |
| Owner of a name (`rebuild domain`) | `/etc/userdomains`: `name: user` lines, as a fast path; the account's own domain list decides | Observed |
| Dedicated addresses | `whmapi1 --output=json listips`, field `dedicated` | Documented ([listips](https://api.docs.cpanel.net/specifications/whm.openapi/ipv4-address-settings/ips-listips)) |
| Apache address | `apache_port`, `apache_ssl_port` in `/var/cpanel/cpanel.config`; `/var/cpanel/mainip` | Keys documented ([cpanel.config](https://docs.cpanel.net/knowledge-base/cpanel-product/the-cpanel-config-file/)); main address file observed |
| Server's own name | `/proc/sys/kernel/hostname` | Observed (matches `ServerName` of `httpd.conf`) |
| Certificate of the hostname | `/var/cpanel/ssl/cpanel/mycpanel.pem`, else `cpanel.pem` (key and chain in one file) | Observed in `httpd.conf` and cPanel's template `ea4_main.default`; support article ([mycpanel.pem](https://support.cpanel.net/hc/en-us/articles/8942075146007)) |
| Service subdomains on | `proxysubdomains`, `autodiscover_proxy_subdomains` in `/var/cpanel/cpanel.config` (default on) | Keys documented ([cpanel.config](https://docs.cpanel.net/knowledge-base/cpanel-product/the-cpanel-config-file/)); which names Apache answers observed (below) |
| IPv6 listening, Apache's addresses | `Listen` lines of `/etc/apache2/conf/httpd.conf`; `/proc/net/if_inet6` for a `Listen` without address | Observed; directive [Listen](https://httpd.apache.org/docs/2.4/mod/mpm_common.html#listen) |

### Domains

- The **main domain** is served by the virtual host of the same name.
- A **subdomain** in `sub_domains` is a domain of kind `sub`.
- An **addon domain** maps to a subdomain of the main domain in
  `addon_domains` (`example.org: addon.example.com`); that subdomain's
  virtual host serves it, and the subdomain itself is not a separate
  domain. The subdomain is the addon domain's **service name**: it
  answers like the domain while the domain is blocked (U-16): 444, or 403
  with the admin's page. Apache also serves the
  site under it; nginx does not yet, see "Not yet covered".
- A **parked domain** (alias) is not a domain of its own: cPanel lists it,
  with its `www.` and `mail.` names, in the `serveralias` of the main
  domain.
- The aliases of a domain are the names in `serveralias` of its virtual
  host except the domain itself and its service name; cPanel puts `www.`
  and `mail.` names there, and for an addon domain also `www.` of the
  service name.
- The service name is `servername` of the virtual host when it differs
  from the domain.

### Addresses

- `Dedicated` lists the addresses `listips` marks dedicated. A domain
  whose virtual host `ip` is one of them listens only there. `listips`
  marks every address dedicated except the main one and those a reseller
  uses as its shared address (`whmapi1 setresellermainip`, recorded in
  `/var/cpanel/mainips/<reseller>`): on the test server two added
  addresses were both dedicated until one became a reseller's shared
  address (observed, 8 December 2026).
- The virtual host `ip` is the domain's Apache address (`ApacheIP`),
  dedicated or shared: cPanel writes `<VirtualHost <ip>:<port>>` for it
  in `httpd.conf`, for a reseller's shared address too, and Apache on
  that address answers every name with that site and nothing else
  (observed). nginx passes the domain to Apache there
  ([install.md](install.md), "Visitor address in Apache (M-6)"). An
  address `listips` does not list (left in the userdata by a restored
  account or a removed address) is not taken, so that no visitor is sent
  to another host; such a domain goes to Apache's own address.
- Apache's addresses are the `Listen` lines of `httpd.conf`, so that a
  domain is passed to Apache on its own address only when Apache listens
  there. With `apache_port=0.0.0.0:9080` cPanel writes `Listen
  0.0.0.0:9080` and `Listen [::]:9080`; with `apache_port=<main
  address>:9080` it writes `Listen <main address>:9080`, `Listen
  127.0.0.1:9080` and `Listen [::]:9080` (observed; the same for
  `apache_ssl_port`). With Apache reserved addresses
  (`/etc/apache_reservedips`) cPanel ignores those keys and writes
  `Listen 127.0.0.1:9080`, a line for every other address of the server
  and `Listen [::]:9080` (observed; the reserved address gets none).
  nginx then passes unknown names on the reserved address to Apache's own
  address, with a warning in `rebuild` (observed; no domain was put on a
  reserved address). A `Listen [::]:port`
  covers IPv6 only: cPanel's Apache is built with IPv4-mapped addresses
  disabled, and an Apache with only that line refused IPv4 connections
  (observed, [testing/server-checks-2.md](testing/server-checks-2.md)).
  Only `httpd.conf` is read, not the files it includes, and
  conditional sections are not evaluated, as for IPv6 above. A `Listen`
  that is not `[address:]port` makes the whole list unknown, and Apache
  is then taken to listen everywhere.
- The shared addresses are not listed: nginx listens on every address,
  which also covers an address added later.
- nginx listens on the same address families as Apache did (M-1). cPanel
  writes Apache's `Listen` lines into `httpd.conf`; on the test server
  (no global IPv6 address, only the loopback and a link-local one) they
  are `Listen 0.0.0.0:80` and `Listen [::]:80`, and the same for 443, and
  `ss -ltn` showed Apache on both. A `Listen` with a bracketed IPv6
  address turns `IPv6` on, so nginx adds `listen [::]:80` and
  `listen [::]:443`. A `Listen` with only a port listens on every address
  ([Binding](https://httpd.apache.org/docs/2.4/bind.html)); then `IPv6` is
  on when the kernel has an IPv6 address (`/proc/net/if_inet6` is not
  empty). The files `httpd.conf` includes are not read. The `ipv6_listen`
  key of `cpanel.config` is not used: Tweak Settings documents it for
  cpsrvd and other cPanel services
  ([Tweak Settings: System](https://docs.cpanel.net/whm/server-configuration/tweak-settings/system/)),
  and on the test server it was 0 while Apache listened on `[::]`.
- Apache listens on the ports of `apache_port` and `apache_ssl_port`. When
  the key has no address or `0.0.0.0`, nginx connects to the main address
  of the server, not to `127.0.0.1`: cPanel binds its Apache virtual hosts
  to an address (`<VirtualHost 192.0.2.10:80>` in `httpd.conf`), and a
  connection to the loopback address would not match them.
- The `port` field of the userdata files is not used. On the test server
  it still named the ports of the removed Cpnginx after Apache had moved
  back to 80 and 443.

### Certificates

cPanel installs a self-signed certificate for every new virtual host
(observed for a new subdomain and a new addon domain); AutoSSL replaces it
later. So an SSL virtual host normally has a `combined` file, even when
its certificate is not trusted.

`combined` holds the private key followed by the certificate chain. The
reader hands this one file to nginx as both `ssl_certificate` and
`ssl_certificate_key`; nginx documents that the key may be stored in the
certificate file
([configuring HTTPS servers](https://nginx.org/en/docs/http/configuring_https_servers.html)),
and an integration test checks that it loads a file with the key first.
The file is owned by root:root with mode 0640 (observed); the nginx master process runs as root
and reads it in place, so no copy of the key is made.

The reader also hashes the file (SHA-256, first 16 bytes) into
`TLS.Version`, which the generator writes as a comment next to the
certificate: a renewed certificate lands in the same file, and without the
comment the configuration would not change and nginx would not reload
([hooks.md](hooks.md#certificates)).

### Suspended accounts

`Account.Suspended` is set while cPanel has the account suspended. The
pipeline then serves every domain of the account in proxy mode, uncached
(customer decision of 28 November 2026, [hooks.md](hooks.md)): on the test
server Apache answered a suspended account's domain with a 302 redirect to
`/cgi-sys/suspendedpage.cgi`, through nginx as well. Unsuspending removes
both markers but leaves `SUSPENDTIME` in the account file, so that key
alone does not mean suspended.

### Service subdomains and the hostname

cPanel keeps the service subdomains (M-2, decision 45) in no userdata file:
it adds them to the virtual hosts when it writes `httpd.conf`. With
`proxysubdomains=1` and `autodiscover_proxy_subdomains=1` on the test server
(cPanel 134, 30 November 2026), with self-signed certificates covering
only `<name>` and `www.<name>`:

- the SSL virtual host of the main domain and of an addon domain got the
  aliases `cpanel.`, `webmail.`, `webdisk.`, `cpcalendars.`, `cpcontacts.`,
  `autodiscover.` and `autoconfig.` of the domain's name, whatever the
  certificate covers. cPanel's documentation says addon domains get no
  `cpanel.` and `webmail.`
  ([servicedomains script](https://docs.cpanel.net/whm/scripts/the-servicedomains-script/));
  on this server they did;
- a subdomain got none; a parked domain got none in the SSL virtual host,
  though its zone, like the others, got A records for all eight labels,
  `whm.` included;
- plain HTTP goes to a catch-all virtual host for `cpanel.*`, `whm.*`,
  `webmail.*`, `webdisk.*`, `cpcalendars.*`, `cpcontacts.*`, and
  `autodiscover.*`, `autoconfig.*`, which also answers DCV; HTTPS for a name
  no SSL virtual host lists went to a catch-all with the hostname's
  certificate.

The reader takes the labels from the two keys (a missing key counts as on,
the documented default) and leaves out names that `/etc/userdomains`
lists; when that file cannot be read, a domain gets no service names, so
that none can take a site's name. The hostname is left out when it is a
name in `/etc/userdomains`.

## Checks and errors

Everything read is checked before it is used (N-6), here or by the
generator:

- account names, domain names, aliases and service names must be valid
  names (`model.ParseUser`, `model.ParseDomain`); a virtual host name is
  checked before it becomes part of a path;
- document roots must be clean absolute paths;
- a virtual host file must name the same user as the account;
- only regular files up to 16 MiB are read; a symbolic link, FIFO or
  device in place of a cPanel file is refused before it is opened. The
  files are read through `os.Root`, but on a server its root is `/`, so
  what keeps a path inside the cPanel directories is the name check
  above;
- unknown keys and lines without `=` in `cpanel.config` and the account
  files are ignored; only the keys named here are read;
- `whmapi1` runs without a shell, with fixed arguments and a one-minute
  timeout.

An error is kept as small as possible (N-4):

| Error | Effect |
| --- | --- |
| A domain's virtual host file is missing, unreadable or fails a check; a name is listed twice | That domain fails at stage `source` and keeps its live configuration. The other domains go on. |
| An SSL virtual host has no certificate file, or the `ip` field is bad | The same, except for a blocked domain: it is still rendered blocked (without HTTPS when the certificate is missing), with a warning (U-16). |
| The account file or `userdata/<user>/main` is unreadable or fails a check | The account fails; none of its domains is changed or removed. |
| `whmapi1 listips`, `cpanel.config` or `mainip` fails | The whole operation fails before anything is applied. |

A wildcard subdomain (`*.example.com`) is skipped: it is not a host name
nginx can serve as a domain, so it can never be configured, and reporting
it as failed would make every `rebuild all` end with an error. Any other
name that is not a valid domain fails at stage `source`.

`rebuild domain` finds the owner through `/etc/userdomains` first. When
that does not lead to an account listing the domain, every account is read
and searched, so a stale `/etc/userdomains` cannot make `rebuild domain`
remove a domain that `rebuild all` would keep. If an account cannot be read
in that search, the domain fails instead of being removed.

## Not yet covered

- **IPv6.** Dedicated IPv6 addresses are not read: `listips` is in the
  IPv4 section of the API reference
  ([listips](https://api.docs.cpanel.net/specifications/whm.openapi/ipv4-address-settings/ips-listips)),
  and on the test server it listed only the IPv4 address. cPanel keeps an
  account's IPv6 address in the `ipv6` key of the userdata and binds the
  virtual hosts to the main IPv4 address and that IPv6 address. Such a
  domain is served on both through nginx and reaches Apache on its IPv4
  address, with the visitor's IPv6 address passed on; but nginx listens on
  the IPv6 wildcard, so the other sites of the server also answer on that
  address, where Apache answers with the owner's site
  ([testing/server-checks-2.md](testing/server-checks-2.md)).
- **Serving the service name.** Apache serves an addon domain under its
  service name (`addon.example.com`) too; nginx serves it only to block
  it. Serving it normally needs the pipeline to check it the way it checks
  it for blocking (the account's technical name, collisions with other
  domains); a decision for the customer. Its `www.` name is in
  `serveralias` and stays an ordinary alias: it is served, and blocked
  with the domain even when the service name itself is left open.
- **PHP version and PHP-FPM sockets** come from the plugin's own pools
  ([php-fpm.md](php-fpm.md)); the version a domain inherits comes from WHM
  API 1 `php_get_vhost_versions`, not from these files.

## Speed

`BenchmarkFullReadN1` reads 2 500 accounts with 10 000 domains, as
`rebuild all` does: about 1.3 s on a laptop, with one `whmapi1` call. Hashing the certificate files adds about 0.3 s: on 28 November 2026 the
same laptop, busy with other work, took 2.1 s without the hash and 2.4 s
with it.
