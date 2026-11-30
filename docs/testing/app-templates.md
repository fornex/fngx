# Test server run: application templates (Q-3)

Fresh WordPress and Joomla sites on the cPanel test server, each run in
proxy, hybrid and nginx mode (nginx mode with the `wordpress` and `joomla`
application templates, T-2): home page, admin login, pretty URLs, a file
upload through the application, PHP in the upload directory, and the cache
(C-1, C-7). Requirement Q-3; it closes row 6 of section 3 of
[server-run.md](server-run.md), which failed because the templates did not
exist yet.

## How this was run

- 30 November 2026, the same test server as [server-run.md](server-run.md):
  CloudLinux 9.9, cPanel & WHM 134, EasyApache 4, Apache's PHP handler
  lsapi. The customer approved every change beforehand.
- Program: branch `feat/app-templates` merged with `main` (commit
  `a522465`), installed with `install.sh --skip-build` over the build of
  `main` that was on the server; nginx was not rebuilt. Afterwards the
  previous build was installed again.
- PHP-FPM: `fngx php add ea-php83` (PHP 8.3) for nginx mode.
- One test account with a main domain for WordPress (`wp.example.com`
  below) and an addon domain for Joomla (`joomla.example.com`, document
  root `public_html/joomla`), one MySQL database each.
- WordPress 7.1.5, installed with WP-CLI; permalinks `/%postname%/`; the
  standard WordPress `.htaccess` for Apache.
- Joomla 5.4.11, the full package from the project's GitHub release
  (SHA-256 checked against the release), installed with Joomla's CLI
  installer; "Use URL Rewriting" on and `htaccess.txt` copied to
  `.htaccess` for Apache.
- The server allowed the proxy and the FastCGI cache (`cache.proxy`,
  `cache.fastcgi`), and both domains had their cache on in every mode.
- Requests were sent from the server itself with `curl --resolve` to the
  server's address. Admin logins went through the login forms with their
  tokens and cookies; uploads through the applications' own upload
  endpoints (WordPress `wp-admin/async-upload.php` with the media nonce,
  Joomla's media manager API `option=com_media&task=api.files` with the
  CSRF token), as a logged-in administrator.
- Every mode was set by editing the domain files in `/etc/fngx/settings/`
  and running `fngx rebuild domain`.

## Results

| Check | proxy | hybrid | nginx (template) |
| --- | --- | --- | --- |
| WordPress home page | 200 | 200 | 200 |
| WordPress pretty URL `/hello-world/` | 200, the post | 200, the post | 200, the post |
| WordPress login form (POST `wp-login.php`) | 302 to `/wp-admin/` | 302 to `/wp-admin/` | 302 to `/wp-admin/` |
| WordPress `/wp-admin/` logged in | 200, Dashboard | 200, Dashboard | 200, Dashboard |
| WordPress upload (PNG) | success; file 200 `image/png` | success; file 200 `image/png` | success; file 200 `image/png` |
| WordPress PHP file in `wp-content/uploads/` | 200, runs | 200, runs | **403** |
| WordPress `/wp-config.php` | 200, empty (PHP runs it) | 200, empty | **403** |
| WordPress `/.htaccess` | 403 (Apache) | 403 | 403 |
| Joomla home page | 200 | 200 | 200 |
| Joomla SEF URL `/component/users/login` | 200, login form | 200, login form | 200, login form |
| Joomla administrator login | 303, Home Dashboard | 303, Home Dashboard | 303, Home Dashboard |
| Joomla upload (PNG, media manager) | success; `/images/…png` 200 `image/png` | success; 200 | success; 200 |
| Joomla PHP file in `images/` | 200, runs | 200, runs | **403** |
| Joomla `/configuration.php` | 200, empty (PHP runs it) | 200, empty | **403** |

In nginx mode both vhosts included their template (`include
apps/wordpress.conf;`, `include apps/joomla.conf;`) and passed PHP to the
domain's own pool (`fngx php list`: two pools of ea-php83, running).

In proxy and hybrid mode Apache and the sites' `.htaccess` route the
requests, as without nginx (M-8); a PHP file in an upload directory runs
there because neither application's `.htaccess` forbids it. The
application templates add that protection only in nginx mode.

Result: **pass** in all three modes.

### Cache (C-1, C-7)

Proxy cache in proxy and hybrid mode, FastCGI cache in nginx mode;
`X-Cache-Status` of the response:

| Request | proxy | hybrid | nginx |
| --- | --- | --- | --- |
| WordPress post, anonymous, repeated | HIT | HIT | HIT |
| WordPress post with the logged-in cookie | BYPASS | BYPASS | BYPASS |
| WordPress `/wp-admin/` logged in | BYPASS | BYPASS | BYPASS |
| Joomla home, anonymous, twice | MISS, MISS | MISS, MISS | MISS, MISS |
| Joomla home with `joomla_user_state=logged_in` | BYPASS | BYPASS | BYPASS |
| Joomla administrator page logged in | MISS | MISS | MISS |

- WordPress pages are stored for visitors without a session and bypassed
  for logged-in users, as designed.
- Joomla's site starts a session for every visitor and answers with
  `Set-Cookie`, so its pages are never stored: the cache is safe for
  Joomla but gives it nothing, in every mode. Caching Joomla pages would
  need the session cookie ignored for anonymous visitors, which the cache
  does not do (C-7).
- The Joomla administrator area answers with `Cache-Control: no-store,
  no-cache, must-revalidate, post-check=0, pre-check=0`, so it is never
  stored even though its hashed session cookie is not in the bypass list.
  This confirms the assumption in [cache.md](../cache.md).

## Not covered

- Drupal, Laravel, React and OpenCart, and WordPress multisite: Q-3 names
  only WordPress and Joomla. Their routing is checked by `TestAppsLive`
  against a FastCGI echo, not against the real applications; the Drupal
  `update.php/<step>` assumption ([templates.md](../templates.md)) is
  still unverified.
- HTTPS: the test names have no public DNS, so AutoSSL could not issue
  certificates; all requests were plain HTTP.
- Client and admin rules together with a template.

## Clean-up

The test account (files, databases, domains) was removed, the domains'
configuration removed with `fngx rebuild domain`, ea-php83 removed with
`fngx php remove`, the cache directories of the test domains and the
working files deleted, `/etc/fngx/settings` restored from the copy taken
before the run (identical afterwards), and the previous build installed
again with `install.sh --skip-build` (the program file is identical to the
one before the run).
