# Guide for website owners (cPanel)

Your hosting server runs nginx in front of the Apache web server. In cPanel
you can choose how nginx serves each of your domains. This guide explains
the page and the common tasks. Your hosting provider decides which settings
you may change, so your page may show fewer fields than described here.

## Where to find it

In cPanel (Jupiter theme), group **Domains**, item **nginx**. If it is not
there, your hosting package does not include it; ask your hosting provider.

The first page, **nginx: your domains**, lists every domain, subdomain and
addon domain of your account with its mode and state. Click a domain to open
its settings. A domain shown as "not set up yet" was created a moment ago;
it gets its settings within minutes.

## The domain page

The page has tabs. A tab appears only when it has something you may change.

| Tab | What you can change there |
| --- | --- |
| **General** | mode, PHP version, application template, cache, browser cache of static files |
| **Firewall** | request limits and filters against common attacks |
| **Modules** | redirect from HTTP to HTTPS, www redirect, hotlink protection, directory listing, MP4 and FLV streaming |
| **ModSecurity** | the web application firewall on or off, and rules removed for this domain |
| **PHP settings** | php.ini values for this domain, in nginx mode |
| **Rules** | your own nginx rules |

Each row shows the value in force and where it comes from: your domain,
your account, the server, or the built-in value. **Save and apply** applies the change at
once. The server
first checks the new configuration; if it is refused, nothing changes and
the page says so.

## What the modes mean

| Mode | In short | Good for |
| --- | --- | --- |
| **proxy** | Everything works as with Apache alone. nginx only passes the requests on. | Any site. The safe choice, and the mode your existing sites start in. |
| **hybrid** | nginx sends images, styles, scripts and other files itself; Apache runs the site's code. | Sites with many images and files. |
| **nginx** | nginx runs the whole site with PHP, without Apache. | PHP sites such as WordPress, Joomla, Drupal, Laravel, OpenCart, and built single-page apps. Usually the fastest. |

The one thing to know about `.htaccess`, the file in which many sites keep
redirects, password protection and access rules:

- in **proxy** mode it works as before;
- in **hybrid** mode it does not apply to the files nginx sends itself
  (images, styles, scripts, documents): a password or `deny` in `.htaccess`
  no longer protects them;
- in **nginx** mode it is not used at all. The rewrite rules a site needs
  come from the **Application template** instead.

If you are not sure what your `.htaccess` does, stay in proxy mode or ask
your hosting provider.

## Typical tasks

### Run WordPress in nginx mode

1. On the **General** tab, choose a **PHP version**, the same one your site
   uses now, if the list offers it. Without a choice, the domain uses the
   version cPanel's MultiPHP gives it.
2. Choose **Application template**: `wordpress` (or `wordpress-multisite`
   for a WordPress network).
3. Set **Mode** to `nginx` and save.
4. Open the site, a few pages with pretty links, and the admin area
   (`/wp-admin/`), and check that they work.

What changes for WordPress in nginx mode:

- Rules that plugins write into `.htaccess` (security, caching or redirect
  plugins) no longer apply.
- PHP files in `wp-content/uploads/` are refused, and so are
  `wp-config.php`, backup copies of PHP files, `.log` and `.sql` files.
- `php_value` lines in `.htaccess` no longer apply. Set PHP values on the
  **PHP settings** tab instead; `.user.ini` files in the site keep
  working, because PHP reads them itself.

If something does not work, set **Mode** back to `proxy`: the site then
works as before. If your own rules on the **Rules** tab have a `location`
block, remove it first: such blocks work only in nginx mode, and the page
refuses the switch while they are there.

### Turn on the cache, and empty it

**Cache of the domain** on the **General** tab keeps copies of your pages
for a short time and gives them to the next visitors, so pages load faster
and the server does less work. It works only if your hosting provider
allows it on the server; otherwise it stays off even when you switch it on.

Pages are never cached for logged-in users and other visitors with a session
of WordPress, WooCommerce, Joomla, Drupal, OpenCart or Laravel. Do not turn
the cache on if your site shows different pages to different visitors in
another way, for example pages that only some addresses may see.

The page has no button to empty the cache. Copies expire on their own,
after 10 minutes unless your site's own headers or your hosting provider
set another time. If you
need the cache emptied at once, ask your hosting provider.

**Browser cache of static files** tells browsers how long to keep images,
styles and scripts: `off`, `max`, or a time such as `30d` (30 days). It
does not depend on the cache switch.

### Send all visitors to HTTPS

On the **Modules** tab, turn on **Redirect HTTP to HTTPS** and save. Visitors
who open `http://example.com/page` are sent to `https://example.com/page`.

- It works only while the domain has an SSL certificate. Without one,
  nothing is redirected, so the site stays reachable.
- Every name of the domain is redirected, including parked domains and
  aliases. If the certificate does not cover one of them, visitors of that
  name get a certificate warning after the redirect; check that AutoSSL
  or your certificate covers all names first.
- Certificate checks under `/.well-known/` are never redirected, so
  AutoSSL keeps working.

**www redirect** sends `www.example.com` to `example.com` ("www to the
bare domain") or the other way ("bare domain to www"). With both redirects on, a visitor goes straight
to the final address in one step.

### Other settings

- **Hotlink protection** refuses images, audio and video files when
  another site embeds them.
- **Directory listing** shows a list of files for a folder without an
  index page (nginx mode only).
- **Firewall**: limits for the number of requests from one visitor and
  filters for common attacks. Requests that are refused get an error page
  (403, 416 or 429) and never reach your site.
- **ModSecurity** checks requests against a set of known attack patterns.
  The **ModSecurity log** link shows the requests it logged for your
  domains. If it refuses a request your site needs, you can remove that
  one rule for your domain from the log, if your hosting provider allows
  it.
- **Rules**: your own nginx directives, such as redirects, headers and
  access rules. Only the directives listed on the tab are accepted, and
  `location` blocks only in nginx mode. If nginx refuses your rules, the
  previous ones stay in force.

## When something goes wrong

- **The site shows an error after a change.** Set the mode back to `proxy`
  (remove `location` blocks from your rules first, if any) or undo the
  last change.
- **"The change could not be applied on the server"**: nothing was changed;
  your previous settings stay in force. Try another value or contact your
  hosting provider.
- **"The settings of this domain were changed in the meantime"**: someone
  else (or another tab) changed them. The page now shows the current
  values; make your change again.
- **"Too many requests are running"**: wait a minute and try again.
- **The section says it is not enabled for your account**: your hosting
  package does not include it.

Your hosting provider can see the details of every error in the server's
logs.
