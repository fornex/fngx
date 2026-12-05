# cPanel pages for clients

The plugin adds a section to cPanel (the Jupiter theme) where the owner of
a hosting account manages the nginx settings of their own domains:

- **Domains** (U-8): every domain, subdomain and addon domain of the
  account with its parked domains, mode and state; a page per domain
  changes the settings the admin left to clients: mode, PHP version, app
  template, cache, firewall limits and filters, directory listing,
  hotlink protection, forced HTTPS and the www redirect.
- **ModSecurity and php.ini** (U-9): ModSecurity on or off when the
  server allows it, the php.ini directives the admin lists for clients and
  the client's own nginx rules (T-7).
- **Feature Manager** (U-10): the section is the feature `fngx`; a package
  without it hides the section and refuses its requests.

This part of the work adds the path from the page to the program and the
rules of what a client may see and change (A-7) with the domain list. The
domain pages, the installer's registration of the section, ModSecurity,
php.ini and the client's rules come next.

## How a request reaches the program (A-7)

cPanel runs a plugin page as the account's own system user. Settings
change only as root, so every request goes through cPanel's admin module
mechanism, the documented way to run code as root for a cPanel user
([Guide to API privilege escalation](https://api.docs.cpanel.net/guides/guide-to-api-privilege-escalation)):

```
index.live.cgi          as the client, in Jupiter (LiveAPI)
  -> UAPI Fngx::request  as the client, in cPanel's own process
  -> admin module Fngx::Client, action REQUEST, as root
  -> fngx cpanel serve --user ACCOUNT
```

- The admin module is
  `/var/cpanel/perl/Cpanel/Admin/Modules/Fngx/Client.pm` (mode 0600), a
  subclass of `Cpanel::Admin::Base`. cPanel lets only its own compiled
  programs call an admin module, not the Perl of a page, so the page calls
  a UAPI function, `/usr/local/cpanel/Cpanel/API/Fngx.pm` (mode 0644),
  which calls the module, as cPanel's own modules do.
- The account name comes from cPanel's session (`get_caller_username`),
  never from the request. The module refuses Team Manager users (customer
  decision 76), accounts without the feature and demo accounts, checks the
  request's size and shape, and runs the program with a fixed list of
  arguments and an environment with nothing but `PATH`.
- The request and the page are base64 of JSON, so nothing on the way
  changes the bytes of a form. `fngx cpanel serve` reads the request from
  standard input and writes the page to standard output; it refuses to run
  except as root. A request of the wrong shape gets a "bad request" page.
- Forms carry a token tied to the account and the cPanel session, made
  with a key of its own (`/var/lib/fngx/cpanel/secret`, not the WHM one).
  The token only stops forged forms from other sites; it never decides
  what an account may do.
- At most 8 requests run at once on the server and 2 per account
  (flock(2) on files in `/var/lib/fngx/cpanel/slots/`); more get a "busy"
  page and run nothing.
- A request ends its work after 4 minutes; a change cut short is undone
  by the pipeline. The admin module waits for the program at most 5
  minutes, below cPanel's 350-second bound of an admin call.
- The program answers only with a known status and type, a title of one
  line and a redirect only to a page of the section in the same session;
  anything else becomes an internal error.

Errors that are not about the request show a generic message; the details
go to the operation journal.

## What a client may see and change

The program checks every request again, whatever the page offered:

- The account sees only the domains cPanel lists for it. A domain of
  another account and a domain that does not exist give the same answer.
  Ownership is checked before a change and again under the lock of the
  change.
- A suspended account changes nothing.
- A field the admin locked or kept for admins (U-1) is neither shown nor
  accepted; a change that names one, names a field twice or has more
  edits than there are fields is refused whole.
- A domain cPanel lists for two accounts is nobody's to change from
  cPanel, and the refusal does not say whose it is.
- A PHP version or app template must be one the server offers; the
  current value may stay. Cache needs a cache kind on the server; the mode
  cannot be removed.
- Changes go through the same rebuild as every other change: `nginx -t`,
  an atomic switch and a rollback on failure. A change waits at most 20
  seconds for another operation and then reports that the server is busy.

## Command

```
fngx cpanel serve -user ACCOUNT [-secret FILE] [-locale DIR] [-slots DIR]
```

Only the admin module runs it, and it refuses to run except as root;
`-source` reads the cPanel data from a fixture file in tests.
