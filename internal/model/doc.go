// SPDX-License-Identifier: GPL-3.0-or-later

// Package model defines the settings model: three layers of settings
// (server, user, domain) with inheritance (A-3), the per-domain mode
// (M-3, M-4, M-5), per-setting admin permissions (U-1, U-8, A-7), and
// validation of every value that can come from a client (N-6).
//
// The package is pure: it does no I/O. Package model/store keeps the
// layers in plain text files.
//
// # Layers
//
// A setting is resolved from the most specific layer that sets it:
// domain, then user, then server, then the built-in default. A nil field
// in [Settings] means "not set on this layer, inherit". The admin can
// lock a setting on the server; a locked setting always takes the server
// value (or the built-in default) and lower layers are ignored.
//
// # Adding a setting
//
//  1. Add a pointer field with a JSON tag to [Settings].
//  2. Add a [Field] constant equal to the JSON tag and list it in [Fields].
//  3. Add its built-in default value and access, a line in [Resolve],
//     [Settings.Validate] and [Settings.Diff], and a field in [Effective].
//
// TestFieldRegistry fails if step 2 is forgotten.
//
// # Firewall
//
// The nginx firewall (S-5, S-6) adds the "fw_*" settings through the
// embedded [FirewallSettings]; firewall.go has their parts of Validate,
// Diff and Resolve. Settings nginx only accepts in the http context and
// the admin's lists are in [ServerFirewall], the "firewall" object of the
// server file. docs/firewall.md describes them.
//
// # Cache
//
// The nginx cache (C-1 to C-9) works the same way: "cache" switches it
// per domain, the embedded [CacheSettings] add the "cache_*" tuning and
// "static_expires", and [ServerCache], the "cache" object of the server
// file, allows each cache kind on the server and holds the values nginx
// only accepts in the http context. cache.go has their code; docs/cache.md
// describes them.
//
// # Site features
//
// Directory listing, hotlink protection, the HTTPS and www redirects and
// MP4/FLV streaming (U-5, U-8) are the embedded [SiteSettings]; the
// extensions hotlink protection guards are [ServerSite], the "site" object
// of the server file. site.go has their code; docs/templates.md describes
// them.
//
// # Body limit, proxy tuning, TLS
//
// The body sizes and the values of requests to Apache (U-2) are the
// embedded [TuningSettings], the admin's by default; the SSL protocols of
// the server (M-1) are [ServerTLS], the "tls" object of the server file.
// tuning.go has their code.
//
// # Safety
//
// Values are checked against narrow character sets so they are safe to
// use as file names and inside nginx configuration. They must still never
// be passed through a shell (N-6).
package model
