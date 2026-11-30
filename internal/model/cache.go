// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// The nginx cache (C-1 to C-9): rows 27-29 of the parity list in section
// 17 of the requirements. docs/cache.md describes the settings and the
// nginx directives that implement them.
//
// A domain switches its cache on and off with "cache" ([Settings.Cache]);
// the kind follows its mode: the proxy cache in proxy and hybrid mode (in
// hybrid only for requests that go to Apache), the FastCGI cache in nginx
// mode (C-1). The server allows each kind separately ([ServerCache]); a
// kind the server does not allow is off for every domain whatever the
// domain says (C-2), and after installation both are off (C-3). The tuning
// values are domain settings with an access level each (C-5), the browser
// expiry of static files as well (C-6). The values that nginx only accepts
// in the http context, or that apply to every domain, are server settings.

// Cache fields. Each equals the JSON key in settings files.
const (
	FieldCacheValid      Field = "cache_valid"      // C-5: how long a response is kept
	FieldCacheMinUses    Field = "cache_min_uses"   // C-5
	FieldCacheLock       Field = "cache_lock"       // C-5
	FieldCacheRevalidate Field = "cache_revalidate" // C-5
	FieldCacheUseStale   Field = "cache_use_stale"  // C-4
	FieldStaticExpires   Field = "static_expires"   // C-6, row 29
)

func cacheFields() []Field {
	return []Field{
		FieldCacheValid, FieldCacheMinUses, FieldCacheLock, FieldCacheRevalidate,
		FieldCacheUseStale, FieldStaticExpires,
	}
}

// cacheAccess is the built-in access level of the cache fields (developer's
// proposal): the client switches the cache of own domains on and off and
// sets the browser expiry of static files, which only affect the client's
// own site; the tuning values are the admin's. ok is false for other
// fields.
func cacheAccess(f Field) (a Access, ok bool) {
	switch f {
	case FieldCache, FieldStaticExpires:
		return AccessClient, true
	case FieldCacheValid, FieldCacheMinUses, FieldCacheLock, FieldCacheRevalidate, FieldCacheUseStale:
		return AccessAdmin, true
	}
	return "", false
}

// Limits of cache values.
const (
	MaxCacheMinUses = 1000
	// MaxCacheZoneMB is the largest keys zone of one domain. One megabyte
	// holds about 8,000 keys (proxy_cache_path,
	// https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path).
	MaxCacheZoneMB = 1024
	// MaxCacheSizeMB is the largest disk size of one domain's cache: 1 TiB.
	MaxCacheSizeMB    = 1 << 20
	maxSessionCookies = 200
	maxCookieNameLen  = 128
	maxTimeValue      = 999999
)

// CacheTime is a time for the cache directives: a positive number with the
// unit s, m, h or d ("10m", "1d"), a subset of the nginx time syntax
// (https://nginx.org/en/docs/syntax.html).
type CacheTime string

// Validate accepts 1 to 999999 seconds, minutes, hours or days, without
// leading zeros.
func (t CacheTime) Validate() error {
	s := string(t)
	if len(s) < 2 {
		return invalid("time", s, `must be a number with the unit s, m, h or d, for example "10m"`)
	}
	n, unit := s[:len(s)-1], s[len(s)-1]
	v, err := strconv.Atoi(n)
	if (unit != 's' && unit != 'm' && unit != 'h' && unit != 'd') || err != nil ||
		v < 1 || v > maxTimeValue || strconv.Itoa(v) != n {
		return invalid("time", s, fmt.Sprintf(`must be 1 to %d with the unit s, m, h or d, for example "10m"`, maxTimeValue))
	}
	return nil
}

// Expiry is the browser expiry of static files (C-6): "off" leaves the
// response headers as they are, "max" is the longest expiry nginx sets, and
// a [CacheTime] sets that time ("expires",
// https://nginx.org/en/docs/http/ngx_http_headers_module.html#expires).
type Expiry string

// Expiry values besides a time.
const (
	ExpiryOff Expiry = "off"
	ExpiryMax Expiry = "max"
)

// Validate accepts "off", "max" or a CacheTime.
func (e Expiry) Validate() error {
	if e == ExpiryOff || e == ExpiryMax {
		return nil
	}
	if CacheTime(e).Validate() != nil {
		return invalid("expiry", string(e), `must be "off", "max" or a time such as "7d"`)
	}
	return nil
}

// CookieName names a cookie that marks a visitor's session (C-7): requests
// that carry it are neither answered from the cache nor stored in it. A
// trailing '*' matches any name with that prefix ("wordpress_logged_in_*").
// Cookie names are case-sensitive (RFC 6265 section 5.3 compares them as
// they are). Only letters, digits, '_', '.' and '-' are accepted: a subset
// of the cookie-name token of RFC 6265 section 4.1.1 that covers the names
// of common applications and needs no escaping in a regular expression
// except '.'.
type CookieName string

// Validate checks the character set and the length.
func (c CookieName) Validate() error {
	s := string(c)
	if s == "" || len(s) > maxCookieNameLen {
		return invalid("cookie name", s, fmt.Sprintf("must be 1 to %d characters", maxCookieNameLen))
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '_' || ch == '.' || ch == '-' || ch == '*' && i == len(s)-1 && i > 0
		if !ok {
			return invalid("cookie name", s, "only A-Z, a-z, 0-9, '_', '.', '-' and a trailing '*' allowed")
		}
	}
	return nil
}

// Prefix reports whether c ends in '*' and returns the name without it.
func (c CookieName) Prefix() (name string, prefix bool) {
	s := string(c)
	if s != "" && s[len(s)-1] == '*' {
		return s[:len(s)-1], true
	}
	return s, false
}

// CacheSettings is the cache part of one settings layer (C-4 to C-6). Like
// the rest of [Settings], a nil field is inherited. The switch itself is
// [Settings.Cache].
type CacheSettings struct {
	// Valid is how long a response with status 200, 301 or 302 is kept
	// when the response itself does not say (X-Accel-Expires, Expires,
	// Cache-Control take priority).
	Valid *CacheTime `json:"cache_valid,omitempty"`
	// MinUses is the number of requests after which a response is stored.
	MinUses *int `json:"cache_min_uses,omitempty"`
	// Lock lets only one request at a time fetch a missing entry; the
	// others wait for it.
	Lock *bool `json:"cache_lock,omitempty"`
	// Revalidate refreshes expired entries with conditional requests.
	Revalidate *bool `json:"cache_revalidate,omitempty"`
	// UseStale serves the stored copy while the backend fails (C-4).
	UseStale *bool `json:"cache_use_stale,omitempty"`
	// StaticExpires is the browser expiry of static files (C-6). It does
	// not depend on the cache switch.
	StaticExpires *Expiry `json:"static_expires,omitempty"`
}

func (s CacheSettings) validate() error {
	errs := []error{checkInt(FieldCacheMinUses, s.MinUses, 1, MaxCacheMinUses)}
	if s.Valid != nil {
		errs = append(errs, s.Valid.Validate())
	}
	if s.StaticExpires != nil {
		errs = append(errs, s.StaticExpires.Validate())
	}
	return errors.Join(errs...)
}

func (s CacheSettings) diff(o CacheSettings) []Field {
	var out []Field
	add := func(f Field, same bool) {
		if !same {
			out = append(out, f)
		}
	}
	add(FieldCacheValid, eqPtr(s.Valid, o.Valid))
	add(FieldCacheMinUses, eqPtr(s.MinUses, o.MinUses))
	add(FieldCacheLock, eqPtr(s.Lock, o.Lock))
	add(FieldCacheRevalidate, eqPtr(s.Revalidate, o.Revalidate))
	add(FieldCacheUseStale, eqPtr(s.UseStale, o.UseStale))
	add(FieldStaticExpires, eqPtr(s.StaticExpires, o.StaticExpires))
	return out
}

// Built-in cache values. Valid, Lock and the server values are the
// developer's proposal; MinUses and Revalidate are the nginx defaults;
// UseStale is on because C-4 asks for it; StaticExpires is off so that
// installing the plugin does not change how sites answer (I-10).
const (
	BuiltinCacheValid      CacheTime = "10m"
	BuiltinCacheMinUses              = 1
	BuiltinCacheLock                 = true
	BuiltinCacheRevalidate           = false
	BuiltinCacheUseStale             = true
	BuiltinStaticExpires             = ExpiryOff
)

// CacheEffective is the resolved cache tuning of a domain. Whether the
// cache is on is [Effective.Cache].
type CacheEffective struct {
	Valid         Resolved[CacheTime]
	MinUses       Resolved[int]
	Lock          Resolved[bool]
	Revalidate    Resolved[bool]
	UseStale      Resolved[bool]
	StaticExpires Resolved[Expiry]
}

func resolveCacheTuning(srv Server, u, d CacheSettings) CacheEffective {
	s := srv.Defaults.CacheSettings
	a := srv.AccessFor
	return CacheEffective{
		Valid:         pick(a(FieldCacheValid), BuiltinCacheValid, s.Valid, u.Valid, d.Valid),
		MinUses:       pick(a(FieldCacheMinUses), BuiltinCacheMinUses, s.MinUses, u.MinUses, d.MinUses),
		Lock:          pick(a(FieldCacheLock), BuiltinCacheLock, s.Lock, u.Lock, d.Lock),
		Revalidate:    pick(a(FieldCacheRevalidate), BuiltinCacheRevalidate, s.Revalidate, u.Revalidate, d.Revalidate),
		UseStale:      pick(a(FieldCacheUseStale), BuiltinCacheUseStale, s.UseStale, u.UseStale, d.UseStale),
		StaticExpires: pick(a(FieldStaticExpires), BuiltinStaticExpires, s.StaticExpires, u.StaticExpires, d.StaticExpires),
	}
}

// resolveCacheOn applies the server switch of the domain's cache kind to
// the domain's own choice (C-2): a kind the server does not allow is off,
// and the result then comes from the server layer.
func resolveCacheOn(srv Server, mode Mode, on Resolved[bool]) Resolved[bool] {
	if on.Value && !srv.Cache.Allows(mode) {
		return Resolved[bool]{false, LayerServer}
	}
	return on
}

// clientMayChange refuses to let the client switch the cache on while the
// server allows neither cache kind (C-2): the admin enables the cache on
// the server first, then the client switches it for own domains. Switching
// it off or removing the value is always allowed, so a client whose cache
// the admin later disallowed is not stuck with a stored "on".
func clientMayChange(srv Server, f Field, after Settings) bool {
	if f != FieldCache || after.Cache == nil || !*after.Cache {
		return true
	}
	v := srv.Cache.Values()
	return v.Proxy || v.FastCGI
}

// Validate checks resolved values, for consumers that receive an
// Effective from elsewhere (the generator checks again before writing).
func (e CacheEffective) Validate() error {
	return CacheSettings{
		Valid: &e.Valid.Value, MinUses: &e.MinUses.Value, StaticExpires: &e.StaticExpires.Value,
	}.validate()
}

// ServerCache holds the cache settings that exist only on the server. A
// nil field takes the built-in value (see [ServerCache.Values]).
type ServerCache struct {
	// Proxy and FastCGI allow the proxy cache (proxy and hybrid mode) and
	// the FastCGI cache (nginx mode) on this server (C-1, C-2). Both are
	// off after installation (C-3).
	Proxy   *bool `json:"proxy,omitempty"`
	FastCGI *bool `json:"fastcgi,omitempty"`
	// ZoneMB is the size of each domain's keys zone, in megabytes.
	ZoneMB *int `json:"zone_mb,omitempty"`
	// MaxSizeMB is the largest disk size of each domain's cache, in
	// megabytes; nginx removes the least recently used entries above it.
	MaxSizeMB *int `json:"max_size_mb,omitempty"`
	// Inactive removes entries not requested for this long, however
	// fresh.
	Inactive *CacheTime `json:"inactive,omitempty"`
	// SessionCookies lists the cookies that mark a visitor's session
	// (C-7); nil is the built-in list, an empty list is no cookies.
	SessionCookies *[]CookieName `json:"session_cookies,omitempty"`
}

// Allows reports whether the server allows the cache kind of mode (C-1,
// C-2).
func (c ServerCache) Allows(m Mode) bool {
	switch m {
	case ModeProxy, ModeHybrid:
		return c.Proxy != nil && *c.Proxy
	case ModeNginx:
		return c.FastCGI != nil && *c.FastCGI
	}
	return false
}

// Validate checks every value that is set.
func (c ServerCache) Validate() error {
	errs := []error{
		checkInt("zone_mb", c.ZoneMB, 1, MaxCacheZoneMB),
		checkInt("max_size_mb", c.MaxSizeMB, 1, MaxCacheSizeMB),
	}
	if c.Inactive != nil {
		errs = append(errs, c.Inactive.Validate())
	}
	if c.SessionCookies != nil {
		errs = append(errs, checkList("session_cookies", *c.SessionCookies, maxSessionCookies))
	}
	return errors.Join(errs...)
}

// CacheValues is a ServerCache with built-in values filled in.
type CacheValues struct {
	Proxy, FastCGI    bool
	ZoneMB, MaxSizeMB int
	Inactive          CacheTime
	SessionCookies    []CookieName
}

// Built-in server cache values (developer's proposal): a zone of 1 MB
// holds about 8,000 keys per domain; 1 GiB of disk per domain; entries not
// requested for an hour are removed (the nginx default is 10 minutes,
// shorter than the built-in cache_valid).
const (
	BuiltinCacheZoneMB    = 1
	BuiltinCacheMaxSizeMB = 1024
	BuiltinCacheInactive  = CacheTime("60m")
)

// BuiltinSessionCookies returns the built-in session cookie list (C-7).
// docs/cache.md gives the source of each entry; entries without a
// documentation source are marked there as assumptions.
//
//   - PHPSESSID: default of session.name
//     (https://www.php.net/manual/en/session.configuration.php).
//   - wordpress_logged_in_*, comment_author_*: WordPress
//     (https://developer.wordpress.org/advanced-administration/wordpress/cookies/).
//   - wp-postpass_*: WordPress password-protected posts; assumption from
//     the PASS_COOKIE constant in wp-includes/default-constants.php, not
//     on the cookies page.
//   - woocommerce_items_in_cart, woocommerce_cart_hash,
//     wp_woocommerce_session_*: WooCommerce
//     (https://woocommerce.com/document/woocommerce-cookies/).
//   - SESS*, SSESS*: Drupal session cookies; assumption, no documentation
//     page found.
//   - joomla_user_state: set by Joomla's user plugin for users logged in
//     on the site, for caching proxies (plugins/user/joomla in
//     https://github.com/joomla/joomla-cms); Joomla's own session cookie
//     has a hashed name.
//   - OCSESSID: OpenCart's session (session_name in
//     upload/system/config/default.php of
//     https://github.com/opencart/opencart).
//   - laravel_session, laravel-session: Laravel's session with the default
//     application name, before and since Laravel 11 (config/session.php of
//     https://github.com/laravel/laravel).
//
// The last three were added with the application templates (T-2;
// customer decision of 30.11.2026).
func BuiltinSessionCookies() []CookieName {
	return []CookieName{
		"PHPSESSID",
		"wordpress_logged_in_*", "comment_author_*", "wp-postpass_*",
		"woocommerce_items_in_cart", "woocommerce_cart_hash", "wp_woocommerce_session_*",
		"SESS*", "SSESS*",
		"joomla_user_state", "OCSESSID", "laravel_session", "laravel-session",
	}
}

// Values returns the settings with built-in values filled in.
func (c ServerCache) Values() CacheValues {
	v := CacheValues{
		Proxy:          c.Proxy != nil && *c.Proxy,
		FastCGI:        c.FastCGI != nil && *c.FastCGI,
		ZoneMB:         BuiltinCacheZoneMB,
		MaxSizeMB:      BuiltinCacheMaxSizeMB,
		Inactive:       BuiltinCacheInactive,
		SessionCookies: BuiltinSessionCookies(),
	}
	if c.ZoneMB != nil {
		v.ZoneMB = *c.ZoneMB
	}
	if c.MaxSizeMB != nil {
		v.MaxSizeMB = *c.MaxSizeMB
	}
	if c.Inactive != nil {
		v.Inactive = *c.Inactive
	}
	if c.SessionCookies != nil {
		v.SessionCookies = slices.Clone(*c.SessionCookies)
	}
	return v
}
