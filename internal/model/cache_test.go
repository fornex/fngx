// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
)

func fullCache() CacheSettings {
	return CacheSettings{
		Valid: ptr(CacheTime("5m")), MinUses: ptr(3), Lock: ptr(false), Revalidate: ptr(true),
		UseStale: ptr(false), StaticExpires: ptr(Expiry("7d")),
	}
}

func TestCacheTimeValidate_N6(t *testing.T) { // C-5, N-6
	for _, s := range []string{"1s", "10m", "24h", "30d", "999999s"} {
		if err := CacheTime(s).Validate(); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "m", "0m", "010m", "10", "10ms", "1w", "1M", "-1m", "1000000s", "1 m", "1m;", "1h30m", "$t"} {
		if err := CacheTime(s).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted: %v", s, err)
		}
	}
}

func TestExpiryValidate_C6(t *testing.T) {
	for _, s := range []string{"off", "max", "7d", "1h"} {
		if err := Expiry(s).Validate(); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "on", "epoch", "Off", "-1", "0d", "7d;"} {
		if err := Expiry(s).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted: %v", s, err)
		}
	}
}

func TestCookieNameValidate_C7(t *testing.T) {
	for _, s := range []string{"PHPSESSID", "wordpress_logged_in_*", "wp-postpass_*", "a.b", "SESS*"} {
		if err := CookieName(s).Validate(); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "*", "a*b", "a**", "a b", "a=b", "a;b", "a$b", "a\"", `a\b`, "(a|b)", "a+", "кука", string(make([]byte, 129))} {
		if err := CookieName(s).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted: %v", s, err)
		}
	}
	if n, p := CookieName("wp_*").Prefix(); n != "wp_" || !p {
		t.Errorf("Prefix: %q %v", n, p)
	}
	if n, p := CookieName("PHPSESSID").Prefix(); n != "PHPSESSID" || p {
		t.Errorf("Prefix: %q %v", n, p)
	}
	for _, c := range BuiltinSessionCookies() {
		if err := c.Validate(); err != nil {
			t.Errorf("built-in: %v", err)
		}
	}
}

func TestCacheSettingsValidate_N6(t *testing.T) { // C-5, N-6
	if err := (Settings{CacheSettings: fullCache()}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]CacheSettings{
		"min uses 0":    {MinUses: ptr(0)},
		"min uses big":  {MinUses: ptr(MaxCacheMinUses + 1)},
		"bad valid":     {Valid: ptr(CacheTime("forever"))},
		"bad expiry":    {StaticExpires: ptr(Expiry("1y"))},
		"empty expires": {StaticExpires: ptr(Expiry(""))},
	} {
		if err := (Settings{CacheSettings: s}).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestServerCacheValidate_N6(t *testing.T) { // C-2, C-7, N-6
	ok := ServerCache{
		Proxy: ptr(true), FastCGI: ptr(false), ZoneMB: ptr(10), MaxSizeMB: ptr(MaxCacheSizeMB),
		Inactive: ptr(CacheTime("1d")), SessionCookies: ptr([]CookieName{"sid"}),
	}
	if err := (Server{Cache: ok}).Validate(); err != nil {
		t.Fatal(err)
	}
	many := make([]CookieName, maxSessionCookies+1)
	for i := range many {
		many[i] = CookieName("c" + string(rune('a'+i%26)) + string(rune('a'+i/26)))
	}
	for name, c := range map[string]ServerCache{
		"zone 0":      {ZoneMB: ptr(0)},
		"zone big":    {ZoneMB: ptr(MaxCacheZoneMB + 1)},
		"size 0":      {MaxSizeMB: ptr(0)},
		"inactive":    {Inactive: ptr(CacheTime("0s"))},
		"bad cookie":  {SessionCookies: ptr([]CookieName{"a b"})},
		"dup cookie":  {SessionCookies: ptr([]CookieName{"sid", "sid"})},
		"many cookie": {SessionCookies: &many},
	} {
		if err := (Server{Cache: c}).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestServerCacheValues_C3(t *testing.T) { // C-3, C-7
	v := ServerCache{}.Values()
	if v.Proxy || v.FastCGI {
		t.Error("cache allowed after installation (C-3)")
	}
	if v.ZoneMB != BuiltinCacheZoneMB || v.MaxSizeMB != BuiltinCacheMaxSizeMB || v.Inactive != BuiltinCacheInactive {
		t.Errorf("built-in values: %+v", v)
	}
	if !slices.Equal(v.SessionCookies, BuiltinSessionCookies()) {
		t.Errorf("session cookies: %v", v.SessionCookies)
	}
	own := []CookieName{"sid"}
	v = ServerCache{SessionCookies: &own, ZoneMB: ptr(5)}.Values()
	if !slices.Equal(v.SessionCookies, own) || v.ZoneMB != 5 {
		t.Errorf("own values: %+v", v)
	}
	v.SessionCookies[0] = "changed"
	if own[0] != "sid" {
		t.Error("Values shares the list")
	}
	if v := (ServerCache{SessionCookies: &[]CookieName{}}).Values(); len(v.SessionCookies) != 0 {
		t.Errorf("empty list replaced: %v", v.SessionCookies)
	}
}

func TestServerCacheAllows_C1(t *testing.T) { // C-1, C-2
	proxy := ServerCache{Proxy: ptr(true)}
	fcgi := ServerCache{FastCGI: ptr(true)}
	for _, c := range []struct {
		srv  ServerCache
		mode Mode
		want bool
	}{
		{proxy, ModeProxy, true}, {proxy, ModeHybrid, true}, {proxy, ModeNginx, false},
		{fcgi, ModeProxy, false}, {fcgi, ModeHybrid, false}, {fcgi, ModeNginx, true},
		{ServerCache{Proxy: ptr(false), FastCGI: ptr(false)}, ModeNginx, false},
		{ServerCache{Proxy: ptr(true), FastCGI: ptr(true)}, "bogus", false},
	} {
		if got := c.srv.Allows(c.mode); got != c.want {
			t.Errorf("%+v %s: %v", c.srv, c.mode, got)
		}
	}
}

// TestResolveCacheOn_C2: the server switch of the domain's cache kind
// decides, then the domain's own choice.
func TestResolveCacheOn_C2(t *testing.T) {
	on := Settings{Cache: ptr(true)}
	proxy := Server{Cache: ServerCache{Proxy: ptr(true)}}
	cases := []struct {
		name   string
		srv    Server
		domain Settings
		want   Resolved[bool]
	}{
		{"nothing allowed (C-3)", Server{}, Settings{Mode: ptr(ModeProxy), Cache: ptr(true)}, Resolved[bool]{false, LayerServer}},
		{"proxy allowed, proxy mode", proxy, Settings{Mode: ptr(ModeProxy), Cache: ptr(true)}, Resolved[bool]{true, LayerDomain}},
		{"proxy allowed, hybrid mode (C-1)", proxy, Settings{Mode: ptr(ModeHybrid), Cache: ptr(true)}, Resolved[bool]{true, LayerDomain}},
		{"proxy allowed, nginx mode", proxy, Settings{Mode: ptr(ModeNginx), Cache: ptr(true)}, Resolved[bool]{false, LayerServer}},
		{"allowed but domain off", proxy, Settings{Mode: ptr(ModeProxy)}, Resolved[bool]{false, LayerBuiltin}},
		{"server default on", Server{Cache: ServerCache{FastCGI: ptr(true)}, Defaults: on}, Settings{}, Resolved[bool]{true, LayerServer}},
	}
	for _, c := range cases {
		if got := Resolve(c.srv, Settings{}, c.domain).Cache; got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestResolveCache_C5(t *testing.T) { // C-5, C-6, A-3, U-1
	got := Resolve(Server{}, Settings{}, Settings{}).CacheTuning
	want := CacheEffective{
		Valid:         Resolved[CacheTime]{BuiltinCacheValid, LayerBuiltin},
		MinUses:       Resolved[int]{BuiltinCacheMinUses, LayerBuiltin},
		Lock:          Resolved[bool]{BuiltinCacheLock, LayerBuiltin},
		Revalidate:    Resolved[bool]{BuiltinCacheRevalidate, LayerBuiltin},
		UseStale:      Resolved[bool]{BuiltinCacheUseStale, LayerBuiltin},
		StaticExpires: Resolved[Expiry]{ExpiryOff, LayerBuiltin},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("built-in: %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}

	// Tuning is the admin's by default: per domain from the admin, but a
	// client change is refused; the browser expiry is the client's.
	srv := Server{Defaults: Settings{CacheSettings: CacheSettings{Valid: ptr(CacheTime("1h"))}}}
	user := Settings{CacheSettings: CacheSettings{MinUses: ptr(2)}}
	dom := Settings{CacheSettings: fullCache()}
	got = Resolve(srv, user, dom).CacheTuning
	if got.Valid != (Resolved[CacheTime]{"5m", LayerDomain}) || got.MinUses != (Resolved[int]{3, LayerDomain}) ||
		got.StaticExpires != (Resolved[Expiry]{"7d", LayerDomain}) || got.UseStale.Value {
		t.Fatalf("domain values: %+v", got)
	}
	got = Resolve(srv, user, Settings{}).CacheTuning
	if got.Valid != (Resolved[CacheTime]{"1h", LayerServer}) || got.MinUses != (Resolved[int]{2, LayerUser}) {
		t.Fatalf("inherited values: %+v", got)
	}
	locked := srv
	locked.Access = map[Field]Access{FieldCacheValid: AccessLocked}
	if v := Resolve(locked, user, dom).CacheTuning.Valid; v != (Resolved[CacheTime]{"1h", LayerServer}) {
		t.Fatalf("locked valid: %+v", v)
	}

	allowed := Server{Cache: ServerCache{Proxy: ptr(true)}}
	base := Settings{Mode: ptr(ModeProxy)}
	if err := CheckClientChange(allowed, base, Settings{Mode: ptr(ModeProxy), CacheSettings: CacheSettings{Valid: ptr(CacheTime("1d"))}}); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("client changed cache_valid: %v", err)
	}
	if err := CheckClientChange(allowed, base, Settings{Mode: ptr(ModeProxy), Cache: ptr(true), CacheSettings: CacheSettings{StaticExpires: ptr(ExpiryMax)}}); err != nil {
		t.Errorf("client cache switch and expiry: %v", err)
	}
	// The browser expiry does not depend on the server switch.
	if err := CheckClientChange(Server{}, base, Settings{Mode: ptr(ModeProxy), CacheSettings: CacheSettings{StaticExpires: ptr(ExpiryMax)}}); err != nil {
		t.Errorf("client expiry without cache: %v", err)
	}
}

func TestCacheJSON(t *testing.T) { // A-3: keys in settings files
	srv := Server{
		Defaults: Settings{Cache: ptr(true), CacheSettings: CacheSettings{Valid: ptr(CacheTime("1h"))}},
		Cache:    ServerCache{Proxy: ptr(true), SessionCookies: ptr([]CookieName{"sid"})},
	}
	b, err := json.Marshal(srv)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"defaults":{"cache":true,"cache_valid":"1h"},"cache":{"proxy":true,"session_cookies":["sid"]}}`
	if string(b) != want {
		t.Fatalf("got %s\nwant %s", b, want)
	}
	if b, _ := json.Marshal(Server{}); string(b) != `{}` {
		t.Fatalf("empty server: %s", b)
	}
}
