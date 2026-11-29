// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func ptr[T any](v T) *T { return &v }

// TestFieldRegistry guards the steps in the package documentation: every
// Settings field has a JSON key, a Field constant and a place in Diff.
func TestFieldRegistry(t *testing.T) {
	var tags []Field
	for _, sf := range reflect.VisibleFields(reflect.TypeFor[Settings]()) {
		if sf.Anonymous {
			continue // the embedded FirewallSettings, CacheSettings, PHPSettings, SiteSettings, TuningSettings, ModSecSettings and DomainState; their fields follow
		}
		if sf.Type.Kind() != reflect.Pointer {
			t.Errorf("field %s must be a pointer so unset is distinguishable", sf.Name)
		}
		name, _, _ := strings.Cut(sf.Tag.Get("json"), ",")
		tags = append(tags, Field(name))
	}
	if !slices.Equal(tags, Fields()) {
		t.Fatalf("Settings JSON keys %v != Fields() %v", tags, Fields())
	}
	n := reflect.TypeFor[Effective]().NumField() - 7 + reflect.TypeFor[FirewallEffective]().NumField() +
		reflect.TypeFor[CacheEffective]().NumField() + reflect.TypeFor[PHPEffective]().NumField() +
		reflect.TypeFor[SiteEffective]().NumField() + reflect.TypeFor[TuningEffective]().NumField() +
		reflect.TypeFor[StateEffective]().NumField() + reflect.TypeFor[ModSecEffective]().NumField()
	if n != len(Fields()) {
		t.Fatalf("Effective has %d fields, want %d", n, len(Fields()))
	}
	full := Settings{Mode: ptr(ModeProxy), PHPVersion: ptr(PHPVersion("x")), AppTemplate: ptr(TemplateNone), Cache: ptr(false),
		FirewallSettings: fullFirewall(), CacheSettings: fullCache(), PHPSettings: fullPHP(), SiteSettings: fullSite(), TuningSettings: fullTuning(), ModSecSettings: fullModSec(),
		DomainState: DomainState{Blocked: ptr(false), RequestLimited: ptr(false)}}
	if d := (Settings{}).Diff(full); !slices.Equal(d, Fields()) {
		t.Fatalf("Diff does not cover every field: %v", d)
	}
	for _, f := range Fields() {
		if err := f.Validate(); err != nil {
			t.Error(err)
		}
		if err := builtinAccess(f).Validate(); err != nil {
			t.Error(err)
		}
	}
}

func TestModeAndAccessValidate(t *testing.T) {
	for _, m := range []string{"proxy", "hybrid", "nginx"} {
		if _, err := ParseMode(m); err != nil {
			t.Errorf("ParseMode(%q): %v", m, err)
		}
	}
	for _, m := range []string{"", "Proxy", "standalone", "apache", "nginx "} {
		if _, err := ParseMode(m); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseMode(%q) = %v, want ErrInvalid", m, err)
		}
	}
	for _, a := range []Access{"", "Locked", "user", "root"} {
		if err := a.Validate(); err == nil {
			t.Errorf("Access(%q) accepted", a)
		}
	}
	if err := Field("firewall").Validate(); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestLayerString(t *testing.T) {
	for l, want := range map[Layer]string{LayerBuiltin: "builtin", LayerServer: "server", LayerUser: "user", LayerDomain: "domain", 9: "Layer(9)"} {
		if got := l.String(); got != want {
			t.Errorf("%d: got %q want %q", int(l), got, want)
		}
	}
}

func TestSettingsValidate(t *testing.T) {
	tests := []struct {
		name string
		s    Settings
		ok   bool
	}{
		{"empty", Settings{}, true},
		{"full", Settings{Mode: ptr(ModeHybrid), PHPVersion: ptr(PHPVersion("ea-php83")), AppTemplate: ptr(TemplateName("wordpress")), Cache: ptr(true)}, true},
		{"bad mode", Settings{Mode: ptr(Mode("x"))}, false},
		{"empty php", Settings{PHPVersion: ptr(PHPVersion(""))}, false},
		{"bad template", Settings{AppTemplate: ptr(TemplateName("../x"))}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.s.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestServerValidate(t *testing.T) {
	tests := []struct {
		name string
		s    Server
		ok   bool
	}{
		{"zero", Server{}, true},
		{"access", Server{Access: map[Field]Access{FieldCache: AccessClient, FieldMode: AccessLocked}}, true},
		{"unknown field", Server{Access: map[Field]Access{"firewall": AccessClient}}, false},
		{"bad access", Server{Access: map[Field]Access{FieldMode: "everyone"}}, false},
		{"bad default", Server{Defaults: Settings{Mode: ptr(Mode("apache"))}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.s.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestResolve_A3(t *testing.T) {
	php := func(s string) *PHPVersion { return ptr(PHPVersion(s)) }
	tests := []struct {
		name         string
		srv          Server
		user, domain Settings
		want         Effective
	}{
		{
			name: "built-in defaults (M-4, C-3)",
			want: Effective{
				Mode:        Resolved[Mode]{ModeNginx, LayerBuiltin},
				PHPVersion:  Resolved[PHPVersion]{"", LayerBuiltin},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerBuiltin},
				Cache:       Resolved[bool]{false, LayerBuiltin},
			},
		},
		{
			name:   "domain overrides user overrides server",
			srv:    Server{Defaults: Settings{Mode: ptr(ModeHybrid), PHPVersion: php("ea-php81"), AppTemplate: ptr(TemplateName("wordpress"))}},
			user:   Settings{PHPVersion: php("ea-php82"), AppTemplate: ptr(TemplateName("joomla"))},
			domain: Settings{AppTemplate: ptr(TemplateNone)},
			want: Effective{
				Mode:        Resolved[Mode]{ModeHybrid, LayerServer},
				PHPVersion:  Resolved[PHPVersion]{"ea-php82", LayerUser},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerDomain},
				Cache:       Resolved[bool]{false, LayerBuiltin},
			},
		},
		{
			name:   "cache off while the server does not allow it (C-2, C-3)",
			user:   Settings{Cache: ptr(true)},
			domain: Settings{Cache: ptr(true)},
			want: Effective{
				Mode:        Resolved[Mode]{ModeNginx, LayerBuiltin},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerBuiltin},
				Cache:       Resolved[bool]{false, LayerServer},
			},
		},
		{
			name:   "locked cache ignores lower layers (U-1, C-2)",
			srv:    Server{Cache: ServerCache{FastCGI: ptr(true)}, Access: map[Field]Access{FieldCache: AccessLocked}},
			user:   Settings{Cache: ptr(true)},
			domain: Settings{Cache: ptr(true)},
			want: Effective{
				Mode:        Resolved[Mode]{ModeNginx, LayerBuiltin},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerBuiltin},
				Cache:       Resolved[bool]{false, LayerBuiltin},
			},
		},
		{
			name:   "cache allowed on server, domain turns it on (C-2)",
			srv:    Server{Cache: ServerCache{FastCGI: ptr(true)}},
			domain: Settings{Cache: ptr(true)},
			want: Effective{
				Mode:        Resolved[Mode]{ModeNginx, LayerBuiltin},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerBuiltin},
				Cache:       Resolved[bool]{true, LayerDomain},
			},
		},
		{
			name:   "explicit false on domain beats true on user",
			srv:    Server{Access: map[Field]Access{FieldCache: AccessAdmin}},
			user:   Settings{Cache: ptr(true)},
			domain: Settings{Cache: ptr(false)},
			want: Effective{
				Mode:        Resolved[Mode]{ModeNginx, LayerBuiltin},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerBuiltin},
				Cache:       Resolved[bool]{false, LayerDomain},
			},
		},
		{
			name:   "locked mode uses the server value",
			srv:    Server{Defaults: Settings{Mode: ptr(ModeProxy)}, Access: map[Field]Access{FieldMode: AccessLocked}},
			user:   Settings{Mode: ptr(ModeHybrid)},
			domain: Settings{Mode: ptr(ModeNginx)},
			want: Effective{
				Mode:        Resolved[Mode]{ModeProxy, LayerServer},
				AppTemplate: Resolved[TemplateName]{TemplateNone, LayerBuiltin},
				Cache:       Resolved[bool]{false, LayerBuiltin},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Resolve(tt.srv, tt.user, tt.domain)
			got.Firewall = FirewallEffective{}  // TestResolveFirewall_S5
			got.CacheTuning = CacheEffective{}  // TestResolveCache_C5
			got.PHP = PHPEffective{}            // TestResolvePHP_PHP3
			got.Site = SiteEffective{}          // TestResolveSite_U5
			got.Tuning = TuningEffective{}      // TestResolveTuning_U2
			got.ModSecurity = ModSecEffective{} // TestResolveModSec_S2
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestNewDomainSettings_M4(t *testing.T) {
	if got := NewDomainSettings(Server{}, Settings{}); got.Mode == nil || *got.Mode != ModeNginx {
		t.Fatalf("new domain default must be nginx, got %+v", got)
	}
	srv := Server{Defaults: Settings{Mode: ptr(ModeHybrid), Cache: ptr(true)}}
	got := NewDomainSettings(srv, Settings{})
	if *got.Mode != ModeHybrid {
		t.Fatalf("admin-changed default not used: %v", *got.Mode)
	}
	if got.Cache != nil || got.PHPVersion != nil || got.AppTemplate != nil {
		t.Fatalf("only mode may be stamped: %+v", got)
	}
	// The stamped mode survives a later change of the server default.
	srv.Defaults.Mode = ptr(ModeProxy)
	if m := Resolve(srv, Settings{}, got).Mode; m.Value != ModeHybrid || m.From != LayerDomain {
		t.Fatalf("existing domain switched mode: %+v", m)
	}
	if got := NewDomainSettings(Server{}, Settings{Mode: ptr(ModeProxy)}); *got.Mode != ModeProxy {
		t.Fatalf("user default not used: %v", *got.Mode)
	}
}

func TestExistingSiteSettings_M5(t *testing.T) {
	got := ExistingSiteSettings(Settings{})
	if got.Mode == nil || *got.Mode != ModeProxy {
		t.Fatalf("existing site must get proxy, got %+v", got)
	}
	keep := Settings{Mode: ptr(ModeHybrid), PHPVersion: ptr(PHPVersion("ea-php83"))}
	if got := ExistingSiteSettings(keep); len(got.Diff(keep)) != 0 {
		t.Fatalf("explicit settings changed: %+v", got)
	}
	in := Settings{Cache: ptr(true)}
	got = ExistingSiteSettings(in)
	if in.Mode != nil {
		t.Fatal("input was modified")
	}
	if *got.Mode != ModeProxy || !*got.Cache {
		t.Fatalf("got %+v", got)
	}
}

func TestCheckClientChange_U8(t *testing.T) {
	open := Server{Cache: ServerCache{FastCGI: ptr(true)}}
	closed := Server{Access: map[Field]Access{FieldMode: AccessAdmin, FieldPHPVersion: AccessLocked}}
	base := Settings{Mode: ptr(ModeNginx)}
	tests := []struct {
		name          string
		srv           Server
		before, after Settings
		wantErr       error
	}{
		{"no change", Server{}, base, base, nil},
		{"mode allowed by default", Server{}, base, Settings{Mode: ptr(ModeProxy)}, nil},
		{"cache not allowed on the server (C-2)", Server{}, base, Settings{Mode: ptr(ModeNginx), Cache: ptr(true)}, ErrNotPermitted},
		{"cache allowed on the server (C-2)", open, base, Settings{Mode: ptr(ModeNginx), Cache: ptr(true)}, nil},
		{"cache off is always allowed", Server{}, Settings{Mode: ptr(ModeNginx), Cache: ptr(true)}, Settings{Mode: ptr(ModeNginx), Cache: ptr(false)}, nil},
		{"cache removal is always allowed", Server{}, Settings{Mode: ptr(ModeNginx), Cache: ptr(true)}, base, nil},
		{"cache locked by admin", Server{Cache: ServerCache{FastCGI: ptr(true)}, Access: map[Field]Access{FieldCache: AccessLocked}}, base, Settings{Mode: ptr(ModeNginx), Cache: ptr(true)}, ErrNotPermitted},
		{"admin-only mode", closed, base, Settings{Mode: ptr(ModeProxy)}, ErrNotPermitted},
		{"unsetting counts as change", closed, base, Settings{}, ErrNotPermitted},
		{"locked php", closed, base, Settings{Mode: ptr(ModeNginx), PHPVersion: ptr(PHPVersion("ea-php83"))}, ErrNotPermitted},
		{"invalid value", Server{}, base, Settings{Mode: ptr(Mode("apache"))}, ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckClientChange(tt.srv, tt.before, tt.after)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestIsEmpty(t *testing.T) {
	if !(Settings{}).IsEmpty() || (Settings{Cache: ptr(false)}).IsEmpty() {
		t.Fatal("IsEmpty wrong")
	}
}

func BenchmarkResolve(b *testing.B) {
	srv := Server{Defaults: Settings{PHPVersion: ptr(PHPVersion("ea-php83"))}, Access: map[Field]Access{FieldCache: AccessClient}}
	user := Settings{AppTemplate: ptr(TemplateName("wordpress"))}
	dom := Settings{Mode: ptr(ModeProxy), Cache: ptr(true)}
	for b.Loop() {
		_ = Resolve(srv, user, dom)
	}
}

// TestInvalidAccessFailsClosed_U1: an access value that skipped Validate
// must not unlock lower layers, and Resolve and CheckClientChange agree.
func TestInvalidAccessFailsClosed_U1(t *testing.T) {
	srv := Server{Access: map[Field]Access{FieldCache: "Locked", FieldMode: ""}}
	got := Resolve(srv, Settings{Cache: ptr(true)}, Settings{Cache: ptr(true), Mode: ptr(ModeProxy)})
	if got.Cache.Value || got.Cache.From != LayerBuiltin {
		t.Fatalf("invalid access unlocked cache: %+v", got.Cache)
	}
	if got.Mode.From != LayerBuiltin {
		t.Fatalf("empty access unlocked mode: %+v", got.Mode)
	}
	if err := CheckClientChange(srv, Settings{}, Settings{Cache: ptr(true)}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("client change allowed: %v", err)
	}
}

// TestClientCannotUnfreezeMode_M4: removing the stamped mode would make the
// domain follow later default changes, so the client may only replace it.
func TestClientCannotUnfreezeMode_M4(t *testing.T) {
	srv := Server{}
	cur := NewDomainSettings(srv, Settings{})
	if err := CheckClientChange(srv, cur, Settings{}); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("mode removal accepted: %v", err)
	}
	if err := CheckClientChange(srv, cur, Settings{Mode: ptr(ModeHybrid)}); err != nil {
		t.Fatalf("mode replacement refused: %v", err)
	}
	// A later admin change of the default does not touch the domain.
	srv.Defaults.Mode = ptr(ModeProxy)
	if m := Resolve(srv, Settings{Mode: ptr(ModeHybrid)}, cur).Mode; m.Value != ModeNginx || m.From != LayerDomain {
		t.Fatalf("existing domain switched: %+v", m)
	}
}

func FuzzParseNames(f *testing.F) {
	for _, s := range []string{"bob", "ea-php83", "8.3", "a.-b", "wordpress", "none", "\xff", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		check := func(name string, ok bool, err error) {
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: error does not wrap ErrInvalid: %v", name, err)
			}
			if err != nil && strings.ContainsAny(err.Error(), "\n\r\x00") {
				t.Fatalf("%s: raw control character in error %q", name, err)
			}
			if !ok {
				return
			}
			for i := 0; i < len(s); i++ {
				c := s[i]
				if !isLower(c) && !isDigit(c) && !strings.ContainsRune("._-", rune(c)) {
					t.Fatalf("%s: unsafe byte %q accepted in %q", name, c, s)
				}
			}
			if strings.Contains(s, "..") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "-") {
				t.Fatalf("%s: unsafe form accepted: %q", name, s)
			}
		}
		_, err := ParseUser(s)
		check("user", err == nil, err)
		_, err = ParsePHPVersion(s)
		check("php", err == nil, err)
		_, err = ParseTemplateName(s)
		check("template", err == nil, err)
		if err == nil && strings.Contains(s, ".") {
			t.Fatalf("template with dot accepted: %q", s)
		}
	})
}
