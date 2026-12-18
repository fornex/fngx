// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// fullFirewall sets every firewall field to a valid value.
func fullFirewall() FirewallSettings {
	return FirewallSettings{
		ReqIP: ptr(true), ReqIPBurst: ptr(5), ReqHost: ptr(true), ReqHostBurst: ptr(50),
		ConnIP: ptr(10), ConnHost: ptr(100), Rate: ptr(512), MaxRanges: ptr(5),
		Methods: ptr([]Method{"GET", "HEAD", "POST"}), BadUA: ptr(true), Scanners: ptr(true),
		XSS: ptr(true), SQLi: ptr(true), FileInj: ptr(true), FrameOptions: ptr(FrameSameOrigin), XSSHeader: ptr(true),
		RefererSpam: ptr(true), Deny: ptr([]IPBlock{"192.0.2.0/24", "2001:db8::1"}),
	}
}

func TestParseIPBlock_N6(t *testing.T) { // S-6 row 26, U-3, N-6
	good := map[string]IPBlock{
		"192.0.2.1":          "192.0.2.1",
		"192.0.2.0/24":       "192.0.2.0/24",
		"192.0.2.77/24":      "192.0.2.0/24",
		"192.0.2.1/32":       "192.0.2.1",
		"0.0.0.0/0":          "0.0.0.0/0",
		"2001:db8::1":        "2001:db8::1",
		"2001:DB8:0:0::/32":  "2001:db8::/32",
		"2001:db8::1/128":    "2001:db8::1",
		"2001:0db8::abcd/64": "2001:db8::/64",
	}
	for in, want := range good {
		got, err := ParseIPBlock(in)
		if err != nil || got != want {
			t.Errorf("ParseIPBlock(%q) = %q, %v; want %q", in, got, err, want)
		}
		if err := want.Validate(); err != nil {
			t.Errorf("%q: canonical form rejected: %v", want, err)
		}
	}
	for _, in := range []string{
		"", "1.2.3", "1.2.3.4/33", "1.2.3.4/", "/24", "fe80::1%eth0", "::ffff:1.2.3.4",
		"1.2.3.4 ", " 1.2.3.4", "1.2.3.4;", "1.2.3.4\n", "example.com", "1.2.3.4-1.2.3.9",
		"01.2.3.4", strings.Repeat("1", 100), "1.2.3.4/24/1", "all",
	} {
		if _, err := ParseIPBlock(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseIPBlock(%q) accepted", in)
		}
	}
	if err := IPBlock("192.0.2.7/24").Validate(); err == nil {
		t.Error("non-canonical network accepted by Validate")
	}
	if p := IPBlock("192.0.2.1").Prefix(); p.String() != "192.0.2.1/32" {
		t.Errorf("Prefix = %s", p)
	}
}

func TestMethodValidate(t *testing.T) { // S-6 row 19, N-6
	for _, m := range []string{"GET", "PROPFIND", "MKCOL"} {
		if _, err := ParseMethod(m); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	for _, m := range []string{"", "get", "GET ", "GE-T", "GET;", strings.Repeat("A", 21), "GET|POST"} {
		if _, err := ParseMethod(m); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", m)
		}
	}
}

func TestPatternValidate(t *testing.T) { // S-6 rows 20-22, N-6
	for _, p := range []string{"sqlmap/", `foo\s+bar`, `(?:a|b)c`, `x"y`, `a;b{1,2}`, `back\\slash`} {
		if _, err := ParsePattern(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"", "a$", "$host", "(", "a\nb", "a\x00", "ä", strings.Repeat("a", 257), `\8`,
		`(?P<host>x)`, `(?<host>x)`, `\pL`, `\PL`, `\x{263a}`, `a{,3}`} {
		if _, err := ParsePattern(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestRateValidate(t *testing.T) { // S-6 row 15
	for _, r := range []Rate{"1r/s", "10r/s", "30r/m", "100000r/s"} {
		if err := r.Validate(); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, r := range []Rate{"", "0r/s", "10r/h", "10", "r/s", "010r/s", "-1r/s", "100001r/s", "1.5r/s", "10r/s ", "+1r/s"} {
		if err := r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", r)
		}
	}
}

func TestFirewallSettingsValidate_S6(t *testing.T) {
	tests := []struct {
		name string
		f    FirewallSettings
		ok   bool
	}{
		{"empty", FirewallSettings{}, true},
		{"full", fullFirewall(), true},
		{"zero limits", FirewallSettings{ReqIPBurst: ptr(0), ConnIP: ptr(0), Rate: ptr(0), MaxRanges: ptr(0)}, true},
		{"empty lists", FirewallSettings{Methods: ptr([]Method{}), Deny: ptr([]IPBlock{})}, true},
		{"negative burst", FirewallSettings{ReqIPBurst: ptr(-1)}, false},
		{"huge burst", FirewallSettings{ReqHostBurst: ptr(MaxBurst + 1)}, false},
		{"negative conn", FirewallSettings{ConnIP: ptr(-1)}, false},
		{"huge conn", FirewallSettings{ConnHost: ptr(MaxConnections + 1)}, false},
		{"huge rate", FirewallSettings{Rate: ptr(MaxRateKB + 1)}, false},
		{"huge ranges", FirewallSettings{MaxRanges: ptr(MaxRanges + 1)}, false},
		{"bad method", FirewallSettings{Methods: ptr([]Method{"GET", "get"})}, false},
		{"duplicate method", FirewallSettings{Methods: ptr([]Method{"GET", "GET"})}, false},
		{"too many methods", FirewallSettings{Methods: ptr(slices.Repeat([]Method{"GET"}, maxMethods+1))}, false},
		{"bad frame", FirewallSettings{FrameOptions: ptr(FrameOptions("allow-from"))}, false},
		{"bad address", FirewallSettings{Deny: ptr([]IPBlock{"1.2.3.4; allow all"})}, false},
		{"non-canonical address", FirewallSettings{Deny: ptr([]IPBlock{"192.0.2.9/24"})}, false},
		{"duplicate address", FirewallSettings{Deny: ptr([]IPBlock{"192.0.2.1", "192.0.2.1"})}, false},
		{"too many addresses", FirewallSettings{Deny: ptr(manyBlocks(MaxDomainDeny + 1))}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Settings{FirewallSettings: tt.f}.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

func manyBlocks(n int) []IPBlock {
	out := make([]IPBlock, n)
	for i := range out {
		out[i] = IPBlock(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255))
	}
	return out
}

func TestResolveFirewall_S5(t *testing.T) {
	// Built-in: everything off (I-10), bursts at their built-in values.
	e := Resolve(Server{}, Settings{}, Settings{}).Firewall
	want := FirewallEffective{
		ReqIP: Resolved[bool]{false, LayerBuiltin}, ReqIPBurst: Resolved[int]{BuiltinFwReqIPBurst, LayerBuiltin},
		ReqHost: Resolved[bool]{false, LayerBuiltin}, ReqHostBurst: Resolved[int]{BuiltinFwReqHostBurst, LayerBuiltin},
		ConnIP: Resolved[int]{0, LayerBuiltin}, ConnHost: Resolved[int]{0, LayerBuiltin},
		Rate: Resolved[int]{0, LayerBuiltin}, MaxRanges: Resolved[int]{0, LayerBuiltin},
		Methods: Resolved[[]Method]{nil, LayerBuiltin}, BadUA: Resolved[bool]{false, LayerBuiltin},
		Scanners: Resolved[bool]{false, LayerBuiltin}, XSS: Resolved[bool]{false, LayerBuiltin},
		SQLi: Resolved[bool]{false, LayerBuiltin}, FileInj: Resolved[bool]{false, LayerBuiltin},
		FrameOptions: Resolved[FrameOptions]{FrameOff, LayerBuiltin}, RefererSpam: Resolved[bool]{false, LayerBuiltin},
		Deny: Resolved[[]IPBlock]{nil, LayerBuiltin},
	}
	if !reflect.DeepEqual(e, want) {
		t.Fatalf("built-in firewall:\n got %+v\nwant %+v", e, want)
	}

	// Server default on, user overrides, domain overrides; a locked field
	// ignores user and domain (S-5, U-1).
	srv := Server{
		Defaults: Settings{FirewallSettings: FirewallSettings{ReqIP: ptr(true), ConnIP: ptr(20), Methods: ptr([]Method{"GET", "HEAD"})}},
		Access:   map[Field]Access{FieldFwConnIP: AccessLocked, FieldFwMethods: AccessAdmin},
	}
	user := Settings{FirewallSettings: FirewallSettings{ReqIP: ptr(false), ConnIP: ptr(1000), Methods: ptr([]Method{"GET", "HEAD", "POST"})}}
	dom := Settings{FirewallSettings: FirewallSettings{ReqIPBurst: ptr(1), Deny: ptr([]IPBlock{"192.0.2.1"})}}
	e = Resolve(srv, user, dom).Firewall
	if e.ReqIP != (Resolved[bool]{false, LayerUser}) {
		t.Errorf("ReqIP = %+v", e.ReqIP)
	}
	if e.ReqIPBurst != (Resolved[int]{1, LayerDomain}) {
		t.Errorf("ReqIPBurst = %+v", e.ReqIPBurst)
	}
	if e.ConnIP != (Resolved[int]{20, LayerServer}) {
		t.Errorf("locked ConnIP = %+v", e.ConnIP)
	}
	if e.Methods.From != LayerUser || len(e.Methods.Value) != 3 {
		t.Errorf("Methods = %+v", e.Methods)
	}
	if e.Deny.From != LayerDomain || !slices.Equal(e.Deny.Value, []IPBlock{"192.0.2.1"}) {
		t.Errorf("Deny = %+v", e.Deny)
	}
	// An empty list on the domain replaces a list above it.
	e = Resolve(srv, user, Settings{FirewallSettings: FirewallSettings{Methods: ptr([]Method{})}}).Firewall
	if e.Methods.From != LayerDomain || len(e.Methods.Value) != 0 {
		t.Errorf("empty Methods on domain = %+v", e.Methods)
	}
}

func TestCheckClientChangeFirewall_S5(t *testing.T) {
	srv := Server{Access: map[Field]Access{FieldFwDeny: AccessAdmin, FieldFwScanners: AccessLocked}}
	before := Settings{Mode: ptr(ModeNginx)}
	ok := before
	ok.ReqIP, ok.ReqIPBurst, ok.Methods = ptr(true), ptr(3), ptr([]Method{"GET"})
	if err := CheckClientChange(srv, before, ok); err != nil {
		t.Errorf("client change of open firewall fields: %v", err)
	}
	for _, f := range []func(*Settings){
		func(s *Settings) { s.Deny = ptr([]IPBlock{"192.0.2.1"}) },
		func(s *Settings) { s.Scanners = ptr(false) },
	} {
		next := before
		f(&next)
		if err := CheckClientChange(srv, before, next); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("forbidden change accepted: %v", err)
		}
	}
	// Changing a list's content is a change.
	b2 := before
	b2.Methods = ptr([]Method{"GET"})
	n2 := before
	n2.Methods = ptr([]Method{"POST"})
	if d := b2.Diff(n2); !slices.Equal(d, []Field{FieldFwMethods}) {
		t.Errorf("Diff = %v", d)
	}
	bad := before
	bad.ConnIP = ptr(-5)
	if err := CheckClientChange(Server{}, before, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("invalid client value: %v", err)
	}
}

func TestServerFirewallValidate_S6(t *testing.T) {
	tests := []struct {
		name string
		f    ServerFirewall
		ok   bool
	}{
		{"zero", ServerFirewall{}, true},
		{"full", ServerFirewall{
			ReqIPRate: ptr(Rate("5r/s")), ReqHostRate: ptr(Rate("600r/m")), ZoneSizeMB: ptr(32),
			ClientHeaderTimeout: ptr(10), ClientBodyTimeout: ptr(20), SendTimeout: ptr(30),
			KeepaliveTimeout: ptr(0), KeepaliveRequests: ptr(100),
			BadUA: ptr([]Pattern{"badbot"}), GoodUA: ptr([]Pattern{"goodbot"}), Scanners: ptr([]Pattern{}), XSS: ptr([]Pattern{"<x"}),
			SQLi: ptr([]Pattern{"x"}), FileInj: ptr([]Pattern{"y"}),
			RefererSpam: ptr([]Domain{"spam.example"}), Deny: ptr([]IPBlock{"198.51.100.0/24"}),
		}, true},
		{"bad rate", ServerFirewall{ReqIPRate: ptr(Rate("fast"))}, false},
		{"zero zone", ServerFirewall{ZoneSizeMB: ptr(0)}, false},
		{"zero header timeout", ServerFirewall{ClientHeaderTimeout: ptr(0)}, false},
		{"huge timeout", ServerFirewall{SendTimeout: ptr(maxTimeout + 1)}, false},
		{"bad pattern", ServerFirewall{BadUA: ptr([]Pattern{"a$"})}, false},
		{"bad good user agent", ServerFirewall{GoodUA: ptr([]Pattern{"(?P<x>a)"})}, false},
		{"duplicate good user agent", ServerFirewall{GoodUA: ptr([]Pattern{"a", "a"})}, false},
		// The same entry in both user agent lists is accepted: the good
		// list wins (docs/firewall.md).
		{"user agent in both lists", ServerFirewall{BadUA: ptr([]Pattern{"a"}), GoodUA: ptr([]Pattern{"a"})}, true},
		{"duplicate pattern", ServerFirewall{XSS: ptr([]Pattern{"a", "a"})}, false},
		{"bad referer domain", ServerFirewall{RefererSpam: ptr([]Domain{"Spam.Example"})}, false},
		{"bad address", ServerFirewall{Deny: ptr([]IPBlock{"10.0.0.1/8"})}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Server{Firewall: tt.f}.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestServerFirewallValues(t *testing.T) {
	v := ServerFirewall{}.Values()
	if v.ReqIPRate != BuiltinFwReqIPRate || v.ReqHostRate != BuiltinFwReqHostRate || v.ZoneSizeMB != BuiltinFwZoneSizeMB {
		t.Errorf("built-in values: %+v", v)
	}
	if v.KeepaliveTimeout != nil || v.ClientHeaderTimeout != 0 || len(v.BadUA) != 0 || len(v.GoodUA) != 0 || len(v.RefererSpam) != 0 || len(v.Deny) != 0 {
		t.Errorf("values that must be unset by default: %+v", v)
	}
	if !slices.Equal(v.Scanners, BuiltinScanners()) || !slices.Equal(v.XSS, BuiltinXSS()) {
		t.Errorf("built-in lists: %+v", v)
	}
	empty := []Pattern{}
	v = ServerFirewall{Scanners: &empty, ReqIPRate: ptr(Rate("1r/m")), KeepaliveTimeout: ptr(0), SendTimeout: ptr(5)}.Values()
	if len(v.Scanners) != 0 || v.ReqIPRate != "1r/m" || v.KeepaliveTimeout == nil || *v.KeepaliveTimeout != 0 || v.SendTimeout != 5 {
		t.Errorf("overrides: %+v", v)
	}
	// Values returns copies.
	list := []Pattern{"a"}
	v = ServerFirewall{BadUA: &list, GoodUA: &list}.Values()
	v.BadUA[0] = "b"
	v.GoodUA[0] = "c"
	if list[0] != "a" {
		t.Error("Values shares the list with the settings")
	}
}

// TestBuiltinSignatures checks the built-in lists against requests they
// must and must not match. Go's RE2 stands in for nginx's PCRE here; the
// render integration test runs them in nginx.
func TestBuiltinSignatures_S6(t *testing.T) {
	type tc struct {
		list  []Pattern
		match []string
		pass  []string
	}
	for name, c := range map[string]tc{
		"scanners": {BuiltinScanners(),
			[]string{"sqlmap/1.8#stable (https://sqlmap.org)", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"},
			[]string{"Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0", "curl/8.5.0", "Googlebot/2.1"}},
		"xss": {BuiltinXSS(),
			[]string{"/?q=<script>alert(1)</script>", "/?q=%3Cscript%3E", "/?q=%3c%20script", "/?u=javascript:alert(1)", "/?u=JavaScript%3Aalert(1)"},
			[]string{"/js/script.js", "/?q=description", "/javascript/app.js", "/?q=scripting+tips"}},
		"sqli": {BuiltinSQLi(),
			[]string{"/?id=1+UNION+SELECT+1,2", "/?id=1%20union%20all%20select%20pass", "/?id=1/**/UNION/**/SELECT/**/1",
				"/?id=1+union/*x*/%2f%2a%2a%2fselect", "/?id=1+union/***/select", "/?id=1+union/*a*b*/select",
				"/?id=1+union%2f%2a%20%2a%2fselect", "/?t=information_schema.tables"},
			[]string{"/?q=trade+union+news", "/?q=select+a+plan", "/union/select.html"}},
		"file injection": {BuiltinFileInj(),
			[]string{"/?f=../../etc/passwd", "/?f=..%2f..%2fetc", "/?f=%2e%2e%2f", "/?f=..\\..\\boot.ini", "/?p=php://filter/resource=index", "/?p=data%3a%2f%2ftext"},
			[]string{"/a/b.c/d", "/?v=1.2.3", "/?u=https://example.com/", "/data/file.zip"}},
	} {
		var res []*regexp.Regexp
		for _, p := range c.list {
			if err := p.Validate(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			res = append(res, regexp.MustCompile("(?i)"+string(p)))
		}
		matches := func(s string) bool {
			for _, re := range res {
				if re.MatchString(s) {
					return true
				}
			}
			return false
		}
		for _, s := range c.match {
			if !matches(s) {
				t.Errorf("%s: %q not matched", name, s)
			}
		}
		for _, s := range c.pass {
			if matches(s) {
				t.Errorf("%s: %q matched", name, s)
			}
		}
	}
}

func TestFirewallCodec_S5(t *testing.T) {
	in := `{"version":1,"mode":"nginx","fw_req_ip":true,"fw_req_ip_burst":0,"fw_methods":["GET","HEAD"],` +
		`"fw_frame_options":"deny","fw_deny":["192.0.2.0/24","2001:db8::1"]}`
	s, err := ParseSettings([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if !*s.ReqIP || *s.ReqIPBurst != 0 || len(*s.Methods) != 2 || *s.FrameOptions != FrameDeny || len(*s.Deny) != 2 {
		t.Fatalf("parsed %+v", s.FirewallSettings)
	}
	data, err := MarshalSettings(s)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSettings(data)
	if err != nil || len(back.Diff(s)) != 0 {
		t.Fatalf("round trip: %v %v\n%s", err, back.Diff(s), data)
	}
	// An empty list survives the round trip: it is not the same as unset.
	e := Settings{FirewallSettings: FirewallSettings{Methods: ptr([]Method{})}}
	data, _ = MarshalSettings(e)
	if back, err := ParseSettings(data); err != nil || back.Methods == nil {
		t.Fatalf("empty list lost: %s %v", data, err)
	}

	for _, bad := range []string{
		`{"version":1,"fw_deny":["192.0.2.0/24 ; allow all"]}`,
		`{"version":1,"fw_deny":"192.0.2.1"}`,
		`{"version":1,"fw_deny":[null]}`,
		`{"version":1,"fw_methods":["get"]}`,
		`{"version":1,"fw_conn_ip":-1}`,
		`{"version":1,"fw_conn_ip":1.5}`,
		`{"version":1,"fw_unknown":true}`,
		`{"version":1,"FW_REQ_IP":true}`,
		`{"version":1,"firewall":{}}`,
	} {
		if _, err := ParseSettings([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", bad, err)
		}
	}

	srvIn := `{"version":1,"access":{"fw_deny":"admin"},"defaults":{"fw_scanners":true},` +
		`"firewall":{"req_ip_rate":"5r/s","zone_size_mb":20,"keepalive_timeout":0,"scanners":[],"deny":["198.51.100.7"]}}`
	srv, err := ParseServer([]byte(srvIn))
	if err != nil {
		t.Fatal(err)
	}
	if srv.AccessFor(FieldFwDeny) != AccessAdmin || *srv.Firewall.ReqIPRate != "5r/s" || len(*srv.Firewall.Scanners) != 0 {
		t.Fatalf("parsed server %+v", srv)
	}
	for _, bad := range []string{
		`{"version":1,"firewall":{"req_ip_rate":"5"}}`,
		`{"version":1,"firewall":{"deny":["198.51.100.7/24"]}}`,
		`{"version":1,"firewall":{"bad_user_agents":["a$b"]}}`,
		`{"version":1,"firewall":{"fw_req_ip":true}}`,
		`{"version":1,"firewall":{"referer_spam":["xn--"]}}`,
	} {
		if _, err := ParseServer([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", bad, err)
		}
	}
}

func TestServerFileSizeLimit(t *testing.T) {
	// A server file may hold long lists; a layer file may not.
	list := make([]IPBlock, 4000)
	for i := range list {
		list[i] = IPBlock(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	data, err := MarshalServer(Server{Firewall: ServerFirewall{Deny: &list}})
	if err != nil {
		t.Fatal(err)
	}
	if len(data) <= MaxFileSize {
		t.Fatalf("test list too small: %d bytes", len(data))
	}
	if _, err := ParseServer(data); err != nil {
		t.Fatalf("server file of %d bytes: %v", len(data), err)
	}
	// A server that validates but would not fit is not encoded.
	huge := make([]Pattern, 17000)
	for i := range huge {
		huge[i] = Pattern(fmt.Sprintf("%0250d", i))
	}
	if _, err := MarshalServer(Server{Firewall: ServerFirewall{BadUA: &huge}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized server marshalled: %v", err)
	}
	big := `{"version":1,"x":"` + strings.Repeat("a", MaxServerFileSize) + `"}`
	if _, err := ParseServer([]byte(big)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized server file: %v", err)
	}
}
