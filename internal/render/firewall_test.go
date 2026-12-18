// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// TestFirewallPrefix: the product name starts nginx variable and zone
// names, which allow only letters, digits and '_'.
func TestFirewallPrefix(t *testing.T) {
	if !regexp.MustCompile(`^[a-z][a-z0-9_]*$`).MatchString(product.Name) {
		t.Fatalf("product name %q cannot start nginx variable names", product.Name)
	}
	if v := fwDomainVar("example.com").String(); !regexp.MustCompile(`^\$[a-z0-9_]+$`).MatchString(v) {
		t.Fatalf("domain variable %q", v)
	}
	if fwDomainVar("a-b.example") == fwDomainVar("a.b.example") {
		t.Fatal("different domains share a variable")
	}
}

func commonFile(t *testing.T, s *Server, path string) string {
	t.Helper()
	files, err := newRenderer(t).Common(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == path {
			return string(f.Data)
		}
	}
	t.Fatalf("no %s", path)
	return ""
}

// TestFirewallHostileValues_N6: list entries become exactly one map or geo
// line each, whatever they contain.
func TestFirewallHostileValues_N6(t *testing.T) {
	e := goldenEnv()
	s := e.baseServer()
	s.Firewall = serverFirewallFull()
	text := commonFile(t, &s, fwHTTPFile)
	start := strings.Index(text, "map $http_user_agent $"+product.Name+"_bad_ua {")
	end := strings.Index(text[start:], "\n}\n")
	block := text[start : start+end]
	if n, want := strings.Count(block, "\n"), 1+len(*s.Firewall.GoodUA)+len(*s.Firewall.BadUA); n != want {
		t.Fatalf("bad user agent map has %d lines, want %d:\n%s", n, want, block)
	}
	for _, line := range []string{`"~*y\" 0; } server { listen 9; # \\\\\"" 0;`, `"~*x\" 1; } server { listen 9; # \\\\\"" 1;`} {
		if !strings.Contains(block, line) {
			t.Fatalf("hostile pattern not quoted as one token (%s):\n%s", line, block)
		}
	}

	// Values that are not valid never reach the output.
	for name, f := range map[string]model.ServerFirewall{
		"dollar":     {BadUA: ptr([]model.Pattern{"$host"})},
		"good ua":    {GoodUA: ptr([]model.Pattern{"(?<ua>a)"})},
		"newline":    {XSS: ptr([]model.Pattern{"a\n} server {"})},
		"address":    {Deny: ptr([]model.IPBlock{"1.2.3.4 1; default 1"})},
		"referer":    {RefererSpam: ptr([]model.Domain{"spam.example\"; }"})},
		"rate":       {ReqIPRate: ptr(model.Rate("1r/s zone=x"))},
		"zone size":  {ZoneSizeMB: ptr(0)},
		"long regex": {SQLi: ptr([]model.Pattern{model.Pattern(strings.Repeat("a", 300))})},
	} {
		s := e.baseServer()
		s.Firewall = f
		if _, err := newRenderer(t).Common(&s); err == nil {
			t.Errorf("%s: invalid server firewall accepted", name)
		}
	}
	for name, fw := range map[string]model.FirewallEffective{
		"address": {Deny: model.Resolved[[]model.IPBlock]{Value: []model.IPBlock{"10.0.0.1; allow all"}}},
		"method":  {Methods: model.Resolved[[]model.Method]{Value: []model.Method{"GET|.*"}}},
		"burst":   {ReqIPBurst: model.Resolved[int]{Value: -1}},
		"frame":   {FrameOptions: model.Resolved[model.FrameOptions]{Value: "ALLOW-FROM x"}},
	} {
		d := e.domain("example.com", model.ModeNginx)
		d.Settings.Firewall = fw
		if _, err := newRenderer(t).Domain(&s, &d); err == nil {
			t.Errorf("%s: invalid domain firewall accepted", name)
		}
	}
}

// TestFirewallFilesOnlyWhenNeeded: a domain without firewall settings gets
// no firewall files of its own, only the common include (S-6).
func TestFirewallFilesOnlyWhenNeeded(t *testing.T) {
	e := goldenEnv()
	s := e.baseServer()
	r := newRenderer(t)
	d := e.domain("example.com", model.ModeNginx)
	u, err := r.Domain(&s, &d)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Files) != 1 || !strings.Contains(string(u.Files[0].Data), "include firewall/server.conf;") {
		t.Fatalf("plain domain: %d files\n%s", len(u.Files), u.Files[0].Data)
	}
	d.Settings.Firewall = resolveFirewall(model.FirewallSettings{XSS: ptr(true)})
	if u, err = r.Domain(&s, &d); err != nil || len(u.Files) != 2 || u.Files[0].Path != fwDomainPath(d.Name) {
		t.Fatalf("one feature: %v %+v", err, u.Files)
	}
	d.Settings.Firewall = resolveFirewall(model.FirewallSettings{Deny: ptr([]model.IPBlock{"192.0.2.1"})})
	if u, err = r.Domain(&s, &d); err != nil || len(u.Files) != 3 {
		t.Fatalf("address list: %v %+v", err, u.Files)
	}
	// Turned off explicitly: no file either.
	d.Settings.Firewall = resolveFirewall(model.FirewallSettings{XSS: ptr(false), ConnIP: ptr(0), Methods: ptr([]model.Method{}), FrameOptions: ptr(model.FrameOff)})
	if u, err = r.Domain(&s, &d); err != nil || len(u.Files) != 1 {
		t.Fatalf("all off: %v %+v", err, u.Files)
	}
}

// TestCustomTemplateWithoutFirewall_S5: a custom template that leaves out
// the firewall cannot turn it off silently.
func TestCustomTemplateWithoutFirewall_S5(t *testing.T) {
	server := `{{- range .Servers}}
server {
{{- template "listen" .}}
    root {{$.Root}};
{{- template "firewall" .}}
    location / {
{{- template "proxy" .}}
    }
}
{{- end}}
`
	e := goldenEnv()
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	d.TLS = e.tls("example.com")
	d.Client = clientSimpleRules(t)
	d.Settings.Firewall = resolveFirewall(model.FirewallSettings{Deny: ptr([]model.IPBlock{"192.0.2.1"})})
	onlyHTTP := strings.Replace(server, `{{- template "firewall" .}}`, `{{- if not .TLS}}{{template "firewall" .}}{{end}}`, 1)
	late := strings.Replace(server, `{{- template "firewall" .}}`, `{{- template "includes" .}}{{template "firewall" .}}`, 1)
	for name, tc := range map[string]struct {
		text string
		ok   bool
	}{
		"complete":        {`{{template "firewall_http" .}}` + server, true},
		"rules after":     {`{{template "firewall_http" .}}` + strings.Replace(server, `{{- template "firewall" .}}`, `{{- template "firewall" .}}{{template "includes" .}}`, 1), true},
		"only in HTTP":    {`{{template "firewall_http" .}}` + onlyHTTP, false},
		"after the rules": {`{{template "firewall_http" .}}` + late, false},
		"http part late":  {server + `{{template "firewall_http" .}}`, false},
		"in a comment":    {`{{template "firewall_http" .}}` + strings.Replace(server, `{{- template "firewall" .}}`, "\n    # include firewall/server.conf;", 1), false},
		"in a location":   {`{{template "firewall_http" .}}` + strings.Replace(strings.Replace(server, `{{- template "firewall" .}}`, "", 1), `    location / {`, `    location / {{"{"}}{{template "firewall" .}}`, 1), false},
		"brace next line": {`{{template "firewall_http" .}}` + strings.Replace(server, "server {", "server\n{", 1), true},
		"unbalanced":      {`{{template "firewall_http" .}}` + server + "}", false},
		"no http part":    {server, false},
		"no server part":  {`{{template "firewall_http" .}}` + strings.Replace(server, `{{- template "firewall" .}}`, "", 1), false},
		"only in comment": {`# include firewall/server.conf` + "\n" + `{{template "firewall_http" .}}` + strings.Replace(server, `{{- template "firewall" .}}`, "", 1), false},
	} {
		r, err := New(Config{Custom: fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(tc.text)}}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Domain(&s, &d)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}

func TestFirewallRegexes(t *testing.T) {
	if got := methodsRegex([]model.Method{"GET", "HEAD"}).String(); got != `"^(?:GET|HEAD)$"` {
		t.Errorf("methods: %s", got)
	}
	if got := rangesRegex(5).String(); got != `"^bytes=(?:[^,]*,){5}"` {
		t.Errorf("ranges: %s", got)
	}
	// The referrer regex uses a lookahead, which Go's RE2 lacks; check it
	// without the lookahead here and in nginx in TestFirewallLive.
	re := refererRegex("spam.example").String()
	if !strings.HasPrefix(re, `"~*^`) || !strings.HasSuffix(re, `spam\.example(?![a-z0-9.-])"`) {
		t.Errorf("referer: %s", re)
	}
}

func TestAllFailsOnlyDomainWithBadFirewall_N4(t *testing.T) {
	e := goldenEnv()
	s := e.baseServer()
	good := e.domain("good.example", model.ModeNginx)
	bad := e.domain("bad.example", model.ModeNginx)
	bad.Settings.Firewall = model.FirewallEffective{ConnIP: model.Resolved[int]{Value: -1}}
	res, err := newRenderer(t).All(&s, []Domain{good, bad})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failed) != 1 || res.Failed[0].Domain != "bad.example" || len(res.Change.Units) != 1 {
		t.Fatalf("failed %v, units %d", res.Failed, len(res.Change.Units))
	}
	if !errors.Is(res.Failed[0].Err, model.ErrInvalid) {
		t.Errorf("error does not wrap model.ErrInvalid: %v", res.Failed[0].Err)
	}
}

// TestFirewallBurstZero: a burst of 0 leaves the burst parameter out of
// limit_req, in the firewall and in the request limit state, since nginx
// refuses "burst=0" (S-6, row 15; seen with nginx 1.30.8 on the test
// server). Other bursts are written as they are.
func TestFirewallBurstZero(t *testing.T) {
	e := goldenEnv()
	s := e.baseServer()
	for _, limited := range []bool{false, true} {
		for _, burst := range []int{0, 7} {
			d := e.domain("example.com", model.ModeNginx)
			d.Settings.Firewall = resolveFirewall(model.FirewallSettings{
				ReqIP: ptr(true), ReqIPBurst: ptr(burst), ReqHost: ptr(true), ReqHostBurst: ptr(burst),
			})
			d.Settings.State.RequestLimited = limited
			u, err := newRenderer(t).Domain(&s, &d)
			if err != nil {
				t.Fatalf("limited=%v burst=%d: %v", limited, burst, err)
			}
			var all strings.Builder
			for _, f := range u.Files {
				all.Write(f.Data)
			}
			text := all.String()
			for _, zone := range []string{"_req_ip", "_req_host"} {
				re := regexp.MustCompile(`limit_req zone=[a-z0-9_]*` + zone + `( burst=\d+)? nodelay;`)
				m := re.FindStringSubmatch(text)
				if m == nil {
					t.Fatalf("limited=%v burst=%d: no limit_req for %s:\n%s", limited, burst, zone, text)
				}
				want := ""
				if burst > 0 {
					want = " burst=7"
				}
				if m[1] != want {
					t.Errorf("limited=%v burst=%d %s: got %q, want %q", limited, burst, zone, m[0], want)
				}
			}
			if strings.Contains(text, "burst=0") {
				t.Errorf("limited=%v: burst=0 written:\n%s", limited, text)
			}
		}
	}
}
