// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
)

// modsecServer returns a server that allows ModSecurity, with the paths of
// a production server.
func modsecServer(e *env) Server {
	s := e.baseServer()
	s.ModSecurity = model.ServerModSecurity{Enabled: ptr(true)}
	s.ModSec = &ModSecInput{
		Module:     "/opt/fngx/nginx/modules/" + ModSecModuleName,
		CRS:        "/opt/fngx/crs/4.25.2",
		CRSVersion: "4.25.2",
		AuditLog:   "/var/log/fngx/modsecurity/audit.log",
	}
	return s
}

func modsecSettings(on bool, engine model.ModSecEngine, rules ...model.RuleID) model.ModSecEffective {
	return model.ModSecEffective{
		On:           model.Resolved[bool]{Value: on},
		Engine:       model.Resolved[model.ModSecEngine]{Value: engine},
		RemovedRules: model.Resolved[[]model.RuleID]{Value: rules},
	}
}

// modsecCases are golden cases with ModSecurity (S-1 to S-4). They are not
// in cases: the CI nginx that checks those has no ModSecurity module; the
// ModSecurity live test checks these with one.
var modsecCases = []renderCase{
	{"proxy-modsecurity-removed-rules", func(t testing.TB, e *env) (Server, Domain) { // S-2, S-4
		s := modsecServer(e)
		d := e.domain("shop.example", model.ModeProxy)
		d.TLS = e.tls("shop.example")
		d.Settings.ModSecurity = modsecSettings(true, model.ModSecOn, "942100", "920100-920199")
		return s, d
	}},
	{"nginx-modsecurity-detection-only", func(t testing.TB, e *env) (Server, Domain) { // decision 41
		s := modsecServer(e)
		d := e.domain("blog.example", model.ModeNginx)
		d.Settings.ModSecurity = modsecSettings(true, model.ModSecDetectionOnly)
		return s, d
	}},
	{"hybrid-modsecurity-off", func(t testing.TB, e *env) (Server, Domain) { // S-2: allowed on the server, off for the domain
		s := modsecServer(e)
		d := e.domain("plain.example", model.ModeHybrid)
		return s, d
	}},
}

var modsecMainCases = []mainCase{
	{"main-modsecurity", func(e *env) Server { // S-1, decision 43, 44
		s := modsecServer(e)
		s.ModSecurity.RemovedRules = &[]model.RuleID{"920350", "913100-913102"}
		s.ModSecurity.ParanoiaLevel = ptr(2)
		return s
	}},
	{"main-modsecurity-no-audit", func(e *env) Server { // decision 44 off
		s := modsecServer(e)
		s.ModSecurity.AuditLog = ptr(false)
		s.ModSecurity.InboundThreshold = ptr(10)
		s.ModSecurity.OutboundThreshold = ptr(8)
		return s
	}},
}

func TestGoldenModSecurity(t *testing.T) {
	r := newRenderer(t)
	for _, c := range modsecCases {
		t.Run(c.name, func(t *testing.T) {
			s, d := c.build(t, goldenEnv())
			u, err := r.Domain(&s, &d)
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, c.name, goldenText(u.Files))
		})
	}
	for _, c := range modsecMainCases {
		t.Run(c.name, func(t *testing.T) {
			s := c.build(goldenEnv())
			files, err := r.Common(&s)
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, c.name, goldenText(files))
		})
	}
}

func fileNames(files []apply.File) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		out[f.Path] = string(f.Data)
	}
	return out
}

// TestModSecurityOff covers S-3 and decision 42: nothing of ModSecurity is
// generated unless the server allows it and a rule set is available.
func TestModSecurityOff(t *testing.T) {
	r := newRenderer(t)
	e := goldenEnv()
	for name, s := range map[string]Server{
		"not allowed":   func() Server { s := modsecServer(e); s.ModSecurity.Enabled = nil; return s }(),
		"no rule set":   func() Server { s := modsecServer(e); s.ModSec = nil; return s }(),
		"default (S-3)": e.baseServer(),
	} {
		t.Run(name, func(t *testing.T) {
			files, err := r.Common(&s)
			if err != nil {
				t.Fatal(err)
			}
			got := fileNames(files)
			if _, ok := got[modsecHTTPFile]; ok {
				t.Error("http-level ModSecurity file generated")
			}
			if strings.Contains(got[mainFile], "modsecurity") || strings.Contains(got[mainFile], "load_module") {
				t.Errorf("main file mentions ModSecurity:\n%s", got[mainFile])
			}
			d := e.domain("a.example", model.ModeNginx)
			d.Settings.ModSecurity = modsecSettings(true, model.ModSecOn, "1")
			u, err := r.Domain(&s, &d)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range u.Files {
				if strings.Contains(string(f.Data), "modsecurity") {
					t.Errorf("%s mentions ModSecurity", f.Path)
				}
			}
		})
	}
}

func TestModSecurityValidation(t *testing.T) {
	r := newRenderer(t)
	e := goldenEnv()
	for name, mod := range map[string]func(*Server){
		"quote in CRS path":  func(s *Server) { s.ModSec.CRS = "/opt/crs'x" },
		"relative module":    func(s *Server) { s.ModSec.Module = "modules/x.so" },
		"bad CRS version":    func(s *Server) { s.ModSec.CRSVersion = "4.25" },
		"glob in audit log":  func(s *Server) { s.ModSec.AuditLog = "/var/log/*.log" },
		"bad paranoia level": func(s *Server) { s.ModSecurity.ParanoiaLevel = ptr(7) },
		"bad server rule":    func(s *Server) { s.ModSecurity.RemovedRules = &[]model.RuleID{"1 SecRuleEngine Off"} },
	} {
		t.Run(name, func(t *testing.T) {
			s := modsecServer(e)
			mod(&s)
			if _, err := r.Common(&s); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	s := modsecServer(e)
	d := e.domain("a.example", model.ModeNginx)
	d.Settings.ModSecurity = modsecSettings(true, model.ModSecOn, "942100'")
	if _, err := r.Domain(&s, &d); err == nil {
		t.Fatal("invalid domain rule ID accepted")
	}
	d.Settings.ModSecurity = modsecSettings(true, "Off")
	if _, err := r.Domain(&s, &d); err == nil {
		t.Fatal("invalid engine accepted")
	}
}

// TestModSecurityCustomTemplate: a custom template without the
// "modsecurity" helper is refused for a domain with ModSecurity on, and
// accepted for one without (T-3).
func TestModSecurityCustomTemplate(t *testing.T) {
	text, err := Builtin("nginx.conf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	without := strings.Replace(string(text), `{{- template "modsecurity" .}}`, "", 1)
	if without == string(text) {
		t.Fatal("built-in template does not call the helper")
	}
	r, err := New(Config{Custom: fstest.MapFS{"nginx.conf.tmpl": {Data: []byte(without)}}})
	if err != nil {
		t.Fatal(err)
	}
	e := goldenEnv()
	s := modsecServer(e)
	d := e.domain("a.example", model.ModeNginx)
	if _, err := r.Domain(&s, &d); err != nil {
		t.Fatalf("domain without ModSecurity refused: %v", err)
	}
	d.Settings.ModSecurity = modsecSettings(true, model.ModSecOn)
	if _, err := r.Domain(&s, &d); err == nil || !strings.Contains(err.Error(), "modsecurity") {
		t.Fatalf("missing helper: %v", err)
	}
}

func TestModSecCheckConfig(t *testing.T) {
	s := modsecServer(goldenEnv())
	b, err := ModSecCheckConfig(&s, "/var/tmp/check")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{
		"load_module /opt/fngx/nginx/modules/" + ModSecModuleName + ";",
		"pid /var/tmp/check/nginx.pid;",
		"Include /opt/fngx/crs/4.25.2/rules/*.conf",
		"setvar:tx.crs_setup_version=4252",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if _, err := ModSecCheckConfig(&s, "relative"); err == nil {
		t.Error("relative prefix accepted")
	}
	s.ModSec = nil
	if _, err := ModSecCheckConfig(&s, "/x"); err == nil {
		t.Error("nil input accepted")
	}
}
