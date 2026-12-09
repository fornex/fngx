// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fornex/fngx/internal/model"
)

const goldenDomLogDir = "/etc/apache2/logs/domlogs"

// withDomLog turns on the access logs of cPanel (N-8) for s and gives d the
// customlog targets cPanel's data names for its virtual host vhost.
func withDomLog(s *Server, d *Domain, vhost string) {
	s.DomLog = &DomLog{Socket: "/run/fngx/domlog.sock", Dir: goldenDomLogDir}
	d.AccessLog = goldenDomLogDir + "/" + vhost
	d.BytesLog = d.AccessLog + "-bytes_log"
}

// domLogCases are the golden cases of N-8: the "set" lines in each mode,
// all of them in nginx mode only; an addon domain logs under the
// subdomain of its virtual host.
var domLogCases = []renderCase{
	{"proxy-domlog-tls", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		d := e.domain("example.net", model.ModeProxy)
		d.TLS = e.tls("example.net")
		withDomLog(&s, &d, "example.net")
		return s, d
	}},
	{"hybrid-domlog-addon", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		d := e.domain("addon.example", model.ModeHybrid)
		d.Kind = KindAddon
		d.Settings.Firewall = firewallFull()
		withDomLog(&s, &d, "addon.main.example")
		return s, d
	}},
	{"nginx-domlog-tls", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		d := e.domain("example.com", model.ModeNginx)
		d.TLS = e.tls("example.com")
		d.ServiceSubdomains = []model.Domain{"cpanel.example.com"}
		withDomLog(&s, &d, "example.com")
		return s, d
	}},
	{"nginx-domlog-blocked", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		d := e.domain("example.com", model.ModeNginx)
		d.Settings.State = model.StateEffective{Blocked: true}
		withDomLog(&s, &d, "example.com")
		return s, d
	}},
}

func TestGoldenDomLog(t *testing.T) { // N-8, Q-1
	r := newRenderer(t)
	for _, c := range domLogCases {
		t.Run(c.name, func(t *testing.T) {
			s, d := c.build(t, goldenEnv())
			u, err := r.Domain(&s, &d)
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, c.name, goldenText(u.Files))
		})
	}
	t.Run("main", func(t *testing.T) {
		e := goldenEnv()
		s := e.baseServer()
		s.DomLog = &DomLog{Socket: "/run/fngx/domlog.sock", Dir: goldenDomLogDir}
		files, err := r.Common(&s)
		if err != nil {
			t.Fatal(err)
		}
		checkGolden(t, "main-domlog", goldenText(withoutBuiltinApps(files)))
	})
}

// TestDomLogOnlyDomainBlocks checks that only the server blocks of a
// domain's own names set the log name: the service subdomains go to
// Apache, which logs them.
func TestDomLogOnlyDomainBlocks(t *testing.T) { // N-8
	r := newRenderer(t)
	e := goldenEnv()
	s := e.baseServer()
	d := e.domain("example.com", model.ModeNginx)
	d.TLS = e.tls("example.com")
	d.ServiceSubdomains = []model.Domain{"cpanel.example.com"}
	withDomLog(&s, &d, "example.com")
	u, err := r.Domain(&s, &d)
	if err != nil {
		t.Fatal(err)
	}
	stmts, servers, err := scanConf(string(vhostData(u, d.Name)))
	if err != nil {
		t.Fatal(err)
	}
	if servers != 4 {
		t.Fatalf("%d server blocks, want 4 (two of the domain, two of the service subdomains)", servers)
	}
	sets := map[int]int{}
	for _, st := range stmts {
		if len(st.words) == 3 && st.words[0] == "set" && st.words[1] == "$fngx_domlog" {
			sets[st.block]++
		}
	}
	if sets[0] != 1 || sets[1] != 1 || sets[2] != 0 || sets[3] != 0 {
		t.Errorf("log name set per server block: %v, want once in blocks 0 and 1 only", sets)
	}
}

func TestDomLogName(t *testing.T) { // N-8
	e := goldenEnv()
	s := e.baseServer()
	s.DomLog = &DomLog{Socket: "/run/fngx/domlog.sock", Dir: goldenDomLogDir}
	for _, c := range []struct {
		name, access, bytes string
		blocked             bool
		want, why           string
	}{
		{"ok", goldenDomLogDir + "/example.com", goldenDomLogDir + "/example.com-bytes_log", false, "example.com", ""},
		{"addon", goldenDomLogDir + "/addon.main.example", goldenDomLogDir + "/addon.main.example-bytes_log", false, "addon.main.example", ""},
		{"blocked", goldenDomLogDir + "/example.com", goldenDomLogDir + "/example.com-bytes_log", true, "", ""},
		{"unknown", "", "", false, "", "names no access log"},
		{"other dir", "/var/log/example.com", "/var/log/example.com-bytes_log", false, "", "are not"},
		{"bytes elsewhere", goldenDomLogDir + "/example.com", goldenDomLogDir + "/other-bytes_log", false, "", "are not"},
		{"no bytes", goldenDomLogDir + "/example.com", "", false, "", "are not"},
		{"upper case", goldenDomLogDir + "/Example.com", goldenDomLogDir + "/Example.com-bytes_log", false, "", "not a domain name"},
		{"not a name", goldenDomLogDir + "/a b", goldenDomLogDir + "/a b-bytes_log", false, "", "not a domain name"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := e.domain("example.com", model.ModeProxy)
			d.AccessLog, d.BytesLog = c.access, c.bytes
			d.Settings.State.Blocked = c.blocked
			got, why := domLogName(&s, &d)
			if got != c.want || (c.why == "") != (why == "") || !strings.Contains(why, c.why) {
				t.Errorf("domLogName = %q, %q; want %q, a reason with %q", got, why, c.want, c.why)
			}
		})
	}
	off := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	if got, why := domLogName(&off, &d); got != "" || why != "" {
		t.Errorf("server without DomLog: %q, %q; want nothing", got, why)
	}
}

// TestDomLogWarning checks the warnings of All: a domain whose cPanel data
// does not fit, and a custom template that leaves out the helper or puts
// it after a directive that may answer first.
func TestDomLogWarning(t *testing.T) { // N-8, T-3
	e := goldenEnv()
	for _, c := range []struct {
		name, tmpl, want string
		badData          bool
	}{
		{"built-in", "", "", false},
		{"bad data", "", "are not", true},
		{"no helper", "server {\n    listen 80;\n    server_name {{.Domain}};\n{{- range .Servers}}{{template \"firewall\" .}}{{end}}\n    location / { return 200; }\n}\n", "does not set $fngx_domlog first", false},
		{"after return", "server {\n    listen 80;\n    server_name {{.Domain}};\n    if ($uri = /x) { return 403; }\n{{- range .Servers}}{{template \"domlog\" .}}{{template \"firewall\" .}}{{end}}\n}\n", "does not set $fngx_domlog first", false},
		{"helper first", "server {\n    listen 80;\n    server_name {{.Domain}};\n{{- range .Servers}}{{template \"domlog\" .}}{{template \"firewall\" .}}{{end}}\n    if ($uri = /x) { return 403; }\n}\n", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := Config{}
			if c.tmpl != "" {
				cfg.Custom = fstest.MapFS{"proxy.conf.tmpl": {Data: []byte(c.tmpl)}}
			}
			r, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			s := e.baseServer()
			d := e.domain("example.com", model.ModeProxy)
			d.ServiceSubdomains = []model.Domain{"cpanel.example.com", "webmail.example.com"}
			withDomLog(&s, &d, "example.com")
			if c.badData {
				d.BytesLog = ""
			}
			res, err := r.All(&s, []Domain{d})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Failed) > 0 {
				t.Fatalf("failed: %v", res.Failed)
			}
			var got string
			for _, w := range res.Warnings {
				if strings.Contains(w, "access log") {
					got = w
				}
			}
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
				t.Errorf("warning %q, want one with %q", got, c.want)
			}
		})
	}
}

// N-8: the built-in templates give no warning in any mode, also with the
// server blocks of cPanel's service subdomains, which have no log name
// (Apache logs them).
func TestDomLogNoWarningBuiltIn(t *testing.T) {
	e := goldenEnv()
	r := newRenderer(t)
	for _, mode := range []model.Mode{model.ModeProxy, model.ModeHybrid, model.ModeNginx} {
		s := e.baseServer()
		s.StaticExtensions = []string{"png"}
		d := e.domain("example.com", mode)
		d.TLS = e.tls("example.com")
		d.ServiceSubdomains = []model.Domain{"cpanel.example.com", "webmail.example.com"}
		withDomLog(&s, &d, "example.com")
		res, err := r.All(&s, []Domain{d})
		if err != nil || len(res.Failed) > 0 {
			t.Fatal(err, res.Failed)
		}
		for _, w := range res.Warnings {
			if strings.Contains(w, "access log") {
				t.Errorf("%s: %s", mode, w)
			}
		}
	}
}
