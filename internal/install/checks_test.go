// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"slices"
	"strings"
	"testing"
)

func findingCodes(f Findings, l Level) []string {
	var out []string
	for _, x := range f {
		if x.Level == l {
			out = append(out, x.Code)
		}
	}
	return out
}

// I-4: supported systems from SPEC section 3.
func TestCheckOS(t *testing.T) {
	for _, tc := range []struct {
		release string
		ok      bool
	}{
		{"ID=\"cloudlinux\"\nVERSION_ID=\"9.9\"\n", true},
		{"ID=almalinux\nVERSION_ID=\"10.1\"\n", true},
		{"ID=almalinux\nVERSION_ID=\"8.10\"\n", true},
		{"ID=cloudlinux\nVERSION_ID=\"7.9\"\n", false},
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", true},
		{"ID=ubuntu\nVERSION_ID=\"20.04\"\n", false},
		{"ID=rocky\nVERSION_ID=\"9.4\"\n", false},
		{"# comment\nID='ubuntu'\nVERSION_ID='22.04'\n", true},
	} {
		s := newFakeServer(t)
		s.write(DefaultPaths().OSRelease, tc.release)
		var f Findings
		checker{sys: s, p: DefaultPaths()}.checkOS(&f)
		if got := len(f.Errors()) == 0; got != tc.ok {
			t.Errorf("%q: ok=%t, want %t (%+v)", tc.release, got, tc.ok, f)
		}
	}
}

func TestCheckCPanel(t *testing.T) {
	for v, want := range map[string]Level{
		"11.134.0.78\n": LevelInfo,
		"11.138.0.3":    LevelInfo,
		"11.132.0.20":   LevelWarning,
		"12.0":          LevelError,
		"":              LevelError,
	} {
		s := newFakeServer(t)
		s.write(DefaultPaths().CPanelVersion, v)
		var f Findings
		checker{sys: s, p: DefaultPaths()}.checkCPanel(&f)
		if len(f) != 1 || f[0].Level != want {
			t.Errorf("%q: %+v, want %s", v, f, want)
		}
	}
}

// I-4: PHP's LiteSpeed SAPI packages (installed on the test server) are not
// LiteSpeed Web Server.
func TestConflictsIgnoreLSAPIPackages(t *testing.T) {
	s := newFakeServer(t)
	var f Findings
	checker{sys: s, p: DefaultPaths()}.checkConflicts(&f, []string{"ea-apache24", "ea-php83-php-litespeed", "ea-apache24-mod_lsapi"})
	if len(f) != 0 {
		t.Errorf("findings: %+v", f)
	}
	checker{sys: s, p: DefaultPaths()}.checkConflicts(&f, []string{"ea-nginx-standalone"})
	if !slices.Equal(findingCodes(f, LevelError), []string{"ea-nginx"}) {
		t.Errorf("findings: %+v", f)
	}
}

// U-12, I-9: an installed Cpnginx is refused, and the hint names the
// migration that exists (it once said the move was not implemented).
func TestConflictCpnginxHint(t *testing.T) {
	s := newFakeServer(t)
	s.write("/usr/bin/nginxctl", "x")
	var f Findings
	checker{sys: s, p: DefaultPaths()}.checkConflicts(&f, nil)
	if !slices.Equal(findingCodes(f, LevelError), []string{"cpnginx"}) {
		t.Fatalf("findings: %+v", f)
	}
	want := `in the release folder, run "./fngx migrate -dry-run cpnginx" to see the report, then "./fngx migrate cpnginx" to move its settings; then remove Cpnginx with its own command and install (docs/migrate.md in the release folder)`
	for _, x := range f {
		if x.Code == "cpnginx" && x.Fix != want {
			t.Errorf("fix = %q, want %q", x.Fix, want)
		}
	}
}

// Leftovers of the Cpnginx removal on the test server (HANDOFF) are
// reported, not refused.
func TestCheckLeftovers(t *testing.T) {
	s := newFakeServer(t)
	s.units["nginx.service"] = &fakeUnit{loaded: true, enabled: true, execPath: "/usr/local/nginx/sbin/nginx"}
	s.write("/etc/cron.d/cpnginx-cron", "x")
	s.write("/opt/cpnginx/lib/x", "x")
	s.write("/var/log/cpnginx.log", "x")
	var f Findings
	checker{sys: s, p: DefaultPaths()}.checkLeftovers(ctx, &f)
	if len(f.Errors()) != 0 {
		t.Errorf("errors: %+v", f.Errors())
	}
	msgs := ""
	for _, x := range f {
		msgs += x.Msg + "\n"
	}
	for _, want := range []string{"nginx.service", "/etc/cron.d/cpnginx-cron", "/opt/cpnginx", "/var/log/cpnginx.log"} {
		if !strings.Contains(msgs, want) {
			t.Errorf("%s not reported:\n%s", want, msgs)
		}
	}

	// Once disabled (by -clean-cpnginx), it is only described.
	s.units["nginx.service"].enabled = false
	f = nil
	checker{sys: s, p: DefaultPaths()}.checkLeftovers(ctx, &f)
	for _, x := range f {
		if strings.Contains(x.Msg, "nginx.service") && x.Level != LevelInfo {
			t.Errorf("disabled leftover unit: %+v", x)
		}
	}

	// A running nginx.service is another nginx: refused.
	s.units["nginx.service"].active = true
	s.write("/usr/local/nginx/sbin/nginx", "x")
	f = nil
	checker{sys: s, p: DefaultPaths()}.checkLeftovers(ctx, &f)
	if !slices.Contains(findingCodes(f, LevelError), "nginx-unit") {
		t.Errorf("findings: %+v", f)
	}
}

func TestParseSS(t *testing.T) {
	// Lines as "ss -Hltnp" prints them on the test server.
	out := `LISTEN 0      511          0.0.0.0:80         0.0.0.0:*    users:(("httpd",pid=192032,fd=5),("httpd",pid=191670,fd=5))
LISTEN 0      511             [::]:443            [::]:*    users:(("httpd",pid=192032,fd=11))
LISTEN 0      4096       127.0.0.1:8080       0.0.0.0:*    users:(("crowdsec",pid=900,fd=7))
LISTEN 0      128                *:22               *:*
`
	l := parseSS([]byte(out))
	if !slices.Equal(l[80], []string{"httpd"}) || !slices.Equal(l[443], []string{"httpd"}) || !slices.Equal(l[8080], []string{"crowdsec"}) || !slices.Equal(l[22], []string{"unknown process"}) {
		t.Errorf("listeners = %v", l)
	}
	var f Findings
	checkPorts(&f, l, isApache, 9080, 8080)
	if !slices.Equal(findingCodes(f, LevelError), []string{"port"}) || !strings.Contains(f[0].Msg, "8080") {
		t.Errorf("findings: %+v", f)
	}
}

func TestParseShow(t *testing.T) {
	// "systemctl show" of the leftover unit on the test server.
	u := parseShow([]byte("LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\nFragmentPath=/usr/lib/systemd/system/nginx.service\nExecStart={ path=/usr/local/nginx/sbin/nginx ; argv[]=/usr/local/nginx/sbin/nginx ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"))
	want := unitInfo{Load: "loaded", Active: "inactive", UnitFile: "enabled", Fragment: "/usr/lib/systemd/system/nginx.service", ExecPath: "/usr/local/nginx/sbin/nginx"}
	if u != want {
		t.Errorf("got %+v", u)
	}
}
