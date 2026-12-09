// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

var ctx = context.Background()

func assertApache(t *testing.T, s *fakeServer, http, https string, listen ...uint16) {
	t.Helper()
	if s.tweaks[keyApachePort] != http || s.tweaks[keyApacheSSLPort] != https {
		t.Errorf("tweak settings = %s, %s; want %s, %s", s.tweaks[keyApachePort], s.tweaks[keyApacheSSLPort], http, https)
	}
	if !s.apacheUp || !slices.Equal(s.apacheListen, listen) {
		t.Errorf("Apache up=%t on %v; want %v", s.apacheUp, s.apacheListen, listen)
	}
}

// I-4, I-5, M-5, M-6, I-6: a fresh install moves Apache, registers the
// sites in proxy mode and starts nginx.
func TestInstallEnables(t *testing.T) {
	r := newRig(t)
	f, err := r.installer(t).Install(ctx)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	s := r.srv
	assertApache(t, s, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
	u := s.units[UnitName]
	if u == nil || !u.active || !u.enabled {
		t.Fatalf("unit = %+v; want enabled and active", u)
	}
	unit := s.read(DefaultPaths().Unit)
	for _, want := range []string{"ExecStart=/opt/fngx/nginx/sbin/nginx -c /etc/fngx/nginx/live/nginx.conf", "PIDFile=/run/fngx/nginx.pid", "WantedBy=multi-user.target"} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if got := s.read(DefaultPaths().TmpFiles); !strings.Contains(got, "d /run/fngx 0755 root root -") {
		t.Errorf("tmpfiles = %q", got)
	}
	if got := s.read("/etc/chkserv.d/chkservd.conf"); !strings.Contains(got, "fngx-nginx:1\n") || !strings.HasPrefix(got, "httpd:1\nnamed:0\nlfd:1\n") {
		t.Errorf("chkservd.conf = %q", got)
	}
	if got := s.read("/etc/chkserv.d/fngx-nginx"); got != "service[fngx-nginx]=x,x,x,/usr/bin/systemctl restart fngx-nginx.service,nginx,root\n" {
		t.Errorf("chkserv service = %q", got)
	}
	// M-5: every domain that existed got proxy mode.
	for _, d := range []model.Domain{"example.com", "shop.example.com", "example.org"} {
		st, err := r.store.LoadDomain(d)
		if err != nil || st.Mode == nil || *st.Mode != model.ModeProxy {
			t.Errorf("domain %s: settings %+v, %v; want proxy", d, st, err)
		}
	}
	// The first rebuild saw Apache's address with the internal ports.
	if len(r.rebuilds) != 1 || r.rebuilds[0].HTTP.String() != "192.0.2.10:9080" || r.rebuilds[0].HTTPS.String() != "192.0.2.10:9443" {
		t.Errorf("rebuilds = %v", r.rebuilds)
	}
	st := r.state(t)
	if !st.Installed || !st.Enabled || !st.SitesRegistered || st.ApacheOriginal == nil || st.ApacheOriginal.HTTP != "0.0.0.0:80" || st.NginxSHA256 == "" {
		t.Errorf("state = %+v", st)
	}
	// U-17: the firewall check ran on the internal ports and found CSF
	// closed.
	if !slices.ContainsFunc(f, func(x Finding) bool {
		return x.Code == "firewall" && x.Level == LevelInfo && strings.Contains(x.Msg, "9080, 9443")
	}) {
		t.Errorf("no firewall finding: %+v", f)
	}
	// N-9: steps are journaled.
	if !strings.Contains(r.journal.String(), `"component":"install"`) || !strings.Contains(r.journal.String(), `"msg":"operation done"`) {
		t.Errorf("journal:\n%s", r.journal)
	}
	// Order (decision of the developer, see enableSteps): Tweak Settings
	// and httpd.conf first, then the rebuild, then Apache's restart, then
	// nginx.
	order := []string{"whmapi1 --output=json set_tweaksetting", "rebuildhttpdconf", "restartsrv_httpd", "systemctl enable --now -- fngx-nginx.service"}
	last := -1
	for _, o := range order {
		i := slices.IndexFunc(s.calls, func(c string) bool { return strings.HasPrefix(c, o) })
		if i <= last {
			t.Errorf("%q at %d, after %d; calls:\n%s", o, i, last, strings.Join(s.calls, "\n"))
		}
		last = i
	}
}

// Everything is idempotent: a second install changes nothing and does not
// restart anything.
func TestInstallTwiceChangesNothing(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	before := len(r.srv.calls)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("second install: %v\n%s", err, r.out)
	}
	for _, c := range r.srv.calls[before:] {
		for _, bad := range []string{"set_tweaksetting", "rebuildhttpdconf", "restartsrv_httpd", "systemctl restart", "systemctl enable", "daemon-reload", "restartsrv_chkservd"} {
			if strings.HasPrefix(c, bad) || strings.Contains(c, " "+bad) {
				t.Errorf("second install ran %q", c)
			}
		}
	}
	// The rebuild runs again: it is how changed templates reach nginx.
	if len(r.rebuilds) != 2 {
		t.Errorf("rebuilds = %d", len(r.rebuilds))
	}
}

// I-1: an upgrade with a new nginx binary restarts nginx.
func TestInstallUpgradeRestartsNginx(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	sum := r.state(t).NginxSHA256
	r.srv.write(DefaultPaths().Nginx, "nginx binary v2")
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if r.srv.called("systemctl restart -- fngx-nginx.service") != 1 {
		t.Errorf("calls:\n%s", strings.Join(r.srv.calls, "\n"))
	}
	if r.state(t).NginxSHA256 == sum {
		t.Error("binary checksum not updated")
	}
}

// A failure in the middle undoes everything the run did: Apache is back on
// 80/443, the unit and tmpfiles are gone, no state is left.
func TestInstallRollsBack(t *testing.T) {
	r := newRig(t)
	r.srv.units[UnitName] = &fakeUnit{startFails: true}
	_, err := r.installer(t).Install(ctx)
	if err == nil {
		t.Fatal("install succeeded")
	}
	s := r.srv
	assertApache(t, s, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	if s.httpdConf.HTTP != "0.0.0.0:80" {
		t.Errorf("httpd.conf built for %s", s.httpdConf.HTTP)
	}
	p := DefaultPaths()
	for _, f := range []string{p.Unit, p.TmpFiles, "/etc/chkserv.d/fngx-nginx"} {
		if s.has(f) {
			t.Errorf("%s left behind", f)
		}
	}
	// The state only records the account of nginx's workers, which stays
	// (M-6).
	if st := r.state(t); st.Installed || st.ApacheOriginal != nil || !st.NginxUserCreated {
		t.Errorf("state after rollback = %+v", st)
	}
	if u := s.units[UnitName]; u.active || u.enabled {
		t.Errorf("unit = %+v", u)
	}
	if !strings.Contains(r.journal.String(), `"msg":"undo done"`) {
		t.Errorf("no undo in journal:\n%s", r.journal)
	}
}

// A failed rebuild stops enable before Apache is restarted: the sites stay
// on Apache, the Tweak Settings and httpd.conf are restored.
func TestEnableRebuildFailure(t *testing.T) {
	r := newRig(t)
	r.cfg.NoEnable = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.rebuildFail = errors.New("render failed")
	r.cfg.NoEnable = false
	if _, err := r.installer(t).Enable(ctx); err == nil {
		t.Fatal("enable succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	if r.srv.httpdConf.HTTP != "0.0.0.0:80" {
		t.Errorf("httpd.conf built for %s", r.srv.httpdConf.HTTP)
	}
	if r.srv.called("restartsrv_httpd") != 0 {
		t.Error("Apache was restarted")
	}
	if st := r.state(t); !st.Installed || st.Enabled {
		t.Errorf("state = %+v", st)
	}
}

// I-4: a failed check stops install before any change.
func TestInstallRefusesConflicts(t *testing.T) {
	for name, setup := range map[string]func(s *fakeServer){
		"ea-nginx":  func(s *fakeServer) { s.eaPackages = append(s.eaPackages, "ea-nginx") },
		"engintron": func(s *fakeServer) { s.write("/opt/engintron/state.conf", "on") },
		"litespeed": func(s *fakeServer) { s.write("/usr/local/lsws/VERSION", "6") },
		"cpnginx":   func(s *fakeServer) { s.write("/etc/cpnginx/version", "13.6") },
		"port 80":   func(s *fakeServer) { s.apacheListen = []uint16{443}; s.others[80] = "varnishd" },
		"apache moved": func(s *fakeServer) {
			s.tweaks[keyApachePort], s.tweaks[keyApacheSSLPort] = "0.0.0.0:8080", "0.0.0.0:8443"
		},
		"no nginx build": func(s *fakeServer) { _ = s.Remove(DefaultPaths().Nginx) },
		"os":             func(s *fakeServer) { s.write(DefaultPaths().OSRelease, "ID=debian\nVERSION_ID=\"12\"\n") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			setup(r.srv)
			f, err := r.installer(t).Install(ctx)
			if err == nil || len(f.Errors()) == 0 {
				t.Fatalf("install did not refuse: %v %+v", err, f)
			}
			if r.srv.called("whmapi1 --output=json set_tweaksetting") != 0 || r.srv.has(DefaultPaths().Unit) {
				t.Error("install changed the server")
			}
		})
	}
}

// I-6: disable returns the ports to Apache and stops nginx; enable puts
// them back with the ports used before.
func TestDisableEnable(t *testing.T) {
	r := newRig(t)
	r.cfg.HTTPPort, r.cfg.HTTPSPort = 9180, 9543
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	assertApache(t, r.srv, "0.0.0.0:9180", "0.0.0.0:9543", 9180, 9543)
	r.cfg.HTTPPort, r.cfg.HTTPSPort = 0, 0
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatalf("disable: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	if u := r.srv.units[UnitName]; u.active || u.enabled {
		t.Errorf("unit = %+v", u)
	}
	if got := r.srv.read("/etc/chkserv.d/chkservd.conf"); !strings.Contains(got, "fngx-nginx:0\n") {
		t.Errorf("chkservd.conf = %q", got)
	}
	if st := r.state(t); st.Enabled || !st.Installed {
		t.Errorf("state = %+v", st)
	}
	// Disable again: nothing to do.
	n := len(r.srv.calls)
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.srv.calls[n:] {
		if strings.Contains(c, "set_tweaksetting") || strings.HasPrefix(c, "restartsrv") {
			t.Errorf("second disable ran %q", c)
		}
	}
	if _, err := r.installer(t).Enable(ctx); err != nil {
		t.Fatalf("enable: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:9180", "0.0.0.0:9543", 9180, 9543)
	if u := r.srv.units[UnitName]; !u.active {
		t.Errorf("unit = %+v", u)
	}
}

// A failed Apache restart during disable puts nginx back in front.
func TestDisableRollsBack(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.fail["restartsrv_httpd"] = 1
	if err := r.installer(t).Disable(ctx); err == nil {
		t.Fatal("disable succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
	if u := r.srv.units[UnitName]; !u.active || !u.enabled {
		t.Errorf("unit = %+v", u)
	}
	if got := r.srv.read("/etc/chkserv.d/chkservd.conf"); !strings.Contains(got, "fngx-nginx:1\n") {
		t.Errorf("chkservd.conf = %q", got)
	}
	if !r.state(t).Enabled {
		t.Error("state says disabled")
	}
}

// I-7: uninstall returns Apache to 80/443, saves the settings and removes
// the plugin's files.
func TestUninstall(t *testing.T) {
	r := newRig(t)
	r.cfg.Paths.Settings = "/etc/fngx/settings"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	s := r.srv
	s.write("/etc/fngx/settings/domains/example.com", `{"mode":"proxy"}`)
	s.write("/etc/fngx/nginx/live/nginx.conf", "events {}")
	s.write("/etc/fngx/settings/.lock", "")
	s.write("/opt/fngx/modsecurity/lib/libmodsecurity.so", "x")
	s.write("/var/cache/fngx/proxy/x", "x")
	// A PHP version set up with "php add" (PHP-2), its master running.
	s.write("/etc/fngx/php-fpm/ea-php83/php-fpm.conf", "[global]")
	s.write(DefaultPaths().PHPUnit, "[Unit]")
	s.write(DefaultPaths().PHPLogrotate, "rotate")
	s.write(DefaultPaths().ModSecLogrotate, "rotate")
	s.write("/opt/fngx/crs/4.25.2/rules/REQUEST-901-INITIALIZATION.conf", "x")
	php := &fakeUnit{loaded: true, enabled: true, active: true}
	s.units["fngx-php-fpm@ea-php83.service"] = php
	// Enabled, but its configuration is already gone: found by the link.
	s.write("/etc/systemd/system/multi-user.target.wants/fngx-php-fpm@alt-php83.service", "link")
	alt := &fakeUnit{loaded: true, enabled: true, active: true}
	s.units["fngx-php-fpm@alt-php83.service"] = alt
	archive, err := r.installer(t).Uninstall(ctx)
	if err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	assertApache(t, s, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	p := DefaultPaths()
	if php.active || php.enabled || alt.active || alt.enabled {
		t.Errorf("PHP-FPM master left running: %+v %+v", php, alt)
	}
	for _, f := range []string{p.Unit, p.PHPUnit, p.PHPLogrotate, p.ModSecLogrotate, "/opt/fngx/crs", p.TmpFiles, p.Etc, p.Opt, p.Cache, p.State, "/etc/chkserv.d/fngx-nginx"} {
		if s.has(f) {
			t.Errorf("%s left behind", f)
		}
	}
	if got := s.read("/etc/chkserv.d/chkservd.conf"); got != "httpd:1\nnamed:0\nlfd:1\n" {
		t.Errorf("chkservd.conf = %q", got)
	}
	if !strings.HasPrefix(archive, "/root/fngx-backup-") {
		t.Fatalf("archive = %q", archive)
	}
	names := tarNames(t, s.read(archive))
	for _, want := range []string{"etc/fngx/settings/domains/example.com", "etc/fngx/nginx/live/nginx.conf", "var/lib/fngx/install.json"} {
		if !slices.Contains(names, want) {
			t.Errorf("archive lacks %s: %v", want, names)
		}
	}
	if slices.Contains(names, "etc/fngx/settings/.lock") {
		t.Error("archive has a lock file")
	}
	// Again: nothing left to do, no error.
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("second uninstall: %v", err)
	}
}

// A PHP-FPM master that cannot be stopped keeps the template unit, so that
// uninstall run again still finds the instances; the others are stopped.
func TestUninstallPHPFPMStopFails(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	s := r.srv
	s.write("/etc/fngx/php-fpm/ea-php83/php-fpm.conf", "[global]")
	s.write("/etc/fngx/php-fpm/ea-php74/php-fpm.conf", "[global]") // unit unknown to systemd: disable fails
	s.write(DefaultPaths().PHPUnit, "[Unit]")
	php := &fakeUnit{loaded: true, enabled: true, active: true}
	s.units["fngx-php-fpm@ea-php83.service"] = php
	if _, err := r.installer(t).Uninstall(ctx); err == nil || !strings.Contains(err.Error(), "run uninstall again") {
		t.Fatalf("uninstall: %v", err)
	}
	if php.active || !s.has(DefaultPaths().PHPUnit) {
		t.Fatalf("ea-php83 active=%v, unit present=%v", php.active, s.has(DefaultPaths().PHPUnit))
	}
}

func tarNames(t *testing.T, data string) []string {
	t.Helper()
	gz, err := gzip.NewReader(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
}

// -clean-cpnginx moves the leftovers aside and disables the stale unit; a
// failed install puts them back.
func TestCleanCpnginxLeftovers(t *testing.T) {
	setup := func(r *rig) {
		r.srv.write("/etc/cron.d/cpnginx-cron", "x")
		r.srv.write("/etc/logrotate.d/cpnginx", "x")
		r.srv.units["nginx.service"] = &fakeUnit{loaded: true, enabled: true, execPath: "/usr/local/nginx/sbin/nginx"}
		r.cfg.CleanCpnginx = true
	}
	r := newRig(t)
	setup(r)
	pre, _, err := r.installer(t).Check(ctx)
	if err != nil || !slices.ContainsFunc(pre, func(x Finding) bool { return x.Code == "cpnginx-leftover" && strings.Contains(x.Msg, "nginx.service") }) {
		t.Errorf("stale nginx.service not reported: %v %+v", err, pre)
	}
	f, err := r.installer(t).Install(ctx)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	if slices.ContainsFunc(f, func(x Finding) bool { return strings.Contains(x.Msg, "cpnginx-cron") }) {
		t.Errorf("moved leftover still reported: %+v", f)
	}
	if r.srv.has("/etc/cron.d/cpnginx-cron") || !r.srv.has("/var/lib/fngx/cpnginx-leftovers/etc_cron.d_cpnginx-cron") {
		t.Error("cron file not moved")
	}
	if r.srv.units["nginx.service"].enabled {
		t.Error("nginx.service still enabled")
	}
	if m := r.state(t).Moved; m["/etc/logrotate.d/cpnginx"] == "" {
		t.Errorf("moved = %v", m)
	}

	r = newRig(t)
	setup(r)
	r.srv.units[UnitName] = &fakeUnit{startFails: true}
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	if !r.srv.has("/etc/cron.d/cpnginx-cron") || !r.srv.units["nginx.service"].enabled {
		t.Error("leftovers not restored")
	}
}

// N-4: an account that cannot be read does not stop the installation.
func TestInstallSkipsBrokenAccount(t *testing.T) {
	r := newRig(t)
	r.src.badUser = "user2"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.LoadDomain("example.org"); err == nil {
		t.Error("domain of the broken account registered")
	}
	if !bytes.Contains(r.out.Bytes(), []byte("account user2 skipped")) {
		t.Errorf("output:\n%s", r.out)
	}
}

// Check changes nothing.
func TestCheckIsReadOnly(t *testing.T) {
	r := newRig(t)
	f, st, err := r.installer(t).Check(ctx)
	if err != nil || st.Installed || len(f.Errors()) != 0 {
		t.Fatalf("check: %v %+v %+v", err, st, f.Errors())
	}
	for _, c := range r.srv.calls {
		for _, w := range []string{"set_tweaksetting", "rebuildhttpdconf", "restartsrv", "systemctl enable", "systemctl disable", "daemon-reload"} {
			if strings.Contains(c, w) {
				t.Errorf("check ran %q", c)
			}
		}
	}
}

func TestNewRejectsPorts(t *testing.T) {
	for _, ports := range [][2]uint16{{80, 9443}, {9080, 443}, {9080, 9080}} {
		cfg := newRig(t).cfg
		cfg.HTTPPort, cfg.HTTPSPort = ports[0], ports[1]
		if _, err := New(cfg); err == nil {
			t.Errorf("ports %v accepted", ports)
		}
	}
}

// A previous enable that stopped after the Tweak Settings change (crash)
// left the internal ports set but Apache on 80/443. A failing enable must
// still restore the original ports.
func TestEnableAfterInterruptedRun(t *testing.T) {
	r := newRig(t)
	r.cfg.NoEnable = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	st := r.state(t)
	st.ApacheOriginal = &ApachePorts{HTTP: "0.0.0.0:80", HTTPS: "0.0.0.0:443"}
	if err := saveState(r.srv, DefaultPaths(), st, r.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	r.srv.tweaks[keyApachePort], r.srv.tweaks[keyApacheSSLPort] = "0.0.0.0:9080", "0.0.0.0:9443"
	r.srv.units[UnitName].startFails = true
	if _, err := r.installer(t).Enable(ctx); err == nil {
		t.Fatal("enable succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// The configuration is built before Apache is touched (review: a long
// rebuild must not run while the sites have no web server).
func TestEnableRebuildsFirst(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	set := slices.IndexFunc(r.srv.calls, func(c string) bool { return strings.Contains(c, "set_tweaksetting") })
	if len(r.srv.rebuildAt) != 1 || set < 0 || r.srv.rebuildAt[0] > set {
		t.Errorf("rebuild at %v, set_tweaksetting at %d", r.srv.rebuildAt, set)
	}
}

// If cPanel restarted Apache on the Tweak Settings change itself (not
// verified), enable, disable and their rollback still work.
func TestTweakSettingRestartsApache(t *testing.T) {
	r := newRig(t)
	r.srv.tweakRestarts = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatalf("disable: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)

	r = newRig(t)
	r.srv.tweakRestarts = true
	r.srv.units[UnitName] = &fakeUnit{startFails: true}
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// Review B1: when an undo fails, the state keeps Apache's original ports,
// so disable can still restore them.
func TestFailedUndoKeepsOriginalPorts(t *testing.T) {
	r := newRig(t)
	r.srv.units[UnitName] = &fakeUnit{startFails: true}
	// The two set_tweaksetting calls of the move succeed; the undo's fail.
	r.srv.skip["whmapi1 --output=json set_tweaksetting"] = 2
	r.srv.fail["whmapi1 --output=json set_tweaksetting"] = 1
	if _, err := r.installer(t).Install(ctx); err == nil || !strings.Contains(err.Error(), "rollback incomplete") {
		t.Fatalf("err = %v", err)
	}
	st := r.state(t)
	if st.ApacheOriginal == nil || st.ApacheOriginal.HTTP != "0.0.0.0:80" {
		t.Fatalf("state = %+v", st)
	}
	r.srv.units[UnitName].startFails = false
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatalf("disable: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// Review B2: an upgrade whose new nginx does not start gives the sites
// back to Apache instead of leaving them on no server.
func TestUpgradeRestartFailure(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.write(DefaultPaths().Nginx, "nginx binary v2")
	r.srv.units[UnitName].startFails = true
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("upgrade succeeded")
	}
	assertApache(t, r.srv, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
	if u := r.srv.units[UnitName]; u.active || u.enabled {
		t.Errorf("unit = %+v", u)
	}
	if st := r.state(t); st.Enabled || !st.Installed {
		t.Errorf("state = %+v", st)
	}
	if got := r.srv.read("/etc/chkserv.d/chkservd.conf"); !strings.Contains(got, "fngx-nginx:0\n") {
		t.Errorf("chkservd still monitors nginx: %q", got)
	}
	// Once fixed, enable brings nginx back.
	r.srv.units[UnitName].startFails = false
	if _, err := r.installer(t).Enable(ctx); err != nil {
		t.Fatalf("enable: %v\n%s", err, r.out)
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
}

// Review B2: a new binary that rejects the configuration is not started.
func TestUpgradeNginxTestFailure(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.write(DefaultPaths().Nginx, "nginx binary v2")
	r.srv.fail["nginx -t -q"] = 1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("upgrade succeeded")
	}
	if r.srv.called("systemctl restart -- "+UnitName) != 0 || !r.srv.units[UnitName].active {
		t.Error("nginx was restarted or stopped")
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
}

// Review B3: uninstall without a state refuses while Apache is not on
// 80/443.
func TestUninstallWithoutState(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.Remove(DefaultPaths().stateFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.installer(t).Uninstall(ctx); err == nil {
		t.Fatal("uninstall succeeded")
	}
	if !r.srv.has(DefaultPaths().Unit) || !r.srv.units[UnitName].active {
		t.Error("uninstall removed something")
	}
}

// Review S1: a run that stopped after Apache was restarted on the internal
// ports, followed by an enable whose nginx fails, ends with Apache back on
// 80/443.
func TestEnableAfterApacheRestarted(t *testing.T) {
	r := newRig(t)
	r.cfg.NoEnable = true
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	st := r.state(t)
	st.ApacheOriginal = &ApachePorts{HTTP: "0.0.0.0:80", HTTPS: "0.0.0.0:443"}
	if err := saveState(r.srv, DefaultPaths(), st, r.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	s := r.srv
	s.tweaks[keyApachePort], s.tweaks[keyApacheSSLPort] = "0.0.0.0:9080", "0.0.0.0:9443"
	s.httpdConf = ApachePorts{HTTP: "0.0.0.0:9080", HTTPS: "0.0.0.0:9443"}
	s.apacheListen = []uint16{9080, 9443}
	s.units[UnitName].startFails = true
	if _, err := r.installer(t).Enable(ctx); err == nil {
		t.Fatal("enable succeeded")
	}
	assertApache(t, s, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// A run that stopped after nginx started (state not saved as enabled)
// can be finished by enable.
func TestEnableAfterNginxStarted(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	st := r.state(t)
	st.Enabled = false
	if err := saveState(r.srv, DefaultPaths(), st, r.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.installer(t).Enable(ctx); err != nil {
		t.Fatalf("enable: %v\n%s", err, r.out)
	}
	if !r.state(t).Enabled {
		t.Error("not enabled")
	}
}

// Review S2: Apache's ports do not change while nginx serves the sites.
func TestEnablePortChangeRefused(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.cfg.HTTPPort = 9180
	if _, err := r.installer(t).Enable(ctx); err == nil || !strings.Contains(err.Error(), "disable") {
		t.Fatalf("err = %v", err)
	}
	assertApache(t, r.srv, "0.0.0.0:9080", "0.0.0.0:9443", 9080, 9443)
}

// The backup and removal follow settings and configuration moved with
// -settings and -root.
func TestUninstallCustomDirs(t *testing.T) {
	r := newRig(t)
	r.cfg.Paths.Settings = "/srv/fngx-settings"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.write("/srv/fngx-settings/server.json", "{}")
	archive, err := r.installer(t).Uninstall(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(tarNames(t, r.srv.read(archive)), "srv/fngx-settings/server.json") || r.srv.has("/srv/fngx-settings") {
		t.Error("custom settings directory not saved and removed")
	}
	if !r.srv.has("/srv") {
		t.Error("parent removed")
	}
}

// Review N1: uninstall removes only directories install recorded, never
// ones named on its own command line, and no directory without the
// product name can be used at all.
func TestUninstallIgnoresFlagDirs(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.write("/srv/fngx-other/keep", "x")
	r.cfg.Paths.Settings = "/srv/fngx-other"
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if !r.srv.has("/srv/fngx-other/keep") {
		t.Error("a directory named only on the uninstall command line was removed")
	}
	for _, d := range []string{"/etc", "/etc/nginx", "/run", "/", "relative/fngx", "/home/fngxshop"} {
		cfg := newRig(t).cfg
		cfg.Paths.Config = d
		if _, err := New(cfg); err == nil {
			t.Errorf("configuration directory %q accepted", d)
		}
	}
}

func TestNewRejectsPIDOutsideRunDir(t *testing.T) {
	cfg := newRig(t).cfg
	cfg.Paths.PIDFile = "/run/nginx.pid"
	if _, err := New(cfg); err == nil {
		t.Error("PID file outside /run/fngx accepted")
	}
}
