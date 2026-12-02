// SPDX-License-Identifier: GPL-3.0-or-later

package phpfpm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

var ctx = context.Background()

// fakeRun stands in for systemctl and php-fpm. "php-fpm -t" fails when a
// pool of the tested version contains "bad_directive", the way the real
// one fails on an unknown pool directive (observed on the test server:
// "ERROR: [.../x.conf:24] unknown entry 'bad_directive'"). PHP-FPM does not
// check php_admin_value names, so in production such errors come from a
// custom template, not from the php.ini lists.
type fakeRun struct {
	root   string
	calls  []string
	active map[string]bool
	// failStart makes "systemctl enable --now" fail.
	failStart bool
}

func (f *fakeRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if name == "systemctl" {
		unit := args[len(args)-1]
		switch args[0] {
		case "daemon-reload":
		case "is-active":
			if !f.active[unit] {
				return nil, errors.New("exit status 3")
			}
		case "enable":
			if f.failStart {
				return nil, errors.New("job failed")
			}
			f.active[unit] = true
		case "disable":
			f.active[unit] = false
		case "reload", "restart":
			if !f.active[unit] {
				return nil, errors.New("not active")
			}
		default:
			return nil, fmt.Errorf("unexpected systemctl %v", args)
		}
		return nil, nil
	}
	if strings.HasSuffix(name, "/php-fpm") && args[0] == "-t" {
		conf := args[2]
		files, _ := filepath.Glob(filepath.Join(f.root, path.Dir(conf), "pool.d", "*.conf"))
		for _, p := range files {
			b, _ := os.ReadFile(p) //nolint:gosec // test file
			if strings.Contains(string(b), "bad_directive") {
				return nil, fmt.Errorf("ERROR: unknown entry 'bad_directive' in %s", p)
			}
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected command %s %v", name, args)
}

func (f *fakeRun) count(prefix string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

type fakeVersions map[model.Domain]model.PHPVersion

func (f fakeVersions) VhostVersions(context.Context) (map[model.Domain]model.PHPVersion, error) {
	if f == nil {
		return nil, errors.New("whmapi1 failed")
	}
	return f, nil
}

type rig struct {
	t   *testing.T
	m   *Manager
	run *fakeRun
	cfg Config
}

func newRig(t *testing.T, versions ...string) *rig {
	t.Helper()
	root := t.TempDir()
	run := &fakeRun{root: root, active: map[string]bool{}}
	cfg := DefaultConfig()
	cfg.FSRoot = root
	cfg.Run = run
	cfg.Accounts = func(u model.User) (Account, error) {
		if u == "ghost" {
			return Account{}, errors.New("unknown user")
		}
		return Account{Home: "/home/" + string(u), Group: string(u)}, nil
	}
	cfg.Versions = fakeVersions{"example.com": "ea-php83", "sub.example.com": "alt-php83"}
	r := &rig{t: t, run: run, cfg: cfg}
	for _, v := range versions {
		pv, err := ParseVersion(model.PHPVersion(v))
		if err != nil {
			t.Fatal(err)
		}
		r.write(pv.Binary(), "binary")
	}
	r.m = r.manager()
	for _, v := range versions {
		pv, _ := ParseVersion(model.PHPVersion(v))
		if err := r.m.Setup(ctx, pv); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *rig) manager() *Manager {
	r.t.Helper()
	m, err := New(r.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

func (r *rig) write(p, s string) {
	r.t.Helper()
	full := filepath.Join(r.cfg.FSRoot, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(s), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) read(p string) string {
	b, err := os.ReadFile(filepath.Join(r.cfg.FSRoot, p)) //nolint:gosec // test file
	if err != nil {
		return ""
	}
	return string(b)
}

func (r *rig) has(p string) bool {
	_, err := os.Lstat(filepath.Join(r.cfg.FSRoot, p))
	return err == nil
}

func eff(mode model.Mode, version model.PHPVersion) model.Effective {
	e := model.Resolve(model.Server{}, model.Settings{}, model.Settings{Mode: &mode})
	e.PHPVersion.Value = version
	return e
}

func src(d string) pipeline.Domain {
	return pipeline.Domain{Name: model.Domain(d), DocRoot: "/home/alice/public_html"}
}

func TestParseVersion_PHP2(t *testing.T) {
	for in, bin := range map[string]string{
		"ea-php83":  "/opt/cpanel/ea-php83/root/usr/sbin/php-fpm",
		"ea-php56":  "/opt/cpanel/ea-php56/root/usr/sbin/php-fpm",
		"alt-php83": "/opt/alt/php83/usr/sbin/php-fpm",
		"alt-php5":  "",
		"ea-php100": "/opt/cpanel/ea-php100/root/usr/sbin/php-fpm",
	} {
		v, err := ParseVersion(model.PHPVersion(in))
		if bin == "" {
			if err == nil {
				t.Errorf("%s: no error", in)
			}
			continue
		}
		if err != nil || v.Binary() != bin || v.String() != in {
			t.Errorf("%s: %v %q", in, err, v.Binary())
		}
	}
	for _, in := range []string{"", "php83", "ea-php8x", "ea-php", "alt-php8", "ea-php8.3", "../ea-php83"} {
		if _, err := ParseVersion(model.PHPVersion(in)); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
	if u := Unit(Version{name: "ea-php83"}); u != "fngx-php-fpm@ea-php83.service" {
		t.Errorf("unit %q", u)
	}
}

func TestInstalled(t *testing.T) {
	r := newRig(t)
	for _, v := range []string{"ea-php83", "ea-php56", "alt-php83"} {
		pv, _ := ParseVersion(model.PHPVersion(v))
		r.write(pv.Binary(), "x")
	}
	r.write("/opt/cpanel/ea-php84/root/usr/bin/php", "no fpm")
	r.write("/opt/alt/php-internal/usr/sbin/php-fpm", "not a version")
	got, err := r.m.Installed()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range got {
		names = append(names, v.String())
	}
	if !slices.Equal(names, []string{"alt-php83", "ea-php56", "ea-php83"}) {
		t.Fatalf("installed %v", names)
	}
}

func TestSocketPath(t *testing.T) {
	v, _ := ParseVersion("ea-php83")
	if p := socketPath(DefaultRunDir, v, "example.com"); p != "/run/fngx-php-fpm/ea-php83/example.com.sock" {
		t.Errorf("short: %s", p)
	}
	long := model.Domain(strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".com")
	p := socketPath(DefaultRunDir, v, long)
	if len(p) > maxSocketPath || !strings.HasPrefix(p, "/run/fngx-php-fpm/ea-php83/") || p != socketPath(DefaultRunDir, v, long) {
		t.Errorf("long: %s (%d)", p, len(p))
	}
	if e := ErrorLog("/home/alice", "example.com"); e != "/home/alice/logs/example_com.php.error.log" {
		t.Errorf("error log %s", e)
	}
}

func TestSetupAndRemove_PHP2(t *testing.T) {
	r := newRig(t)
	v, _ := ParseVersion("ea-php83")
	if err := r.m.Setup(ctx, v); err == nil || !strings.Contains(err.Error(), "install the package first") {
		t.Fatalf("missing binary: %v", err)
	}
	r.write(v.Binary(), "x")
	if err := r.m.Setup(ctx, v); err != nil {
		t.Fatal(err)
	}
	conf := r.read("/etc/fngx/php-fpm/ea-php83/php-fpm.conf")
	for _, want := range []string{
		"pid = /run/fngx-php-fpm/ea-php83/php-fpm.pid",
		"error_log = /var/log/fngx/php-fpm-ea-php83.log",
		"include = /etc/fngx/php-fpm/ea-php83/pool.d/*.conf",
		"daemonize = no",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("php-fpm.conf lacks %q:\n%s", want, conf)
		}
	}
	if l, err := os.Readlink(filepath.Join(r.cfg.FSRoot, "/etc/fngx/php-fpm/ea-php83/php-fpm")); err != nil || l != v.Binary() {
		t.Errorf("link %q %v", l, err)
	}
	unit := r.read("/etc/systemd/system/fngx-php-fpm@.service")
	for _, want := range []string{
		"ExecStart=/etc/fngx/php-fpm/%i/php-fpm --nodaemonize --fpm-config /etc/fngx/php-fpm/%i/php-fpm.conf",
		"RuntimeDirectory=fngx-php-fpm/%i", "Type=notify", "ExecReload=/bin/kill -USR2 $MAINPID",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if r.run.count("systemctl daemon-reload") != 1 {
		t.Errorf("calls %v", r.run.calls)
	}
	if !strings.Contains(r.read(DefaultLogrotate), "/var/log/fngx/php-fpm-*.log {") {
		t.Errorf("logrotate:\n%s", r.read(DefaultLogrotate))
	}
	for f, want := range map[string]os.FileMode{
		"/etc/systemd/system/fngx-php-fpm@.service": 0o644, DefaultLogrotate: 0o644,
		"/etc/fngx/php-fpm/ea-php83/php-fpm.conf": 0o600,
	} {
		if fi, err := os.Stat(filepath.Join(r.cfg.FSRoot, f)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	// Again: nothing to rewrite, no daemon-reload.
	if err := r.m.Setup(ctx, v); err != nil || r.run.count("systemctl daemon-reload") != 1 {
		t.Fatalf("second setup: %v %v", err, r.run.calls)
	}
	if !r.m.IsSetUp(v) {
		t.Fatal("not set up")
	}

	// A version in use is not removed without -force.
	r.write("/etc/fngx/php-fpm/ea-php83/pool.d/example.com.conf", "[example.com]")
	if err := r.m.Remove(ctx, v, false); !errors.Is(err, ErrInUse) {
		t.Fatalf("in use: %v", err)
	}
	if err := r.m.Remove(ctx, v, true); err != nil {
		t.Fatal(err)
	}
	if r.has("/etc/fngx/php-fpm/ea-php83") || r.run.count("systemctl disable --now fngx-php-fpm@ea-php83.service") == 0 {
		t.Fatalf("not removed: %v", r.run.calls)
	}
	if err := r.m.Remove(ctx, v, false); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Fatalf("remove again: %v", err)
	}
}

func TestDomain_PHP1(t *testing.T) {
	r := newRig(t, "ea-php83", "alt-php83")

	ex, err := r.m.Domain(ctx, "alice", src("example.com"), eff(model.ModeProxy, ""))
	if err != nil || ex.PHPSocket != "" {
		t.Fatalf("proxy mode: %+v %v", ex, err)
	}
	if len(r.m.want) != 0 {
		t.Fatal("proxy mode wants a pool")
	}

	// No version in the settings: cPanel's MultiPHP decides.
	ex, err = r.m.Domain(ctx, "alice", src("example.com"), eff(model.ModeNginx, ""))
	if err != nil || ex.PHPSocket != "/run/fngx-php-fpm/ea-php83/example.com.sock" {
		t.Fatalf("MultiPHP: %+v %v", ex, err)
	}
	// An addon domain's virtual host is its service subdomain.
	addon := pipeline.Domain{Name: "addon.org", ServiceName: "sub.example.com"}
	ex, err = r.m.Domain(ctx, "alice", addon, eff(model.ModeNginx, ""))
	if err != nil || ex.PHPSocket != "/run/fngx-php-fpm/alt-php83/addon.org.sock" {
		t.Fatalf("addon: %+v %v", ex, err)
	}
	// The settings choose a version.
	ex, err = r.m.Domain(ctx, "alice", src("example.com"), eff(model.ModeNginx, "alt-php83"))
	if err != nil || ex.PHPSocket != "/run/fngx-php-fpm/alt-php83/example.com.sock" {
		t.Fatalf("settings: %+v %v", ex, err)
	}

	for name, tc := range map[string]struct {
		u   model.User
		d   pipeline.Domain
		v   model.PHPVersion
		err string
	}{
		"not set up":        {"alice", src("example.com"), "ea-php74", `run "fngx php add ea-php74"`},
		"bad version":       {"alice", src("example.com"), "php74", "want ea-phpNN"},
		"unknown to cPanel": {"alice", src("other.org"), "", "lists no PHP version"},
		"unknown owner":     {"ghost", src("example.com"), "ea-php83", "unknown user"},
	} {
		if _, err := r.m.Domain(ctx, tc.u, tc.d, eff(model.ModeNginx, tc.v)); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v", name, err)
		}
	}

	r.cfg.Versions = fakeVersions(nil)
	m := r.manager()
	if _, err := m.Domain(ctx, "alice", src("example.com"), eff(model.ModeNginx, "")); err == nil || !strings.Contains(err.Error(), "whmapi1 failed") {
		t.Errorf("MultiPHP down: %v", err)
	}
}

func TestPoolText_PHP3_PHP4(t *testing.T) { // PHP-3, PHP-4, PHP-5, PHP-6
	r := newRig(t, "ea-php83")
	srv := model.Server{Defaults: model.Settings{PHPSettings: model.PHPSettings{
		AdminINI: &[]model.INIEntry{"disable_functions=exec,system", "error_reporting=E_ALL & ~E_NOTICE"},
	}}}
	mode := model.ModeNginx
	dom := model.Settings{Mode: &mode, PHPSettings: model.PHPSettings{
		INI:            &[]model.INIEntry{"memory_limit=256M", "display_errors="},
		MaxChildren:    ptr(8),
		RequestTimeout: ptr(300),
	}}
	e := model.Resolve(srv, model.Settings{}, dom)
	if _, err := r.m.Domain(ctx, "alice", src("example.com"), e); err != nil {
		t.Fatal(err)
	}
	got := string(r.m.want["example.com"].text)
	want := `; Managed by fngx: PHP-FPM pool of example.com (ea-php83). Do not edit.
[example.com]
user = alice
group = alice
listen = /run/fngx-php-fpm/ea-php83/example.com.sock
listen.owner = alice
listen.group = nobody
listen.mode = 0660
chdir = /home/alice
catch_workers_output = yes
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 10s
pm.max_requests = 20
request_terminate_timeout = 300s
security.limit_extensions = .php
php_admin_value[disable_functions] = exec,system
php_admin_value[error_log] = /home/alice/logs/example_com.php.error.log
php_admin_value[error_reporting] = E_ALL & ~E_NOTICE
php_admin_value[log_errors] = on
php_value[display_errors] = ""
php_value[memory_limit] = 256M
`
	if got != want {
		t.Fatalf("pool:\n%s\nwant:\n%s", got, want)
	}

	// The admin's error_log replaces the built-in one.
	srv.Defaults.AdminINI = &[]model.INIEntry{"error_log=/var/log/php.log"}
	e = model.Resolve(srv, model.Settings{}, dom)
	if _, err := r.m.Domain(ctx, "alice", src("example.com"), e); err != nil {
		t.Fatal(err)
	}
	if got := string(r.m.want["example.com"].text); strings.Count(got, "error_log") != 1 || !strings.Contains(got, "error_log] = /var/log/php.log") {
		t.Fatalf("error_log:\n%s", got)
	}
}

func TestCustomTemplate_PHP4(t *testing.T) {
	r := newRig(t, "ea-php83")
	r.write("/etc/fngx/php-fpm/pool.conf.tmpl", "[{{.Name}}]\nuser = {{.User}}\nlisten = {{.Socket}}\npm = static\npm.max_children = {{.MaxChildren}}\n")
	m := r.manager()
	if _, err := m.Domain(ctx, "alice", src("example.com"), eff(model.ModeNginx, "ea-php83")); err != nil {
		t.Fatal(err)
	}
	if got := string(m.want["example.com"].text); !strings.Contains(got, "pm = static\npm.max_children = 5\n") {
		t.Fatalf("custom:\n%s", got)
	}

	for name, text := range map[string]string{
		"second section": "[{{.Name}}]\nuser = x\n[www]\nuser = root\n",
		"no section":     "user = {{.User}}\n",
		"unknown field":  "[{{.Name}}]\nuser = {{.Owner}}\n",
	} {
		r.write("/etc/fngx/php-fpm/pool.conf.tmpl", text)
		m := r.manager()
		if _, err := m.Domain(ctx, "alice", src("example.com"), eff(model.ModeNginx, "ea-php83")); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A template that does not parse fails the domains in nginx mode only
	// (N-4): the others are still rebuilt.
	r.write("/etc/fngx/php-fpm/pool.conf.tmpl", "[{{.Name}")
	m = r.manager()
	if _, err := m.Domain(ctx, "alice", src("example.com"), eff(model.ModeNginx, "ea-php83")); err == nil || !strings.Contains(err.Error(), "pool template") {
		t.Errorf("broken template: %v", err)
	}
	if _, err := m.Domain(ctx, "alice", src("example.com"), eff(model.ModeProxy, "")); err != nil {
		t.Errorf("proxy domain with a broken template: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func svc(d string, mode model.Mode, off bool) pipeline.ServiceDomain {
	return pipeline.ServiceDomain{Domain: model.Domain(d), User: "alice", Mode: mode, Off: off}
}

const poolDir = "/etc/fngx/php-fpm/ea-php83/pool.d/"

func TestPrepare_PHP4_PHP6(t *testing.T) {
	r := newRig(t, "ea-php83")
	nginx := eff(model.ModeNginx, "ea-php83")
	for _, d := range []string{"a.com", "b.com", "blocked.com", "suspended.com"} {
		if _, err := r.m.Domain(ctx, "alice", src(d), nginx); err != nil {
			t.Fatal(err)
		}
	}
	errs := r.m.Prepare(ctx, []pipeline.ServiceDomain{
		svc("a.com", model.ModeNginx, false), svc("b.com", model.ModeNginx, false),
		svc("blocked.com", model.ModeNginx, true), svc("suspended.com", model.ModeNginx, true),
		svc("proxy.com", model.ModeProxy, false),
	})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if !r.has(poolDir+"a.com.conf") || !r.has(poolDir+"b.com.conf") {
		t.Fatal("pools not written")
	}
	if r.has(poolDir+"blocked.com.conf") || r.has(poolDir+"suspended.com.conf") {
		t.Fatal("pool of a blocked domain or a suspended account (PHP-8)")
	}
	if !r.run.active["fngx-php-fpm@ea-php83.service"] || r.run.count("/opt/cpanel/ea-php83/root/usr/sbin/php-fpm -t") != 1 {
		t.Fatalf("master not started: %v", r.run.calls)
	}

	// Nothing changed: no test, no reload.
	r.run.calls = nil
	m := r.manager()
	if _, err := m.Domain(ctx, "alice", src("a.com"), nginx); err != nil {
		t.Fatal(err)
	}
	if errs := m.Prepare(ctx, []pipeline.ServiceDomain{svc("a.com", model.ModeNginx, false)}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if r.run.count("systemctl reload") != 0 || r.run.count("/opt") != 0 {
		t.Fatalf("calls %v", r.run.calls)
	}

	// A changed pool reloads the master.
	e := nginx
	e.PHP.MaxChildren.Value = 9
	m = r.manager()
	if _, err := m.Domain(ctx, "alice", src("a.com"), e); err != nil {
		t.Fatal(err)
	}
	if errs := m.Prepare(ctx, []pipeline.ServiceDomain{svc("a.com", model.ModeNginx, false)}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if r.run.count("systemctl reload fngx-php-fpm@ea-php83.service") != 1 || !strings.Contains(r.read(poolDir+"a.com.conf"), "max_children = 9") {
		t.Fatalf("not reloaded: %v", r.run.calls)
	}

	// A stopped master is started even when no pool changed.
	r.run.active["fngx-php-fpm@ea-php83.service"] = false
	m = r.manager()
	if _, err := m.Domain(ctx, "alice", src("a.com"), e); err != nil {
		t.Fatal(err)
	}
	m.Prepare(ctx, []pipeline.ServiceDomain{svc("a.com", model.ModeNginx, false)})
	if !r.run.active["fngx-php-fpm@ea-php83.service"] {
		t.Fatal("master not restarted")
	}
}

func TestPrepareRejectsBadPool_N4(t *testing.T) { // PHP-4, N-4
	r := newRig(t, "ea-php83")
	good := eff(model.ModeNginx, "ea-php83")
	bad := good
	bad.PHP.AdminINI = []model.INIEntry{"bad_directive=1"}
	r.write(poolDir+"c.com.conf", "old pool of c.com")
	for d, e := range map[string]model.Effective{"a.com": good, "b.com": bad, "c.com": bad} {
		if _, err := r.m.Domain(ctx, "alice", src(d), e); err != nil {
			t.Fatal(err)
		}
	}
	errs := r.m.Prepare(ctx, []pipeline.ServiceDomain{
		svc("a.com", model.ModeNginx, false), svc("b.com", model.ModeNginx, false), svc("c.com", model.ModeNginx, false),
	})
	if errs["a.com"] != nil || errs["b.com"] == nil || errs["c.com"] == nil || len(errs) != 2 {
		t.Fatalf("errs %v", errs)
	}
	if !r.has(poolDir+"a.com.conf") || r.has(poolDir+"b.com.conf") || r.read(poolDir+"c.com.conf") != "old pool of c.com" {
		t.Fatal("bad pools not put back")
	}
	if !r.run.active["fngx-php-fpm@ea-php83.service"] {
		t.Fatal("master not started for the good pool")
	}
}

func TestPrepareStartFails(t *testing.T) {
	r := newRig(t, "ea-php83")
	r.run.failStart = true
	if _, err := r.m.Domain(ctx, "alice", src("a.com"), eff(model.ModeNginx, "ea-php83")); err != nil {
		t.Fatal(err)
	}
	errs := r.m.Prepare(ctx, []pipeline.ServiceDomain{svc("a.com", model.ModeNginx, false)})
	if errs["a.com"] == nil || r.has(poolDir+"a.com.conf") {
		t.Fatalf("errs %v", errs)
	}
}

func TestCleanup_PHP8(t *testing.T) { // PHP-8
	r := newRig(t, "ea-php83", "alt-php83")
	alt := "/etc/fngx/php-fpm/alt-php83/pool.d/"
	for _, f := range []string{
		poolDir + "switched.com.conf", alt + "switched.com.conf", // ea-php83 -> alt-php83
		poolDir + "proxy.com.conf",                           // left nginx mode
		poolDir + "blocked.com.conf",                         // blocked
		poolDir + "suspended.com.conf",                       // account suspended
		poolDir + "gone.com.conf",                            // removed from cPanel
		poolDir + "failed.com.conf", alt + "failed.com.conf", // failed: keeps both
		poolDir + "other.com.conf", // not in this operation
	} {
		r.write(f, "pool")
	}
	r.run.active["fngx-php-fpm@ea-php83.service"] = true
	if _, err := r.m.Domain(ctx, "alice", src("switched.com"), eff(model.ModeNginx, "alt-php83")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"blocked.com", "suspended.com"} {
		if _, err := r.m.Domain(ctx, "alice", src(d), eff(model.ModeNginx, "ea-php83")); err != nil {
			t.Fatal(err)
		}
	}
	c := pipeline.Cleanup{
		Live: []pipeline.ServiceDomain{
			svc("switched.com", model.ModeNginx, false), svc("proxy.com", model.ModeProxy, false),
			svc("blocked.com", model.ModeNginx, true), svc("suspended.com", model.ModeNginx, true),
		},
		Removed: []model.Domain{"gone.com"},
		Kept:    []model.Domain{"failed.com"},
	}
	if w := r.m.Cleanup(ctx, c); len(w) != 0 {
		t.Fatal(w)
	}
	for f, want := range map[string]bool{
		poolDir + "switched.com.conf": false, alt + "switched.com.conf": true,
		poolDir + "proxy.com.conf": false, poolDir + "blocked.com.conf": false,
		poolDir + "suspended.com.conf": false, poolDir + "gone.com.conf": false,
		poolDir + "failed.com.conf": true, alt + "failed.com.conf": true,
		poolDir + "other.com.conf": true,
	} {
		if r.has(f) != want {
			t.Errorf("%s: exists=%v, want %v", f, r.has(f), want)
		}
	}
	if r.run.count("systemctl reload fngx-php-fpm@ea-php83.service") != 1 {
		t.Errorf("calls %v", r.run.calls)
	}

	// "rebuild all" also removes pools of domains it did not see; the last
	// pool gone stops the master.
	c = pipeline.Cleanup{All: true, Kept: []model.Domain{"failed.com"}}
	r.m.Cleanup(ctx, c)
	if r.has(poolDir+"other.com.conf") || r.has(alt+"switched.com.conf") || !r.has(poolDir+"failed.com.conf") {
		t.Fatal("full cleanup")
	}
	r.write(poolDir+"x.com.conf", "pool")
	r.m.Cleanup(ctx, pipeline.Cleanup{All: true})
	if r.run.active["fngx-php-fpm@ea-php83.service"] || r.run.count("systemctl disable --now fngx-php-fpm@ea-php83.service") == 0 {
		t.Fatalf("master not stopped: %v", r.run.calls)
	}
}

func TestList(t *testing.T) {
	r := newRig(t, "ea-php83")
	r.write((Version{name: "alt-php83", alt: true, digit: "83"}).Binary(), "x")
	r.write(poolDir+"a.com.conf", "pool")
	r.run.active["fngx-php-fpm@ea-php83.service"] = true
	got, err := r.m.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []VersionStatus{
		{Version: "alt-php83", Installed: true},
		{Version: "ea-php83", Installed: true, SetUp: true, Pools: 1, Active: true},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestParseVhostVersions(t *testing.T) {
	// Output of the test server (one account), domain replaced.
	raw := `{"metadata":{"version":1,"result":1,"command":"php_get_vhost_versions","reason":"OK"},"data":{"versions":[{"is_suspended":0,"php_fpm_pool_parms":{},"vhost":"example.com","account":"alice","php_fpm":0,"documentroot":"/home/alice/public_html","phpversion_source":{"system_default":1},"homedir":"/home/alice","version":"ea-php83","main_domain":1,"account_owner":"root"},{"vhost":"bad host","version":"ea-php83"}]}}`
	got, err := parseVhostVersions([]byte(raw))
	if err != nil || len(got) != 1 || got["example.com"] != "ea-php83" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := parseVhostVersions([]byte(`{"metadata":{"result":0,"reason":"denied"}}`)); err == nil {
		t.Error("failed call: no error")
	}
}

// A new unit restarts the running masters: a reload would keep the old one.
func TestSetupRestartsOnUnitChange(t *testing.T) {
	r := newRig(t, "ea-php83")
	r.run.active["fngx-php-fpm@ea-php83.service"] = true
	r.write("/etc/systemd/system/fngx-php-fpm@.service", "old unit")
	v, _ := ParseVersion("ea-php83")
	if err := r.m.Setup(ctx, v); err != nil {
		t.Fatal(err)
	}
	if r.run.count("systemctl restart fngx-php-fpm@ea-php83.service") != 1 {
		t.Fatalf("calls %v", r.run.calls)
	}
}

// A pool already on disk breaks the version (say its owner was removed):
// the new pool is rejected with it, and the master is not reloaded with a
// configuration that fails the test.
func TestPrepareWithBrokenPoolOnDisk(t *testing.T) {
	r := newRig(t, "ea-php83")
	r.write(poolDir+"gone.com.conf", "[gone.com]\nbad_directive = 1\n")
	r.run.active["fngx-php-fpm@ea-php83.service"] = true
	if _, err := r.m.Domain(ctx, "alice", src("a.com"), eff(model.ModeNginx, "ea-php83")); err != nil {
		t.Fatal(err)
	}
	r.run.calls = nil
	errs := r.m.Prepare(ctx, []pipeline.ServiceDomain{svc("a.com", model.ModeNginx, false)})
	if errs["a.com"] == nil || r.has(poolDir+"a.com.conf") {
		t.Fatalf("errs %v", errs)
	}
	if n := r.run.count("systemctl reload") + r.run.count("systemctl enable") + r.run.count("systemctl restart"); n != 0 {
		t.Fatalf("master touched with a failing configuration: %v", r.run.calls)
	}
}

// A master whose configuration fails the test is not restarted for a new
// unit: it would not come back (review of PHP-2).
func TestSetupDoesNotRestartBrokenMaster(t *testing.T) {
	r := newRig(t, "ea-php83", "alt-php83")
	r.run.active["fngx-php-fpm@ea-php83.service"] = true
	r.run.active["fngx-php-fpm@alt-php83.service"] = true
	r.write(poolDir+"gone.com.conf", "[gone.com]\nbad_directive = 1\n")
	r.write("/etc/fngx/php-fpm/alt-php83/pool.d/a.com.conf", "[a.com]\n")
	r.write("/etc/systemd/system/fngx-php-fpm@.service", "old unit")
	v, _ := ParseVersion("alt-php83")
	if err := r.m.Setup(ctx, v); err != nil {
		t.Fatal(err)
	}
	if r.run.count("systemctl restart fngx-php-fpm@ea-php83.service") != 0 || r.run.count("systemctl restart fngx-php-fpm@alt-php83.service") != 1 {
		t.Fatalf("calls %v", r.run.calls)
	}
}

// A new pool that fails keeps the old version's pool after a version change.
func TestVersionChangeWithFailingNewPool(t *testing.T) {
	r := newRig(t, "ea-php83", "alt-php83")
	r.write(poolDir+"a.com.conf", "old pool")
	bad := eff(model.ModeNginx, "alt-php83")
	bad.PHP.AdminINI = []model.INIEntry{"bad_directive=1"}
	if _, err := r.m.Domain(ctx, "alice", src("a.com"), bad); err != nil {
		t.Fatal(err)
	}
	if errs := r.m.Prepare(ctx, []pipeline.ServiceDomain{svc("a.com", model.ModeNginx, false)}); errs["a.com"] == nil {
		t.Fatal("bad pool accepted")
	}
	r.m.Cleanup(ctx, pipeline.Cleanup{Kept: []model.Domain{"a.com"}, All: true})
	if r.read(poolDir+"a.com.conf") != "old pool" || r.has("/etc/fngx/php-fpm/alt-php83/pool.d/a.com.conf") {
		t.Fatal("old pool not kept")
	}
}

func TestLogrotateSpelling(t *testing.T) {
	text := logrotateText(DefaultConfig())
	if !strings.Contains(text, "--kill-who=main") || strings.Contains(text, "--kill-whom") || strings.Contains(text, "/dev/null") {
		t.Fatalf("logrotate:\n%s", text)
	}
}

// A version half removed by an earlier failure can still be removed.
func TestRemoveHalfRemoved(t *testing.T) {
	r := newRig(t, "ea-php83")
	if err := os.Remove(filepath.Join(r.cfg.FSRoot, "/etc/fngx/php-fpm/ea-php83/php-fpm.conf")); err != nil {
		t.Fatal(err)
	}
	v, _ := ParseVersion("ea-php83")
	if err := r.m.Remove(ctx, v, false); err != nil || r.has("/etc/fngx/php-fpm/ea-php83") {
		t.Fatalf("remove: %v", err)
	}
}

// U-6: a restart tests the configuration first and leaves a master alone
// when its pools fail the test; a version without pools is skipped.
func TestRestart_U6(t *testing.T) {
	r := newRig(t, "ea-php83", "alt-php83", "ea-php82")
	v83, _ := ParseVersion("ea-php83")
	alt, _ := ParseVersion("alt-php83")
	v82, _ := ParseVersion("ea-php82")
	r.write("/etc/fngx/php-fpm/ea-php83/pool.d/a.com.conf", "[a.com]")
	r.write("/etc/fngx/php-fpm/alt-php83/pool.d/b.com.conf", "[b.com]\nbad_directive = 1")
	r.run.active[Unit(v83)] = true
	r.run.active[Unit(alt)] = true

	if err := r.m.Restart(ctx, v83); err != nil {
		t.Fatal(err)
	}
	if r.run.count("systemctl restart fngx-php-fpm@ea-php83.service") != 1 {
		t.Errorf("calls %v", r.run.calls)
	}
	if err := r.m.Restart(ctx, alt); err == nil || !strings.Contains(err.Error(), "bad_directive") {
		t.Errorf("broken pool: %v", err)
	}
	if r.run.count("systemctl restart fngx-php-fpm@alt-php83.service") != 0 {
		t.Error("broken master restarted")
	}
	if err := r.m.Restart(ctx, v82); !errors.Is(err, ErrNoPools) {
		t.Errorf("no pools: %v", err)
	}
	v74, _ := ParseVersion("ea-php74")
	if err := r.m.Restart(ctx, v74); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Errorf("not set up: %v", err)
	}

	r.run.calls = nil
	done, err := r.m.RestartAll(ctx)
	if err == nil || !strings.Contains(err.Error(), "alt-php83") {
		t.Errorf("RestartAll error %v", err)
	}
	if len(done) != 1 || done[0] != v83 {
		t.Errorf("restarted %v", done)
	}
	if r.run.count("systemctl restart") != 1 {
		t.Errorf("calls %v", r.run.calls)
	}
}
