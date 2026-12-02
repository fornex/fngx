// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/hooks"
	"github.com/fornex/fngx/internal/model"
)

func assertHooksRegistered(t *testing.T, s *fakeServer) {
	t.Helper()
	p := DefaultPaths()
	if len(s.hooks) != len(hooks.Events) {
		t.Fatalf("%d hooks registered, want %d: %+v", len(s.hooks), len(hooks.Events), s.hooks)
	}
	for _, h := range s.hooks {
		ev, ok := hooks.Find(h.category, h.event)
		if !ok || h.script != p.HookScript || h.stage != "post" || h.escalate != ev.Escalate {
			t.Errorf("hook %+v does not match %+v", h, ev)
		}
	}
}

// A-2: install writes the hook script and the units, starts the path unit
// and the timer, and registers every event once.
func TestInstallRegistersHooks(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	s := r.srv
	p := DefaultPaths()
	assertHooksRegistered(t, s)
	if got, want := s.read(p.HookScript), "exec /usr/local/sbin/fngx hook event -queue /var/lib/fngx/queue -queue-tmp /var/lib/fngx/queue.tmp -log /var/log/fngx/apply.log -state /var/lib/fngx \"$@\"\n"; !strings.HasSuffix(got, want) || !strings.HasPrefix(got, "#!/bin/sh\n") {
		t.Errorf("hook script = %q", got)
	}
	fi, err := os.Stat(filepath.Join(s.Root, p.HookScript))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("hook script mode: %v, %v; want 0755 (cPanel requires it)", fi, err)
	}
	queue := s.read(path.Join(p.SystemdDir, QueueServiceName))
	for _, want := range []string{
		"Type=oneshot",
		"ExecStart=/usr/local/sbin/fngx hook drain -settings /etc/fngx/settings -root /etc/fngx/nginx -nginx /opt/fngx/nginx/sbin/nginx -pid /run/fngx/nginx.pid -log /var/log/fngx/apply.log -state /var/lib/fngx -queue /var/lib/fngx/queue -queue-tmp /var/lib/fngx/queue.tmp",
	} {
		if !strings.Contains(queue, want) {
			t.Errorf("queue service lacks %q:\n%s", want, queue)
		}
	}
	if got := s.read(path.Join(p.SystemdDir, QueuePathName)); !strings.Contains(got, "DirectoryNotEmpty=/var/lib/fngx/queue\n") {
		t.Errorf("path unit:\n%s", got)
	}
	if got := s.read(path.Join(p.SystemdDir, ReconcileTimerName)); !strings.Contains(got, "\nOnCalendar=*:00/15\n") || strings.Contains(got, "OnActiveSec") || strings.Contains(got, "OnUnitInactiveSec") {
		t.Errorf("timer:\n%s", got)
	}
	if got := s.read(path.Join(p.SystemdDir, ReconcileServiceName)); !strings.Contains(got, " hook reconcile -settings ") || strings.Contains(got, "-queue") {
		t.Errorf("reconcile service:\n%s", got)
	}
	for _, name := range []string{QueuePathName, ReconcileTimerName} {
		if u := s.units[name]; u == nil || !u.active || !u.enabled {
			t.Errorf("%s = %+v; want enabled and active", name, u)
		}
	}
}

// A-2: running install again changes no registration; a wrong or stale
// registration is repaired.
func TestInstallHooksIdempotent(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	s := r.srv
	p := DefaultPaths()
	adds := s.called("manage_hooks add")
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if n := s.called("manage_hooks add"); n != adds {
		t.Errorf("second install added %d hooks", n-adds)
	}
	if n := s.called("manage_hooks del"); n != 0 {
		t.Errorf("second install deleted %d hooks", n)
	}
	// A registration without --escalateprivs, an event the plugin no
	// longer wants, and another program's hook on the same event.
	for i, h := range s.hooks {
		if h.event == "UAPI::SSL::install_ssl" {
			s.hooks[i].escalate = false
		}
	}
	s.hooks = append(s.hooks,
		fakeHook{category: "Whostmgr", event: "Old::event", stage: "post", script: p.HookScript},
		fakeHook{category: "Whostmgr", event: "Accounts::Create", stage: "post", script: "/other/hook"})
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	var own []fakeHook
	other := false
	for _, h := range s.hooks {
		if h.script == p.HookScript {
			own = append(own, h)
		} else {
			other = true
		}
	}
	if !other {
		t.Error("another program's hook was removed")
	}
	s.hooks = own
	assertHooksRegistered(t, s)
}

// A-2, I-7: uninstall removes the registrations, the units and the
// script; another program's hooks stay.
func TestUninstallRemovesHooks(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	s := r.srv
	p := DefaultPaths()
	s.hooks = append(s.hooks, fakeHook{category: "Whostmgr", event: "Accounts::Create", stage: "post", script: "/other/hook"})
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	if len(s.hooks) != 1 || s.hooks[0].script != "/other/hook" {
		t.Errorf("hooks after uninstall: %+v", s.hooks)
	}
	for _, f := range []string{p.HookScript, path.Join(p.SystemdDir, QueuePathName), path.Join(p.SystemdDir, QueueServiceName),
		path.Join(p.SystemdDir, ReconcileServiceName), path.Join(p.SystemdDir, ReconcileTimerName), p.QueueDir} {
		if s.has(f) {
			t.Errorf("%s left behind", f)
		}
	}
	for _, name := range []string{QueuePathName, ReconcileTimerName} {
		if u := s.units[name]; u != nil && (u.active || u.enabled) {
			t.Errorf("%s = %+v", name, u)
		}
	}
}

// A-2: when registering fails, install is undone, hooks included.
func TestInstallHookFailureRollsBack(t *testing.T) {
	r := newRig(t)
	r.srv.fail["manage_hooks add script "+DefaultPaths().HookScript+" --category=Whostmgr --event=Domain::park"] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	s := r.srv
	p := DefaultPaths()
	if len(s.hooks) != 0 {
		t.Errorf("hooks left registered: %+v", s.hooks)
	}
	for _, f := range []string{p.HookScript, path.Join(p.SystemdDir, QueuePathName), p.stateFile()} {
		if s.has(f) {
			t.Errorf("%s left behind", f)
		}
	}
	if u := s.units[QueuePathName]; u != nil && (u.active || u.enabled) {
		t.Errorf("path unit = %+v", u)
	}
	assertApache(t, s, "0.0.0.0:80", "0.0.0.0:443", 80, 443)
}

// Disable keeps the hooks: settings of new domains stay current while
// Apache serves the sites, and enable applies them.
func TestDisableKeepsHooks(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.installer(t).Disable(ctx); err != nil {
		t.Fatal(err)
	}
	assertHooksRegistered(t, r.srv)
}

// T-3: the templates directory given to install reaches the hook units,
// and is kept when a later install does not give it.
func TestHookUnitsTemplates(t *testing.T) {
	r := newRig(t)
	r.cfg.Templates = "/etc/fngx-templates"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	p := DefaultPaths()
	for _, name := range []string{QueueServiceName, ReconcileServiceName} {
		if got := r.srv.read(path.Join(p.SystemdDir, name)); !strings.Contains(got, " -templates /etc/fngx-templates\n") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
	r.cfg.Templates = ""
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.srv.read(path.Join(p.SystemdDir, QueueServiceName)); !strings.Contains(got, "-templates /etc/fngx-templates") {
		t.Errorf("templates lost on reinstall:\n%s", got)
	}
}

// Paths go into units and the script unquoted.
func TestNewRejectsUnitPaths(t *testing.T) {
	for _, bad := range []string{"/srv/fngx templates", "/srv/%h", "/srv/$x", "/srv/a\"b"} {
		r := newRig(t)
		r.cfg.Templates = bad
		if _, err := New(r.cfg); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A failure while starting the second unit stops the first one again.
func TestHookStartFailureStopsStarted(t *testing.T) {
	r := newRig(t)
	r.srv.fail["systemctl show --property=LoadState,ActiveState,UnitFileState,FragmentPath,ExecStart -- "+ReconcileTimerName] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	if u := r.srv.units[QueuePathName]; u != nil && (u.active || u.enabled) {
		t.Errorf("path unit left running: %+v", u)
	}
}

// When unregistering fails, uninstall keeps the script: cPanel would run
// a missing script on every event.
func TestUninstallKeepsScriptWhenUnregisterFails(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.fail["manage_hooks del"] = -1
	if _, err := r.installer(t).Uninstall(ctx); err == nil {
		t.Fatal("uninstall succeeded")
	}
	if !r.srv.has(DefaultPaths().HookScript) {
		t.Error("script removed while hooks are registered")
	}
	delete(r.srv.fail, "manage_hooks del")
	if _, err := r.installer(t).Uninstall(ctx); err != nil {
		t.Fatalf("second uninstall: %v", err)
	}
	if r.srv.has(DefaultPaths().HookScript) || len(r.srv.hooks) != 0 {
		t.Error("not cleaned up by the second uninstall")
	}
}

// Install warns when new domains would get nginx mode while no PHP version
// is set up for it, and says nothing once a version is set up or the
// default is proxy.
func TestInstallWarnsNewDomainMode(t *testing.T) {
	r := newRig(t)
	f, err := r.installer(t).Install(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f, func(x Finding) bool {
		return x.Code == "new-domain-mode" && x.Level == LevelWarning && strings.Contains(x.Fix, "php add -installed")
	}) {
		t.Errorf("no warning naming the fix: %+v", f)
	}
	// A directory that is not named as a version does not count.
	r.srv.write(path.Join(DefaultPaths().PHPRoot, "ea-php83.bak", "php-fpm.conf"), "[global]\n")
	if f, err = r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f, func(x Finding) bool { return x.Code == "new-domain-mode" }) {
		t.Errorf("a copy of a version silenced the warning: %+v", f)
	}
	conf := path.Join(DefaultPaths().PHPRoot, "ea-php83", "php-fpm.conf")
	r.srv.write(conf, "[global]\n")
	f, err = r.installer(t).Install(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(f, func(x Finding) bool { return x.Code == "new-domain-mode" }) {
		t.Errorf("warning with a PHP version set up: %+v", f)
	}
	if err := os.Remove(filepath.Join(r.srv.Root, conf)); err != nil {
		t.Fatal(err)
	}
	proxy := model.ModeProxy
	if err := r.store.SaveServer(model.Server{Defaults: model.Settings{Mode: &proxy}}); err != nil {
		t.Fatal(err)
	}
	f, err = r.installer(t).Install(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(f, func(x Finding) bool { return x.Code == "new-domain-mode" }) {
		t.Errorf("warning with proxy default: %+v", f)
	}
}

// The units run in /: a relative templates directory is refused; "none"
// clears the recorded one.
func TestInstallTemplatesAbsoluteAndNone(t *testing.T) {
	r := newRig(t)
	r.cfg.Templates = "tpl"
	if _, err := New(r.cfg); err == nil {
		t.Error("relative templates directory accepted")
	}
	r.cfg.Templates = "/etc/fngx-templates"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.cfg.Templates = "none"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.state(t); st.Templates != "" {
		t.Errorf("templates = %q after none", st.Templates)
	}
	if got := r.srv.read(path.Join(DefaultPaths().SystemdDir, QueueServiceName)); strings.Contains(got, "-templates") {
		t.Errorf("unit still passes templates:\n%s", got)
	}
}

// U-4: without -templates, install sets up <Etc>/templates (0700) for the
// WHM templates page and records it; "none" is kept by a later install;
// a failed install removes the directory it created.
func TestInstallDefaultTemplates_U4(t *testing.T) {
	p := DefaultPaths()
	dir := path.Join(p.Etc, "templates")
	r := newRig(t)
	r.srv.fail["systemctl show --property=LoadState,ActiveState,UnitFileState,FragmentPath,ExecStart -- "+ReconcileTimerName] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	if _, err := os.Lstat(filepath.Join(r.srv.Root, dir)); !os.IsNotExist(err) {
		t.Errorf("directory left after a failed install: %v", err)
	}
	r = newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.state(t); st.Templates != dir {
		t.Errorf("templates = %q", st.Templates)
	}
	if fi, err := os.Lstat(filepath.Join(r.srv.Root, dir)); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory: %v %v", fi, err)
	}
	if got := r.srv.read(path.Join(p.SystemdDir, QueueServiceName)); !strings.Contains(got, " -templates "+dir+"\n") {
		t.Errorf("unit:\n%s", got)
	}
	r.cfg.Templates = "none"
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.cfg.Templates = ""
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.state(t); st.Templates != "" || !st.NoTemplates {
		t.Errorf("none not kept: %+v", st)
	}
}
