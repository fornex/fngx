// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/hooks"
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
	if got, want := s.read(p.HookScript), "exec /usr/local/sbin/fngx hook event \"$@\"\n"; !strings.HasSuffix(got, want) || !strings.HasPrefix(got, "#!/bin/sh\n") {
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
	if got := s.read(path.Join(p.SystemdDir, ReconcileTimerName)); !strings.Contains(got, "OnUnitInactiveSec=15min\n") {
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
