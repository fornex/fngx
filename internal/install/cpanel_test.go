// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/cpanelui/plugin"
)

func cpanelPaths(p Paths) []string {
	return []string{
		plugin.AdminModulePath(), plugin.UAPIPath(), plugin.PagePath(plugin.ScriptName), plugin.PagePath("app.css"),
		path.Join(p.CPanelPlugin, "install.json"), path.Join(p.CPanelPlugin, plugin.IconName),
	}
}

// U-8, A-7: install writes the root path and the page of the client's
// section with their modes and registers the section once.
func TestInstallRegistersCPanelSection(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	s := r.srv
	p := DefaultPaths()
	modes := map[string]os.FileMode{plugin.AdminModulePath(): 0o600, plugin.UAPIPath(): 0o644, plugin.PagePath(plugin.ScriptName): 0o755}
	for _, f := range cpanelPaths(p) {
		fi, err := os.Stat(filepath.Join(s.Root, f))
		if err != nil {
			t.Errorf("%s missing", f)
			continue
		}
		if m, ok := modes[f]; ok && fi.Mode().Perm() != m {
			t.Errorf("%s mode %o, want %o", f, fi.Mode().Perm(), m)
		}
	}
	if !strings.Contains(s.read(plugin.AdminModulePath()), "my $PROGRAM      = '/usr/local/sbin/fngx';") {
		t.Error("admin module does not run the installed program")
	}
	if n := s.called("install_plugin /var/lib/fngx/cpanel-plugin --theme=jupiter"); n != 1 {
		t.Errorf("install_plugin ran %d times, want 1", n)
	}
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if n := s.called("install_plugin "); n != 1 {
		t.Errorf("install_plugin ran %d times after two installs, want 1", n)
	}
}

// A failed install_plugin rolls back the section's files.
func TestInstallCPanelFailureRollsBack(t *testing.T) {
	r := newRig(t)
	r.srv.fail["install_plugin"] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded with install_plugin failing")
	}
	p := DefaultPaths()
	for _, f := range append(cpanelPaths(p), path.Join(p.CPanelPlugin, plugin.RegisteredMarker)) {
		if r.srv.has(f) {
			t.Errorf("%s left behind after the rollback", f)
		}
	}
	// install_plugin may have registered the item before it failed.
	if n := r.srv.called("uninstall_plugin "); n != 1 {
		t.Errorf("uninstall_plugin ran %d times after a failed install_plugin, want 1", n)
	}
	// The directories the first install created go too.
	for _, d := range []string{path.Dir(plugin.PagePath(plugin.ScriptName)), path.Dir(plugin.AdminModulePath()), p.CPanelPlugin} {
		if r.srv.has(d) {
			t.Errorf("directory %s left behind after the rollback", d)
		}
	}
}

// An upgrade that registers changed files and then fails puts the old
// files back and registers them again: cPanel keeps the item of the
// version left installed.
func TestInstallCPanelUpgradeRollbackRegistersOld(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	reg := path.Join(DefaultPaths().CPanelPlugin, "install.json")
	r.srv.write(reg, "[{\"id\":\"fngx\",\"old\":true}]\n")
	if _, err := r.srv.Run(ctx, DefaultPaths().InstallPlugin, DefaultPaths().CPanelPlugin, "--theme="+plugin.Theme); err != nil {
		t.Fatal(err)
	}
	old := r.srv.read(reg)
	whmOld := "old whm\n"
	r.srv.write(DefaultPaths().WHMAppConfig, whmOld)
	if _, err := r.srv.Run(ctx, DefaultPaths().RegisterAppConfig, DefaultPaths().WHMAppConfig); err != nil {
		t.Fatal(err)
	}
	// A step after the registrations fails: the firewall rule.
	r.srv.fail["iptables -w -S FNGX-APACHE"] = -1
	if _, err := in.Install(ctx); err == nil {
		t.Fatalf("install succeeded with the firewall step failing\n%s", r.out)
	}
	if got := r.srv.read(reg); got != old {
		t.Fatalf("install.json after the rollback = %q, want the old one", got)
	}
	if got := r.srv.read(plugin.DynamicUIPath()); got != old {
		t.Errorf("cPanel's record after the rollback = %q, want the old item", got)
	}
	if got := r.srv.read(DefaultPaths().WHMRegistered); got != whmOld {
		t.Errorf("WHM registration after the rollback = %q, want the old one", got)
	}
	if !strings.Contains(r.out.String(), "<== undo: register the cPanel section again") {
		t.Errorf("no re-registration in the output:\n%s", r.out)
	}
}

// A rollback with nothing registered again does not mention it: a first
// install, and an upgrade whose files did not change.
func TestInstallRollbackQuietWithoutReregistration(t *testing.T) {
	quiet := func(t *testing.T, r *rig) {
		t.Helper()
		for _, w := range []string{"<== undo: register the cPanel section again", "<== undo: register the WHM plugin again"} {
			if strings.Contains(r.out.String(), w) {
				t.Errorf("%q in the output:\n%s", w, r.out)
			}
		}
	}
	t.Run("first install", func(t *testing.T) {
		r := newRig(t)
		r.srv.fail["install_plugin"] = -1
		if _, err := r.installer(t).Install(ctx); err == nil {
			t.Fatal("install succeeded")
		}
		quiet(t, r)
	})
	t.Run("unchanged upgrade", func(t *testing.T) {
		r := newRig(t)
		in := r.installer(t)
		if _, err := in.Install(ctx); err != nil {
			t.Fatal(err)
		}
		r.out.Reset()
		r.srv.fail["iptables -w -S FNGX-APACHE"] = -1
		if _, err := in.Install(ctx); err == nil {
			t.Fatal("install succeeded with the firewall step failing")
		}
		quiet(t, r)
	})
}

// An upgrade whose old registration file was removed by hand does not try
// to register it again on rollback: the rollback completes and keeps the
// new registration.
func TestInstallUpgradeRollbackWithoutOldFiles(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	p := DefaultPaths()
	if err := r.srv.Remove(p.WHMAppConfig); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.Remove(path.Join(p.CPanelPlugin, "install.json")); err != nil {
		t.Fatal(err)
	}
	r.out.Reset()
	r.srv.fail["iptables -w -S FNGX-APACHE"] = -1
	_, err := in.Install(ctx)
	if err == nil {
		t.Fatal("install succeeded with the firewall step failing")
	}
	if strings.Contains(err.Error(), "rollback incomplete") {
		t.Errorf("rollback incomplete: %v\n%s", err, r.out)
	}
	for _, w := range []string{"<== undo: register the cPanel section again", "<== undo: register the WHM plugin again"} {
		if strings.Contains(r.out.String(), w) {
			t.Errorf("%q with the old file missing:\n%s", w, r.out)
		}
	}
	if !r.srv.has(p.WHMRegistered) {
		t.Error("the WHM registration was removed")
	}
}

// An upgrade with changed files registers again; a later uninstall
// unregisters once.
func TestInstallCPanelUpgrade(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.srv.write(plugin.PagePath("app.css"), "old")
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.srv.called("install_plugin "); n != 2 {
		t.Errorf("install_plugin ran %d times, want 2 after a changed file", n)
	}
	// A page directory with someone else's file is kept by uninstall.
	r.srv.write(path.Join(path.Dir(plugin.PagePath(plugin.ScriptName)), "note.txt"), "x")
	if _, err := in.Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	if n := r.srv.called("uninstall_plugin "); n != 1 {
		t.Errorf("uninstall_plugin ran %d times, want 1", n)
	}
	if !r.srv.has(path.Dir(plugin.PagePath(plugin.ScriptName))) || r.srv.has(plugin.PagePath(plugin.ScriptName)) {
		t.Error("foreign directory not kept or page left")
	}
}

// I-7: uninstall unregisters the section and removes its files and
// directories.
func TestUninstallRemovesCPanelSection(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	p := DefaultPaths()
	if n := r.srv.called("uninstall_plugin /var/lib/fngx/cpanel-plugin --theme=jupiter"); n != 1 {
		t.Errorf("uninstall_plugin ran %d times, want 1", n)
	}
	for _, f := range append(cpanelPaths(p), path.Dir(plugin.PagePath(plugin.ScriptName)), path.Dir(plugin.AdminModulePath())) {
		if r.srv.has(f) {
			t.Errorf("%s left after uninstall", f)
		}
	}
}

// A manual uninstall_plugin leaves the marker but removes cPanel's record
// of the item; the next install registers the section again.
func TestInstallCPanelRegistersAgain(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if !r.srv.has(plugin.DynamicUIPath()) {
		t.Fatal("install_plugin left no record")
	}
	if err := os.Remove(filepath.Join(r.srv.Root, plugin.DynamicUIPath())); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	if n := r.srv.called("install_plugin "); n != 2 || !r.srv.has(plugin.DynamicUIPath()) {
		t.Errorf("install_plugin ran %d times, want 2 after the record was removed", n)
	}
}

// On a later install an install_plugin that leaves no record only warns:
// the new modules keep the section closed, and undoing the writes would
// bring back modules that do not check the record.
func TestInstallCPanelRegisterAgainNoRecord(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(r.srv.Root, plugin.DynamicUIPath())); err != nil {
		t.Fatal(err)
	}
	r.srv.noPluginRecord = true
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	if !strings.Contains(r.out.String(), "install_plugin did not write") {
		t.Errorf("no warning:\n%s", r.out)
	}
	if !r.srv.has(path.Join(DefaultPaths().CPanelPlugin, plugin.RegisteredMarker)) || !r.srv.has(plugin.AdminModulePath()) {
		t.Error("section removed")
	}
	if n := r.srv.called("uninstall_plugin "); n != 0 {
		t.Errorf("uninstall_plugin ran %d times", n)
	}
}

// An install_plugin that leaves no record fails the install: the modules
// would refuse every request.
func TestInstallCPanelNoRecord(t *testing.T) {
	r := newRig(t)
	r.srv.noPluginRecord = true
	_, err := r.installer(t).Install(ctx)
	if err == nil || !strings.Contains(err.Error(), "install_plugin did not write") {
		t.Fatalf("install: %v", err)
	}
	if r.srv.has(path.Join(DefaultPaths().CPanelPlugin, plugin.RegisteredMarker)) || r.srv.has(plugin.UAPIPath()) {
		t.Error("section left behind after the failed install")
	}
	if n := r.srv.called("uninstall_plugin "); n != 1 {
		t.Errorf("uninstall_plugin ran %d times, want 1", n)
	}
}
