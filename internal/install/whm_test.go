// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/whm/plugin"
)

// U-1, U-2: install writes the files of the WHM plugin and registers its
// AppConfig file; the CGI runs the installed program.
func TestInstallRegistersWHMPlugin(t *testing.T) {
	r := newRig(t)
	if _, err := r.installer(t).Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, r.out)
	}
	s := r.srv
	p := DefaultPaths()
	for _, f := range []string{plugin.CGIPath(), plugin.TemplatePath(), plugin.IconPath(), p.WHMAppConfig} {
		if !s.has(f) {
			t.Errorf("%s missing", f)
		}
	}
	cgi := s.read(plugin.CGIPath())
	for _, want := range []string{
		"#!/usr/local/cpanel/3rdparty/bin/perl\n",
		"my $program = '/usr/local/sbin/fngx';",
		"Whostmgr::ACLS::checkacl('all')",
		"exec {$program} $program, 'whm', 'cgi';",
		"$ENV{'FNGX_WHM_LANG'}",
		"template_file => 'fngx/page.tmpl'",
		`/^\QX-Fngx-Title\E:`,
	} {
		if !strings.Contains(cgi, want) {
			t.Errorf("CGI lacks %q:\n%s", want, cgi)
		}
	}
	if fi, err := os.Stat(filepath.Join(s.Root, plugin.CGIPath())); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("CGI mode: %v, %v; want 0755", fi, err)
	}
	conf := s.read(p.WHMRegistered)
	for _, want := range []string{"name=fngx\n", "service=whostmgr\n", "url=/cgi/fngx/index.cgi\n", "acls=all\n", "entryurl=fngx/index.cgi\n", "icon=fngx.png\n", "target=_self\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("registered AppConfig lacks %q:\n%s", want, conf)
		}
	}
	if n := s.called("register_appconfig "); n != 1 {
		t.Errorf("register_appconfig ran %d times, want 1", n)
	}
	if !strings.Contains(s.read(plugin.TemplatePath()), "WRAPPER 'master_templates/master.tmpl'") {
		t.Errorf("template:\n%s", s.read(plugin.TemplatePath()))
	}
}

// Running install again does not register again; a missing registration
// is repaired.
func TestInstallWHMIdempotent(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.srv.called("register_appconfig "); n != 1 {
		t.Errorf("register_appconfig ran %d times after two installs, want 1", n)
	}
	if err := os.Remove(filepath.Join(r.srv.Root, DefaultPaths().WHMRegistered)); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.srv.called("register_appconfig "); n != 2 {
		t.Errorf("register_appconfig ran %d times, want 2 after the registration went missing", n)
	}
}

// A failed registration rolls back the plugin's files.
func TestInstallWHMFailureRollsBack(t *testing.T) {
	r := newRig(t)
	r.srv.fail["register_appconfig"] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded with register_appconfig failing")
	}
	for _, f := range []string{plugin.CGIPath(), plugin.TemplatePath(), plugin.IconPath(), path.Dir(plugin.CGIPath()), path.Dir(plugin.TemplatePath())} {
		if r.srv.has(f) {
			t.Errorf("%s left behind after the rollback", f)
		}
	}
}

// I-7: uninstall unregisters the plugin and removes its files and
// directories.
func TestUninstallRemovesWHMPlugin(t *testing.T) {
	r := newRig(t)
	in := r.installer(t)
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Uninstall(ctx); err != nil {
		t.Fatalf("uninstall: %v\n%s", err, r.out)
	}
	s := r.srv
	p := DefaultPaths()
	if n := s.called("unregister_appconfig fngx"); n != 1 {
		t.Errorf("unregister_appconfig ran %d times, want 1", n)
	}
	for _, f := range []string{p.WHMRegistered, plugin.CGIPath(), plugin.TemplatePath(), plugin.IconPath(), path.Dir(plugin.CGIPath()), path.Dir(plugin.TemplatePath())} {
		if s.has(f) {
			t.Errorf("%s left after uninstall", f)
		}
	}
	// A directory with a file of someone else is kept, without an error.
	r2 := newRig(t)
	in2 := r2.installer(t)
	if _, err := in2.Install(ctx); err != nil {
		t.Fatal(err)
	}
	r2.srv.write(path.Join(path.Dir(plugin.TemplatePath()), "admin-note.txt"), "x")
	if _, err := in2.Uninstall(ctx); err != nil {
		t.Errorf("uninstall with a foreign file: %v", err)
	}
	if !r2.srv.has(path.Dir(plugin.TemplatePath())) || r2.srv.has(plugin.TemplatePath()) {
		t.Error("foreign directory not kept or template left")
	}
	// A second uninstall finds nothing to do.
	if _, err := in.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if n := s.called("unregister_appconfig"); n != 1 {
		t.Errorf("unregister_appconfig ran %d times after two uninstalls, want 1", n)
	}
}

// A directory that existed before a failed first install stays, even
// when empty.
func TestInstallRollbackKeepsExistingDirs(t *testing.T) {
	r := newRig(t)
	dirs := []string{path.Dir(plugin.IconPath()), path.Dir(path.Dir(plugin.CGIPath()))}
	for _, d := range dirs {
		if r.srv.has(d) {
			continue
		}
		if err := r.srv.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Empty them, so that only the record of what existed keeps them.
	for _, d := range dirs {
		entries, err := os.ReadDir(filepath.Join(r.srv.Root, d))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Skipf("%s is not empty in the fake server", d)
		}
	}
	r.srv.fail["register_appconfig"] = -1
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded")
	}
	for _, d := range dirs {
		if !r.srv.has(d) {
			t.Errorf("existing directory %s removed by the rollback", d)
		}
	}
}

// A write that fails after creating the parent directories removes them.
func TestInstallFailedWriteRemovesDirs(t *testing.T) {
	r := newRig(t)
	r.srv.writeFail = map[string]bool{plugin.CGIPath(): true}
	if _, err := r.installer(t).Install(ctx); err == nil {
		t.Fatal("install succeeded with a write failing")
	}
	if d := path.Dir(plugin.CGIPath()); r.srv.has(d) {
		t.Errorf("directory %s left behind after the failed write", d)
	}
}
