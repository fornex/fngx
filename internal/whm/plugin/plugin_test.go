// SPDX-License-Identifier: GPL-3.0-or-later

package plugin

import (
	"bytes"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testConfig(program string) Config {
	return Config{
		Program: program, AppConfig: "/var/lib/fngx/whm/fngx.conf",
		EnvLang: "FNGX_WHM_LANG", EnvWrap: "FNGX_WHM_WRAP", TitleHeader: "X-Fngx-Title",
	}
}

func TestFiles(t *testing.T) {
	files, err := Files(testConfig("/usr/local/sbin/fngx"))
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	want := []string{
		"/usr/local/cpanel/whostmgr/docroot/cgi/fngx/index.cgi",
		"/usr/local/cpanel/whostmgr/docroot/templates/fngx/page.tmpl",
		"/usr/local/cpanel/whostmgr/docroot/addon_plugins/fngx.png",
		"/var/lib/fngx/whm/fngx.conf",
	}
	if strings.Join(paths, "\n") != strings.Join(want, "\n") {
		t.Fatalf("paths = %v, want %v (AppConfig last)", paths, want)
	}
	img, err := png.Decode(bytes.NewReader(files[2].Data))
	if err != nil || img.Bounds().Dx() != 48 || img.Bounds().Dy() != 48 {
		t.Errorf("icon: %v %v; cPanel recommends 48x48 PNG", img.Bounds(), err)
	}
	if files[0].Mode != 0o755 {
		t.Errorf("CGI mode %o", files[0].Mode)
	}
	if RegisteredPath() != "/var/cpanel/apps/fngx.conf" {
		t.Errorf("RegisteredPath = %s", RegisteredPath())
	}
}

// stubs are the cPanel modules the wrapper uses: the ACL check passes for
// "root" only, and the template prints what it is given.
var stubs = map[string]string{
	"Whostmgr/ACLS.pm": `package Whostmgr::ACLS;
sub init_acls { 1 }
sub checkacl { return ($ENV{REMOTE_USER} // '') eq 'root' && $_[0] eq 'all' }
1;
`,
	"Cpanel/Template.pm": `package Cpanel::Template;
sub process_template {
    my ($service, $in) = @_;
    print "[$service|$in->{template_file}|$in->{plugin_title}]\n$in->{plugin_body}";
}
1;
`,
	"Cpanel/Locale.pm": `package Cpanel::Locale;
sub get_handle { bless {}, shift }
sub get_language_tag { 'ru' }
1;
`,
}

// The wrapper checks the user, passes the request body to the program,
// wraps a page that has a title and passes anything else on as it is.
func TestWrapper(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	dir := t.TempDir()
	lib := filepath.Join(dir, "lib")
	for name, text := range stubs {
		p := filepath.Join(lib, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The program answers by its MODE: a page, a redirect or nothing; it
	// echoes the body it read and the environment the wrapper set.
	program := filepath.Join(dir, "fngx")
	script := `#!/bin/sh
body=$(cat)
case "$MODE" in
page) printf 'Status: 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Fngx-Title: %s\r\n\r\n<p>%s %s %s %s</p>' 'Domain%20%D0%B4' "$1 $2" "$body" "$FNGX_WHM_LANG" "$FNGX_WHM_WRAP" ;;
redirect) printf 'Status: 303 See Other\r\nLocation: /cpsess1/cgi/fngx/index.cgi?page=job\r\n\r\n' ;;
esac
`
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil { //nolint:gosec // test program
		t.Fatal(err)
	}
	files, err := Files(testConfig(program))
	if err != nil {
		t.Fatal(err)
	}
	cgi := filepath.Join(dir, "index.cgi")
	// The cPanel paths in the script are not used: the stubs come first.
	if err := os.WriteFile(cgi, files[0].Data, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(user, mode, body string) string {
		t.Helper()
		cmd := exec.Command(perl, "-I", lib, cgi) //nolint:gosec // test
		cmd.Env = []string{"REMOTE_USER=" + user, "MODE=" + mode, "PATH=/usr/bin:/bin"}
		cmd.Stdin = strings.NewReader(body)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wrapper: %v\n%s", err, out)
		}
		return string(out)
	}
	out := run("root", "page", "a=1&b=2")
	want := "Status: 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n[whostmgr|fngx/page.tmpl|Domain д]\n<p>whm cgi a=1&b=2 ru 1</p>"
	if out != want {
		t.Errorf("page:\n%q\nwant\n%q", out, want)
	}
	if out := run("root", "redirect", ""); out != "Status: 303 See Other\r\nLocation: /cpsess1/cgi/fngx/index.cgi?page=job\r\n\r\n" {
		t.Errorf("redirect: %q", out)
	}
	if out := run("reseller", "page", ""); !strings.HasPrefix(out, "Status: 403 Forbidden\r\n") {
		t.Errorf("not allowed: %q", out)
	}
	if out := run("root", "none", ""); !strings.HasPrefix(out, "Status: 500 ") {
		t.Errorf("no output: %q", out)
	}
}
