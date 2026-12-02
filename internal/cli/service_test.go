// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/services"
)

type recordRun struct{ calls []string }

func (r *recordRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil, nil
}

// U-6: "service restart nginx" tests the live configuration with nginx -t
// and restarts the unit; a configuration that fails the test leaves
// nginx alone.
func TestServiceRestartNginx_U6(t *testing.T) {
	e := newCLIEnv(t, "{}")
	run := &recordRun{}
	old := newNginxService
	t.Cleanup(func() { newNginxService = old })
	newNginxService = func(p *paths, log *slog.Logger) services.Nginx {
		n := old(p, log)
		n.Run = run
		return n
	}
	var out, errOut bytes.Buffer
	if code := Run(append([]string{"service", "restart", "nginx"}, e.args...), &out, &errOut); code != ExitOK {
		t.Fatalf("restart: %d %s", code, errOut.String())
	}
	if len(run.calls) != 1 || run.calls[0] != "systemctl restart fngx-nginx.service" {
		t.Errorf("calls %v", run.calls)
	}
	live := filepath.Join(e.dir, "root", "live")
	if err := os.MkdirAll(live, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "nginx.conf"), []byte("BROKEN"), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := Run(append([]string{"service", "restart", "nginx"}, e.args...), &out, &errOut); code != ExitError ||
		!strings.Contains(errOut.String(), "nginx -t failed") {
		t.Fatalf("broken: %d %s", code, errOut.String())
	}
	if len(run.calls) != 1 {
		t.Errorf("restarted with a broken configuration: %v", run.calls)
	}
	for _, args := range [][]string{{"service"}, {"service", "reload", "php-fpm"}, {"service", "stop", "nginx"}, {"service", "restart", "nginx", "x"}, {"service", "restart", "php-fpm", "php83"}} {
		if code := Run(args, &out, &errOut); code != ExitUsage {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

// U-6: "service restart php-fpm" restarts the versions with domains.
func TestServiceRestartPHP_U6(t *testing.T) {
	e := newCLIEnv(t, "{}")
	root, run := usePHPRoot(t)
	var out, errOut bytes.Buffer
	if code := Run(append(append([]string{"php", "add", "-no-rebuild"}, e.args...), "ea-php83"), &out, &errOut); code != ExitOK {
		t.Fatalf("add: %d %s", code, errOut.String())
	}
	out.Reset()
	if code := Run(append([]string{"service", "restart", "php-fpm"}, e.args...), &out, &errOut); code != ExitOK ||
		!strings.Contains(out.String(), "nothing to restart") {
		t.Fatalf("no pools: %d %s %s", code, out.String(), errOut.String())
	}
	pool := filepath.Join(root, "/etc/fngx/php-fpm/ea-php83/pool.d/example.com.conf")
	if err := os.WriteFile(pool, []byte("[example.com]"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := Run(append(append([]string{"service", "restart", "php-fpm"}, e.args...), "ea-php83"), &out, &errOut); code != ExitOK ||
		!strings.Contains(out.String(), "ea-php83: restarted") {
		t.Fatalf("restart: %d %s %s", code, out.String(), errOut.String())
	}
	if !strings.Contains(strings.Join(run.calls, "\n"), "systemctl restart fngx-php-fpm@ea-php83.service") {
		t.Errorf("calls %v", run.calls)
	}
}

// U-7: "logs" lists the logs and shows the last lines of one; for a
// domain, nginx's error lines are those of its names.
func TestLogsCommand_U7(t *testing.T) {
	e := newCLIEnv(t, `{"accounts": [{"user": "alice", "domains": [{"name": "a.test", "aliases": ["www.a.test"], "homedir": "/home/alice", "docroot": "/home/alice/public_html"}]}]}`)
	e.args = append(e.args, "-source", filepath.Join(e.dir, "source.json"))
	dir := t.TempDir()
	old := logPaths
	t.Cleanup(func() { logPaths = old })
	logPaths = func() logs.Paths {
		p := logs.DefaultPaths()
		p.NginxDir = dir
		return p
	}
	if err := os.WriteFile(filepath.Join(dir, "error.log"), []byte("one, host: \"b.test\"\ntwo, host: \"www.a.test\"\nthree, host: \"a.test\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := Run(append([]string{"logs"}, e.args...), &out, &errOut); code != ExitOK || !strings.Contains(out.String(), "nginx-error") {
		t.Fatalf("list: %d %s %s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := Run(append([]string{"logs", "-n", "1"}, append(e.args, "nginx-error")...), &out, &errOut); code != ExitOK || out.String() != "three, host: \"a.test\"\n" {
		t.Fatalf("show: %d %q %s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := Run(append([]string{"logs", "-domain", "a.test", "-grep", "WWW"}, append(e.args, "nginx-error")...), &out, &errOut); code != ExitOK || out.String() != "two, host: \"www.a.test\"\n" {
		t.Fatalf("domain: %d %q %s", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := Run(append([]string{"logs", "-domain", "a.test"}, e.args...), &out, &errOut); code != ExitOK || !strings.Contains(out.String(), "/home/alice/logs/a_test.php.error.log") {
		t.Fatalf("domain list: %d %s %s", code, out.String(), errOut.String())
	}
	for _, args := range [][]string{{"logs", "x", "y"}, {"logs", "-n", "0"}, {"logs", "-domain", "../x"}} {
		if code := Run(append(args, e.args...), &out, &errOut); code != ExitUsage {
			t.Errorf("%v: code %d", args, code)
		}
	}
}
