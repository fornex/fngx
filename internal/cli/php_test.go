// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/cpanel"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/phpfpm"
)

// phpRunner answers systemctl and php-fpm -t like a server where both
// work, and records the calls.
type phpRunner struct{ calls []string }

func (r *phpRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if name == "systemctl" && args[0] == "is-active" {
		return nil, errors.New("inactive")
	}
	return nil, nil
}

type staticVersions map[model.Domain]model.PHPVersion

func (s staticVersions) VhostVersions(context.Context) (map[model.Domain]model.PHPVersion, error) {
	return s, nil
}

// usePHPRoot replaces the PHP-FPM manager with one under a temporary
// file system root that has ea-php83 installed.
func usePHPRoot(t *testing.T) (root string, run *phpRunner) {
	t.Helper()
	root = t.TempDir()
	bin := filepath.Join(root, "/opt/cpanel/ea-php83/root/usr/sbin/php-fpm")
	if err := os.MkdirAll(filepath.Dir(bin), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	run = &phpRunner{}
	old := newPHPManager
	t.Cleanup(func() { newPHPManager = old })
	newPHPManager = func(dir string) (*phpfpm.Manager, error) {
		cfg := phpfpm.DefaultConfig()
		cfg.Root = dir
		cfg.FSRoot = root
		cfg.Run = run
		cfg.Accounts = func(u model.User) (phpfpm.Account, error) {
			return phpfpm.Account{Home: "/home/" + string(u), Group: string(u)}, nil
		}
		cfg.Versions = staticVersions{"example.com": "ea-php83"}
		return phpfpm.New(cfg)
	}
	return root, run
}

func TestPHPCommand_PHP2(t *testing.T) {
	e := newCLIEnv(t, "{}")
	root, run := usePHPRoot(t)
	var out, errOut bytes.Buffer
	if code := Run(append([]string{"php", "list", "-json"}, e.args...), &out, &errOut); code != ExitOK {
		t.Fatalf("list: %d %s", code, errOut.String())
	}
	var list []phpfpm.VersionStatus
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || len(list) != 1 || !list[0].Installed || list[0].SetUp {
		t.Fatalf("list %s %v", out.String(), err)
	}

	out.Reset()
	if code := Run(append(append([]string{"php", "add", "-no-rebuild"}, e.args...), "ea-php83"), &out, &errOut); code != ExitOK {
		t.Fatalf("add: %d %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "ea-php83: set up") {
		t.Errorf("add output %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(root, phpfpm.DefaultRoot, "ea-php83", "php-fpm.conf")); err != nil {
		t.Fatal(err)
	}

	errOut.Reset()
	if code := Run(append(append([]string{"php", "add", "-no-rebuild"}, e.args...), "ea-php74"), &out, &errOut); code != ExitError ||
		!strings.Contains(errOut.String(), "install the package first") {
		t.Fatalf("missing package: %d %s", code, errOut.String())
	}
	for _, args := range [][]string{
		{"php"}, {"php", "start"}, {"php", "add"}, {"php", "add", "php83"},
		{"php", "remove", "-installed"}, {"php", "list", "x"}, {"php", "add", "-force", "ea-php83"},
	} {
		if code := Run(args, &out, &errOut); code != ExitUsage {
			t.Errorf("%v: code %d", args, code)
		}
	}

	out.Reset()
	if code := Run(append(append([]string{"php", "remove"}, e.args...), "ea-php83"), &out, &errOut); code != ExitOK {
		t.Fatalf("remove: %d %s", code, errOut.String())
	}
	if !strings.Contains(strings.Join(run.calls, "\n"), "systemctl disable --now fngx-php-fpm@ea-php83.service") {
		t.Errorf("calls %v", run.calls)
	}
}

// With the cPanel data, rebuild gets the PHP-FPM sockets from the pools
// (PHP-1, PHP-4, M-9).
func TestRebuildNginxModeWithPools_M9(t *testing.T) {
	e := newCLIEnv(t, "{}")
	root, _ := usePHPRoot(t)
	var out, errOut bytes.Buffer
	if code := Run(append(append([]string{"php", "add", "-no-rebuild"}, e.args...), "ea-php83"), &out, &errOut); code != ExitOK {
		t.Fatalf("add: %d %s", code, errOut.String())
	}
	st, err := store.Open(filepath.Join(e.dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	nginx := model.ModeNginx
	if err := st.SaveDomain("example.com", model.Settings{Mode: &nginx}); err != nil {
		t.Fatal(err)
	}
	old := openCPanel
	t.Cleanup(func() { openCPanel = old })
	openCPanel = func() (*cpanel.Source, error) {
		return cpanel.New(cpanel.Config{Root: "../cpanel/testdata/server", Run: func(context.Context, string, ...string) ([]byte, error) {
			return os.ReadFile("../cpanel/testdata/listips.json")
		}})
	}
	out.Reset()
	Run(append(append([]string{"rebuild"}, e.args...), "domain", "example.com"), &out, &errOut)
	if !strings.Contains(out.String(), "applied     example.com (user1, nginx)") {
		t.Fatalf("rebuild:\n%s%s", out.String(), errOut.String())
	}
	pool, err := os.ReadFile(filepath.Join(root, phpfpm.DefaultRoot, "ea-php83", "pool.d", "example.com.conf")) //nolint:gosec // test file
	if err != nil || !strings.Contains(string(pool), "user = user1") {
		t.Fatalf("pool %s %v", pool, err)
	}
	vhost, err := os.ReadFile(filepath.Join(e.dir, "root", "live", "vhosts", "example.com.conf"))
	if err != nil || !strings.Contains(string(vhost), "fastcgi_pass unix:/run/fngx-php-fpm/ea-php83/example.com.sock;") ||
		!strings.Contains(string(vhost), "fastcgi_read_timeout 60s;") {
		t.Fatalf("vhost %s %v", vhost, err)
	}
}
