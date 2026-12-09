// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/migrate/cpnginx"
	"github.com/fornex/fngx/internal/model"
)

// U-12, I-10: a dry run reports and writes nothing; a real run backs up
// and writes the settings.
func TestMigrateCpnginx(t *testing.T) {
	old := phpCheck
	t.Cleanup(func() { phpCheck = old })
	phpCheck = func() (func(model.PHPVersion) error, error) {
		return func(model.PHPVersion) error { return cpnginx.ErrPHPNotSetUp }, nil
	}
	dir := t.TempDir()
	from := filepath.Join(dir, "server")
	files := map[string]string{
		"etc/cpnginx/data/settings.json":          `{"WEB_SERVER":["hybrid"],"PROXY_CACHE":["1"],"MOD_SECURITY":["1"]}`,
		"etc/cpnginx/data/firewall.json":          `{"USER_AGENT_ATTACK_PROTECTION":["1"]}`,
		"home/alice/.cpnginx/example.com.json":    `{"WEB_SERVER":["proxy"],"PROXY_CACHE":["1"]}`,
		"home/alice/.cpnginx/nx.example.com.json": `{"WEB_SERVER":["nginx"],"PHP_FPM":["ea-php83"]}`,
		// Cpnginx keeps settings for an addon's service name too.
		"etc/cpnginx/domains/addon.example.com.json": `{"MAX_BODY_SIZE":["10m"]}`,
	}
	for name, data := range files {
		p := filepath.Join(from, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(dir, "cpanel.json")
	if err := os.WriteFile(source, []byte(`{"accounts":[{"user":"alice","domains":[{"name":"example.com"},{"name":"nx.example.com"},`+
		`{"name":"addon.example.org","kind":"addon","service_name":"addon.example.com"}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, "etc", "settings")
	base := []string{"-settings", settings, "-root", filepath.Join(dir, "etc", "nginx"), "-log", filepath.Join(dir, "log"),
		"-from", from, "-source", source, "-backup-dir", dir}

	var out, errOut bytes.Buffer
	code := Run(append(append([]string{"migrate"}, base...), "-dry-run", "cpnginx"), &out, &errOut)
	if code != ExitOK || !strings.Contains(out.String(), "3 domains mapped") || !strings.Contains(out.String(), "MOD_SECURITY") ||
		!strings.Contains(out.String(), "addon.example.com: has Cpnginx settings but is the service name of addon domain addon.example.org") ||
		!strings.Contains(out.String(), `ea-php83 is not set up for nginx mode; rebuild cannot apply nx.example.com until "fngx php add ea-php83"`) {
		t.Fatalf("dry run: %d\n%s%s", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(filepath.Join(settings, "domains", "example.com")); !os.IsNotExist(err) {
		t.Fatal("dry run wrote settings")
	}

	out.Reset()
	if code := Run(append(append([]string{"migrate"}, base...), "cpnginx"), &out, &errOut); code != ExitOK {
		t.Fatalf("migrate: %d\n%s%s", code, out.String(), errOut.String())
	}
	data, err := os.ReadFile(filepath.Join(settings, "domains", "example.com")) //nolint:gosec // test file
	if err != nil || !strings.Contains(string(data), `"mode": "proxy"`) {
		t.Errorf("domain settings: %s %v", data, err)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "fngx-cpnginx-backup-*.tar.gz"))
	if len(m) != 1 {
		t.Errorf("backups: %v", m)
	}

	// No Cpnginx data: an error, not an empty migration.
	errOut.Reset()
	args := append([]string{"migrate"}, base...)
	args[len(args)-5] = dir // -from
	if code := Run(append(args, "cpnginx"), &out, &errOut); code != ExitError || !strings.Contains(errOut.String(), "no Cpnginx settings") {
		t.Errorf("no data: %d %s", code, errOut.String())
	}
}
