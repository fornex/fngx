// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// disabledFixture is the cPanel data while the plugin is disabled: Apache
// back on ports 80 and 443 of the main address, as cPanel lists it then.
const disabledFixture = `{
  "server": {"apache": {"http": "192.0.2.10:80", "https": "192.0.2.10:443",
    "listen": ["0.0.0.0:80", "[::]:80", "0.0.0.0:443", "[::]:443"]}},
  "accounts": [
    {"user": "alice", "domains": [
      {"name": "a.test", "docroot": "/home/alice/public_html"},
      {"name": "b.test", "docroot": "/home/alice/b"}
    ]}
  ]
}`

func (e *cliEnv) writeStateJSON(t *testing.T, data string) {
	t.Helper()
	dir := filepath.Join(e.dir, "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "install.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// liveConf returns the generated configuration of every domain.
func (e *cliEnv) liveConf(t *testing.T) string {
	t.Helper()
	var all strings.Builder
	err := filepath.Walk(filepath.Join(e.dir, "root", "live")+"/", func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // test files
		all.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return all.String()
}

const disabledState = `{"installed": true, "enabled": false, "sites_registered": true,
  "apache_original": {"http": "0.0.0.0:80", "https": "0.0.0.0:443"},
  "apache_internal": {"http": "0.0.0.0:9080", "https": "0.0.0.0:9443"}}`

// D4: while the plugin is disabled, the periodic reconcile (and the
// drain, which runs the same code) renders for the internal ports of the
// last enable, so it neither fails every domain with "nginx listens there
// itself" nor leaves new domains without configuration for enable.
func TestHookReconcileDisabled(t *testing.T) {
	e := hookEnv(t, "", "false")
	if err := os.WriteFile(filepath.Join(e.dir, "source.json"), []byte(disabledFixture), 0o600); err != nil {
		t.Fatal(err)
	}

	// As before the fix: with the ports cPanel lists, every domain fails.
	e.writeStateJSON(t, strings.Replace(disabledState, `"enabled": false`, `"enabled": true`, 1))
	code, out, _ := e.hook(t, "", "reconcile")
	if code == ExitOK || !strings.Contains(out, "nginx listens there itself") {
		t.Fatalf("enabled with Apache on 80: %d\n%s", code, out)
	}

	e.writeStateJSON(t, disabledState)
	code, out, errOut := e.hook(t, "", "reconcile")
	if code != ExitOK {
		t.Fatalf("reconcile while disabled: %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "applied     a.test") || !strings.Contains(out, "applied     b.test") {
		t.Errorf("output:\n%s", out)
	}
	conf := e.liveConf(t)
	if !strings.Contains(conf, "proxy_pass http://192.0.2.10:9080;") {
		t.Errorf("configuration does not pass to Apache's internal ports:\n%s", conf)
	}
	if strings.Contains(conf, "192.0.2.10:80;") {
		t.Errorf("configuration passes to Apache's ports while disabled:\n%s", conf)
	}
}

// D4: "rebuild" while disabled renders for the internal ports as well; a
// rebuild without installer state renders the cPanel data as it is.
func TestRebuildDisabled(t *testing.T) {
	e := newCLIEnv(t, disabledFixture)
	old := installStateDir
	installStateDir = filepath.Join(e.dir, "state")
	defer func() { installStateDir = old }()
	// Enabled, the cPanel data is rendered as it is (and fails here,
	// since it lists Apache where nginx listens).
	e.writeStateJSON(t, strings.Replace(disabledState, `"enabled": false`, `"enabled": true`, 1))
	rebuild := func() (int, string) {
		var out, errOut bytes.Buffer
		args := append(append([]string{"rebuild"}, e.args...), "-source", filepath.Join(e.dir, "source.json"), "all")
		code := Run(args, &out, &errOut)
		return code, out.String() + errOut.String()
	}
	if code, out := rebuild(); code == ExitOK || !strings.Contains(out, "nginx listens there itself") {
		t.Fatalf("enabled: %d\n%s", code, out)
	}
	if err := os.Remove(filepath.Join(e.dir, "state", "install.json")); err != nil {
		t.Fatal(err)
	}
	if code, out := rebuild(); code == ExitOK || !strings.Contains(out, "nginx listens there itself") {
		t.Fatalf("without state: %d\n%s", code, out)
	}
	e.writeStateJSON(t, disabledState)
	if code, out := rebuild(); code != ExitOK {
		t.Fatalf("rebuild while disabled: %d\n%s", code, out)
	}
	if conf := e.liveConf(t); !strings.Contains(conf, "192.0.2.10:9080") {
		t.Errorf("configuration:\n%s", conf)
	}
	// A broken state file is reported, not rendered around.
	e.writeStateJSON(t, `{"installed": true, "apache_internal": {"http": "0.0.0.0:80", "https": "0.0.0.0:9443"}}`)
	if code, out := rebuild(); code == ExitOK || !strings.Contains(out, "installer state") {
		t.Errorf("bad state: %d\n%s", code, out)
	}
}

// stateSource reads the installer state when the pipeline asks for the
// server data (under the pipeline lock), not when the pipeline is built:
// an enable that saved new internal ports before its own rebuild is
// followed by a waiting rebuild with the same ports.
func TestStateSourceReadsLate(t *testing.T) {
	e := newCLIEnv(t, disabledFixture)
	src, _, closeSrc, err := openSource(&paths{settings: filepath.Join(e.dir, "settings")}, filepath.Join(e.dir, "source.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSrc()
	s := stateSource{Source: src, dir: filepath.Join(e.dir, "state")}
	e.writeStateJSON(t, disabledState)
	port := func() uint16 {
		t.Helper()
		sd, err := s.Server(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return sd.Apache.HTTP.Port()
	}
	if p := port(); p != 9080 {
		t.Errorf("port = %d, want 9080", p)
	}
	e.writeStateJSON(t, strings.Replace(disabledState, `"http": "0.0.0.0:9080"`, `"http": "0.0.0.0:7080"`, 1))
	if p := port(); p != 7080 {
		t.Errorf("port after enable saved new ports = %d, want 7080", p)
	}
	e.writeStateJSON(t, strings.Replace(disabledState, `"enabled": false`, `"enabled": true`, 1))
	if p := port(); p != 80 {
		t.Errorf("port when enabled = %d, want the cPanel data's 80", p)
	}
}
