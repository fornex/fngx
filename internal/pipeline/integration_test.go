// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/nginxtest"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
	"github.com/fornex/fngx/internal/render"
)

// The integration test runs a real nginx binary, like those of
// internal/apply and internal/render. It is skipped when no nginx is found
// unless NGINX_TEST_REQUIRED is set (CI sets it); NGINX_TEST_BINARY
// overrides the binary. The templates need nginx 1.25.1 or later. The part
// that starts nginx and reloads it needs Linux (the engine confirms a
// reload through /proc).

var versionRe = regexp.MustCompile(`nginx version: [^/]+/(\d+)\.(\d+)\.(\d+)`)

func nginxForTest(t *testing.T) string {
	t.Helper()
	required := os.Getenv("NGINX_TEST_REQUIRED") != ""
	bin := os.Getenv("NGINX_TEST_BINARY")
	if bin == "" {
		if p, err := exec.LookPath("nginx"); err == nil {
			bin = p
		}
	}
	if bin == "" {
		for _, p := range []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/bin/nginx"} {
			if _, err := os.Stat(p); err == nil {
				bin = p
				break
			}
		}
	}
	if bin == "" {
		if required {
			t.Fatal("nginx binary not found and NGINX_TEST_REQUIRED is set")
		}
		t.Skip("nginx binary not found")
	}
	out, err := exec.Command(bin, "-V").CombinedOutput() //nolint:gosec // test binary from the environment
	if err != nil {
		t.Fatalf("%s -V: %v\n%s", bin, err, out)
	}
	m := versionRe.FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("cannot parse nginx version from:\n%s", out)
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	if v[0] < 1 || v[0] == 1 && (v[1] < 25 || v[1] == 25 && v[2] < 1) {
		msg := fmt.Sprintf("nginx %d.%d.%d is older than 1.25.1, which the templates need", v[0], v[1], v[2])
		if required {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	return bin
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestIntegration rebuilds a small server with real nginx: first apply,
// start, a rebuild where one domain breaks nginx -t (N-4) and the others
// are reloaded (N-5), and the removal of a domain.
func TestIntegration(t *testing.T) {
	bin := nginxForTest(t)
	work := t.TempDir()
	httpPort, httpsPort := nginxtest.FreePort(t), nginxtest.FreePort(t)
	mime := filepath.Join(work, "mime.types")
	writeFile(t, mime, "types {\n    text/html html;\n    text/plain txt;\n}\n")
	for _, d := range []string{"logs", "temp", "php"} {
		if err := os.MkdirAll(filepath.Join(work, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(work, "home/alice/a1/index.html"), "hello a1\n")
	writeFile(t, filepath.Join(work, "home/alice/a2/index.html"), "hello a2\n")
	writeFile(t, filepath.Join(work, "home/bob/c/index.html"), "hello c\n")

	st, err := store.Open(filepath.Join(work, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	for d, m := range map[model.Domain]model.Mode{"a.test": model.ModeNginx, "b.test": model.ModeProxy, "c.test": model.ModeNginx} {
		if err := st.SaveDomain(d, model.Settings{Mode: &m}); err != nil {
			t.Fatal(err)
		}
	}

	pid := filepath.Join(work, "nginx.pid")
	errLog := filepath.Join(work, "logs", "error.log")
	ng := &apply.ExecNginx{
		Binary: bin, Prefix: work, ExtraArgs: []string{"-e", errLog}, PIDFile: pid,
		TestTimeout: 2 * time.Minute, ReloadTimeout: 30 * time.Second,
	}
	journal := &strings.Builder{}
	eng, err := apply.New(apply.Config{
		Root: filepath.Join(work, "root"), MainFile: apply.DefaultMainFile, Keep: 2, MaxTests: 16,
		Nginx: ng, Logger: apply.NewLogger(io.Discard),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := render.DefaultServer()
	srv.User, srv.Group = "", ""
	if os.Geteuid() == 0 {
		srv.User = "root" // workers as "nobody" cannot read the private temp dir
	}
	srv.PIDFile, srv.ErrorLog, srv.AccessLog = pid, errLog, filepath.Join(work, "logs", "access.log")
	srv.MimeTypes, srv.TempDir = mime, filepath.Join(work, "temp")
	srv.HTTPPort, srv.HTTPSPort = httpPort, httpsPort
	srv.HTTP3 = false // no TLS domains here; HTTP/3 is covered by internal/render
	templates := filepath.Join(work, "templates")
	inserts := filepath.Join(templates, "http", "own.conf")
	writeFile(t, inserts, "# own\n")

	type dom struct {
		Name      string            `json:"name"`
		DocRoot   string            `json:"docroot"`
		PHPSocket string            `json:"php_socket,omitempty"`
		Admin     map[string]string `json:"admin,omitempty"`
	}
	apache := fmt.Sprintf("127.0.0.1:%d", nginxtest.FreePort(t))
	rebuild := func(alice, bob []dom) *pipeline.Report {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"server": map[string]any{"addresses": []string{"127.0.0.1"}, "apache": map[string]string{"http": apache}},
			"accounts": []map[string]any{
				{"user": "alice", "domains": alice},
				{"user": "bob", "domains": bob},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		src, err := fixture.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		r, err := render.New(render.Config{Custom: os.DirFS(templates)})
		if err != nil {
			t.Fatal(err)
		}
		p, err := pipeline.New(pipeline.Config{
			Store: st, Source: src, Extras: src, Renderer: r, Server: srv, Engine: eng,
			Logger: slog.New(slog.NewJSONHandler(journal, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := p.Rebuild(context.Background(), pipeline.Target{All: true})
		if err != nil {
			t.Fatalf("rebuild: %v\nreport: %+v\nerror log: %s", err, rep, readFile(errLog))
		}
		return rep
	}
	a1 := dom{Name: "a.test", DocRoot: filepath.Join(work, "home/alice/a1"), PHPSocket: filepath.Join(work, "php/alice.sock")}
	b := dom{Name: "b.test", DocRoot: filepath.Join(work, "home/alice/b")}
	c := dom{Name: "c.test", DocRoot: filepath.Join(work, "home/bob/c"), PHPSocket: filepath.Join(work, "php/bob.sock")}

	rep := rebuild([]dom{a1, b}, []dom{c})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "c.test": "applied"})
	if rep.Reloaded {
		t.Fatal("Reloaded before nginx was started")
	}

	if runtime.GOOS != "linux" {
		t.Log("not Linux: reload confirmation needs /proc; the rest of the test is skipped")
		return
	}
	cmd := exec.Command(bin, "-p", work, "-c", eng.LiveConf(), "-e", errLog, "-g", "daemon off;") //nolint:gosec // test binary
	if err := nginxtest.Start(t, cmd, errLog, pid); err != nil {
		t.Fatal(err)
	}
	get := func(host string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/index.html", httpPort), nil)
		req.Host = host
		// A new connection per request: a kept-alive connection may still
		// be served by an old worker after a reload.
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Do(req)
		if err != nil {
			return "error: " + err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if got := get("a.test"); got != "200 hello a1" {
		t.Fatalf("a.test: %s", got)
	}

	// b.test breaks nginx -t; a.test moves to a new document root.
	a2 := a1
	a2.DocRoot = filepath.Join(work, "home/alice/a2")
	bBroken := b
	bBroken.Admin = map[string]string{"http_include": "BROKEN;"}
	rep = rebuild([]dom{a2, bBroken}, []dom{c})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "failed/nginx", "c.test": "applied"})
	if !rep.Reloaded {
		t.Fatalf("not reloaded: %+v", rep)
	}
	// Old workers finish gracefully and may still answer for a moment
	// after the reload is confirmed (https://nginx.org/en/docs/control.html).
	eventually := func(host string, ok func(string) bool) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			got := get(host)
			if ok(got) || time.Now().After(deadline) {
				return got
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if got := eventually("a.test", func(s string) bool { return s == "200 hello a2" }); got != "200 hello a2" {
		t.Errorf("a.test after reload: %s", got)
	}

	// Decision 95: a port another program holds passes nginx -t and fails
	// the reload. The change of the domain goes through without it.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	// The failed reload is only noticed when the time is up; nginx itself
	// gives up on the port after about 2.5 seconds.
	ng.ReloadTimeout = 10 * time.Second
	writeFile(t, inserts, fmt.Sprintf("server { listen %s; return 204; }\n", busy.Addr()))
	rep = rebuild([]dom{a1, b}, []dom{c})
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "c.test": "applied"})
	if len(rep.KeptTemplates) != 1 || rep.KeptTemplates[0].Name != "http/own.conf" || !rep.Reloaded {
		t.Errorf("busy port: %+v", rep)
	}
	if got := eventually("a.test", func(s string) bool { return s == "200 hello a1" }); got != "200 hello a1" {
		t.Errorf("a.test after the refused reload: %s", got)
	}
	writeFile(t, inserts, "# own\n")

	// c.test is gone from cPanel: removed, and nginx no longer serves it.
	rep = rebuild([]dom{a2, b}, nil)
	wantOutcomes(t, rep, map[string]string{"a.test": "applied", "b.test": "applied", "c.test": "removed"})
	status, err := eng.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(status.Units, []string{"a.test", "b.test"}) {
		t.Errorf("live units = %v", status.Units)
	}
	if got := eventually("c.test", func(s string) bool { return !strings.Contains(s, "hello c") }); strings.Contains(got, "hello c") {
		t.Errorf("c.test still served after removal: %s", got)
	}
	if !regexp.MustCompile(`"msg":"domain removed".*"domain":"c.test"`).MatchString(journal.String()) {
		t.Errorf("journal lacks the removal:\n%s", journal)
	}
}

func readFile(p string) string {
	data, _ := os.ReadFile(p) //nolint:gosec // test file
	return string(data)
}
