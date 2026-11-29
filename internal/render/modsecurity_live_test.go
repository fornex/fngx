// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/modsec"
)

// The ModSecurity live tests need nginx built by build/nginx, with the
// ModSecurity module, and download the pinned OWASP CRS releases. They run
// only with NGINX_TEST_MODSECURITY set; the nginx build workflow sets it
// after building nginx in a container (.github/workflows/nginx-build.yml).
// The module is looked up next to the binary, in ../modules/, unless
// NGINX_TEST_MODSECURITY_MODULE names it.

func modsecForTest(t *testing.T) (te *testEnv, module string) {
	t.Helper()
	if os.Getenv("NGINX_TEST_MODSECURITY") == "" {
		t.Skip("NGINX_TEST_MODSECURITY not set")
	}
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux")
	}
	te = newTestEnv(t)
	module = os.Getenv("NGINX_TEST_MODSECURITY_MODULE")
	if module == "" {
		module = filepath.Join(filepath.Dir(filepath.Dir(te.ng.bin)), "modules", ModSecModuleName)
	}
	if _, err := os.Stat(module); err != nil { //nolint:gosec // path from the test environment
		t.Fatalf("ModSecurity module: %v", err)
	}
	return te, module
}

// fetchCRS installs and activates CRS release v under dir.
func fetchCRS(t *testing.T, dir, v string) modsec.Installed {
	t.Helper()
	st := modsec.Store{Root: dir}
	res, err := (&modsec.Fetcher{Store: st}).Fetch(context.Background(), modsec.Source{Version: v})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Activate(v); err != nil {
		t.Fatal(err)
	}
	return res.Installed
}

func modsecInput(te *testEnv, module string, crs modsec.Installed) *ModSecInput {
	return &ModSecInput{Module: module, CRS: crs.Dir, CRSVersion: crs.Version, AuditLog: filepath.Join(te.work, "logs", "modsec_audit.log")}
}

func post(t *testing.T, c *http.Client, url, ctype string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestModSecurityLive starts nginx with ModSecurity and the default CRS
// release and sends it attacks (S-1 to S-4, decisions 41 to 44): a domain
// with ModSecurity on refuses them, one in detection-only mode and one with
// ModSecurity off pass them, removed rules stop refusing, big uploads still
// pass, and the audit log records what matched.
func TestModSecurityLive(t *testing.T) {
	te, module := modsecForTest(t)
	crs := fetchCRS(t, filepath.Join(te.work, "crs"), modsec.DefaultVersion)
	r := newRenderer(t)

	apache := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n, _ := io.Copy(io.Discard, req.Body)
		_, _ = fmt.Fprintf(w, "apache %s got %d bytes", req.Host, n) //nolint:gosec // plain-text test echo
	})
	serve(t, te.apache.String(), nil, apache)

	s := te.baseServer()
	s.ModSecurity = model.ServerModSecurity{Enabled: ptr(true)}
	s.ModSec = modsecInput(te, module, crs)

	mk := func(name string, mode model.Mode, ms model.ModSecEffective) Domain {
		d := te.domain(name, mode)
		d.Settings.ModSecurity = ms
		te.prepare(t, &d)
		return d
	}
	on := mk("on.example", model.ModeProxy, modsecSettings(true, model.ModSecOn))
	detect := mk("detect.example", model.ModeProxy, modsecSettings(true, model.ModSecDetectionOnly))
	removed := mk("removed.example", model.ModeProxy, modsecSettings(true, model.ModSecOn, "941000-941999"))
	off := mk("off.example", model.ModeProxy, modsecSettings(false, model.ModSecOn))
	static := mk("static.example", model.ModeHybrid, modsecSettings(true, model.ModSecOn))
	s.StaticExtensions = []string{"txt"}
	writeFile(t, filepath.Join(static.DocRoot, "a.txt"), "static file")

	h := httpClient("127.0.0.1")
	apply1 := func() {
		t.Helper()
		res, err := r.All(&s, []Domain{on, detect, removed, off, static})
		if err != nil || len(res.Failed) > 0 {
			t.Fatal(err, res.Failed)
		}
		if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
			t.Fatalf("apply: %v", err)
		}
		// After a reload the old workers finish the connections they
		// have; new requests must reach the new workers.
		h.CloseIdleConnections()
		time.Sleep(300 * time.Millisecond)
	}
	// nginx starts with ModSecurity not allowed (S-3), then a reload
	// loads the module (decision 42).
	s.ModSecurity.Enabled = nil
	apply1()
	startNginx(t, te)
	u0 := fmt.Sprintf("http://on.example:%d/?q=%%3Cscript%%3Ealert(1)%%3C%%2Fscript%%3E", te.httpPort)
	expect(t, h, u0, 200, "apache on.example got 0 bytes")
	s.ModSecurity.Enabled = ptr(true)
	apply1()

	u := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	const xss = "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

	expect(t, h, u("on.example", "/clean?a=1"), 200, "apache on.example got 0 bytes")
	expect(t, h, u("on.example", xss), 403, "")
	expect(t, h, u("static.example", "/a.txt"+xss[1:]), 403, "")
	expect(t, h, u("static.example", "/a.txt"), 200, "static file")
	expect(t, h, u("detect.example", xss), 200, "apache detect.example got 0 bytes")
	expect(t, h, u("removed.example", xss), 200, "apache removed.example got 0 bytes")
	expect(t, h, u("off.example", xss), 200, "apache off.example got 0 bytes")

	// A body that cannot be parsed is refused (REQBODY_ERROR).
	if code, _ := post(t, h, u("on.example", "/api"), "application/xml", []byte(`<a><b></a>`)); code != 400 {
		t.Errorf("malformed XML: got %d, want 400", code)
	}
	// An attack inside a form and a JSON body. libmodsecurity parses JSON
	// only when built with YAJL, which EL10 lacks (docs/build.md).
	if code, _ := post(t, h, u("on.example", "/form"), "application/x-www-form-urlencoded", []byte(`q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`)); code != 403 {
		t.Errorf("XSS in form body: got %d, want 403", code)
	}
	if hasYAJL(t, module) {
		if code, _ := post(t, h, u("on.example", "/api"), "application/json", []byte(`{"a":`)); code != 400 {
			t.Errorf("malformed JSON: got %d, want 400", code)
		}
		if code, _ := post(t, h, u("on.example", "/api"), "application/json", []byte(`{"q":"<script>alert(1)</script>"}`)); code != 403 {
			t.Errorf("XSS in JSON body: got %d, want 403", code)
		}
	} else {
		t.Log("libmodsecurity without YAJL: JSON bodies NOT tested")
	}
	// A 20 MB file upload is above the inspection limit and still passes
	// (SecRequestBodyLimitAction ProcessPartial).
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, err := mw.CreateFormFile("file", "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(bytes.Repeat([]byte("a"), 20<<20))
	_ = mw.Close()
	if code, body := post(t, h, u("on.example", "/upload"), mw.FormDataContentType(), form.Bytes()); code != 200 || !strings.Contains(body, "got "+strconv.Itoa(form.Len())+" bytes") {
		t.Errorf("big upload: got %d %q", code, body)
	}

	// The audit log has the refused and the detected request (decision
	// 44), but not the clean one.
	time.Sleep(200 * time.Millisecond)
	audit, err := os.ReadFile(s.ModSec.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Host: on.example", "Host: detect.example", "941100"} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit log lacks %q", want)
		}
	}
	if strings.Contains(string(audit), "/clean?a=1") {
		t.Error("audit log has the clean request")
	}

	// Rules removed for every domain (decision 43), and a new CRS release
	// switched in by a reload.
	s.ModSecurity.RemovedRules = &[]model.RuleID{"941000-941999"}
	crs2 := fetchCRS(t, filepath.Join(te.work, "crs"), modsec.LatestPinned())
	s.ModSec = modsecInput(te, module, crs2)
	apply1()
	expect(t, h, u("on.example", xss), 200, "apache on.example got 0 bytes")
	expect(t, h, u("on.example", "/?q=1%27%20OR%20%271%27%3D%271"), 403, "") // SQL injection still refused

	// The server switch off: the module is not loaded and nothing is
	// inspected (S-3, decision 42).
	s.ModSecurity.Enabled = nil
	apply1()
	main, err := os.ReadFile(te.eng.LiveConf())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(main), "load_module") {
		t.Error("module loaded with the server switch off")
	}
	expect(t, h, u("on.example", "/?q=1%27%20OR%20%271%27%3D%271"), 200, "apache on.example got 0 bytes")
}

// hasYAJL reports whether the libmodsecurity the module uses links YAJL.
func hasYAJL(t *testing.T, module string) bool {
	t.Helper()
	out, err := exec.Command("ldd", module).Output() //nolint:gosec // path from the test environment
	if err != nil {
		t.Fatalf("ldd %s: %v", module, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && strings.HasPrefix(f[0], "libmodsecurity.so") {
			lib, err := exec.Command("ldd", f[2]).Output() //nolint:gosec // path from ldd
			if err != nil {
				t.Fatalf("ldd %s: %v", f[2], err)
			}
			return strings.Contains(string(lib), "libyajl")
		}
	}
	t.Fatalf("the module does not link libmodsecurity:\n%s", out)
	return false
}

// TestModSecCheckConfigLive checks the configuration that "crs install"
// tests a release with: a good release passes nginx -t, a broken one fails
// it, so it is never activated (S-1, A-5).
func TestModSecCheckConfigLive(t *testing.T) {
	te, module := modsecForTest(t)
	crs := fetchCRS(t, filepath.Join(te.work, "crs"), modsec.DefaultVersion)
	s := te.baseServer()
	s.ModSecurity = model.ServerModSecurity{Enabled: ptr(true)}
	s.ModSec = modsecInput(te, module, crs)
	check := func() error {
		dir := t.TempDir()
		conf, err := ModSecCheckConfig(&s, dir)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "nginx.conf"), string(conf))
		out, err := exec.Command(te.ng.bin, "-t", "-p", dir, "-c", filepath.Join(dir, "nginx.conf"), "-e", "stderr").CombinedOutput() //nolint:gosec // test binary
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	if err := check(); err != nil {
		t.Fatalf("good release: %v", err)
	}
	// The longest server list the model accepts (decision 43).
	rules := longestRules()
	s.ModSecurity.RemovedRules = &rules
	if err := check(); err != nil {
		t.Fatalf("longest server list: %v", err)
	}
	writeFile(t, filepath.Join(crs.Dir, "rules", "ZZZ-BROKEN.conf"), "SecNoSuchDirective On\n")
	if err := check(); err == nil {
		t.Fatal("broken release passed nginx -t")
	}
}

// TestModSecurityManyDomainsLive measures nginx with ModSecurity allowed
// on a server with many domains: the connector 1.0.4 gives every server
// and location block its own copy of the rule list (ModSecurity-nginx PR
// #399), so memory grows with the number of blocks. The numbers are logged
// for docs/modsecurity.md; the test fails only if nginx does not start.
func TestModSecurityManyDomainsLive(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	te, module := modsecForTest(t)
	crs := fetchCRS(t, filepath.Join(te.work, "crs"), modsec.DefaultVersion)
	r := newRenderer(t)
	n := 2000
	if v, err := strconv.Atoi(os.Getenv("NGINX_TEST_MODSECURITY_DOMAINS")); err == nil && v > 0 {
		n = v
	}
	for _, allowed := range []bool{false, true} {
		t.Run(fmt.Sprintf("allowed=%t", allowed), func(t *testing.T) {
			s := te.baseServer()
			s.HTTP3 = false
			if allowed {
				s.ModSecurity = model.ServerModSecurity{Enabled: ptr(true)}
				s.ModSec = modsecInput(te, module, crs)
			}
			domains := manyDomains(te.env, n)
			for i := range domains {
				domains[i].Settings.Firewall = model.FirewallEffective{}
				if i%2 == 0 {
					domains[i].Settings.ModSecurity = modsecSettings(true, model.ModSecOn, "942100")
				}
			}
			res, err := r.All(&s, domains)
			if err != nil || len(res.Failed) > 0 {
				t.Fatal(err, res.Failed)
			}
			ch := res.Change
			ch.AllOrNothing = true
			start := time.Now()
			if _, err := te.eng.Check(context.Background(), ch); err != nil {
				t.Fatalf("nginx -t: %v", err)
			}
			t.Logf("%d domains (half with ModSecurity on), ModSecurity allowed=%t: nginx -t took %v", n, allowed, time.Since(start))
			logMasterRSS(t, te, ch)
		})
	}
}

// logMasterRSS applies ch, starts nginx, logs the master's resident memory
// and stops nginx.
func logMasterRSS(t *testing.T, te *testEnv, ch apply.Change) {
	t.Helper()
	if _, err := te.eng.Apply(context.Background(), ch); err != nil {
		t.Fatalf("apply: %v", err)
	}
	cmd := exec.Command(te.ng.bin, "-p", te.work, "-c", te.eng.LiveConf(), "-e", "stderr", "-g", "daemon off;") //nolint:gosec // test binary
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	}()
	pidFile := filepath.Join(te.work, "nginx.pid")
	deadline := time.Now().Add(5 * time.Minute)
	var pid string
	for {
		if b, err := os.ReadFile(pidFile); err == nil && len(bytes.TrimSpace(b)) > 0 { //nolint:gosec // test file
			pid = string(bytes.TrimSpace(b))
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nginx did not start:\n%s", out.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	elapsed := time.Since(start).Round(time.Millisecond)
	time.Sleep(time.Second)                                // let the workers start
	status, err := os.ReadFile("/proc/" + pid + "/status") //nolint:gosec // PID from nginx
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			t.Logf("nginx master started in %v, %s", elapsed, strings.Join(strings.Fields(line), " "))
		}
	}
}
