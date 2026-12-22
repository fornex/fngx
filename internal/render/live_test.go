// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/netip"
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
	"github.com/fornex/fngx/internal/nginxtest"
)

// TestIntegrationLive starts a real nginx with a generated set and sends it
// requests: proxy and hybrid domains in front of a fake Apache, an nginx
// mode domain in front of a fake PHP-FPM (net/http/fcgi), a dedicated
// address, admin and client includes, and the default servers (M-6, M-7,
// M-9, T-6, T-7, Q-6). HTTP/3 is configured but not exercised: the Go
// standard library has no HTTP/3 client.
func TestIntegrationLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		// 127.0.0.2 is a local address only on Linux.
		t.Skip("needs Linux")
	}
	te := newTestEnv(t)
	r := newRenderer(t)

	// Fake Apache: plain and TLS.
	apacheHandler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/headers":
			_, _ = fmt.Fprintf(w, "xfh=%s xfp=%s fwd=%s xfs=%s upgrade=%s", //nolint:gosec // plain-text test echo
				req.Header.Get("X-Forwarded-Host"), req.Header.Get("X-Forwarded-Port"),
				req.Header.Get("Forwarded"), req.Header.Get("X-Forwarded-Ssl"), req.Header.Get("Upgrade"))
			return
		case "/upload":
			n, _ := io.Copy(io.Discard, req.Body)
			_, _ = fmt.Fprintf(w, "got %d bytes", n)
			return
		}
		sni := ""
		if req.TLS != nil {
			sni = req.TLS.ServerName
		}
		_, _ = fmt.Fprintf(w, "apache host=%s real=%s xff=%s proto=%s sni=%s uri=%s", //nolint:gosec // plain-text test echo
			req.Host, req.Header.Get("X-Real-IP"), req.Header.Get("X-Forwarded-For"),
			req.Header.Get("X-Forwarded-Proto"), sni, req.RequestURI)
	})
	serve(t, te.apache.String(), nil, apacheHandler)
	selfSigned(t, filepath.Join(te.work, "apache.crt"), filepath.Join(te.work, "apache.key"), []string{"localhost"})
	cert, err := tls.LoadX509KeyPair(filepath.Join(te.work, "apache.crt"), filepath.Join(te.work, "apache.key"))
	if err != nil {
		t.Fatal(err)
	}
	serve(t, te.apacheTLS.String(), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, apacheHandler)

	s := te.baseServer()
	s.Apache.HTTPS = te.apacheTLS
	s.StaticExtensions = []string{"png", "txt"}
	s.Dedicated = []netip.Addr{te.dedicated4}
	// 127.0.0.4 stands for Cloudflare; 127.0.0.3 for any other visitor.
	// 127.0.0.1 is Apache's address, so it counts as this server's.
	s.Cloudflare = []netip.Prefix{netip.MustParsePrefix("127.0.0.4/32")}

	proxy := te.domain("proxy.example", model.ModeProxy)
	proxy.Aliases = []model.Domain{"www.proxy.example"}
	proxy.TLS = te.tls("proxy.example")

	hybrid := te.domain("hybrid.example", model.ModeHybrid)
	hybrid.TLS = te.tls("hybrid.example")

	php := te.domain("php.example", model.ModeNginx)
	php.TLS = te.tls("php.example")
	php.Admin = adminRules
	php.Client = clientRules(t)
	// cPanel service subdomains and the server's own name go to Apache
	// whatever the mode (M-2, decision 45).
	php.ServiceSubdomains = []model.Domain{"cpanel.php.example", "webmail.php.example"}
	hostPEM := filepath.Join(te.certDir, "host.pem")
	s.Hostname = &Hostname{Name: "host.example", TLS: &TLS{Cert: hostPEM, Key: hostPEM}}
	selfSignedCombined(t, hostPEM, "host.example")

	dedicated := te.domain("dedicated.example", model.ModeNginx)
	dedicated.IPs = []netip.Addr{te.dedicated4}

	domains := []Domain{proxy, hybrid, php, dedicated}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	writeFile(t, filepath.Join(hybrid.DocRoot, "img.png"), "PNGDATA")
	writeFile(t, filepath.Join(php.DocRoot, "index.php"), "<?php // never read by nginx")
	writeFile(t, filepath.Join(php.DocRoot, "page.html"), "static page")
	writeFile(t, filepath.Join(php.DocRoot, ".git", "config"), "secret")
	writeFile(t, filepath.Join(php.DocRoot, ".htaccess"), "secret")
	writeFile(t, filepath.Join(php.DocRoot, ".well-known", "acme-challenge", "tok"), "challenge")
	writeFile(t, filepath.Join(dedicated.DocRoot, "index.html"), "dedicated site")
	writeFile(t, filepath.Join(php.DocRoot, "app", ".git", "config"), "secret")
	writeFile(t, filepath.Join(php.DocRoot, "app", "ok.html"), "app page")

	// A document root that is a link to another owner's directory (Q-6).
	// Ownership can only be set up as root.
	asRoot := os.Geteuid() == 0
	var linked Domain
	if asRoot {
		target := filepath.Join(te.work, "victim", "public_html")
		writeFile(t, filepath.Join(target, "index.html"), "victim's page")
		for _, p := range []string{filepath.Dir(target), target, filepath.Join(target, "index.html")} {
			if err := os.Chown(p, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}
		linked = te.domain("linked.example", model.ModeNginx)
		if err := os.MkdirAll(filepath.Dir(linked.DocRoot), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, linked.DocRoot); err != nil {
			t.Fatal(err)
		}
		domains = append(domains, linked)
	}

	// Fake PHP-FPM.
	fcgiHandler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// net/http/fcgi turns HTTPS=on into req.TLS.
		_, _ = fmt.Fprintf(w, "php script=%s https=%t host=%s", fcgi.ProcessEnv(req)["SCRIPT_FILENAME"], req.TLS != nil, req.Host) //nolint:gosec // plain-text test echo
	})
	sock := php.PHPSocket
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = fcgi.Serve(ln, fcgiHandler) }()

	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	h := httpClient("127.0.0.1")
	hs := httpClient("127.0.0.1")
	httpURL := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	httpsURL := func(host, p string) string { return fmt.Sprintf("https://%s:%d%s", host, te.httpsPort, p) }

	// proxy mode (M-6): everything goes to Apache with the visitor's
	// address, the requested host and the scheme.
	expect(t, h, httpURL("proxy.example", "/a?b=1"), 200,
		"apache host=proxy.example real=127.0.0.1 xff=127.0.0.1 proto=http sni= uri=/a?b=1")
	expect(t, hs, httpsURL("www.proxy.example", "/x"), 200,
		"apache host=www.proxy.example real=127.0.0.1 xff=127.0.0.1 proto=https sni=www.proxy.example uri=/x")
	// X-Forwarded-For by the connection address (M-6): a program on this
	// server cannot pass its own header to Apache, Cloudflare passes
	// CF-Connecting-IP, any other visitor keeps the header with its
	// address appended.
	for _, c := range []struct {
		src, xff, cf, want string
	}{
		{"127.0.0.1", "198.51.100.7", "", "127.0.0.1"},
		{"127.0.0.1", "198.51.100.7", "203.0.113.9", "127.0.0.1"},
		{"127.0.0.3", "198.51.100.7", "", "198.51.100.7, 127.0.0.3"},
		{"127.0.0.3", "", "203.0.113.9", "127.0.0.3"},
		{"127.0.0.4", "198.51.100.7, 127.0.0.1", "203.0.113.9", "203.0.113.9, 127.0.0.4"},
		{"127.0.0.4", "198.51.100.7", "", "127.0.0.4"},
	} {
		req, err := http.NewRequest(http.MethodGet, httpURL("proxy.example", "/xff"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		if c.cf != "" {
			req.Header.Set("CF-Connecting-IP", c.cf)
		}
		resp, err := clientFrom(c.src).Do(req)
		if err != nil {
			t.Fatalf("from %s: %v", c.src, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if want := "xff=" + c.want + " "; !strings.Contains(string(body), want) {
			t.Errorf("from %s with X-Forwarded-For %q and CF-Connecting-IP %q: got %q, want %q", c.src, c.xff, c.cf, body, want)
		}
	}
	if resp := get(t, hs, httpsURL("proxy.example", "/")); resp.proto != 2 {
		t.Errorf("HTTPS answered with HTTP/%d, want HTTP/2 (M-1)", resp.proto)
	}

	// hybrid mode (M-7): listed extensions from disk, the rest and missing
	// files from Apache.
	expect(t, h, httpURL("hybrid.example", "/img.png"), 200, "PNGDATA")
	expect(t, hs, httpsURL("hybrid.example", "/img.png"), 200, "PNGDATA")
	expect(t, h, httpURL("hybrid.example", "/missing.png"), 200, "apache host=hybrid.example real=127.0.0.1 xff=127.0.0.1 proto=http sni= uri=/missing.png")
	expect(t, h, httpURL("hybrid.example", "/index.php"), 200, "apache host=hybrid.example real=127.0.0.1 xff=127.0.0.1 proto=http sni= uri=/index.php")

	// nginx mode (M-9).
	script := "php script=" + filepath.Join(php.DocRoot, "index.php")
	expect(t, h, httpURL("php.example", "/index.php"), 200, fmt.Sprintf("%s https=false host=php.example:%d", script, te.httpPort))
	expect(t, hs, httpsURL("php.example", "/"), 200, fmt.Sprintf("%s https=true host=php.example:%d", script, te.httpsPort))
	expect(t, h, httpURL("php.example", "/missing.php"), 404, "")
	expect(t, h, httpURL("php.example", "/page.html"), 200, "static page")
	expect(t, h, httpURL("php.example", "/.git/config"), 403, "")
	expect(t, h, httpURL("php.example", "/.htaccess"), 403, "")
	expect(t, h, httpURL("php.example", "/.well-known/acme-challenge/tok"), 200, "challenge")

	// Admin includes per scheme (T-6) and client rules (T-7).
	expect(t, h, httpURL("php.example", "/admin-http"), 200, "admin http\n")
	expect(t, h, httpURL("php.example", "/admin-https"), 404, "")
	expect(t, hs, httpsURL("php.example", "/admin-https"), 200, "admin https\n")
	expect(t, h, httpURL("php.example", "/teapot"), 418, "")
	expect(t, hs, httpsURL("php.example", "/teapot"), 418, "")
	if resp := get(t, h, httpURL("php.example", "/old/x")); resp.status != 301 || !strings.HasSuffix(resp.location, "/new/x") {
		t.Errorf("client rewrite: got %d %q", resp.status, resp.location)
	}
	if resp := get(t, h, httpURL("php.example", "/admin-old")); resp.status != 301 || !strings.HasSuffix(resp.location, "/admin-new") {
		t.Errorf("admin rewrite: got %d %q", resp.status, resp.location)
	}

	// Dedicated address: the domain answers there; on the shared address
	// its name is unknown and reaches the default server, which passes
	// the request to Apache.
	expect(t, httpClient("127.0.0.2"), httpURL("dedicated.example", "/"), 200, "dedicated site")
	expect(t, h, httpURL("dedicated.example", "/"), 200, "apache host=dedicated.example real=127.0.0.1 xff=127.0.0.1 proto=http sni= uri=/")

	// Unknown names over HTTPS are rejected during the handshake.
	if resp, err := hs.Get(httpsURL("unknown.example", "/")); err == nil {
		_ = resp.Body.Close()
		t.Error("handshake for an unknown name succeeded")
	}

	// Service subdomains of an nginx-mode domain and the server's own name
	// reach Apache with their Host, over HTTPS with the certificate of the
	// domain and of the hostname (M-2, decision 45).
	expect(t, h, httpURL("cpanel.php.example", "/x"), 200,
		"apache host=cpanel.php.example real=127.0.0.1 xff=127.0.0.1 proto=http sni= uri=/x")
	expect(t, hs, httpsURL("webmail.php.example", "/y"), 200,
		"apache host=webmail.php.example real=127.0.0.1 xff=127.0.0.1 proto=https sni=webmail.php.example uri=/y")
	expect(t, hs, httpsURL("host.example", "/"), 200,
		"apache host=host.example real=127.0.0.1 xff=127.0.0.1 proto=https sni=host.example uri=/")
	for name, cn := range map[string]string{"webmail.php.example": "php.example", "host.example": "host.example"} {
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", te.httpsPort),
			&tls.Config{ServerName: name, InsecureSkipVerify: true}) //nolint:gosec // self-signed test certificates
		if err != nil {
			t.Errorf("handshake for %s: %v", name, err)
			continue
		}
		if got := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; got != cn {
			t.Errorf("certificate for %s: %q, want %q", name, got, cn)
		}
		_ = conn.Close()
	}

	// Symbolic links to files of another owner are not followed (Q-6).
	// Forwarding headers from the visitor are replaced or removed (M-6),
	// and large bodies pass (client_max_body_size).
	req, _ := http.NewRequest(http.MethodGet, httpURL("proxy.example", "/headers"), nil)
	for k, v := range map[string]string{"X-Forwarded-Host": "evil.example", "X-Forwarded-Port": "1", "Forwarded": "for=1.2.3.4;host=evil.example", "X-Forwarded-Ssl": "on"} {
		req.Header.Set(k, v)
	}
	if resp, err := h.Do(req); err != nil {
		t.Error(err)
	} else {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := fmt.Sprintf("xfh=proxy.example xfp=%d fwd= xfs= upgrade=", te.httpPort)
		if string(body) != want {
			t.Errorf("forwarding headers: got %q, want %q", body, want)
		}
	}
	if resp, err := h.Post(httpURL("proxy.example", "/upload"), "application/octet-stream", strings.NewReader(strings.Repeat("x", 3<<20))); err != nil {
		t.Error(err)
	} else {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "got 3145728 bytes" {
			t.Errorf("3 MiB upload: got %d %q", resp.StatusCode, body)
		}
	}

	// A client "^~" location skips regex locations, but not the
	// server-level hidden-file check.
	expect(t, h, httpURL("php.example", "/app/ok.html"), 200, "app page")
	expect(t, h, httpURL("php.example", "/app/.git/config"), 403, "")

	if asRoot {
		if r := get(t, h, httpURL("linked.example", "/index.html")); r.status == 200 || strings.Contains(r.body, "victim") {
			t.Errorf("document root linked to another owner's directory was served: %d %q", r.status, r.body)
		}
	}

	if asRoot {
		other := filepath.Join(te.work, "other", "secret.txt")
		writeFile(t, other, "other user's file")
		if err := os.Chown(other, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		for _, root := range []string{hybrid.DocRoot, php.DocRoot} {
			if err := os.Symlink(other, filepath.Join(root, "link.txt")); err != nil {
				t.Fatal(err)
			}
		}
		// nginx does not open the link, so try_files moves on: to =404 in
		// nginx mode, and to Apache in hybrid mode, whose own rules then
		// apply.
		expect(t, h, httpURL("php.example", "/link.txt"), 404, "")
		expect(t, h, httpURL("hybrid.example", "/link.txt"), 200, "apache host=hybrid.example real=127.0.0.1 xff=127.0.0.1 proto=http sni= uri=/link.txt")
	} else {
		t.Log("not root: symbolic link ownership check skipped")
	}
}

func serve(t *testing.T, addr string, cfg *tls.Config, h http.Handler) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		ln = tls.NewListener(ln, cfg)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// startNginx starts nginx on the live configuration and stops it when the
// test ends.
func startNginx(t *testing.T, te *testEnv) {
	t.Helper()
	if err := te.startNginx(t); err != nil {
		t.Fatal(err)
	}
}

// startNginx runs nginx in the foreground; see nginxtest.Start.
func (te *testEnv) startNginx(t *testing.T) error {
	t.Helper()
	errLog := filepath.Join(te.work, "logs", "error.log")
	cmd := exec.Command(te.ng.bin, "-p", te.work, "-c", te.eng.LiveConf(), "-e", errLog, "-g", "daemon off;") //nolint:gosec // test binary
	return nginxtest.Start(t, cmd, errLog, te.exec.PIDFile)
}

// nginxChildren returns the PIDs of the processes the running nginx's
// master has started: its workers and cache processes. Linux only.
func (te *testEnv) nginxChildren(t *testing.T) map[int]bool {
	t.Helper()
	data, err := os.ReadFile(te.exec.PIDFile)
	if err != nil {
		t.Fatal(err)
	}
	master, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("PID file %s: %v", te.exec.PIDFile, err)
	}
	pids, err := apply.Children("/proc", master)
	if err != nil {
		t.Fatal(err)
	}
	return pids
}

// waitExited waits until none of the processes in old is a child of the
// running nginx's master any more. A reload returns once the master has
// started new workers, but each old worker still accepts new connections,
// and answers them with the previous configuration, until it handles the
// master's signal to shut down: the master sends it 100 ms after starting
// the new workers, and a worker kept from the CPU handles it later still.
// So answers from new workers do not show that the old ones are done.
func (te *testEnv) waitExited(t *testing.T, old map[int]bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		left := 0
		for pid := range te.nginxChildren(t) {
			if old[pid] {
				left++
			}
		}
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d nginx processes of the previous configuration still run after 10 s", left)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestStartNginxBusyPort checks that an nginx that cannot bind one of its
// ports is not taken for a started one: it binds the http port, retries
// the busy https port for about 2.5 seconds and exits, and meanwhile the
// http port accepts connections.
func TestStartNginxBusyPort(t *testing.T) {
	if runtime.GOOS != "linux" {
		// On macOS and the BSDs nginx may bind 0.0.0.0 next to a socket
		// on 127.0.0.1.
		t.Skip("needs Linux")
	}
	te := newTestEnv(t)
	r := newRenderer(t)
	s := te.baseServer()
	d := te.domain("busy.example", model.ModeNginx)
	d.TLS = te.tls("busy.example")
	te.prepare(t, &d)
	res, err := r.All(&s, []Domain{d})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// An outgoing connection from the https port, as from an ephemeral
	// port the kernel chose.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: te.httpsPort}}
	c, err := dialer.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	if err := te.startNginx(t); err == nil {
		t.Fatal("nginx that could not bind the https port was taken for a started one")
	}
	// EADDRINUSE is 98 on Linux.
	log, _ := os.ReadFile(filepath.Join(te.work, "logs", "error.log"))
	if !strings.Contains(string(log), fmt.Sprintf(":%d failed (98: ", te.httpsPort)) {
		t.Fatalf("the error log lacks the failed bind of the https port:\n%s", log)
	}
}

// httpClient connects every request to addr, whatever the URL host, and
// does not follow redirects.
func httpClient(addr string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(a)
			return dialer.DialContext(ctx, network, net.JoinHostPort(addr, port))
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // self-signed test certificates
		ForceAttemptHTTP2: true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type response struct {
	status   int
	proto    int
	body     string
	location string
	header   http.Header
}

func get(t *testing.T, c *http.Client, url string) response {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("GET %s: %v", url, err)
	}
	return response{resp.StatusCode, resp.ProtoMajor, string(body), resp.Header.Get("Location"), resp.Header}
}

// expect checks the status and, when want is not empty, the exact body.
func expect(t *testing.T, c *http.Client, url string, status int, want string) {
	t.Helper()
	r := get(t, c, url)
	if r.status != status || want != "" && r.body != want {
		t.Errorf("GET %s: got %d %q, want %d %q", url, r.status, r.body, status, want)
	}
}
