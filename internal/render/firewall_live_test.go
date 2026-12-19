// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// TestFirewallLive starts a real nginx with the firewall on and checks
// what visitors get (S-5, S-6 rows 13-26, U-3): blocked addresses,
// methods, user agents (the good list included, decision 96), signatures,
// referrer spam, range requests, request and connection limits (429),
// bandwidth, X-Frame-Options and the header timeout.
func TestFirewallLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		// Requests from 127.0.0.2 and 127.0.0.3 need Linux, where all of
		// 127.0.0.0/8 is local.
		t.Skip("needs Linux")
	}
	te := newTestEnv(t)
	r := newRenderer(t)

	// Fake Apache. /slow blocks until released, to hold a connection;
	// /xfo answers with its own X-Frame-Options.
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	started := make(chan struct{}, 4)
	serve(t, te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/slow":
			started <- struct{}{}
			<-release
		case "/xfo":
			w.Header().Set("X-Frame-Options", "DENY")
		}
		_, _ = fmt.Fprint(w, "apache")
	}))

	s := te.baseServer()
	s.Dedicated = nil
	s.Firewall = model.ServerFirewall{
		ReqIPRate:           ptr(model.Rate("1r/m")),
		ClientHeaderTimeout: ptr(2),
		// The good list lifts the user agent blocks from GoodCrawler, which
		// the bad list's broad "Crawler" also matches (decision 96).
		BadUA:       ptr([]model.Pattern{`BadBot`, `Crawler`}),
		GoodUA:      ptr([]model.Pattern{`GoodCrawler/`}),
		RefererSpam: ptr([]model.Domain{"spam.example"}),
		Deny:        ptr([]model.IPBlock{"127.0.0.3"}),
	}

	// guarded: every filter on, own address list, static files and PHP-less
	// nginx mode; the client tries to open a location to everyone.
	guarded := te.domain("guarded.example", model.ModeNginx)
	guarded.Settings.Firewall = resolveFirewall(model.FirewallSettings{
		Methods: ptr([]model.Method{"GET", "HEAD"}),
		BadUA:   ptr(true), Scanners: ptr(true), XSS: ptr(true), SQLi: ptr(true), FileInj: ptr(true),
		RefererSpam: ptr(true), MaxRanges: ptr(2), FrameOptions: ptr(model.FrameSameOrigin),
		Deny: ptr([]model.IPBlock{"127.0.0.2"}),
	})
	guarded.Client = parseClientRules(t, "location /open/ { allow all; add_header X-Client yes; }\n")

	// open: no domain firewall; only the server-wide list applies.
	open := te.domain("open.example", model.ModeNginx)

	// limited: request rate per address, 1 per minute with a burst of 2.
	limited := te.domain("limited.example", model.ModeNginx)
	limited.Settings.Firewall = resolveFirewall(model.FirewallSettings{ReqIP: ptr(true), ReqIPBurst: ptr(2)})

	// goodlimited: the user agent filters and a request limit; a good user
	// agent is still limited.
	goodlimited := te.domain("goodlimited.example", model.ModeNginx)
	goodlimited.Settings.Firewall = resolveFirewall(model.FirewallSettings{
		BadUA: ptr(true), Scanners: ptr(true), ReqIP: ptr(true), ReqIPBurst: ptr(1),
	})

	// noburst: the same rate with a burst of 0, which nginx accepts only
	// without the burst parameter.
	noburst := te.domain("noburst.example", model.ModeNginx)
	noburst.Settings.Firewall = resolveFirewall(model.FirewallSettings{ReqIP: ptr(true), ReqIPBurst: ptr(0)})

	// proxied: one connection per address, in proxy mode to hold one open.
	// Only the connection limit checks use it: nginx frees a slot when the
	// worker finishes the request, which may be after the client has the
	// response, and the next connection may reach another worker first, so
	// a request right after another can get 429.
	proxied := te.domain("proxied.example", model.ModeProxy)
	proxied.Settings.Firewall = resolveFirewall(model.FirewallSettings{ConnIP: ptr(1)})

	// framed: frame options in proxy mode.
	framed := te.domain("framed.example", model.ModeProxy)
	framed.Settings.Firewall = resolveFirewall(model.FirewallSettings{FrameOptions: ptr(model.FrameSameOrigin)})

	// slowdown: bandwidth limit on files nginx serves.
	slowdown := te.domain("slowdown.example", model.ModeNginx)
	slowdown.Settings.Firewall = resolveFirewall(model.FirewallSettings{Rate: ptr(8)})

	domains := []Domain{guarded, open, limited, goodlimited, noburst, proxied, framed, slowdown}
	for i := range domains {
		te.prepare(t, &domains[i])
		writeFile(t, filepath.Join(domains[i].DocRoot, "index.html"), "home of "+string(domains[i].Name))
	}
	writeFile(t, filepath.Join(guarded.DocRoot, "open", "index.html"), "open dir")
	writeFile(t, filepath.Join(guarded.DocRoot, "file.txt"), "0123456789")
	writeFile(t, filepath.Join(slowdown.DocRoot, "big.txt"), strings.Repeat("x", 40<<10))

	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	url := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	from1, from2, from3 := clientFrom("127.0.0.1"), clientFrom("127.0.0.2"), clientFrom("127.0.0.3")
	type result struct {
		StatusCode int
		Header     http.Header
	}
	do := func(c *http.Client, method, host, rawPath string, hdr map[string]string) (result, string) {
		t.Helper()
		req, err := http.NewRequest(method, url(host, "/"), nil)
		if err != nil {
			t.Fatal(err)
		}
		// Send the path and query exactly as given, not re-encoded.
		req.URL.Opaque = rawPath
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s%s: %v", method, host, rawPath, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return result{resp.StatusCode, resp.Header}, string(body)
	}
	status := func(c *http.Client, method, host, rawPath string, hdr map[string]string, want int) {
		t.Helper()
		if resp, body := do(c, method, host, rawPath, hdr); resp.StatusCode != want {
			t.Errorf("%s %s%s %v: got %d %q, want %d", method, host, rawPath, hdr, resp.StatusCode, body, want)
		}
	}

	// Row 26, U-3: the server list blocks everywhere, including unknown
	// names (default server); the domain list only on its domain, and a
	// client "allow all" does not lift it.
	status(from1, "GET", "guarded.example", "/", nil, 200)
	status(from3, "GET", "guarded.example", "/", nil, 403)
	status(from3, "GET", "open.example", "/", nil, 403)
	status(from3, "GET", "unknown.example", "/", nil, 403)
	status(from2, "GET", "guarded.example", "/", nil, 403)
	status(from2, "GET", "guarded.example", "/open/", nil, 403)
	status(from1, "GET", "guarded.example", "/open/", nil, 200)
	status(from2, "GET", "open.example", "/", nil, 200)

	// Row 19: methods.
	status(from1, "HEAD", "guarded.example", "/", nil, 200)
	status(from1, "POST", "guarded.example", "/", nil, 403)
	status(from1, "DELETE", "guarded.example", "/", nil, 403)
	status(from1, "DELETE", "open.example", "/", nil, 405) // not the firewall: nginx's static handler

	// Rows 20, 21: user agents.
	ua := func(s string) map[string]string { return map[string]string{"User-Agent": s} }
	status(from1, "GET", "guarded.example", "/", ua("Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"), 200)
	status(from1, "GET", "guarded.example", "/", ua("Mozilla/5.0 (compatible; badbot/2.0)"), 403)
	status(from1, "GET", "guarded.example", "/", ua("sqlmap/1.8#stable (https://sqlmap.org)"), 403)
	status(from1, "GET", "guarded.example", "/", ua("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"), 403)
	status(from1, "GET", "open.example", "/", ua("sqlmap/1.8"), 200)

	// Decision 96: a user agent the bad list matches is refused unless the
	// good list matches it too; the good list lifts the scanner block as
	// well, and nothing else.
	good := "Mozilla/5.0 (compatible; GoodCrawler/1.0)"
	status(from1, "GET", "guarded.example", "/", ua("Mozilla/5.0 (compatible; EvilCrawler/1.0)"), 403)
	status(from1, "GET", "guarded.example", "/", ua(good), 200)
	status(from1, "GET", "guarded.example", "/", ua("sqlmap/1.8 GoodCrawler/1.0"), 200)
	status(from1, "GET", "guarded.example", "/?q=%3Cscript%3E", ua(good), 403)
	status(from1, "POST", "guarded.example", "/", ua(good), 403)
	status(from2, "GET", "guarded.example", "/", ua(good), 403)
	status(from3, "GET", "open.example", "/", ua(good), 403)

	// Row 22: signatures. The cases need the escaping of '\' in the
	// generated configuration to reach PCRE intact.
	for _, p := range []string{
		"/?q=%3Cscript%3E", "/?q=%3C+script", "/?q=%3c%20%20script", "/?u=javascript:alert(1)",
		"/?id=1+UNION+SELECT+1", "/?id=1/**/union/**/select/**/1", "/?t=INFORMATION_SCHEMA.tables",
		"/?f=..%2f..%2fetc%2fpasswd", "/?f=%2e%2e%5cwin.ini", "/?f=..\\..\\win.ini", "/?p=php://filter/resource=x",
	} {
		status(from1, "GET", "guarded.example", p, nil, 403)
		status(from1, "GET", "open.example", p, nil, 200)
	}
	for _, p := range []string{"/?q=description", "/?q=trade+union+news", "/?v=1.2.3", "/?u=https://example.com/"} {
		status(from1, "GET", "guarded.example", p, nil, 200)
	}
	// A long run of SQL comments must neither take long (PCRE backtracks)
	// nor hide an injection after it: a regex that hits PCRE's match limit
	// makes the map fall back to its default.
	start := time.Now()
	status(from1, "GET", "guarded.example", "/?a=union"+strings.Repeat("/**/", 60)+"x&b=1+union+select+1", nil, 403)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("request with 60 SQL comments took %v", d)
	}

	// Row 24: referrer spam, by host and subdomain only.
	ref := func(s string) map[string]string { return map[string]string{"Referer": s} }
	status(from1, "GET", "guarded.example", "/", ref("http://spam.example/"), 403)
	status(from1, "GET", "guarded.example", "/", ref("https://www.spam.example:8443/page?x=1"), 403)
	status(from1, "GET", "guarded.example", "/", ref("http://user@spam.example"), 403)
	status(from1, "GET", "guarded.example", "/", ref("http://spam.example.org/"), 200)
	status(from1, "GET", "guarded.example", "/", ref("http://notspam.example/"), 200)
	status(from1, "GET", "guarded.example", "/", ref("http://example.com/?from=spam.example"), 200)

	// Row 18: ranges.
	rng := func(s string) map[string]string { return map[string]string{"Range": s} }
	status(from1, "GET", "guarded.example", "/file.txt", rng("bytes=0-1,4-5"), 206)
	status(from1, "GET", "guarded.example", "/file.txt", rng("bytes=0-1,2-3,4-5"), 416)

	// Row 23: X-Frame-Options from nginx; a backend's own header is kept.
	if resp, _ := do(from1, "GET", "guarded.example", "/", nil); resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("X-Frame-Options on a static file: %q", resp.Header.Values("X-Frame-Options"))
	}
	if resp, _ := do(from1, "GET", "guarded.example", "/missing", nil); resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("X-Frame-Options on 404 (always): %q", resp.Header.Values("X-Frame-Options"))
	}
	if resp, _ := do(from1, "GET", "framed.example", "/", nil); resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("X-Frame-Options through the proxy: %q", resp.Header.Values("X-Frame-Options"))
	}
	if resp, _ := do(from1, "GET", "framed.example", "/xfo", nil); strings.Join(resp.Header.Values("X-Frame-Options"), ",") != "DENY" {
		t.Errorf("backend X-Frame-Options not kept alone: %q", resp.Header.Values("X-Frame-Options"))
	}
	// A client location with its own add_header does not inherit it: the
	// setting is a default the site can override (docs/firewall.md).
	if resp, _ := do(from1, "GET", "guarded.example", "/open/", nil); len(resp.Header.Values("X-Frame-Options")) != 0 || resp.Header.Get("X-Client") != "yes" {
		t.Errorf("client location: X-Frame-Options %q, X-Client %q", resp.Header.Values("X-Frame-Options"), resp.Header.Get("X-Client"))
	}
	if resp, _ := do(from1, "GET", "open.example", "/", nil); len(resp.Header.Values("X-Frame-Options")) != 0 {
		t.Errorf("X-Frame-Options without the setting: %q", resp.Header.Values("X-Frame-Options"))
	}

	// Row 15: request rate per address. 1 per minute with a burst of 2:
	// three requests pass, the fourth gets 429; another address and
	// another domain are not affected.
	for range 3 {
		status(from1, "GET", "limited.example", "/", nil, 200)
	}
	status(from1, "GET", "limited.example", "/", nil, 429)
	status(from2, "GET", "limited.example", "/", nil, 200)
	// A good user agent passes the user agent filters but not the limit:
	// with a burst of 1, the third request gets 429. A bad one is still
	// refused there.
	for range 2 {
		status(from1, "GET", "goodlimited.example", "/", ua(good), 200)
	}
	status(from1, "GET", "goodlimited.example", "/", ua(good), 429)
	status(from2, "GET", "goodlimited.example", "/", ua("Mozilla/5.0 (compatible; EvilCrawler/1.0)"), 403)
	// Without a burst only the first request passes.
	status(from1, "GET", "noburst.example", "/", nil, 200)
	status(from1, "GET", "noburst.example", "/", nil, 429)
	status(from1, "GET", "open.example", "/", nil, 200)

	// Rows 13, 16: one connection per address. While a request to Apache
	// is held open, a second one from the same address gets 429.
	slowDone := make(chan error, 1)
	go func() {
		resp, err := clientFrom("127.0.0.1").Get(url("proxied.example", "/slow"))
		if err == nil {
			_ = resp.Body.Close()
		}
		slowDone <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow request did not reach Apache")
	}
	status(clientFrom("127.0.0.1"), "GET", "proxied.example", "/", nil, 429)
	status(clientFrom("127.0.0.2"), "GET", "proxied.example", "/", nil, 200)
	releaseOnce.Do(func() { close(release) })
	if err := <-slowDone; err != nil {
		t.Errorf("slow request: %v", err)
	}
	// The slot is freed when nginx finishes the first request, which may
	// be a moment after the client has the response.
	freed := false
	for range 50 {
		if resp, _ := do(clientFrom("127.0.0.1"), "GET", "proxied.example", "/", nil); resp.StatusCode == 200 {
			freed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !freed {
		t.Error("connection limit not released after the slow request ended")
	}

	// Rows 13, 14: bandwidth. 40 KiB at 8 KiB/s takes about 4 s; nginx
	// counts in whole seconds of the clock, so allow one second less and
	// some slack. Without the limit it takes milliseconds.
	start = time.Now()
	if resp, body := do(from1, "GET", "slowdown.example", "/big.txt", nil); resp.StatusCode != 200 || len(body) != 40<<10 {
		t.Errorf("big file: %d, %d bytes", resp.StatusCode, len(body))
	}
	if d := time.Since(start); d < 2*time.Second {
		t.Errorf("40 KiB at 8 KiB/s took only %v", d)
	}

	// Row 16: a client that does not finish its request header is
	// disconnected after client_header_timeout (2 s). The documentation
	// says the request ends with 408; nginx may send it or just close.
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", te.httpPort))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: open.example\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	start = time.Now()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	d := time.Since(start)
	switch {
	case err == nil:
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Errorf("incomplete header: got %d, want 408 or a closed connection", resp.StatusCode)
		}
	case !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET):
		t.Errorf("incomplete header: %v", err)
	}
	if d > 8*time.Second || d < time.Second {
		t.Errorf("incomplete header: answered after %v, want about 2 s", d)
	}
	if t.Failed() {
		if log, err := os.ReadFile(filepath.Join(te.work, "logs", "error.log")); err == nil {
			t.Logf("error log:\n%s", log)
		}
	}
}

// clientFrom returns a client whose connections come from the local
// address src and go to 127.0.0.1, whatever the URL host. It keeps no idle
// connections and does not follow redirects.
func clientFrom(src string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(a)
			return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
