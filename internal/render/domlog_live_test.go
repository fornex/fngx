// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/domlog"
	"github.com/fornex/fngx/internal/model"
)

// TestDomLogLive starts a real nginx with the access logs of cPanel on
// and a receiver at the relay's socket (N-8). Each request carries a
// unique tag in its query. A request nginx answers itself (a static file
// in hybrid mode, a cache hit, everything in nginx mode, an error page)
// arrives exactly once with the right log name, port and visitor
// address; one that reached Apache never does, since Apache logs it
// itself; and neither does one of a domain without a usable log or of a
// default server.
func TestDomLogLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		// 127.0.0.3 and 127.0.0.4 are local addresses only on Linux.
		t.Skip("needs Linux")
	}
	te := newTestEnv(t)
	r := newRenderer(t)

	// The relay's socket: the test reads it in place of "fngx domlog".
	sock := filepath.Join(te.work, "domlog.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := os.Chmod(sock, 0o666); err != nil { //nolint:gosec // nginx workers may run as another user
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		lines []domlog.Line
		bad   []string
	)
	go func() {
		buf := make([]byte, domlog.MaxDatagram)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			l, err := domlog.Parse(buf[:n], DomLogTag)
			mu.Lock()
			if err != nil {
				bad = append(bad, fmt.Sprintf("%q: %v", buf[:n], err))
			} else {
				lines = append(lines, l)
			}
			mu.Unlock()
		}
	}()

	apache := &backendCounter{}
	serve(t, te.apache.String(), nil, apache)

	logDir := filepath.Join(te.work, "domlogs")
	s := te.baseServer()
	s.Dedicated = nil
	s.Cache = model.ServerCache{Proxy: ptr(true), FastCGI: ptr(true)}
	s.StaticExtensions = []string{"png"}
	// 127.0.0.4 stands for Cloudflare; 127.0.0.3 for any other visitor.
	s.Cloudflare = []netip.Prefix{netip.MustParsePrefix("127.0.0.4/32")}
	s.DomLog = &DomLog{Socket: sock, Dir: logDir}
	withLog := func(d *Domain, name string) {
		d.AccessLog = filepath.Join(logDir, name)
		d.BytesLog = d.AccessLog + "-bytes_log"
	}

	proxy := te.domain("proxy.example", model.ModeProxy)
	proxy.TLS = te.tls("proxy.example")
	withCache(&proxy, s.Cache, model.Settings{Cache: ptr(true)})
	withLog(&proxy, "proxy.example")
	// An addon domain logs under the name of its cPanel virtual host.
	hybrid := te.domain("hybrid.example", model.ModeHybrid)
	hybrid.TLS = te.tls("hybrid.example")
	withLog(&hybrid, "addon.main.example")
	php := te.domain("php.example", model.ModeNginx)
	php.TLS = te.tls("php.example")
	withLog(&php, "php.example")
	// No log in cPanel's data: nothing is sent, the rebuild warns.
	nolog := te.domain("nolog.example", model.ModeNginx)

	domains := []Domain{proxy, hybrid, php, nolog}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	writeFile(t, filepath.Join(hybrid.DocRoot, "img.png"), "PNGDATA")
	writeFile(t, filepath.Join(php.DocRoot, "index.php"), "<?php // served by the fake PHP-FPM")
	writeFile(t, filepath.Join(php.DocRoot, "page.html"), "static page")
	writeFile(t, filepath.Join(nolog.DocRoot, "page.html"), "static page")

	fpmLn, err := net.Listen("unix", php.PHPSocket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(php.PHPSocket, 0o666); err != nil { //nolint:gosec // nginx workers may run as another user
		t.Fatal(err)
	}
	go func() { _ = fcgi.Serve(fpmLn, &backendCounter{}) }()
	t.Cleanup(func() { _ = fpmLn.Close() })

	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], `"nolog.example"`) {
		t.Errorf("warnings = %q, want one for nolog.example", res.Warnings)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	// want: tag -> the line expected for it ("" for none).
	type expectLine struct{ name, port, addr, status string }
	want := map[string]*expectLine{}
	tag := 0
	do := func(src, scheme, host, path string, hdr map[string]string, exp *expectLine) string {
		t.Helper()
		tag++
		key := fmt.Sprintf("n8t%d", tag)
		port := te.httpPort
		if scheme == "https" {
			port = te.httpsPort
		}
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s://%s:%d%s?%s", scheme, host, port, path, key), nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		c := clientFrom(src)
		if scheme == "https" {
			c = httpClient("127.0.0.1")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", req.URL, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		want[key] = exp
		return resp.Header.Get(CacheHeader)
	}
	line := func(name, port, addr, status string) *expectLine {
		return &expectLine{name, port, addr, status}
	}

	// proxy mode: Apache logs everything it answers.
	do("127.0.0.1", "http", "proxy.example", "/p", nil, nil)
	do("127.0.0.1", "https", "proxy.example", "/p", nil, nil)
	// A cache hit is answered by nginx alone. The tag is part of the
	// cache key, so the first request of each tag is a MISS.
	if st := do("127.0.0.1", "http", "proxy.example", "/c", nil, nil); st != "MISS" {
		t.Fatalf("first request: cache %q", st)
	}
	hitKey := fmt.Sprintf("n8t%d", tag)
	// Repeat the same URL until a HIT; each HIT is one line.
	hits := 0
	for range 50 {
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://proxy.example:%d/c?%s", te.httpPort, hitKey), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := clientFrom("127.0.0.1").Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.Header.Get(CacheHeader) == "HIT" {
			hits++
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if hits != 1 {
		t.Fatal("never a cache HIT")
	}
	want[hitKey] = line("proxy.example", "80", "127.0.0.1", "200")

	// hybrid mode: static files by nginx, the rest by Apache.
	do("127.0.0.1", "http", "hybrid.example", "/img.png", nil, line("addon.main.example", "80", "127.0.0.1", "200"))
	do("127.0.0.1", "https", "hybrid.example", "/img.png", nil, line("addon.main.example", "443", "127.0.0.1", "200"))
	do("127.0.0.1", "http", "hybrid.example", "/page", nil, nil)
	// A missing static file falls back to Apache (M-7), which logs it.
	do("127.0.0.1", "http", "hybrid.example", "/missing.png", nil, nil)
	// The visitor's address as Apache logs it (mod_remoteip): Cloudflare's
	// CF-Connecting-IP only from Cloudflare.
	cf := map[string]string{"CF-Connecting-IP": "203.0.113.9"}
	do("127.0.0.4", "http", "hybrid.example", "/img.png", cf, line("addon.main.example", "80", "203.0.113.9", "200"))
	do("127.0.0.3", "http", "hybrid.example", "/img.png", cf, line("addon.main.example", "80", "127.0.0.3", "200"))

	// nginx mode: every request, PHP included.
	do("127.0.0.1", "http", "php.example", "/index.php", nil, line("php.example", "80", "127.0.0.1", "200"))
	do("127.0.0.1", "https", "php.example", "/page.html", nil, line("php.example", "443", "127.0.0.1", "200"))
	do("127.0.0.1", "http", "php.example", "/none.html", nil, line("php.example", "80", "127.0.0.1", "404"))

	// No log name, no line; nor for a name no domain has (default server).
	do("127.0.0.1", "http", "nolog.example", "/page.html", nil, nil)
	do("127.0.0.1", "http", "unknown.example", "/", nil, nil)

	expected := 0
	for _, e := range want {
		if e != nil {
			expected++
		}
	}
	// nginx sends the line when the request ends, which may be a moment
	// after the client has the response; then wait a little longer for
	// a line that should not come.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(lines)
		mu.Unlock()
		if n >= expected || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	for _, b := range bad {
		t.Errorf("bad datagram %s", b)
	}
	got := map[string][]domlog.Line{}
	for _, l := range lines {
		key := ""
		if _, after, ok := strings.Cut(l.Combined, "?"); ok {
			key, _, _ = strings.Cut(after, " ")
		}
		got[key] = append(got[key], l)
	}
	for key, e := range want {
		ls := got[key]
		delete(got, key)
		if e == nil {
			if len(ls) > 0 {
				t.Errorf("%s: logged by nginx although Apache logs it or it has no log: %+v", key, ls)
			}
			continue
		}
		if len(ls) != 1 {
			t.Errorf("%s: %d lines, want 1: %+v", key, len(ls), ls)
			continue
		}
		l := ls[0]
		fields := strings.Fields(l.Combined)
		if l.Name != e.name || l.Port != e.port || len(fields) < 9 || fields[0] != e.addr || fields[8] != e.status {
			t.Errorf("%s: got %+v, want %+v", key, l, *e)
		}
		if l.In == "0" || l.Out == "0" {
			t.Errorf("%s: bytes in %s, out %s", key, l.In, l.Out)
		}
	}
	for key, ls := range got {
		t.Errorf("unexpected lines for %q: %+v", key, ls)
	}
}
