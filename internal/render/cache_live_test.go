// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/cache"
	"github.com/fornex/fngx/internal/model"
)

// backendCounter answers every request with a body that names the host,
// the path and how many requests the backend has seen for them, so a
// response from the cache is recognised by an old count.
type backendCounter struct {
	mu   sync.Mutex
	hits map[string]int
}

func (b *backendCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Host + r.URL.RequestURI()
	b.mu.Lock()
	if b.hits == nil {
		b.hits = map[string]int{}
	}
	b.hits[key]++
	n := b.hits[key]
	b.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/setcookie") {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	if strings.HasPrefix(r.URL.Path, "/private") {
		w.Header().Set("Cache-Control", "private")
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprintf(w, "%s %s %s #%d", r.Method, r.Host, r.URL.RequestURI(), n) //nolint:gosec // test backend, plain text read by the test only
}

// count returns how often proxied.example asked for uri.
func (b *backendCounter) count(uri string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hits["proxied.example"+uri]
}

// TestCacheLive starts a real nginx with the cache on and checks what
// visitors get (C-1 to C-9): MISS then HIT, BYPASS for session cookies and
// credentials, no caching of other methods and of responses with
// Set-Cookie, stale copies while the backend is down, the browser expiry
// of static files and the purge of one domain.
func TestCacheLive(t *testing.T) {
	te := newTestEnv(t)
	r := newRenderer(t)

	apache := &backendCounter{}
	apacheLn, err := net.Listen("tcp", te.apache.String())
	if err != nil {
		t.Fatal(err)
	}
	apacheSrv := &http.Server{Handler: apache, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = apacheSrv.Serve(apacheLn) }()
	t.Cleanup(func() { _ = apacheSrv.Close() })

	s := te.baseServer()
	s.Dedicated = nil
	s.Cache = model.ServerCache{Proxy: ptr(true), FastCGI: ptr(true)}
	s.StaticExtensions = []string{"css", "txt"}

	// proxied: proxy cache with the built-in values.
	proxied := te.domain("proxied.example", model.ModeProxy)
	proxied.Aliases = []model.Domain{"www.proxied.example"}
	withCache(&proxied, s.Cache, model.Settings{Cache: ptr(true)})
	// hybrid: proxy cache for what goes to Apache, expiry for static files.
	hybrid := te.domain("hybrid.example", model.ModeHybrid)
	withCache(&hybrid, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{StaticExpires: ptr(model.Expiry("7d"))}})
	// stale and nostale: entries expire after a second; only stale serves
	// them while Apache is down (C-4).
	stale := te.domain("stale.example", model.ModeProxy)
	withCache(&stale, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{Valid: ptr(model.CacheTime("1s"))}})
	nostale := te.domain("nostale.example", model.ModeProxy)
	withCache(&nostale, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{
		Valid: ptr(model.CacheTime("1s")), UseStale: ptr(false),
	}})
	// uncached: cache off.
	uncached := te.domain("uncached.example", model.ModeProxy)
	// minuses: stored after the second request only.
	minuses := te.domain("minuses.example", model.ModeProxy)
	withCache(&minuses, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{MinUses: ptr(2)}})
	// php and phpstale: FastCGI cache in nginx mode.
	php := te.domain("php.example", model.ModeNginx)
	withCache(&php, s.Cache, model.Settings{Cache: ptr(true)})
	phpstale := te.domain("phpstale.example", model.ModeNginx)
	withCache(&phpstale, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{Valid: ptr(model.CacheTime("1s"))}})
	// The PHP-FPM pools of both share one socket here.
	phpstale.PHPSocket = php.PHPSocket

	domains := []Domain{proxied, hybrid, stale, nostale, uncached, minuses, php, phpstale}
	for i := range domains {
		te.prepare(t, &domains[i])
		writeFile(t, filepath.Join(domains[i].DocRoot, "index.php"), "<?php // served by the fake PHP-FPM")
	}
	writeFile(t, filepath.Join(hybrid.DocRoot, "s.css"), "body{}")

	// Fake PHP-FPM, a FastCGI responder on the domains' socket.
	fpm := &backendCounter{}
	fpmLn, err := net.Listen("unix", php.PHPSocket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(php.PHPSocket, 0o666); err != nil { //nolint:gosec // nginx workers may run as another user
		t.Fatal(err)
	}
	go func() { _ = fcgi.Serve(fpmLn, fpm) }()
	t.Cleanup(func() { _ = fpmLn.Close() })

	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	client := clientFrom("127.0.0.1")
	type result struct {
		status int
		cache  string
		body   string
		header http.Header
	}
	do := func(method, host, uri string, hdr map[string]string) result {
		t.Helper()
		req, err := http.NewRequest(method, fmt.Sprintf("http://%s:%d%s", host, te.httpPort, uri), nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s%s: %v", method, host, uri, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return result{resp.StatusCode, resp.Header.Get(CacheHeader), string(body), resp.Header}
	}
	// want checks the status and the cache header of one request.
	want := func(method, host, uri string, hdr map[string]string, status int, cacheState string) result {
		t.Helper()
		got := do(method, host, uri, hdr)
		if got.status != status || got.cache != cacheState {
			t.Errorf("%s %s%s %v: got %d %s=%q %q, want %d %q", method, host, uri, hdr, got.status, CacheHeader, got.cache, got.body, status, cacheState)
		}
		return got
	}
	// hit waits until a request is answered from the cache: nginx stores
	// the entry when the backend response is complete, which may be a
	// moment after the client has it.
	hit := func(host, uri string) result {
		t.Helper()
		for range 50 {
			if got := do("GET", host, uri, nil); got.cache == "HIT" {
				return got
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("GET %s%s: never a HIT", host, uri)
		return result{}
	}

	// C-1, C-9: proxy mode. MISS, then HIT with the stored body.
	first := want("GET", "proxied.example", "/page", nil, 200, "MISS")
	if got := hit("proxied.example", "/page"); got.body != first.body {
		t.Errorf("HIT body %q, want %q", got.body, first.body)
	}
	if n := apache.count("/page"); n != 1 {
		t.Errorf("backend saw /page %d times, want 1", n)
	}
	// HEAD is answered from the GET entry (proxy_cache_convert_head).
	want("HEAD", "proxied.example", "/page", nil, 200, "HIT")
	// Another name of the domain and a query string are other entries.
	want("GET", "www.proxied.example", "/page", nil, 200, "MISS")
	want("GET", "proxied.example", "/page?x=1", nil, 200, "MISS")

	// C-7: session cookies and credentials bypass the cache.
	for _, c := range []string{"PHPSESSID=abc", "a=1; wordpress_logged_in_0123=x", "comment_author_ab=me"} {
		want("GET", "proxied.example", "/page", map[string]string{"Cookie": c}, 200, "BYPASS")
	}
	for _, c := range []string{"a=1", "xPHPSESSID=1", "phpsessid=1", "my_wordpress_logged_in_1=x"} {
		want("GET", "proxied.example", "/page", map[string]string{"Cookie": c}, 200, "HIT")
	}
	want("GET", "proxied.example", "/page", map[string]string{"Authorization": "Basic dTpw"}, 200, "BYPASS")
	// A bypassed response is not stored: the cached body is still the
	// first one.
	if got := hit("proxied.example", "/page"); got.body != first.body {
		t.Errorf("after BYPASS the entry changed: %q", got.body)
	}

	// C-7: other methods are not cached; responses with Set-Cookie or
	// Cache-Control: private are not stored.
	before := apache.count("/page")
	want("POST", "proxied.example", "/page", nil, 200, "")
	want("POST", "proxied.example", "/page", nil, 200, "")
	if n := apache.count("/page"); n != before+2 {
		t.Errorf("POST reached the backend %d times, want 2", n-before)
	}
	for _, p := range []string{"/setcookie", "/private"} {
		want("GET", "proxied.example", p, nil, 200, "MISS")
		time.Sleep(100 * time.Millisecond)
		want("GET", "proxied.example", p, nil, 200, "MISS")
		if n := apache.count(p); n != 2 {
			t.Errorf("%s reached the backend %d times, want 2", p, n)
		}
	}

	// C-5: min_uses 2 stores on the second request.
	want("GET", "minuses.example", "/", nil, 200, "MISS")
	want("GET", "minuses.example", "/", nil, 200, "MISS")
	hit("minuses.example", "/")

	// No cache: no header.
	want("GET", "uncached.example", "/", nil, 200, "")
	want("GET", "uncached.example", "/", nil, 200, "")

	// C-1: hybrid. Apache's answers are cached, static files are served by
	// nginx without the cache and get the browser expiry (C-6).
	want("GET", "hybrid.example", "/", nil, 200, "MISS")
	hit("hybrid.example", "/")
	css := want("GET", "hybrid.example", "/s.css", nil, 200, "")
	if cc := css.header.Get("Cache-Control"); cc != "max-age=604800" || css.header.Get("Expires") == "" {
		t.Errorf("static file: Cache-Control %q, Expires %q", cc, css.header.Get("Expires"))
	}
	if page := do("GET", "hybrid.example", "/", nil); page.header.Get("Cache-Control") != "" || page.header.Get("Expires") != "" {
		t.Errorf("page got an expiry: %v", page.header)
	}

	// C-1: nginx mode, FastCGI cache. HEAD has its own entry.
	firstPHP := want("GET", "php.example", "/index.php", nil, 200, "MISS")
	if got := hit("php.example", "/index.php"); got.body != firstPHP.body {
		t.Errorf("FastCGI HIT body %q, want %q", got.body, firstPHP.body)
	}
	want("HEAD", "php.example", "/index.php", nil, 200, "MISS")
	want("GET", "php.example", "/index.php", map[string]string{"Cookie": "PHPSESSID=1"}, 200, "BYPASS")

	// C-8: purging one domain removes its entries only.
	purged, err := cache.Purge(s.CacheDir, "proxied.example")
	if err != nil || purged.Files == 0 {
		t.Fatalf("purge: %+v %v", purged, err)
	}
	want("GET", "proxied.example", "/page", nil, 200, "MISS")
	if got := hit("proxied.example", "/page"); got.body == first.body {
		t.Errorf("purged entry still served: %q", got.body)
	}
	want("GET", "hybrid.example", "/", nil, 200, "HIT")
	want("GET", "php.example", "/index.php", nil, 200, "HIT")

	// C-4: with the backend down, an expired entry is served stale where
	// the setting is on; elsewhere the visitor gets 502.
	for _, h := range []string{"stale.example", "nostale.example"} {
		want("GET", h, "/", nil, 200, "MISS")
		hit(h, "/")
	}
	want("GET", "phpstale.example", "/index.php", nil, 200, "MISS")
	hit("phpstale.example", "/index.php")
	_ = apacheSrv.Close()
	_ = fpmLn.Close()
	// valid is 1s. nginx counts in whole seconds and serves an entry
	// until the second after its expiry has passed (valid_sec < now in
	// ngx_http_file_cache_read), so an entry lives up to two seconds.
	time.Sleep(2500 * time.Millisecond)
	staleBody := want("GET", "stale.example", "/", nil, 200, "STALE")
	if !strings.Contains(staleBody.body, "stale.example / #1") {
		t.Errorf("stale body %q", staleBody.body)
	}
	want("GET", "nostale.example", "/", nil, 502, "EXPIRED")
	want("GET", "uncached.example", "/", nil, 502, "")
	want("GET", "phpstale.example", "/index.php", nil, 200, "STALE")

	if t.Failed() {
		if log, err := os.ReadFile(filepath.Join(te.work, "logs", "error.log")); err == nil {
			t.Logf("error log:\n%s", log)
		}
	}
}
