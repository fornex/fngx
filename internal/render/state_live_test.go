// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// TestDomainStateLive starts a real nginx and checks the domain states
// (U-14, U-15, U-16, decisions 28, 29): a blocked domain closes the
// connection without a response (444) on every name, over HTTP and HTTPS,
// and on every address, and no request reaches Apache; a request-limited
// domain answers 445 above the limit for requests passed to Apache or
// PHP-FPM, also after try_files and with the firewall's request limit on,
// but not for files nginx serves; switching both off restores the
// previous answers.
func TestDomainStateLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		// Requests from 127.0.0.2 need Linux, where all of 127.0.0.0/8 is
		// local.
		t.Skip("needs Linux")
	}
	te := newTestEnv(t)
	r := newRenderer(t)

	var mu sync.Mutex
	hits := map[string]int{}
	serve(t, te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		hits[req.Host]++
		mu.Unlock()
		_, _ = io.WriteString(w, "apache")
	}))
	apacheHits := func(host string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[host]
	}

	s := te.baseServer()
	// A dedicated address with its own default server, which passes
	// unknown names to Apache.
	s.Dedicated = []netip.Addr{te.dedicated4}
	// One request per minute per address with the built-in burst of 1:
	// two requests pass, the third gets the built-in 445. The per-domain
	// zone keeps its built-in values.
	s.DomainState = model.ServerDomainState{LimitIPRate: ptr(model.Rate("1r/m"))}

	blocked := te.domain("blocked.example", model.ModeProxy)
	blocked.Aliases = []model.Domain{"www.blocked.example"}
	blocked.ServiceNames = []model.Domain{"blocked.main.example"}
	blocked.TLS = te.tls("blocked.example")
	limited := te.domain("limited.example", model.ModeHybrid)
	// nginx mode, the application template sends unknown paths to
	// index.php with try_files, and the firewall's request limit is on:
	// before the fix, its server-level limit_req applied in "location /"
	// and nginx then skipped the limit of the PHP location. The PHP-FPM
	// socket does not exist, so PHP requests get 502.
	php := te.domain("php.example", model.ModeNginx)
	php.Settings.AppTemplate.Value = "generic-php"
	php.Settings.Firewall = resolveFirewall(model.FirewallSettings{ReqIP: ptr(true), ReqIPBurst: ptr(1000)})
	other := te.domain("other.example", model.ModeProxy)
	domains := []Domain{blocked, limited, php, other}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	writeFile(t, filepath.Join(limited.DocRoot, "style.css"), "body{}")
	writeFile(t, filepath.Join(php.DocRoot, "index.php"), "<?php")
	writeFile(t, filepath.Join(php.DocRoot, "logo.png"), "png")

	apply := func(blockedOn, limitedOn bool) {
		t.Helper()
		domains[0].Settings.State.Blocked = blockedOn
		domains[1].Settings.State.RequestLimited = limitedOn
		domains[2].Settings.State.RequestLimited = limitedOn
		res, err := r.All(&s, domains)
		if err != nil || len(res.Failed) > 0 {
			t.Fatal(err, res.Failed)
		}
		if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
			t.Fatalf("apply: %v", err)
		}
	}
	apply(true, true)
	startNginx(t, te)

	httpURL := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	httpsURL := func(host, p string) string { return fmt.Sprintf("https://%s:%d%s", host, te.httpsPort, p) }
	from1, from2, from3 := clientFrom("127.0.0.1"), clientFrom("127.0.0.2"), clientFrom("127.0.0.3")
	viaDedicated := httpClient(te.dedicated4.String())
	// HTTP/1.1 over TLS: nginx closes the connection. Over HTTP/2 it
	// resets the stream (seen with curl), which Go's client does not
	// report until its timeout.
	tlsClient := httpClient("127.0.0.1")
	tlsClient.Transport.(*http.Transport).ForceAttemptHTTP2 = false
	status := func(c *http.Client, url string, want int) {
		t.Helper()
		resp, err := c.Get(url)
		if err != nil {
			t.Errorf("GET %s: %v, want %d", url, err, want)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: got %d %q, want %d", url, resp.StatusCode, body, want)
		}
	}
	// 444: nginx closes the connection without a response, which the
	// client sees as an error, not as a status.
	closed := func(c *http.Client, url string) {
		t.Helper()
		resp, err := c.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			t.Errorf("GET %s: got %d, want the connection closed (444)", url, resp.StatusCode)
		}
	}

	// U-16, decision 28: every name, both schemes.
	for _, host := range []string{"blocked.example", "www.blocked.example", "blocked.main.example"} {
		closed(from1, httpURL(host, "/"))
		closed(from1, httpURL(host, "/index.php?x=1"))
		closed(tlsClient, httpsURL(host, "/"))
		closed(viaDedicated, httpURL(host, "/"))
		if n := apacheHits(host); n != 0 {
			t.Errorf("%s: %d requests reached Apache while blocked", host, n)
		}
	}
	status(from1, httpURL("other.example", "/"), 200)
	status(from1, httpURL("unknown.example", "/"), 200) // default server, Apache
	status(viaDedicated, httpURL("other.example", "/"), 200)

	// Decision 29: two requests from one address pass, the third gets 445.
	// Files nginx serves do not count and are never refused; a missing
	// static file goes to Apache and is refused; another address is not
	// affected.
	for range 5 {
		status(from1, httpURL("limited.example", "/style.css"), 200)
	}
	status(from1, httpURL("limited.example", "/"), 200)
	status(from1, httpURL("limited.example", "/"), 200)
	status(from1, httpURL("limited.example", "/"), 445)
	status(from1, httpURL("limited.example", "/page"), 445)
	status(from1, httpURL("limited.example", "/missing.css"), 445)
	status(from1, httpURL("limited.example", "/index.php/x.css"), 445)
	status(from1, httpURL("limited.example", "/style.css"), 200)
	status(from2, httpURL("limited.example", "/"), 200)
	status(from1, httpURL("other.example", "/"), 200)
	// The address counter is shared by all limited domains.
	status(from1, httpURL("php.example", "/pretty"), 445)
	// nginx mode: PHP counts after try_files, static files do not.
	for range 5 {
		status(from3, httpURL("php.example", "/logo.png"), 200)
	}
	status(from3, httpURL("php.example", "/pretty"), 502)
	status(from3, httpURL("php.example", "/index.php"), 502)
	status(from3, httpURL("php.example", "/pretty"), 445)

	// U-15: switching both off restores the previous answers, and the
	// service name goes to Apache through the default server again.
	apply(false, false)
	// Workers of the previous configuration may accept a few more
	// connections until they handle the reload; wait for the new ones.
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := from2.Get(httpURL("other.example", "/"))
		if err == nil {
			_ = resp.Body.Close()
		}
		if resp, err := from2.Get(httpURL("www.blocked.example", "/")); err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the configuration without states did not take effect")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, host := range []string{"blocked.example", "www.blocked.example", "blocked.main.example"} {
		status(from1, httpURL(host, "/"), 200)
		if n := apacheHits(host); n < 1 {
			t.Errorf("%s: %d requests reached Apache after unblocking, want 1", host, n)
		}
	}
	status(tlsClient, httpsURL("blocked.example", "/"), 200)
	for range 4 {
		status(from1, httpURL("limited.example", "/"), 200)
		status(from3, httpURL("php.example", "/pretty"), 502)
	}

	if t.Failed() {
		if log, err := os.ReadFile(filepath.Join(te.work, "logs", "error.log")); err == nil {
			t.Logf("error log:\n%s", log)
		}
	}
}

// TestBlockedPageLive starts a real nginx with the admin's page of blocked
// domains (decision 94): every name of a blocked domain answers 403 with
// the page over HTTP and HTTPS (HTTP/1.1 and HTTP/2) and through a
// dedicated address, whatever the method and the path, the page's own
// location included, and no request reaches Apache. A link put in place
// of the page is not followed.
func TestBlockedPageLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux") // the dedicated address 127.0.0.2
	}
	te := newTestEnv(t)
	r := newRenderer(t)

	var mu sync.Mutex
	hits := 0
	serve(t, te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = io.WriteString(w, "apache")
	}))

	const page = "<!doctype html>\n<title>Сайт заблокирован</title>\n<p>Обратитесь к хостеру.</p>\n"
	pagePath := filepath.Join(te.work, "blocked.html")
	writeFile(t, pagePath, page)
	s := te.baseServer()
	s.Dedicated = []netip.Addr{te.dedicated4}
	s.DomainState.BlockedPage = pagePath
	blocked := te.domain("blocked.example", model.ModeHybrid)
	blocked.Aliases = []model.Domain{"www.blocked.example"}
	blocked.ServiceNames = []model.Domain{"blocked.main.example"}
	blocked.ServiceSubdomains = []model.Domain{"cpanel.blocked.example"}
	blocked.TLS = te.tls("blocked.example")
	blocked.Settings.State.Blocked = true
	other := te.domain("other.example", model.ModeProxy)
	domains := []Domain{blocked, other}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	writeFile(t, filepath.Join(blocked.DocRoot, "style.css"), "body{}")
	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	h1 := httpClient("127.0.0.1")
	h1.Transport.(*http.Transport).ForceAttemptHTTP2 = false
	h2, viaDedicated := httpClient("127.0.0.1"), httpClient(te.dedicated4.String())
	check := func(c *http.Client, method, url string, wantProto int) {
		t.Helper()
		req, err := http.NewRequest(method, url, strings.NewReader("a=1"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Errorf("%s %s: %v", method, url, err)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := page
		if method == http.MethodHead {
			want = ""
		}
		if resp.StatusCode != http.StatusForbidden || string(body) != want || resp.ProtoMajor != wantProto ||
			resp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s %s: HTTP/%d %d %q %q, want HTTP/%d 403 with the page", method, url,
				resp.ProtoMajor, resp.StatusCode, resp.Header.Get("Content-Type"), body, wantProto)
		}
	}
	for _, host := range []string{"blocked.example", "www.blocked.example", "blocked.main.example", "cpanel.blocked.example"} {
		for _, p := range []string{"/", "/index.php?x=1", "/style.css", "/.well-known/acme-challenge/x", blockedPageURI} {
			check(h1, http.MethodGet, fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p), 1)
		}
		for _, m := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions} {
			check(h1, m, fmt.Sprintf("http://%s:%d/wp-login.php", host, te.httpPort), 1)
		}
		check(viaDedicated, http.MethodGet, fmt.Sprintf("http://%s:%d/", host, te.httpPort), 1)
		check(h1, http.MethodPost, fmt.Sprintf("https://%s:%d/", host, te.httpsPort), 1)
		check(h2, http.MethodGet, fmt.Sprintf("https://%s:%d/index.php", host, te.httpsPort), 2)
	}
	// nginx reads the file at every request: a link put in its place,
	// here to a file of another account, is not followed.
	secret := filepath.Join(te.work, "secret.txt")
	writeFile(t, secret, "secret")
	if err := os.Remove(pagePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, pagePath); err != nil {
		t.Fatal(err)
	}
	if st := get(t, h1, fmt.Sprintf("http://blocked.example:%d/", te.httpPort)); st.status != http.StatusForbidden || strings.Contains(st.body, "secret") {
		t.Errorf("page replaced by a link: %d %q", st.status, st.body)
	}
	if st := get(t, h1, fmt.Sprintf("http://other.example:%d/", te.httpPort)); st.status != 200 || st.body != "apache" {
		t.Errorf("other.example: %d %q", st.status, st.body)
	}
	mu.Lock()
	if hits != 1 {
		t.Errorf("Apache got %d requests, want 1 (other.example)", hits)
	}
	mu.Unlock()

	if t.Failed() {
		if log, err := os.ReadFile(filepath.Join(te.work, "logs", "error.log")); err == nil {
			t.Logf("error log:\n%s", log)
		}
	}
}
