// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// TestDomainStateLive starts a real nginx and checks the domain states
// (U-14, U-15, U-16, decisions 28, 29): a blocked domain closes the
// connection without a response (444) on every name, over HTTP and HTTPS,
// and no request reaches Apache; a request-limited domain answers 445 above
// the limit, except for static files; switching both off restores the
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
	serve(t, "tcp", te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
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
	s.Dedicated = nil
	// One request per minute per address with the built-in burst of 1:
	// two requests pass, the third gets the built-in 445. The per-domain
	// zone keeps its built-in values.
	s.DomainState = model.ServerDomainState{LimitIPRate: ptr(model.Rate("1r/m"))}

	blocked := te.domain("blocked.example", model.ModeProxy)
	blocked.Aliases = []model.Domain{"www.blocked.example"}
	blocked.ServiceNames = []model.Domain{"blocked.main.example"}
	blocked.TLS = te.tls("blocked.example")
	limited := te.domain("limited.example", model.ModeHybrid)
	other := te.domain("other.example", model.ModeProxy)
	domains := []Domain{blocked, limited, other}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	writeFile(t, filepath.Join(limited.DocRoot, "style.css"), "body{}")

	apply := func(blockedOn, limitedOn bool) {
		t.Helper()
		domains[0].Settings.State.Blocked = blockedOn
		domains[1].Settings.State.RequestLimited = limitedOn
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
	from1, from2 := clientFrom("127.0.0.1"), clientFrom("127.0.0.2")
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
		if n := apacheHits(host); n != 0 {
			t.Errorf("%s: %d requests reached Apache while blocked", host, n)
		}
	}
	status(from1, httpURL("other.example", "/"), 200)
	status(from1, httpURL("unknown.example", "/"), 200) // default server, Apache

	// Decision 29: two requests from one address pass, the third gets 445.
	// Static files do not count and are never refused; another address
	// is not affected.
	status(from1, httpURL("limited.example", "/"), 200)
	status(from1, httpURL("limited.example", "/"), 200)
	status(from1, httpURL("limited.example", "/"), 445)
	status(from1, httpURL("limited.example", "/page"), 445)
	for range 5 {
		status(from1, httpURL("limited.example", "/style.css"), 200)
		status(from1, httpURL("limited.example", "/STYLE.CSS?v=2"), 200) // missing: Apache, still not counted
	}
	status(from2, httpURL("limited.example", "/"), 200)
	status(from1, httpURL("other.example", "/"), 200)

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
	}

	if t.Failed() {
		if log, err := os.ReadFile(filepath.Join(te.work, "logs", "error.log")); err == nil {
			t.Logf("error log:\n%s", log)
		}
	}
}
