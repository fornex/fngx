// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// TestClientRegexLimitLive sends a crafted URI to a client regex that the
// validator accepts but that backtracks polynomially (Q-6). Without the
// match limit of userrules.Rules.ConfigText nginx spends about 0.13 s of a
// worker on such a request before PCRE2 gives up (measured with nginx
// 1.29); with it, a few milliseconds. The workers serve every site of the
// server, so the time per request is what an attacker multiplies.
func TestClientRegexLimitLive(t *testing.T) {
	te := newTestEnv(t)
	r := newRenderer(t)
	s := te.baseServer()
	d := te.domain("regex.example", model.ModeNginx)
	d.Client = parseClientRules(t, `location ~ "^/.*a.*a.*a.*a.*a.*a.*a.*a.*a.*a.*a.*b$" { return 403; }
rewrite ^/old/(.*)$ /new/$1 permanent;
location ~* \.TXT$ { return 418; }
`)
	te.prepare(t, &d)
	res, err := r.All(&s, []Domain{d})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)
	h := httpClient("127.0.0.1")
	url := func(p string) string { return fmt.Sprintf("http://regex.example:%d%s", te.httpPort, p) }

	// The limit leaves the rules working: captures keep their numbers,
	// case-insensitive locations still match.
	if resp := get(t, h, url("/old/x")); resp.status != 301 || !strings.HasSuffix(resp.location, "/new/x") {
		t.Errorf("rewrite with a capture: got %d %q", resp.status, resp.location)
	}
	expect(t, h, url("/a/b.txt"), 418, "")
	expect(t, h, url("/"+strings.Repeat("a", 11)+"b"), 403, "")

	// 8000 characters: the request line still fits nginx's default
	// 8 KB header buffer.
	crafted := url("/" + strings.Repeat("a", 8000))
	get(t, h, crafted) // warm up the connection
	start := time.Now()
	resp := get(t, h, crafted)
	took := time.Since(start)
	if resp.status != 500 {
		t.Errorf("crafted URI: got %d, want 500 (the match limit fails the match)", resp.status)
	}
	if took > 50*time.Millisecond {
		t.Errorf("crafted URI took %s, want well under 50ms: the match limit is not in effect", took)
	}
	log, _ := os.ReadFile(filepath.Join(te.work, "logs", "error.log"))
	if !strings.Contains(string(log), "pcre2_match() failed: -47") && !strings.Contains(string(log), "pcre_exec() failed: -8") {
		t.Errorf("no match limit error in the error log:\n%s", log)
	}
}
