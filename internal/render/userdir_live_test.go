// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/fcgi"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// TestUserdirLive starts a real nginx and checks userdir in nginx mode
// (U-5, customer 29.11.2026): /~<owner>/ serves the owner's public_html,
// PHP goes to the domain's pool with the script's real path, another
// account's directory and hidden files are not served, and a domain without
// the setting has no userdir.
func TestUserdirLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux") // like the other live tests
	}
	te := newTestEnv(t)
	s := te.baseServer()
	s.HTTP3 = false

	on := te.domain("ud.example", model.ModeNginx)
	on.UserDir = filepath.Join(te.home, "alice", "public_html")
	on.Settings.Site = siteEffective(model.SiteSettings{Userdir: ptr(true)})
	off := te.domain("noud.example", model.ModeNginx)
	off.UserDir = on.UserDir
	off.Settings.Site = siteEffective(model.SiteSettings{})
	domains := []Domain{on, off}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	writeFile(t, filepath.Join(on.UserDir, "page.html"), "alice's page")
	writeFile(t, filepath.Join(on.UserDir, "x.php"), "<?php")
	writeFile(t, filepath.Join(on.UserDir, "sub", "index.php"), "<?php")
	writeFile(t, filepath.Join(on.UserDir, ".secret"), "secret")
	writeFile(t, filepath.Join(te.home, "bob", "public_html", "page.html"), "bob's page")

	ln, err := net.Listen("unix", on.PHPSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		_ = fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			_, _ = fmt.Fprintf(w, "php script=%s", fcgi.ProcessEnv(req)["SCRIPT_FILENAME"]) //nolint:gosec // plain-text test echo
		}))
	}()

	res, err := newRenderer(t).All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	c := httpClient("127.0.0.1")
	url := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	if r := get(t, c, url("ud.example", "/~alice")); r.status != 301 || !strings.HasSuffix(r.location, "/~alice/") {
		t.Errorf("/~alice: %d %q, want 301 to /~alice/", r.status, r.location)
	}
	expect(t, c, url("ud.example", "/~alice/page.html"), 200, "alice's page")
	expect(t, c, url("ud.example", "/~alice/x.php"), 200, "php script="+filepath.Join(on.UserDir, "x.php"))
	expect(t, c, url("ud.example", "/~alice/missing.php"), 404, "")
	// The index file reaches the pool through the nested PHP location.
	expect(t, c, url("ud.example", "/~alice/sub/"), 200, "php script="+filepath.Join(on.UserDir, "sub", "index.php"))
	expect(t, c, url("ud.example", "/~alice/.secret"), 403, "")
	expect(t, c, url("ud.example", "/~bob/page.html"), 404, "")
	expect(t, c, url("noud.example", "/~alice/page.html"), 404, "")
}
