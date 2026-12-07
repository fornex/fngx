// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// TestIntegrationLiveClientRules runs a client's own rules against a real
// nginx the way an account owner trying to reach another account would
// (Q-6, T-8). One account's rules must not read another account's files,
// put headers into responses through captures, or change another
// domain's answers.
//
// The workers of this test run as root, so file permissions do not stop
// them: what keeps the other account's file closed is
// "disable_symlinks if_not_owner" and the validator. Hard links are not
// covered: they depend on fs.protected_hardlinks. Giving the two accounts'
// files different owners needs root; CI runs this test as root (the
// "Render live test as root" step matches TestIntegrationLive).
func TestIntegrationLiveClientRules(t *testing.T) {
	te := newTestEnv(t)
	if os.Geteuid() != 0 {
		t.Log("not root: ownership check skipped")
		t.Skip("needs root to give the two accounts' files different owners")
	}
	rend := newRenderer(t)
	s := te.baseServer()

	const secret = "the victim's secret"
	victim := te.domain("victim.example", model.ModeNginx)
	victim.User = "victim"
	victim.DocRoot = filepath.Join(te.home, "victim", "public_html")
	te.prepare(t, &victim)
	victimFile := filepath.Join(victim.DocRoot, "secret.txt")
	writeFile(t, victimFile, secret)

	attackerHome := filepath.Join(te.home, "attacker")
	attacker := te.domain("attacker.example", model.ModeNginx)
	attacker.User = "attacker"
	attacker.DocRoot = filepath.Join(attackerHome, "public_html")
	te.prepare(t, &attacker)
	hybrid := te.domain("hybrid.example", model.ModeHybrid)
	hybrid.User = "attacker"
	hybrid.DocRoot = filepath.Join(attackerHome, "hybrid")
	te.prepare(t, &hybrid)
	for _, root := range []string{attacker.DocRoot, hybrid.DocRoot} {
		writeFile(t, filepath.Join(root, "own.txt"), "own file")
		mustSymlink(t, filepath.Join(root, "own.txt"), filepath.Join(root, "ownlink.txt"))
		mustSymlink(t, victimFile, filepath.Join(root, "flink.txt"))
		mustSymlink(t, filepath.Join(root, "flink.txt"), filepath.Join(root, "chain.txt"))
		mustSymlink(t, victim.DocRoot, filepath.Join(root, "dlink"))
	}
	chownAll(t, attackerHome, 2002)
	// The same link owned by the victim is followed: only the owner check
	// stops the attacker's links.
	mustSymlink(t, victimFile, filepath.Join(attacker.DocRoot, "vlink.txt"))
	chownAll(t, filepath.Join(te.home, "victim"), 2001)
	if err := os.Lchown(filepath.Join(attacker.DocRoot, "vlink.txt"), 2001, 2001); err != nil {
		t.Fatal(err)
	}

	attacker.Client = parseClientRules(t, `rewrite ^/r0$ /own.txt last;
rewrite ^/r1$ /flink.txt last;
rewrite ^/r2$ /dlink/secret.txt last;
rewrite ^/r3$ /flink.txt?u=$request_uri last;
location /in/ { rewrite ^ /dlink/secret.txt break; }
location ^~ /dlink/ { }
location /n/ { location /n/x/ { rewrite ^ /flink.txt break; } }
location = / { return 200 "attacker"; }
rewrite "(?s)^/c/(.*)$" /target/$1 redirect;
location /q/ { return 302 "/target?u=$request_uri"; }
location /a/ { return 302 "/target?u=$arg_x"; }
add_header X-Attacker yes always;
expires 1y;
`)
	hybrid.Client = parseClientRules(t, `rewrite ^/r0$ /own.txt last;
rewrite ^/r1$ /flink.txt last;
`)
	res, err := rend.All(&s, []Domain{victim, attacker, hybrid})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	serve(t, te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "backend uri=%s", r.URL.Path) //nolint:gosec // plain-text test echo
	}))
	startNginx(t, te)
	h := httpClient("127.0.0.1")
	url := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	attackerURL := func(p string) string { return url("attacker.example", p) }
	hybridURL := func(p string) string { return url("hybrid.example", p) }

	// Controls: each account reads its own files, through the same links
	// and rewrites the attacks below use, and a link the victim owns is
	// followed.
	expect(t, h, url("victim.example", "/secret.txt"), 200, secret)
	expect(t, h, attackerURL("/own.txt"), 200, "own file")
	expect(t, h, attackerURL("/ownlink.txt"), 200, "own file")
	expect(t, h, attackerURL("/r0"), 200, "own file")
	expect(t, h, attackerURL("/vlink.txt"), 200, secret)
	expect(t, h, hybridURL("/ownlink.txt"), 200, "own file")
	expect(t, h, hybridURL("/r0"), 200, "own file")

	// Another account's file through links the attacker owns: directly,
	// through a chain, through rewrites at server level, in a location,
	// in a nested location, in a ^~ location without try_files, with a
	// query, and through encoded slashes. Where try_files of "location /"
	// checks the file, the refused link counts as missing (404, while
	// /ownlink.txt above passes the same check); elsewhere the static
	// module refuses it (403).
	for p, status := range map[string]int{
		"/flink.txt": 404, "/chain.txt": 404, "/r1": 404, "/r3": 404,
		"/dlink/secret.txt": 403, "/dlink%2fsecret.txt": 403, "/r2": 403, "/in/x": 403, "/n/x/y": 403,
	} {
		expect(t, h, attackerURL(p), status, "")
	}
	// Dot segments, encoded once or twice, never leave the document root.
	expect(t, h, attackerURL("/%2e%2e/%2e%2e/victim/public_html/secret.txt"), 400, "")
	expect(t, h, attackerURL("/%252e%252e/%252e%252e/victim/public_html/secret.txt"), 404, "")
	// In hybrid mode nginx does not open the link and passes the request to
	// Apache, whose own rules apply; the rewrite did run.
	expect(t, h, hybridURL("/flink.txt"), 200, "backend uri=/flink.txt")
	expect(t, h, hybridURL("/r1"), 200, "backend uri=/flink.txt")

	// A capture of the decoded URI and request arguments go into the
	// Location header escaped ("(?s)" lets the capture take the decoded CR
	// and LF); $uri itself is refused by the validator. A client cannot
	// make nginx send a header of the visitor's choosing.
	for _, p := range []string{
		"/c/x%0D%0ASet-Cookie:%20a=b", "/c/x%0ASet-Cookie:%20a=b",
		"/q/x%0D%0ASet-Cookie:%20a=b", "/a/?x=y%0D%0ASet-Cookie:%20a=b",
	} {
		r := get(t, h, attackerURL(p))
		if r.status != 302 || r.header.Get("Set-Cookie") != "" || !strings.Contains(r.location, "%0A") {
			t.Errorf("GET %s: got %d, Location %q, Set-Cookie %q; want 302 with the line break escaped", p, r.status, r.location, r.header.Get("Set-Cookie"))
		}
	}

	// The attacker's rules apply on the attacker's domain and stay there.
	ra := get(t, h, attackerURL("/"))
	if ra.status != 200 || ra.body != "attacker" || ra.header.Get("X-Attacker") != "yes" || ra.header.Get("Expires") == "" {
		t.Errorf("attacker /: got %d %q, headers %v", ra.status, ra.body, ra.header)
	}
	rv := get(t, h, url("victim.example", "/secret.txt"))
	if rv.status != 200 || rv.header.Get("X-Attacker") != "" || rv.header.Get("Expires") != "" {
		t.Errorf("victim: got %d, headers %v; the attacker's headers must not reach it", rv.status, rv.header)
	}
	expect(t, h, url("victim.example", "/"), 403, "")
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// chownAll gives every file under dir, links included, to uid.
func chownAll(t *testing.T, dir string, uid int) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return root.Lchown(p, uid, uid)
	})
	if err != nil {
		t.Fatal(err)
	}
}
