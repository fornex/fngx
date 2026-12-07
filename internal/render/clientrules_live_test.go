// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// TestClientRulesAdversarialLive runs a client's own rules against a real
// nginx the way an account owner trying to reach another account would
// (Q-6, T-8). One account's rules must not read another account's files,
// put headers into responses through captures, or change another
// domain's answers.
//
// The workers of this test run as root, so file permissions do not stop
// them: what keeps the other account's file closed is
// "disable_symlinks if_not_owner" and the validator. Symlinks need owners
// other than root, so the test runs only as root (the Linux test
// container).
func TestClientRulesAdversarialLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give the two accounts' files different owners")
	}
	te := newTestEnv(t)
	r := newRenderer(t)
	s := te.baseServer()

	const secret = "the victim's secret"
	victim := te.domain("victim.example", model.ModeNginx)
	victim.User = "victim"
	victim.DocRoot = filepath.Join(te.home, "victim", "public_html")
	te.prepare(t, &victim)
	writeFile(t, filepath.Join(victim.DocRoot, "secret.txt"), secret)
	chownAll(t, filepath.Join(te.home, "victim"), 2001)

	attackerHome := filepath.Join(te.home, "attacker")
	attacker := te.domain("attacker.example", model.ModeNginx)
	attacker.User = "attacker"
	attacker.DocRoot = filepath.Join(attackerHome, "public_html")
	te.prepare(t, &attacker)
	hybrid := te.domain("hybrid.example", model.ModeHybrid)
	hybrid.User = "attacker"
	hybrid.DocRoot = filepath.Join(attackerHome, "hybrid")
	te.prepare(t, &hybrid)
	writeFile(t, filepath.Join(attacker.DocRoot, "own.txt"), "own file")
	for _, root := range []string{attacker.DocRoot, hybrid.DocRoot} {
		mustSymlink(t, filepath.Join(victim.DocRoot, "secret.txt"), filepath.Join(root, "flink.txt"))
		mustSymlink(t, victim.DocRoot, filepath.Join(root, "dlink"))
	}
	chownAll(t, attackerHome, 2002)

	attacker.Client = parseClientRules(t, `rewrite ^/r1$ /flink.txt last;
rewrite ^/r2$ /dlink/secret.txt last;
location /in/ { rewrite ^ /dlink/secret.txt break; }
location = / { return 200 "attacker"; }
rewrite "(?s)^/c/(.*)$" /target/$1 redirect;
location /q/ { return 302 "/target?u=$request_uri"; }
add_header X-Attacker yes always;
`)
	hybrid.Client = parseClientRules(t, `rewrite ^/r1$ /flink.txt last;
`)
	res, err := r.All(&s, []Domain{victim, attacker, hybrid})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)
	h := httpClient("127.0.0.1")
	url := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }

	// Controls: each account reads its own files.
	expect(t, h, url("victim.example", "/secret.txt"), 200, secret)
	expect(t, h, url("attacker.example", "/own.txt"), 200, "own file")

	// Another account's files, through links the attacker owns, through
	// the attacker's rewrites and through encoded dot segments.
	for _, u := range []string{
		url("attacker.example", "/flink.txt"),
		url("attacker.example", "/dlink/secret.txt"),
		url("attacker.example", "/r1"),
		url("attacker.example", "/r2"),
		url("attacker.example", "/in/x"),
		url("attacker.example", "/%2e%2e/%2e%2e/victim/public_html/secret.txt"),
		url("attacker.example", "/dlink%2fsecret.txt"),
		url("hybrid.example", "/flink.txt"),
		url("hybrid.example", "/dlink/secret.txt"),
		url("hybrid.example", "/r1"),
	} {
		if resp := get(t, h, u); resp.status == 200 || strings.Contains(resp.body, secret) {
			t.Errorf("GET %s: got %d %q, want the other account's file refused", u, resp.status, resp.body)
		}
	}

	// A capture of the decoded URI goes into the Location header escaped
	// ("(?s)" lets it take the decoded CR and LF); $uri itself is refused
	// by the validator. A client cannot make nginx send a header of the
	// visitor's choosing.
	for _, p := range []string{"/c/x%0D%0ASet-Cookie:%20a=b", "/q/x%0D%0ASet-Cookie:%20a=b"} {
		resp, err := h.Get(url("attacker.example", p))
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 302 || resp.Header.Get("Set-Cookie") != "" || strings.ContainsAny(resp.Header.Get("Location"), "\r\n") {
			t.Errorf("GET %s: got %d, Location %q, Set-Cookie %q", p, resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Set-Cookie"))
		}
	}

	// The attacker's rules stay on the attacker's domain.
	expect(t, h, url("attacker.example", "/"), 200, "attacker")
	resp, err := h.Get(url("victim.example", "/secret.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("X-Attacker") != "" {
		t.Error("the attacker's add_header reached the victim's domain")
	}
	if r := get(t, h, url("victim.example", "/")); r.body == "attacker" {
		t.Error("the attacker's location answered on the victim's domain")
	}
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
