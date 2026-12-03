// SPDX-License-Identifier: GPL-3.0-or-later

package logs

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

// U-7, decision 61: the last lines that match, in file order.
func TestTail_U7(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	var b strings.Builder
	for i := 1; i <= 300; i++ {
		fmt.Fprintf(&b, "line %d %s\n", i, map[bool]string{true: "GET /x", false: "POST /y"}[i%2 == 0])
	}
	write(t, p, b.String())
	res, err := Tail(p, Query{Lines: 100}, nil)
	if err != nil || len(res.Lines) != 100 || res.Lines[0] != "line 201 POST /y" || res.Lines[99] != "line 300 GET /x" {
		t.Fatalf("tail: %v %d %q", err, len(res.Lines), res.Lines)
	}
	if res.Partial || res.Missing || res.Size != int64(b.Len()) {
		t.Errorf("result %+v", res)
	}
	res, _ = Tail(p, Query{Lines: 2000, Filter: "get /X"}, nil)
	if len(res.Lines) != 150 || res.Lines[149] != "line 300 GET /x" {
		t.Errorf("filter: %d %q", len(res.Lines), res.Lines[len(res.Lines)-1])
	}
	res, _ = Tail(p, Query{Lines: 100}, func(l string) bool { return strings.HasPrefix(l, "line 29") })
	if len(res.Lines) != 11 || res.Lines[0] != "line 29 POST /y" {
		t.Errorf("match: %q", res.Lines)
	}
	res, err = Tail(filepath.Join(t.TempDir(), "none"), Query{Lines: 100}, nil)
	if err != nil || !res.Missing {
		t.Errorf("missing: %+v %v", res, err)
	}
}

// Only the last MaxBytes are read; the cut first line is dropped; long
// lines and bad UTF-8 are made safe for display.
func TestTailLarge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	big := strings.Repeat("x", MaxBytes) + "\nold\n" + strings.Repeat("y", MaxLineBytes+10) + "\nbad \xff\n"
	write(t, p, big)
	res, err := Tail(p, Query{Lines: 2000}, nil)
	if err != nil || !res.Partial {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Lines) != 3 || res.Lines[0] != "old" || !strings.HasSuffix(res.Lines[1], " …") || len(res.Lines[1]) > MaxLineBytes+5 || res.Lines[2] != "bad �" {
		t.Errorf("lines %d %q", len(res.Lines), res.Lines[0])
	}
}

// A link or a FIFO in place of a log is refused, not followed or read.
func TestTailRefusesSpecial(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "secret"), "secret\n")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "secret"), link); err != nil {
		t.Fatal(err)
	}
	if res, err := Tail(link, Query{Lines: 100}, nil); err == nil {
		t.Errorf("link followed: %+v", res)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if res, err := Tail(fifo, Query{Lines: 100}, nil); err == nil {
		t.Errorf("fifo read: %+v", res)
	}
}

// cPanel keeps a second hard link of each access log in domlogs/<user>/;
// a log outside an account's directory is read whatever its link count.
func TestTailCPanelDomlogLink(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "example.com")
	write(t, log, "GET / 200\n")
	write(t, filepath.Join(dir, "user", "x"), "")
	if err := os.Link(log, filepath.Join(dir, "user", "example.com")); err != nil {
		t.Fatal(err)
	}
	if res, err := Tail(log, Query{Lines: 100}, nil); err != nil || len(res.Lines) != 1 {
		t.Errorf("domlog with two links: %+v %v", res, err)
	}
}

// N-6: the number of lines is one of the choices; the filter is short
// printable text.
func TestQueryCheck(t *testing.T) {
	for _, q := range []Query{{Lines: 100}, {Lines: 2000, Filter: "домен 404"}} {
		if err := q.Check(); err != nil {
			t.Errorf("%+v: %v", q, err)
		}
	}
	for _, q := range []Query{{Lines: 0}, {Lines: 3000}, {Lines: 100, Filter: "a\nb"}, {Lines: 100, Filter: strings.Repeat("a", MaxFilter+1)}, {Lines: 100, Filter: "\xff"}} {
		if err := q.Check(); err == nil {
			t.Errorf("%+v accepted", q)
		}
	}
}

// Decision 62: a domain's logs are its cPanel access logs inside the
// domlogs directories, nginx's error lines for its names, and its PHP log.
func TestDomainLogs_U7(t *testing.T) {
	p := DefaultPaths()
	list := p.Domain(Domain{
		Name: "example.com", Names: []model.Domain{"www.example.com"}, Home: "/home/alice",
		AccessLogs: []string{"/etc/apache2/logs/domlogs/example.com", "/etc/apache2/logs/domlogs/example.com-ssl_log", "/etc/shadow", "/etc/apache2/logs/domlogs/../x"},
	})
	var ids []string
	for _, l := range list {
		ids = append(ids, l.ID+"="+l.File())
	}
	want := []string{
		"access:0=/etc/apache2/logs/domlogs/example.com", "access:1=/etc/apache2/logs/domlogs/example.com-ssl_log",
		"nginx-error=/var/log/fngx/nginx/error.log", "php=/home/alice/logs/example_com.php.error.log",
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("logs %v", ids)
	}
	ne, _ := Find(list, "nginx-error")
	for l, want := range map[string]bool{
		`2026/12/02 10:00:00 [error] 1#1: *5 open() "/x" failed, client: 192.0.2.1, server: example.com, request: "GET / HTTP/1.1", host: "www.example.com"`: true,
		`..., request: "GET / HTTP/1.1", host: "Example.COM:8080", referrer: "https://other.example/"`:                                                       true,
		`..., host: "[::1]:80"`:            false,
		`..., host: "example.com.evil"`:    false,
		`..., host: "other.example"`:       false,
		`... server: example.com, no host`: false,
	} {
		if ne.Match(l) != want {
			t.Errorf("match %q = %v", l, !want)
		}
	}
	srv := p.Server([]model.PHPVersion{"ea-php83", "../x"})
	if l, ok := Find(srv, "php-fpm:ea-php83"); !ok || l.Path != "/var/log/fngx/php-fpm-ea-php83.log" || len(srv) != 5 {
		t.Errorf("server logs %v", srv)
	}
}

// A line an account wrote cannot reach a terminal with control characters.
func TestClean(t *testing.T) {
	if got := Clean("a\x1b[31mb\tc\x00d\u009be\xff"); got != "a\uFFFD[31mb\tc\uFFFDd\uFFFDe\uFFFD" {
		t.Errorf("%q", got)
	}
}

// A window that starts at the beginning of a line keeps that line.
func TestTailWindowBoundary(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	write(t, p, "old\n"+strings.Repeat("x", MaxBytes-1)+"\n")
	res, err := Tail(p, Query{Lines: 100}, nil)
	if err != nil || !res.Partial || len(res.Lines) != 1 || len(res.Lines[0]) < MaxLineBytes {
		t.Fatalf("%v %+v", err, res)
	}
	write(t, p, "old\nnew\n"+strings.Repeat("y", MaxBytes-5)+"\n")
	res, _ = Tail(p, Query{Lines: 100}, nil)
	if len(res.Lines) != 2 || res.Lines[0] != "new" {
		t.Errorf("%d %.20q", len(res.Lines), res.Lines[0])
	}
}

// A domain's PHP log is read inside the home directory: a directory link
// out of it and a hard link to another file are refused.
func TestTailInsideHome(t *testing.T) {
	base := t.TempDir()
	home, outside := filepath.Join(base, "home"), filepath.Join(base, "outside")
	write(t, filepath.Join(outside, "example_com.php.error.log"), "secret\n")
	if err := os.MkdirAll(home, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, "logs")); err != nil {
		t.Fatal(err)
	}
	php, ok := Find(DefaultPaths().Domain(Domain{Name: "example.com", Home: home}), "php")
	if !ok {
		t.Fatal("no php log")
	}
	if res, err := php.Tail(Query{Lines: 100}); err == nil && !res.Missing {
		t.Errorf("link out of home followed: %+v", res)
	}
	if err := os.Remove(filepath.Join(home, "logs")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(home, "logs", "x"), "")
	if err := os.Link(filepath.Join(outside, "example_com.php.error.log"), php.File()); err != nil {
		t.Fatal(err)
	}
	if res, err := php.Tail(Query{Lines: 100}); err == nil {
		t.Errorf("hard link read: %+v", res)
	}
	if err := os.Remove(php.File()); err != nil {
		t.Fatal(err)
	}
	write(t, php.File(), "PHP Warning\n")
	if res, err := php.Tail(Query{Lines: 100}); err != nil || len(res.Lines) != 1 {
		t.Errorf("own log: %+v %v", res, err)
	}
}
