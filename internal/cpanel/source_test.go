// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// The tree in testdata/server is an anonymised copy of the files observed
// on the test server (A-1), extended with a subdomain, an addon domain, a
// parked domain, a second account on a dedicated address and a suspended
// account.

// fakeRunner answers "whmapi1 --output=json listips" from a file.
func fakeRunner(t testing.TB, file string, calls *int) Runner {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		if calls != nil {
			*calls++
		}
		if name != DefaultWHMAPI || strings.Join(args, " ") != "--output=json listips" {
			t.Errorf("unexpected command %s %v", name, args)
			return nil, errors.New("unexpected command")
		}
		return os.ReadFile(file) //nolint:gosec // test data path
	}
}

func open(t testing.TB, root string) *Source {
	t.Helper()
	s, err := New(Config{Root: root, Run: fakeRunner(t, "testdata/listips.json", nil)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// copyTree copies testdata/server to a temporary directory for a test
// that changes files.
func copyTree(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	if err := os.CopyFS(dst, os.DirFS("testdata/server")); err != nil {
		t.Fatal(err)
	}
	return dst
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func doms(names ...string) []model.Domain {
	out := make([]model.Domain, len(names))
	for i, n := range names {
		out[i] = model.Domain(n)
	}
	return out
}

func TestUsersA1(t *testing.T) {
	root := copyTree(t)
	write(t, root, "var/cpanel/users/.user1.swp", "")
	write(t, root, "var/cpanel/users/Bad_Name", "")
	if err := os.Mkdir(filepath.Join(root, "var/cpanel/users/dir"), 0o750); err != nil {
		t.Fatal(err)
	}
	got, err := open(t, root).Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []model.User{"user1", "user2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Users = %v, want %v", got, want)
	}
}

func TestAccountA1(t *testing.T) {
	s := open(t, "testdata/server")
	root, err := filepath.Abs("testdata/server")
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	cert := func(vhost string) string { return filepath.Join(root, "var/cpanel/ssl/apache_tls", vhost, "combined") }
	want := pipeline.Account{User: "user1", Domains: []pipeline.Domain{
		{
			Name: "example.com", Kind: render.KindMain, DocRoot: "/home/user1/public_html",
			Aliases: doms("example.net", "mail.example.net", "mail.example.com", "www.example.net", "www.example.com"),
			TLS:     &render.TLS{Cert: cert("example.com"), Key: cert("example.com")},
		},
		{
			Name: "example.org", Kind: render.KindAddon, DocRoot: "/home/user1/public_html/example.org",
			// The service name is served like the aliases, as Apache does.
			Aliases:     doms("addon.example.com", "mail.example.org", "www.example.org", "www.addon.example.com"),
			ServiceName: "addon.example.com",
			TLS:         &render.TLS{Cert: cert("addon.example.com"), Key: cert("addon.example.com")},
		},
		{
			Name: "shop.example.com", Kind: render.KindSub, DocRoot: "/home/user1/public_html/shop",
			Aliases: doms("www.shop.example.com"),
			TLS:     &render.TLS{Cert: cert("shop.example.com"), Key: cert("shop.example.com")},
		},
	}}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("Account(user1) =\n%+v\nwant\n%+v", a, want)
	}

	a, err = s.Account(context.Background(), "user2")
	if err != nil {
		t.Fatal(err)
	}
	want = pipeline.Account{User: "user2", Suspended: true, Domains: []pipeline.Domain{{
		Name: "example.info", Kind: render.KindMain, DocRoot: "/home/user2/public_html",
		Aliases: doms("mail.example.info", "www.example.info"),
		IPs:     []netip.Addr{netip.MustParseAddr("192.0.2.20")},
	}}}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("Account(user2) =\n%+v\nwant\n%+v", a, want)
	}

	// The suspension marker file alone suspends; SUSPENDTIME alone, left
	// behind by unsuspending, does not (user1 has it).
	if _, err := s.Account(context.Background(), "nobody1"); !errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("missing account: %v", err)
	}
	if _, err := s.Account(context.Background(), "../etc"); err == nil || errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("invalid user name: %v", err)
	}
}

func TestOwnerA1(t *testing.T) {
	s := open(t, "testdata/server")
	ctx := context.Background()
	for d, want := range map[model.Domain]model.User{"example.com": "user1", "example.org": "user1", "shop.example.com": "user1", "example.info": "user2"} {
		if got, err := s.Owner(ctx, d); err != nil || got != want {
			t.Errorf("Owner(%s) = %q, %v; want %q", d, got, err, want)
		}
	}
	// Aliases, the subdomain behind an addon domain and unknown names are
	// not primary names.
	for _, d := range doms("example.net", "addon.example.com", "www.example.com", "unknown.example") {
		if _, err := s.Owner(ctx, d); !errors.Is(err, pipeline.ErrNotFound) {
			t.Errorf("Owner(%s): %v, want ErrNotFound", d, err)
		}
	}
}

func TestOwnerBadFile(t *testing.T) {
	root := copyTree(t)
	write(t, root, "etc/userdomains", "*: nobody\n*.example.com: user1\nexample.com: user1\nbroken line\n")
	if _, err := open(t, root).Owner(context.Background(), "example.com"); err == nil || errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("broken userdomains: %v", err)
	}
	write(t, root, "etc/userdomains", "*: nobody\n*.example.com: user1\nexample.com: user1\n")
	if u, err := open(t, root).Owner(context.Background(), "example.com"); err != nil || u != "user1" {
		t.Errorf("wildcard line must be skipped: %q %v", u, err)
	}
}

func TestServerA1(t *testing.T) {
	calls := 0
	s, err := New(Config{Root: "testdata/server", Run: fakeRunner(t, "testdata/listips.json", &calls)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	sd, err := s.Server(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := pipeline.ServerData{
		Dedicated: []netip.Addr{netip.MustParseAddr("192.0.2.20")},
		Apache: &render.Apache{
			HTTP:  netip.MustParseAddrPort("192.0.2.10:81"),
			HTTPS: netip.MustParseAddrPort("192.0.2.10:444"),
		},
	}
	if !reflect.DeepEqual(sd, want) {
		t.Errorf("Server = %+v, want %+v", sd, want)
	}
	// One whmapi1 call per Source, however many accounts are read (N-1).
	for range 3 {
		if _, err := s.Account(context.Background(), "user1"); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("whmapi1 called %d times, want 1", calls)
	}
}

func TestApacheAddr(t *testing.T) {
	main := func() (netip.Addr, error) { return netip.MustParseAddr("192.0.2.10"), nil }
	for in, want := range map[string]string{
		"":                "192.0.2.10:80",
		"0.0.0.0:8080":    "192.0.2.10:8080",
		"[::]:8080":       "192.0.2.10:8080",
		"81":              "192.0.2.10:81",
		"192.0.2.30:81":   "192.0.2.30:81",
		"[2001:db8::1]:8": "[2001:db8::1]:8",
	} {
		got, err := apacheAddr(map[string]string{"k": in}, "k", defaultApacheHTTP, main)
		if err != nil || got.String() != want {
			t.Errorf("%q: %v %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"x", "0.0.0.0:0", "0", "0.0.0.0:99999", "host:80", "0.0.0.0:80; rm"} {
		if got, err := apacheAddr(map[string]string{"k": in}, "k", defaultApacheHTTP, main); err == nil {
			t.Errorf("%q: accepted as %v", in, got)
		}
	}
}

func TestParseListIPs(t *testing.T) {
	for name, in := range map[string]string{
		"failed":      `{"metadata":{"result":0,"reason":"Access denied"}}`,
		"bad json":    `{`,
		"bad address": `{"data":{"ip":[{"ip":"x","dedicated":1}]},"metadata":{"result":1}}`,
		"loopback":    `{"data":{"ip":[{"ip":"127.0.0.1","dedicated":1}]},"metadata":{"result":1}}`,
	} {
		if _, err := parseListIPs([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, err := parseListIPs([]byte(`{"data":{"ip":[{"ip":"192.0.2.9","dedicated":1},{"ip":"192.0.2.1","dedicated":0},{"ip":"192.0.2.3","dedicated":1}]},"metadata":{"result":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.9")}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
}

func TestServerErrors(t *testing.T) {
	root := copyTree(t)
	write(t, root, "var/cpanel/cpanel.config", "apache_port=0.0.0.0:81\nnot a key value line\n")
	if _, err := open(t, root).Server(context.Background()); err == nil {
		t.Error("broken cpanel.config accepted")
	}
	write(t, root, "var/cpanel/cpanel.config", "apache_port=0.0.0.0:81\n")
	write(t, root, "var/cpanel/mainip", "0.0.0.0\n")
	if _, err := open(t, root).Server(context.Background()); err == nil {
		t.Error("unspecified main address accepted")
	}
	s, err := New(Config{Root: "testdata/server", Run: func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("whmapi1 is broken")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.Server(context.Background()); err == nil || !strings.Contains(err.Error(), "whmapi1 is broken") {
		t.Errorf("whmapi1 failure: %v", err)
	}
}

// One broken domain fails only itself (N-4); bad values never reach the
// generator (N-6).
func TestDomainErrorsN4N6(t *testing.T) {
	for name, tc := range map[string]struct {
		file, content string
		domain        model.Domain
		want          string
	}{
		"bad alias": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nserveralias: www.shop.example.com bad_name.example.com\nservername: shop.example.com\nuser: user1\n",
			"shop.example.com", "serveralias"},
		"relative docroot": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: home/user1/shop\nservername: shop.example.com\nuser: user1\n", "shop.example.com", "documentroot"},
		"unclean docroot": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/../user2\nservername: shop.example.com\nuser: user1\n", "shop.example.com", "documentroot"},
		"other user": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nservername: shop.example.com\nuser: user2\n", "shop.example.com", "belongs to user"},
		"bad servername": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nservername: 'shop.example.com; return 200'\nuser: user1\n", "shop.example.com", "servername"},
		"bad ip": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nip: 192.0.2.x\nuser: user1\n", "shop.example.com", "ip"},
		"broken yaml": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: [\n", "shop.example.com", "yaml"},
		"ssl without certificate": {"var/cpanel/ssl/apache_tls/shop.example.com/combined", "",
			"shop.example.com", "does not"},
		"addon vhost missing": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com]\naddon_domains: {example.org: gone.example.com}\n", "example.org", "gone.example.com"},
		"vhost path traversal": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com, ../user2/example.info]\n", "../user2/example.info", "domain"},
		"duplicate": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com, shop.example.com]\n", "shop.example.com", "more than once"},
	} {
		t.Run(name, func(t *testing.T) {
			root := copyTree(t)
			if tc.content == "" {
				if err := os.Remove(filepath.Join(root, tc.file)); err != nil {
					t.Fatal(err)
				}
			} else {
				write(t, root, tc.file, tc.content)
			}
			a, err := open(t, root).Account(context.Background(), "user1")
			if err != nil {
				t.Fatalf("account failed as a whole: %v", err)
			}
			found := false
			for _, d := range a.Domains {
				switch {
				case d.Name == tc.domain:
					found = true
					if d.Err == nil || !strings.Contains(d.Err.Error(), tc.want) {
						t.Errorf("%s: Err = %v, want %q", d.Name, d.Err, tc.want)
					}
					if d.DocRoot != "" || d.TLS != nil || d.Aliases != nil {
						t.Errorf("%s: data returned with the error: %+v", d.Name, d)
					}
				case d.Name == "example.com" && d.Err != nil:
					t.Errorf("main domain failed too: %v", d.Err)
				}
			}
			if !found {
				t.Errorf("%s not returned: %+v", tc.domain, a.Domains)
			}
		})
	}
}

func TestAccountErrors(t *testing.T) {
	for name, tc := range map[string]struct{ file, content string }{
		"user mismatch":     {"var/cpanel/users/user1", "USER=user2\n"},
		"broken users file": {"var/cpanel/users/user1", "USER=user1\ngarbage\n"},
		"no main domain":    {"var/cpanel/userdata/user1/main", "sub_domains: []\n"},
		"bad main domain":   {"var/cpanel/userdata/user1/main", "main_domain: 'a b'\n"},
	} {
		t.Run(name, func(t *testing.T) {
			root := copyTree(t)
			write(t, root, tc.file, tc.content)
			if _, err := open(t, root).Account(context.Background(), "user1"); err == nil || errors.Is(err, pipeline.ErrNotFound) {
				t.Errorf("accepted: %v", err)
			}
		})
	}
	root := copyTree(t)
	if err := os.Remove(filepath.Join(root, "var/cpanel/userdata/user1/main")); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, root).Account(context.Background(), "user1"); err == nil || errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("missing userdata: %v", err)
	}
}

// A symbolic link must not lead the reader out of the root, and a file
// must be a regular file (N-6).
func TestFilesStayInRoot(t *testing.T) {
	root := copyTree(t)
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("documentroot: /etc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vh := filepath.Join(root, "var/cpanel/userdata/user1/shop.example.com")
	if err := os.Remove(vh); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, vh); err != nil {
		t.Fatal(err)
	}
	a, err := open(t, root).Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range a.Domains {
		if d.Name == "shop.example.com" && d.Err == nil {
			t.Errorf("symlink out of the root was followed: %+v", d)
		}
	}
	if _, err := open(t, root).readFile("var/cpanel/users"); err == nil {
		t.Error("directory read as a file")
	}
	big := strings.Repeat("#", maxFileSize+1)
	write(t, root, "var/cpanel/users/user1", big)
	if _, err := open(t, root).Account(context.Background(), "user1"); err == nil {
		t.Error("oversized file accepted")
	}
	if _, err := New(Config{Root: filepath.Join(root, "missing")}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing root: %v", err)
	}
}

func TestSuspendedKey(t *testing.T) {
	root := copyTree(t)
	write(t, root, "var/cpanel/users/user1", "USER=user1\nSUSPENDED=1\nSUSPENDTIME=1700000000\n")
	a, err := open(t, root).Account(context.Background(), "user1")
	if err != nil || !a.Suspended {
		t.Errorf("SUSPENDED=1: suspended %v, %v", a.Suspended, err)
	}
	if err := os.Remove(filepath.Join(root, "var/cpanel/suspended/user2")); err != nil {
		t.Fatal(err)
	}
	a, err = open(t, root).Account(context.Background(), "user2")
	if err != nil || a.Suspended {
		t.Errorf("no marker: suspended %v, %v", a.Suspended, err)
	}
}
