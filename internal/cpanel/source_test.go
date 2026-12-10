// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// The tree in testdata/server is an anonymised copy of the files observed
// on the test server (A-1), extended with a subdomain, an addon domain, a
// parked domain, a second account on a dedicated address and a suspended
// account.

// fakeRunner answers "whmapi1 --output=json listips" from
// testdata/listips.json and counts the calls.
func fakeRunner(t testing.TB, calls *int) Runner {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		if calls != nil {
			*calls++
		}
		if name != DefaultWHMAPI || strings.Join(args, " ") != "--output=json listips" {
			t.Errorf("unexpected command %s %v", name, args)
			return nil, errors.New("unexpected command")
		}
		return os.ReadFile("testdata/listips.json")
	}
}

func open(t testing.TB, root string) *Source {
	t.Helper()
	s, err := New(Config{Root: root, Run: fakeRunner(t, nil)})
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
	tls := func(vhost string) *render.TLS {
		data, err := os.ReadFile(cert(vhost))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return &render.TLS{Cert: cert(vhost), Key: cert(vhost), Version: hex.EncodeToString(sum[:16])}
	}
	main := netip.MustParseAddr("192.0.2.10")
	want := pipeline.Account{User: "user1", Domains: []pipeline.Domain{
		{
			Name: "example.com", Kind: render.KindMain, DocRoot: "/home/user1/public_html", HomeDir: "/home/user1",
			Aliases:   doms("example.net", "mail.example.net", "mail.example.com", "www.example.net", "www.example.com"),
			ApacheIP:  main,
			TLS:       tls("example.com"),
			AccessLog: "/etc/apache2/logs/domlogs/example.com",
			BytesLog:  "/etc/apache2/logs/domlogs/example.com-bytes_log",
		},
		{
			Name: "example.org", Kind: render.KindAddon, DocRoot: "/home/user1/public_html/example.org", HomeDir: "/home/user1",
			Aliases:     doms("mail.example.org", "www.example.org", "www.addon.example.com"),
			ServiceName: "addon.example.com",
			ApacheIP:    main,
			TLS:         tls("addon.example.com"),
			AccessLog:   "/etc/apache2/logs/domlogs/addon.example.com",
		},
		{
			Name: "shop.example.com", Kind: render.KindSub, DocRoot: "/home/user1/public_html/shop", HomeDir: "/home/user1",
			Aliases:  doms("www.shop.example.com"),
			ApacheIP: main,
			TLS:      tls("shop.example.com"),
			// No customlog in the fixture, as cPanel 134 writes it for a
			// subdomain: where splitlogs writes the log (N-8).
			AccessLog: "/etc/apache2/logs/domlogs/shop.example.com",
			BytesLog:  "/etc/apache2/logs/domlogs/shop.example.com-bytes_log",
		},
	}}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("Account(user1) =\n%+v\nwant\n%+v", a, want)
	}

	a, err = s.Account(context.Background(), "user2")
	if err != nil {
		t.Fatal(err)
	}
	// The suspension marker file alone suspends; SUSPENDTIME alone, left
	// behind by unsuspending, does not (user1 has it).
	want = pipeline.Account{User: "user2", Suspended: true, Domains: []pipeline.Domain{{
		Name: "example.info", Kind: render.KindMain, DocRoot: "/home/user2/public_html",
		Aliases:   doms("mail.example.info", "www.example.info"),
		IPs:       []netip.Addr{netip.MustParseAddr("192.0.2.20")},
		ApacheIP:  netip.MustParseAddr("192.0.2.20"),
		AccessLog: "/etc/apache2/logs/domlogs/example.info",
		BytesLog:  "/etc/apache2/logs/domlogs/example.info-bytes_log",
	}}}
	if !reflect.DeepEqual(a, want) {
		t.Errorf("Account(user2) =\n%+v\nwant\n%+v", a, want)
	}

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
	// A broken file loses only the fast path.
	write(t, root, "etc/userdomains", "*: nobody\n*.example.com: user1\nexample.com: user1\nbroken line\n")
	if u, err := open(t, root).Owner(context.Background(), "example.org"); err != nil || u != "user1" {
		t.Errorf("broken userdomains: %q %v", u, err)
	}
	write(t, root, "etc/userdomains", "*: nobody\n*.example.com: user1\nexample.com: user1\n")
	if u, err := open(t, root).Owner(context.Background(), "example.com"); err != nil || u != "user1" {
		t.Errorf("wildcard line must be skipped: %q %v", u, err)
	}
}

func TestServerA1(t *testing.T) {
	calls := 0
	s, err := New(Config{Root: "testdata/server", Run: fakeRunner(t, &calls)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	sd, err := s.Server(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := pipeline.ServerData{
		IPv6:      true, // httpd.conf has "Listen [::]:81"
		Dedicated: []netip.Addr{netip.MustParseAddr("192.0.2.20")},
		Apache: &render.Apache{
			HTTP:  netip.MustParseAddrPort("192.0.2.10:81"),
			HTTPS: netip.MustParseAddrPort("192.0.2.10:444"),
			Listen: []netip.AddrPort{
				netip.MustParseAddrPort("0.0.0.0:81"), netip.MustParseAddrPort("[::]:81"),
				netip.MustParseAddrPort("0.0.0.0:444"), netip.MustParseAddrPort("[::]:444"),
			},
		},
		// M-6: loopback, every listips address and Apache's address.
		Local: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
			netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("192.0.2.20/32"),
			netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("192.0.2.10/32"),
		},
		Cloudflare: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:cf::/48"),
			netip.MustParsePrefix("203.0.113.7/32"),
		},
		// M-2: the tree has no certificate of cPanel's services.
		Hostname: &render.Hostname{Name: "host.example.org"},
		Warnings: []string{"the server's hostname host.example.org has no usable certificate of cPanel's services; it is served over HTTP only"},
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

// M-1: nginx listens on the address families Apache listened on, as
// cPanel wrote them into httpd.conf.
func TestServerIPv6FromApache(t *testing.T) {
	const v6 = "00000000000000000000000000000001 01 80 10 80       lo\n"
	for name, tc := range map[string]struct {
		conf, inet6 string // inet6 "-": no /proc/net/if_inet6
		want        bool
		wantErr     bool
	}{
		"v4 and v6 (cPanel default)": {"Listen 0.0.0.0:80\nListen [::]:80\n", "-", true, false},
		"v4 only":                    {"Listen 0.0.0.0:80\n<IfModule ssl_module>\n  Listen 0.0.0.0:443\n</IfModule>\n", v6, false, false},
		"specific v6 address":        {"Listen 192.0.2.10:80\nlisten [2001:db8::1]:80 http\n", "-", true, false},
		"bare port, kernel v6":       {"Listen 80\n", v6, true, false},
		"bare port, no kernel v6":    {"Listen 80\n", "-", false, false},
		"bare port, empty if_inet6":  {"Listen 80\n", "", false, false},
		"quoted v6":                  {"Listen 0.0.0.0:80\nListen \"[::]:80\"\n", "-", true, false},
		"comment only":               {"# Listen [::]:80\nListen 0.0.0.0:80\n", v6, false, false},
		"no Listen":                  {"ServerName x\n", v6, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			root := copyTree(t)
			write(t, root, "etc/apache2/conf/httpd.conf", tc.conf)
			if tc.inet6 != "-" {
				write(t, root, "proc/net/if_inet6", tc.inet6)
			}
			sd, err := open(t, root).Server(context.Background())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("accepted: %+v", sd)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if sd.IPv6 != tc.want {
				t.Errorf("IPv6 = %t, want %t", sd.IPv6, tc.want)
			}
		})
	}
	root := copyTree(t)
	if err := os.Remove(filepath.Join(root, "etc/apache2/conf/httpd.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, root).Server(context.Background()); err == nil || !strings.Contains(err.Error(), "httpd.conf") {
		t.Errorf("missing httpd.conf: %v", err)
	}
}

func TestParseListIPs(t *testing.T) {
	for name, in := range map[string]string{
		"failed":      `{"metadata":{"result":0,"reason":"Access denied"}}`,
		"bad json":    `{`,
		"bad address": `{"data":{"ip":[{"ip":"x","dedicated":1}]},"metadata":{"result":1}}`,
		"loopback":    `{"data":{"ip":[{"ip":"127.0.0.1","dedicated":1}]},"metadata":{"result":1}}`,
	} {
		if _, _, err := parseListIPs([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	got, all, err := parseListIPs([]byte(`{"data":{"ip":[{"ip":"192.0.2.9","dedicated":1},{"ip":"192.0.2.1","dedicated":0},{"ip":"192.0.2.3","dedicated":1},{"ip":"192.0.2.1","dedicated":0}]},"metadata":{"result":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.9")}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.9")}; !reflect.DeepEqual(all, want) {
		t.Errorf("all: got %v", all)
	}
}

// M-6: without cPanel's Cloudflare file there are no Cloudflare ranges.
func TestServerCloudflare(t *testing.T) {
	root := copyTree(t)
	if err := os.Remove(filepath.Join(root, cloudflareConf)); err != nil {
		t.Fatal(err)
	}
	sd, err := open(t, root).Server(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sd.Cloudflare != nil {
		t.Errorf("Cloudflare = %v without the file", sd.Cloudflare)
	}
	// Entries mod_remoteip takes that are not address ranges (host names)
	// are left out; IPv4-mapped forms count as IPv4.
	write(t, root, cloudflareConf, "RemoteIPTrustedProxy 198.51.100.0/24 not-a-range ::ffff:203.0.113.0/120 ::ffff:192.0.2.1\n")
	sd, err = open(t, root).Server(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("192.0.2.1/32")}
	if !reflect.DeepEqual(sd.Cloudflare, want) {
		t.Errorf("Cloudflare = %v, want %v", sd.Cloudflare, want)
	}
}

func TestServerErrors(t *testing.T) {
	root := copyTree(t)
	// Lines without '=' are skipped; a bad Apache port is not.
	write(t, root, "var/cpanel/cpanel.config", "not a key value line\napache_port=0.0.0.0:81\n")
	if _, err := open(t, root).Server(context.Background()); err != nil {
		t.Errorf("line without '=': %v", err)
	}
	write(t, root, "var/cpanel/cpanel.config", "apache_port=0.0.0.0:81 x\n")
	if _, err := open(t, root).Server(context.Background()); err == nil {
		t.Error("bad apache_port accepted")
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
		keepsNames    bool // names and document root stay next to Err
	}{
		"bad alias": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nserveralias: www.shop.example.com bad_name.example.com\nservername: shop.example.com\nuser: user1\n",
			"shop.example.com", "serveralias", false},
		"relative docroot": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: home/user1/shop\nservername: shop.example.com\nuser: user1\n", "shop.example.com", "documentroot", false},
		"unclean docroot": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/../user2\nservername: shop.example.com\nuser: user1\n", "shop.example.com", "documentroot", false},
		"other user": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nservername: shop.example.com\nuser: user2\n", "shop.example.com", "belongs to user", false},
		"bad servername": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nservername: 'shop.example.com; return 200'\nuser: user1\n", "shop.example.com", "servername", false},
		"bad ip": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: /home/user1/shop\nip: 192.0.2.x\nuser: user1\n", "shop.example.com", "ip", true},
		"broken yaml": {"var/cpanel/userdata/user1/shop.example.com",
			"documentroot: [\n", "shop.example.com", "yaml", false},
		"ssl without certificate": {"var/cpanel/ssl/apache_tls/shop.example.com/combined", "",
			"shop.example.com", "does not", true},
		"addon vhost missing": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com]\naddon_domains: {example.org: gone.example.com}\n", "example.org", "gone.example.com", false},
		"vhost path traversal": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com, ../user2/example.info]\n", `"../user2/example.info"`, "domain", false},
		"addon vhost path traversal": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\naddon_domains: {example.org: ../user2/example.info}\n", "example.org", "virtual host", false},
		"addon on the main vhost": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\naddon_domains: {example.org: example.com}\n", "example.org", "main domain's virtual host", false},
		"addon equal to a subdomain": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com, addon.example.com]\naddon_domains: {shop.example.com: addon.example.com}\n",
			"shop.example.com", "more than once", false},
		"duplicate": {"var/cpanel/userdata/user1/main",
			"main_domain: example.com\nsub_domains: [shop.example.com, shop.example.com]\n", "shop.example.com", "more than once", false},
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
					switch {
					case tc.keepsNames && d.DocRoot == "":
						t.Errorf("%s: names and document root dropped: %+v", d.Name, d)
					case !tc.keepsNames && (d.DocRoot != "" || d.Aliases != nil):
						t.Errorf("%s: data returned with the error: %+v", d.Name, d)
					case d.TLS != nil:
						t.Errorf("%s: certificate returned with the error: %+v", d.Name, d)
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
		"user mismatch":   {"var/cpanel/users/user1", "USER=user2\n"},
		"no main domain":  {"var/cpanel/userdata/user1/main", "sub_domains: []\n"},
		"bad main domain": {"var/cpanel/userdata/user1/main", "main_domain: 'a b'\n"},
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

func TestWildcardSkipped(t *testing.T) {
	root := copyTree(t)
	write(t, root, "var/cpanel/userdata/user1/main", "main_domain: example.com\nsub_domains: ['*.example.com', shop.example.com]\n")
	a, err := open(t, root).Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Domains) != 2 || a.Domains[1].Name != "shop.example.com" || a.Domains[1].Err != nil {
		t.Errorf("domains: %+v", a.Domains)
	}
}

// Owner answers from the account lists, as "rebuild all" sees them, when
// /etc/userdomains is stale (N-4).
func TestOwnerFallback(t *testing.T) {
	root := copyTree(t)
	write(t, root, "etc/userdomains", "*: nobody\nexample.com: user2\n")
	s := open(t, root)
	ctx := context.Background()
	if u, err := s.Owner(ctx, "example.com"); err != nil || u != "user1" {
		t.Errorf("wrong owner in userdomains: %q %v", u, err)
	}
	if u, err := s.Owner(ctx, "shop.example.com"); err != nil || u != "user1" {
		t.Errorf("missing from userdomains: %q %v", u, err)
	}
	if _, err := s.Owner(ctx, "gone.example.com"); !errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}

	// An account that cannot be read makes the answer unknown, never
	// ErrNotFound: that would remove the domain.
	root = copyTree(t)
	write(t, root, "etc/userdomains", "*: nobody\n")
	write(t, root, "var/cpanel/userdata/user2/main", "main_domain: [\n")
	if _, err := open(t, root).Owner(ctx, "gone.example.com"); err == nil || errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("unreadable account: %v", err)
	}

	// Two accounts listing a domain is an error.
	root = copyTree(t)
	write(t, root, "var/cpanel/userdata/user2/main", "main_domain: example.info\nsub_domains: [shop.example.com]\n")
	write(t, root, "var/cpanel/userdata/user2/shop.example.com", "documentroot: /home/user2/shop\nuser: user2\n")
	write(t, root, "etc/userdomains", "*: nobody\n")
	if _, err := open(t, root).Owner(ctx, "shop.example.com"); err == nil || errors.Is(err, pipeline.ErrNotFound) {
		t.Errorf("two owners: %v", err)
	}
}

// A FIFO in place of a cPanel file is refused without blocking (N-6).
func TestFIFORefused(t *testing.T) {
	root := copyTree(t)
	p := filepath.Join(root, "var/cpanel/userdata/user1/shop.example.com")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	a, err := open(t, root).Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range a.Domains {
		if d.Name == "shop.example.com" && (d.Err == nil || !strings.Contains(d.Err.Error(), "not a regular file")) {
			t.Errorf("FIFO: %+v", d)
		}
	}
}

// An _SSL entry that is not a regular file must not silently turn HTTPS
// off.
func TestNonRegularSSLEntry(t *testing.T) {
	root := copyTree(t)
	ssl := filepath.Join(root, "var/cpanel/userdata/user1/shop.example.com_SSL")
	if err := os.Remove(ssl); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("shop.example.com", ssl); err != nil {
		t.Fatal(err)
	}
	a, err := open(t, root).Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range a.Domains {
		if d.Name == "shop.example.com" && (d.Err == nil || d.DocRoot == "") {
			t.Errorf("symlinked _SSL: %+v", d)
		}
	}
}

// M-2, decision 45: with service subdomains on, a main and an addon domain
// get the labels cPanel serves for them; a subdomain gets none; whm. and
// the parked domain's names are only blocked with the domain; a name that
// is a site of an account is left out; autodiscover. and autoconfig.
// follow their own setting.
func TestServiceSubdomainsM2(t *testing.T) {
	root := copyTree(t)
	write(t, root, "var/cpanel/cpanel.config", "apache_port=0.0.0.0:81\napache_ssl_port=0.0.0.0:444\nproxysubdomains=1\nautodiscover_proxy_subdomains=1\n")
	write(t, root, "etc/userdomains", "*: nobody\naddon.example.com: user1\nexample.com: user1\nexample.info: user2\n"+
		"example.net: user1\nexample.org: user1\nshop.example.com: user1\nwebmail.example.org: user1\n")
	s := open(t, root)
	a, err := s.Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[model.Domain][2][]model.Domain{}
	for _, d := range a.Domains {
		got[d.Name] = [2][]model.Domain{d.ServiceSubdomains, d.OtherServiceNames}
	}
	want := map[model.Domain][2][]model.Domain{
		"example.com": {
			doms("cpanel.example.com", "webmail.example.com", "webdisk.example.com", "cpcalendars.example.com",
				"cpcontacts.example.com", "autodiscover.example.com", "autoconfig.example.com"),
			doms("whm.example.com", "cpanel.example.net", "webmail.example.net", "webdisk.example.net", "cpcalendars.example.net",
				"cpcontacts.example.net", "autodiscover.example.net", "autoconfig.example.net", "whm.example.net"),
		},
		// webmail.example.org is a site in /etc/userdomains.
		"example.org": {
			doms("cpanel.example.org", "webdisk.example.org", "cpcalendars.example.org",
				"cpcontacts.example.org", "autodiscover.example.org", "autoconfig.example.org"),
			doms("whm.example.org"),
		},
		"shop.example.com": {nil, nil},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("service names:\n%v\nwant\n%v", got, want)
	}

	// Without autodiscover subdomains.
	write(t, root, "var/cpanel/cpanel.config", "apache_port=0.0.0.0:81\napache_ssl_port=0.0.0.0:444\nautodiscover_proxy_subdomains=0\n")
	s = open(t, root)
	if a, err = s.Account(context.Background(), "user2"); err != nil {
		t.Fatal(err)
	}
	if got, want := a.Domains[0].ServiceSubdomains, doms("cpanel.example.info", "webmail.example.info", "webdisk.example.info",
		"cpcalendars.example.info", "cpcontacts.example.info"); !reflect.DeepEqual(got, want) {
		t.Errorf("without autodiscover (key proxysubdomains missing: on by default): %v, want %v", got, want)
	}

	// Without a list of sites the service names are left out.
	if err := os.Remove(filepath.Join(root, "etc/userdomains")); err != nil {
		t.Fatal(err)
	}
	s = open(t, root)
	if a, err = s.Account(context.Background(), "user2"); err != nil {
		t.Fatal(err)
	}
	if d := a.Domains[0]; d.ServiceSubdomains != nil || d.OtherServiceNames != nil {
		t.Errorf("without /etc/userdomains: %v %v", d.ServiceSubdomains, d.OtherServiceNames)
	}
}

// combinedPEM returns a key followed by a self-signed certificate, the
// layout of cPanel's mycpanel.pem.
func combinedPEM(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// M-2, decision 45: the server's own name with the certificate of cPanel's
// services; none when the name is a site's; a certificate nginx could not
// use is left out with a warning; the hostname is never a service name.
func TestHostnameM2(t *testing.T) {
	root := copyTree(t)
	write(t, root, "proc/sys/kernel/hostname", "Host.Example.NET\n")
	good := combinedPEM(t, "host.example.net")
	write(t, root, "var/cpanel/ssl/cpanel/cpanel.pem", good)
	write(t, root, "var/cpanel/ssl/cpanel/mycpanel.pem", good)
	s := open(t, root)
	sd, err := s.Server(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(filepath.Join(root, "var/cpanel/ssl/cpanel/mycpanel.pem"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(good))
	want := &render.Hostname{Name: "host.example.net", TLS: &render.TLS{Cert: abs, Key: abs, Version: hex.EncodeToString(sum[:16])}}
	if !reflect.DeepEqual(sd.Hostname, want) || len(sd.Warnings) != 0 {
		t.Errorf("hostname = %+v %+v %q, want %+v %+v", sd.Hostname, sd.Hostname.TLS, sd.Warnings, want, want.TLS)
	}

	// A broken mycpanel.pem: cpanel.pem, with a warning. Neither: HTTP only.
	write(t, root, "var/cpanel/ssl/cpanel/mycpanel.pem", "only a key")
	if h, w := open(t, root).hostname(); h == nil || h.TLS == nil || !strings.HasSuffix(h.TLS.Cert, "/cpanel.pem") || len(w) != 1 {
		t.Errorf("broken mycpanel.pem: %+v %q", h, w)
	}
	for _, f := range []string{"mycpanel.pem", "cpanel.pem"} {
		if err := os.Remove(filepath.Join(root, "var/cpanel/ssl/cpanel", f)); err != nil {
			t.Fatal(err)
		}
	}
	if h, w := open(t, root).hostname(); h == nil || h.TLS != nil || len(w) != 1 {
		t.Errorf("without a certificate: %+v %q", h, w)
	}

	// Names of sites (example.com and example.net are in /etc/userdomains)
	// and names that are not host names.
	for _, name := range []string{"example.com", "www.example.net", "mail.example.com", "localhost", "bad_name.example"} {
		write(t, root, "proc/sys/kernel/hostname", name+"\n")
		if h, _ := open(t, root).hostname(); h != nil {
			t.Errorf("hostname %q: %+v", name, h)
		}
	}

	// The hostname is not a service subdomain of a domain.
	write(t, root, "proc/sys/kernel/hostname", "cpanel.example.info\n")
	write(t, root, "var/cpanel/cpanel.config", "apache_port=0.0.0.0:81\napache_ssl_port=0.0.0.0:444\n")
	s = open(t, root)
	if _, err := s.Server(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, err := s.Account(context.Background(), "user2")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(a.Domains[0].ServiceSubdomains, "cpanel.example.info") || !slices.Contains(a.Domains[0].ServiceSubdomains, "webmail.example.info") {
		t.Errorf("service subdomains with hostname cpanel.example.info: %v", a.Domains[0].ServiceSubdomains)
	}
}

// A virtual host address that is not one of the server's (a restored
// account, a removed address) is not taken as the domain's Apache
// address, so nginx keeps Apache's own (A-1).
func TestAccountForeignAddress(t *testing.T) {
	root := copyTree(t)
	p := filepath.Join(root, "var/cpanel/userdata/user1/shop.example.com")
	data, err := os.ReadFile(p) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, "var/cpanel/userdata/user1/shop.example.com", strings.Replace(string(data), "ip: 192.0.2.10", "ip: 198.51.100.50", 1))
	a, err := open(t, root).Account(context.Background(), "user1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range a.Domains {
		want := netip.MustParseAddr("192.0.2.10")
		if d.Name == "shop.example.com" {
			want = netip.Addr{}
		}
		if d.ApacheIP != want || d.IPs != nil || d.Err != nil {
			t.Errorf("%s: ApacheIP %v IPs %v err %v, want %v", d.Name, d.ApacheIP, d.IPs, d.Err, want)
		}
	}
}
