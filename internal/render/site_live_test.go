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
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// TestSiteLive starts a real nginx and checks the site features (U-5, U-8,
// I-11): the HTTP to HTTPS and www redirects, one redirect for both,
// /.well-known/ never redirected; hotlink protection in proxy mode (files
// Apache serves) with and without a Referer; directory listing in nginx
// mode; FLV and MP4 streaming of files nginx serves; and the
// X-XSS-Protection header, with the backend's own header kept.
func TestSiteLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux") // like the other live tests
	}
	te := newTestEnv(t)
	r := newRenderer(t)
	serve(t, te.apache.String(), nil, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/own-xss" {
			w.Header().Set("X-XSS-Protection", "0")
		}
		_, _ = fmt.Fprintf(w, "apache %s %s", req.Host, req.URL.Path) //nolint:gosec // plain-text test echo
	}))

	s := te.baseServer()
	// mp4 is not in the static list: hybrid domains leave .mp4 to Apache.
	s.StaticExtensions = []string{"txt", "flv"}

	proxy := te.domain("site.example", model.ModeProxy)
	// A parked name of the longest length (253 characters): with nginx's
	// default referer_hash_bucket_size a name of 47 characters already
	// failed nginx -t.
	long := model.Domain(strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 56) + ".test")
	proxy.Aliases = []model.Domain{"www.site.example", "parked.example", "www.parked.example", long}
	proxy.TLS = te.tls("site.example")
	proxy.Settings.Site = siteEffective(model.SiteSettings{
		HTTPSRedirect: ptr(true), WWWRedirect: ptr(model.WWWToBare), Hotlink: ptr(true),
	})
	proxy.Settings.Firewall = resolveFirewall(model.FirewallSettings{XSSHeader: ptr(true)})

	toWWW := te.domain("towww.example", model.ModeHybrid)
	toWWW.Aliases = []model.Domain{"www.towww.example"}
	toWWW.Settings.Site = siteEffective(model.SiteSettings{WWWRedirect: ptr(model.WWWToWWW), FLV: ptr(true)})

	listing := te.domain("list.example", model.ModeNginx)
	listing.Settings.Site = siteEffective(model.SiteSettings{Autoindex: ptr(true), FLV: ptr(true)})
	// Client locations keep their files: the streaming locations must not
	// bypass a deny in a prefix or a regex location.
	private := te.domain("private.example", model.ModeNginx)
	private.Settings.Site = siteEffective(model.SiteSettings{FLV: ptr(true)})
	private.Client = parseClientRules(t, "location /private/ { deny all; }\nlocation ~ ^/secret/ { deny all; }\n")
	plain := te.domain("plain.example", model.ModeNginx)
	plain.Settings.Site = siteEffective(model.SiteSettings{MP4: ptr(false)})

	domains := []Domain{proxy, toWWW, listing, plain, private}
	for i := range domains {
		te.prepare(t, &domains[i])
	}
	flv := "FLV-HEADER-AND-SOME-DATA"
	for _, d := range []Domain{toWWW, listing, plain} {
		writeFile(t, filepath.Join(d.DocRoot, "dir", "file-in-dir.txt"), "x")
		writeFile(t, filepath.Join(d.DocRoot, "v.flv"), flv)
		writeFile(t, filepath.Join(d.DocRoot, "v.mp4"), "not really an mp4 file")
	}
	for _, dir := range []string{"private", "secret"} {
		writeFile(t, filepath.Join(private.DocRoot, dir, "v.mp4"), "secret")
		writeFile(t, filepath.Join(private.DocRoot, dir, "v.flv"), "secret")
	}
	writeFile(t, filepath.Join(private.DocRoot, "v.flv"), flv)
	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	c := httpClient("127.0.0.1")
	httpURL := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }
	httpsURL := func(host, p string) string { return fmt.Sprintf("https://%s:%d%s", host, te.httpsPort, p) }
	redirect := func(url, want string) {
		t.Helper()
		if r := get(t, c, url); r.status != http.StatusMovedPermanently || r.location != want {
			t.Errorf("GET %s: got %d %q, want 301 to %q", url, r.status, r.location, want)
		}
	}
	httpsPort := fmt.Sprintf(":%d", te.httpsPort)

	// U-8: HTTP to HTTPS, keeping the name, the URI and the arguments; www
	// to the bare name in one step; parked names too.
	redirect(httpURL("site.example", "/a/b?x=1&y=2"), "https://site.example"+httpsPort+"/a/b?x=1&y=2")
	redirect(httpURL("www.site.example", "/p"), "https://site.example"+httpsPort+"/p")
	redirect(httpURL("www.parked.example", "/"), "https://parked.example"+httpsPort+"/")
	redirect(httpURL("parked.example", "/"), "https://parked.example"+httpsPort+"/")
	redirect(httpsURL("www.site.example", "/q?z"), "https://site.example"+httpsPort+"/q?z")
	expect(t, c, httpsURL("site.example", "/q"), 200, "apache site.example /q")
	// Certificate validation is never redirected (M-2).
	for _, p := range []string{"/.well-known/acme-challenge/tok", "/.well-known/pki-validation/x.txt", "/.well-known/cpanel-dcv/y"} {
		expect(t, c, httpURL("site.example", p), 200, "apache site.example "+p)
		expect(t, c, httpURL("www.site.example", p), 200, "apache www.site.example "+p)
	}
	// Bare to www, same scheme.
	redirect(httpURL("towww.example", "/x"), fmt.Sprintf("http://www.towww.example:%d/x", te.httpPort))
	expect(t, c, httpURL("www.towww.example", "/x"), 200, "apache www.towww.example /x")

	// U-5: hotlink protection, in proxy mode, for files Apache serves.
	hot := func(path, referer string, want int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, httpsURL("site.example", path), nil)
		if err != nil {
			t.Fatal(err)
		}
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("GET %s (Referer %q): %v", path, referer, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s (Referer %q): %d, want %d", path, referer, resp.StatusCode, want)
		}
	}
	hot("/img/a.png", "https://evil.example/page", http.StatusForbidden)
	hot("/img/a.JPG", "http://evil.example/", http.StatusForbidden)
	hot("/img/a.png", "", http.StatusOK)
	hot("/img/a.png", "https://site.example/page", http.StatusOK)
	hot("/img/a.png", "https://www.parked.example/", http.StatusOK)
	hot("/img/a.png", "https://"+string(long)+"/", http.StatusOK)
	hot("/img/a.png", "https://site.example.evil.example/", http.StatusForbidden)
	hot("/page.html", "https://evil.example/", http.StatusOK)

	// S-6 row 22: X-XSS-Protection, unless the backend sent its own.
	header := func(url, name, want string) {
		t.Helper()
		resp, err := c.Get(url)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("GET %s: %s %q, want %q", url, name, got, want)
		}
	}
	header(httpsURL("site.example", "/"), "X-XSS-Protection", "1; mode=block")
	header(httpsURL("site.example", "/own-xss"), "X-XSS-Protection", "0")
	if resp, err := c.Get(httpURL("www.towww.example", "/")); err == nil {
		_ = resp.Body.Close()
		if v := resp.Header.Get("X-XSS-Protection"); v != "" {
			t.Errorf("X-XSS-Protection %q on a domain without it", v)
		}
	}

	// U-5: directory listing in nginx mode, 403 without it.
	if r := get(t, c, httpURL("list.example", "/dir/")); r.status != 200 || !strings.Contains(r.body, "file-in-dir.txt") {
		t.Errorf("listing: %d %q", r.status, r.body)
	}
	expect(t, c, httpURL("plain.example", "/dir/"), 403, "")

	// U-5: FLV streaming: with start=N nginx sends the FLV header and the
	// file from byte N (ngx_http_flv_module); without it the whole file.
	const flvHeader = "FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00"
	expect(t, c, httpURL("list.example", "/v.flv?start=4"), 200, flvHeader+flv[4:])
	expect(t, c, httpURL("www.towww.example", "/v.flv?start=4"), 200, flvHeader+flv[4:])
	expect(t, c, httpURL("plain.example", "/v.flv?start=4"), 200, flv)
	// MP4: the module parses the file when start is given, so this file,
	// which is not an MP4, is refused; without the module it is sent as is.
	if r := get(t, c, httpURL("list.example", "/v.mp4?start=1")); r.status == 200 {
		t.Errorf("mp4 on: got 200 %q, want the module to refuse a non-MP4 file", r.body)
	}
	expect(t, c, httpURL("list.example", "/v.mp4"), 200, "not really an mp4 file")
	expect(t, c, httpURL("plain.example", "/v.mp4?start=1"), 200, "not really an mp4 file")
	// Hybrid: a missing streaming file goes to Apache, and so does an
	// extension that is not in the static list.
	expect(t, c, httpURL("www.towww.example", "/none.flv"), 200, "apache www.towww.example /none.flv")
	expect(t, c, httpURL("www.towww.example", "/v.mp4"), 200, "apache www.towww.example /v.mp4")
	// nginx mode: the client's deny wins; the domain has no streaming, the
	// files are served as they are.
	for _, p := range []string{"/private/v.mp4", "/private/v.flv?start=2", "/secret/v.mp4", "/secret/v.flv?start=2"} {
		expect(t, c, httpURL("private.example", p), 403, "")
	}
	expect(t, c, httpURL("private.example", "/v.flv?start=4"), 200, flv)

	if t.Failed() {
		if log, err := os.ReadFile(filepath.Join(te.work, "logs", "error.log")); err == nil {
			t.Logf("error log:\n%s", log)
		}
	}
}
