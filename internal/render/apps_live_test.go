// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// TestAppsLive starts a real nginx with one nginx-mode domain per built-in
// application template, each in front of a fake PHP-FPM that echoes what
// it was asked to run, and checks the routing of each application (T-2,
// M-9): front controller and pretty URLs, admin areas, refused sensitive
// files, uploaded scripts that never run, static files and, for
// WordPress, the FastCGI cache with the applications' session cookies
// (C-7). Real applications are checked on the test server (Q-3).
func TestAppsLive(t *testing.T) {
	te := newTestEnv(t)
	r := newRenderer(t)

	s := te.baseServer()
	s.Dedicated = nil
	s.Cache = model.ServerCache{FastCGI: ptr(true)}

	type site struct {
		app   model.TemplateName
		files map[string]string // relative to the document root
	}
	sites := map[string]site{
		"wp.example": {"wordpress", map[string]string{
			"index.php": "", "wp-login.php": "", "wp-config.php": "", "wp-admin/index.php": "",
			"wp-content/uploads/2026/11/photo.png": "PNG", "wp-content/uploads/evil.php": "",
			"wp-config.php.bak": "secret", "wp-content/debug.log": "secret",
		}},
		"ms.example": {"wordpress-multisite", map[string]string{
			"index.php": "", "wp-login.php": "", "wp-admin/index.php": "", "wp-includes/js/a.js": "JS",
		}},
		"joomla.example": {"joomla", map[string]string{
			"index.php": "", "configuration.php": "", "administrator/index.php": "", "api/index.php": "",
			"images/evil.php": "", "administrator/logs/error.php": "", "media/system/js/core.js": "JS",
			"configuration.php.save": "secret",
		}},
		"drupal.example": {"drupal", map[string]string{
			"index.php": "", "update.php": "", "autoload.php": "", "core/install.php": "", "core/lib/Drupal.php": "",
			"core/modules/node/node.module": "", "composer.json": "{}", "sites/default/files/evil.php": "",
			"sites/default/private/secret.txt": "secret", "vendor/autoload.php": "",
			"core/modules/statistics/statistics.php": "", "vendor/composer/installed.json": "{}",
		}},
		"drupal7.example": {"drupal7", map[string]string{
			"index.php": "", "modules/node/node.info": "", "sites/default/files/evil.php": "", "includes/bootstrap.inc": "",
		}},
		"laravel.example": {"laravel", map[string]string{
			"index.php": "", "other.php": "", "favicon.ico": "ICO",
		}},
		"laravel-root.example": {"laravel", map[string]string{
			"artisan": "", "public/index.php": "", "storage/logs/laravel.log": "secret",
			".well-known/acme-challenge/tok": "challenge",
		}},
		"react.example": {"react", map[string]string{
			"index.html": "SPA", "static/js/main.js": "JS", "info.php": "", "index.php": "",
		}},
		"react-empty.example": {"react", map[string]string{"static/js/main.js": "JS"}},
		"opencart.example": {"opencart", map[string]string{
			"index.php": "", "robots.txt": "robots", "license.txt": "license", "system/config/default.php": "",
			"catalog/view/theme/default/template/x.twig": "twig", "image/evil.php": "", "image/catalog/a.png": "PNG",
			".well-known/pki-validation/ABC.txt": "validation",
		}},
	}

	// Fake PHP-FPM: the script, the URI and the arguments it was given,
	// with the script path relative to the document root.
	var domains []Domain
	for name, st := range sites {
		d := te.domain(name, model.ModeNginx)
		d.Settings.AppTemplate.Value = st.app
		if name == "wp.example" {
			withCache(&d, s.Cache, model.Settings{Cache: ptr(true)})
		}
		te.prepare(t, &d)
		for p, data := range st.files {
			writeFile(t, filepath.Join(d.DocRoot, p), data)
		}
		root := d.DocRoot
		ln, err := net.Listen("unix", d.PHPSocket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go serveFCGIParams(ln, func(p map[string]string) string {
			rel, _ := filepath.Rel(root, p["SCRIPT_FILENAME"])
			return fmt.Sprintf("php %s uri=%s args=%s", rel, p["REQUEST_URI"], p["QUERY_STRING"])
		})
		domains = append(domains, d)
	}

	res, err := r.All(&s, domains)
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
		t.Fatalf("apply: %v", err)
	}
	startNginx(t, te)

	c := httpClient("127.0.0.1")
	u := func(host, p string) string { return fmt.Sprintf("http://%s:%d%s", host, te.httpPort, p) }

	for _, tc := range []struct {
		host, path string
		status     int
		body       string // "" checks the status only
	}{
		// WordPress: permalinks with their arguments, the admin area,
		// the login page, uploads, refused files.
		{"wp.example", "/", 200, "php index.php uri=/ args="},
		{"wp.example", "/2026/11/hello-world/?replytocom=5", 200, "php index.php uri=/2026/11/hello-world/?replytocom=5 args=replytocom=5"},
		{"wp.example", "/wp-admin/", 200, "php wp-admin/index.php uri=/wp-admin/ args="},
		{"wp.example", "/wp-login.php?action=lostpassword", 200, "php wp-login.php uri=/wp-login.php?action=lostpassword args=action=lostpassword"},
		{"wp.example", "/wp-content/uploads/2026/11/photo.png", 200, "PNG"},
		{"wp.example", "/wp-content/uploads/missing.png", 404, ""},
		{"wp.example", "/wp-content/uploads/evil.php", 403, ""},
		{"wp.example", "/wp-config.php", 403, ""},
		{"wp.example", "/.git/config", 403, ""},
		{"wp.example", "/wp-config.php.bak", 403, ""},
		{"wp.example", "/wp-content/debug.log", 403, ""},
		// WordPress network: subdirectory sites use the main site's files.
		{"ms.example", "/blog/hello/", 200, "php index.php uri=/blog/hello/ args="},
		{"ms.example", "/blog/wp-admin/", 200, "php wp-admin/index.php uri=/blog/wp-admin/ args="},
		{"ms.example", "/blog/wp-login.php", 200, "php wp-login.php uri=/blog/wp-login.php args="},
		{"ms.example", "/blog/wp-includes/js/a.js", 200, "JS"},
		// Joomla: SEF URLs, /index.php/ URLs, administrator, API.
		{"joomla.example", "/component/content/article/1", 200, "php index.php uri=/component/content/article/1 args="},
		{"joomla.example", "/index.php/about-us", 200, "php index.php uri=/index.php/about-us args="},
		{"joomla.example", "/administrator/", 200, "php administrator/index.php uri=/administrator/ args="},
		{"joomla.example", "/api/v1/content/articles", 200, "php api/index.php uri=/api/v1/content/articles args="},
		{"joomla.example", "/media/system/js/core.js", 200, "JS"},
		{"joomla.example", "/images/evil.php", 403, ""},
		{"joomla.example", "/administrator/logs/error.php", 403, ""},
		{"joomla.example", "/configuration.php", 403, ""},
		{"joomla.example", "/configuration.php.save", 403, ""},
		// Drupal 8+: clean URLs, update.php steps, core scripts; other PHP
		// and protected files refused.
		{"drupal.example", "/node/1?page=2", 200, "php index.php uri=/node/1?page=2 args=page=2"},
		{"drupal.example", "/update.php/selection", 200, "php update.php uri=/update.php/selection args="},
		{"drupal.example", "/core/install.php", 200, "php core/install.php uri=/core/install.php args="},
		{"drupal.example", "/sites/default/files/styles/thumb/public/a.jpg?itok=x", 200, "php index.php uri=/sites/default/files/styles/thumb/public/a.jpg?itok=x args=itok=x"},
		{"drupal.example", "/sites/default/files/css/css_x.css", 200, "php index.php uri=/sites/default/files/css/css_x.css args="},
		{"drupal.example", "/system/files/report.pdf", 200, "php index.php uri=/system/files/report.pdf args="},
		{"drupal.example", "/core/lib/Drupal.php", 403, ""},
		{"drupal.example", "/vendor/autoload.php", 403, ""},
		{"drupal.example", "/autoload.php", 403, ""},
		{"drupal.example", "/sites/default/files/evil.php", 403, ""},
		{"drupal.example", "/sites/default/private/secret.txt", 403, ""},
		{"drupal.example", "/core/modules/node/node.module", 403, ""},
		{"drupal.example", "/composer.json", 403, ""},
		{"drupal.example", "/core/modules/statistics/statistics.php", 200, "php core/modules/statistics/statistics.php uri=/core/modules/statistics/statistics.php args="},
		{"drupal.example", "/vendor/composer/installed.json", 403, ""},
		{"drupal.example", "/about/Template", 200, "php index.php uri=/about/Template args="},
		{"drupal.example", "/config/sync.yml", 200, "php index.php uri=/config/sync.yml args="},
		// Drupal 7.
		{"drupal7.example", "/node/1", 200, "php index.php uri=/node/1 args="},
		{"drupal7.example", "/modules/node/node.info", 403, ""},
		{"drupal7.example", "/includes/bootstrap.inc", 403, ""},
		{"drupal7.example", "/sites/default/files/evil.php", 403, ""},
		// Laravel: routes with arguments, only the front controller runs;
		// a project root as document root is refused.
		{"laravel.example", "/users/1?sort=name", 200, "php index.php uri=/users/1?sort=name args=sort=name"},
		{"laravel.example", "/index.php", 200, "php index.php uri=/index.php args="},
		{"laravel.example", "/other.php", 404, ""},
		{"laravel.example", "/favicon.ico", 200, "ICO"},
		{"laravel-root.example", "/", 403, ""},
		{"laravel-root.example", "/storage/logs/laravel.log", 403, ""},
		{"laravel-root.example", "/public/index.php", 403, ""},
		{"laravel-root.example", "/.well-known/acme-challenge/tok", 200, "challenge"},
		// React: client-side routes get index.html, missing files 404, no
		// PHP.
		{"react.example", "/", 200, "SPA"},
		{"react.example", "/users/42", 200, "SPA"},
		{"react.example", "/static/js/main.js", 200, "JS"},
		{"react.example", "/static/js/missing.js", 404, ""},
		{"react.example", "/info.php", 404, ""},
		{"react-empty.example", "/users/42", 404, ""},
		// OpenCart: SEO URLs as _route_ with the request's arguments,
		// feeds, refused system files, templates and text files.
		{"opencart.example", "/desktops/mac?limit=25", 200, "php index.php uri=/desktops/mac?limit=25 args=_route_=desktops/mac&limit=25"},
		{"opencart.example", "/", 200, "php index.php uri=/ args="},
		{"opencart.example", "/index.php?route=account/login", 200, "php index.php uri=/index.php?route=account/login args=route=account/login"},
		{"opencart.example", "/sitemap.xml", 200, "php index.php uri=/sitemap.xml args=route=extension/feed/google_sitemap"},
		{"opencart.example", "/robots.txt", 200, "robots"},
		{"opencart.example", "/license.txt", 403, ""},
		{"opencart.example", "/catalog/view/theme/default/template/x.twig", 403, ""},
		{"opencart.example", "/system/config/default.php", 404, ""},
		{"opencart.example", "/image/evil.php", 403, ""},
		{"opencart.example", "/image/catalog/a.png", 200, "PNG"},
		{"opencart.example", "/image/catalog/missing.png", 404, ""},
		{"opencart.example", "/.well-known/pki-validation/ABC.txt", 200, "validation"},
	} {
		expect(t, c, u(tc.host, tc.path), tc.status, tc.body)
	}

	// Multisite: /<site>/wp-admin without the slash is redirected.
	// The query string once; a CR LF in the path stays escaped.
	if resp := get(t, c, u("ms.example", "/blog/wp-admin?x=1")); resp.status != 301 || resp.location != u("ms.example", "/blog/wp-admin/?x=1") {
		t.Errorf("multisite wp-admin: got %d %q", resp.status, resp.location)
	}
	inj, err := c.Get(u("ms.example", "/blog%0d%0aX-Injected:%201/wp-admin"))
	if err != nil {
		t.Fatal(err)
	}
	_ = inj.Body.Close()
	if inj.Header.Get("X-Injected") != "" {
		t.Errorf("multisite wp-admin redirect: header injected, Location %q", inj.Header.Get("Location"))
	}

	// FastCGI cache of a WordPress page (C-1, C-7): stored for visitors
	// without a session, bypassed for logged-in users, commenters and the
	// session cookies of the other applications.
	status := func(cookie string) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, u("wp.example", "/cached/"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.Header.Get("X-Cache-Status")
	}
	if got := status(""); got != "MISS" {
		t.Errorf("first request: %q, want MISS", got)
	}
	if got := status(""); got != "HIT" {
		t.Errorf("second request: %q, want HIT", got)
	}
	for _, cookie := range []string{
		"wordpress_logged_in_abc=admin", "comment_author_abc=x", "wp_woocommerce_session_abc=1",
		"joomla_user_state=logged_in", "OCSESSID=abc", "laravel_session=abc", "laravel-session=abc",
	} {
		if got := status("other=1; " + cookie); got != "BYPASS" {
			t.Errorf("cookie %s: %q, want BYPASS", cookie, got)
		}
	}
}
