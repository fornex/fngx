// SPDX-License-Identifier: GPL-3.0-or-later

package plugin

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/i18n"
)

func TestPageFiles(t *testing.T) {
	for _, dir := range []string{"", "rel/dir", "/a b", "/a'b", "/a\nb"} {
		if _, err := PageFiles(PageConfig{Registration: dir}); err == nil {
			t.Errorf("registration %q accepted", dir)
		}
	}
	files, err := PageFiles(PageConfig{Registration: "/var/lib/fngx/cpanel/plugin"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{
		"/usr/local/cpanel/base/frontend/jupiter/fngx/index.live.cgi": 0o755,
		"/usr/local/cpanel/base/frontend/jupiter/fngx/app.css":        0o644,
		"/var/lib/fngx/cpanel/plugin/install.json":                    0o644,
		"/var/lib/fngx/cpanel/plugin/fngx.png":                        0o644,
	}
	for _, f := range files {
		if mode, ok := want[f.Path]; !ok || mode != f.Mode {
			t.Errorf("file %s %o", f.Path, f.Mode)
		}
		if strings.HasSuffix(f.Path, "install.json") {
			var items []map[string]any
			if err := json.Unmarshal(f.Data, &items); err != nil || len(items) != 1 {
				t.Fatalf("install.json: %v\n%s", err, f.Data)
			}
			it := items[0]
			if it["type"] != "link" || it["id"] != "fngx" || it["feature"] != "fngx" || it["uri"] != "fngx/index.live.cgi" || it["icon"] != "fngx.png" || it["group_id"] != "domains" {
				t.Errorf("install.json: %v", it)
			}
		}
	}
	if len(files) != len(want) {
		t.Errorf("%d files", len(files))
	}
}

// liveStub stands in for Cpanel::LiveAPI: uapi of Locale gives the
// locale (LOCALE, by default ru), uapi of Fngx records the request and answers with FAKE_RESULT
// (a Perl expression).
const liveStub = `package Cpanel::LiveAPI;
use strict;
sub new { bless {}, shift }
sub header { "<HEADER " . $_[1] . ">" }
sub footer { "<FOOTER>" }
sub end { }
sub uapi {
    my ($self, $mod, $fn, $args) = @_;
    if ($mod eq 'Locale') { return { cpanelresult => { result => { status => 1, data => { locale => $ENV{LOCALE} // 'ru' } } } } }
    open my $fh, '>', $ENV{REQUEST_FILE} or die;
    print $fh "$mod $fn $args->{request}";
    close $fh;
    return eval $ENV{FAKE_RESULT};
}
1;
`

type liveRun struct {
	out     string
	request map[string]string
	module  string
}

// runLive runs the page with env and stdin and a UAPI answer of resp
// (nil: the call fails).
func runLive(t *testing.T, env map[string]string, stdin string, resp map[string]any) liveRun {
	t.Helper()
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	if err := exec.Command(perl, "-MJSON::PP", "-e1").Run(); err != nil { //nolint:gosec // perl from PATH in a test
		t.Skip("no JSON::PP")
	}
	dir := t.TempDir()
	lib := filepath.Join(dir, "lib", "Cpanel")
	if err := os.MkdirAll(lib, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "LiveAPI.pm"), []byte(liveStub), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := PageFiles(PageConfig{Registration: "/x"})
	if err != nil {
		t.Fatal(err)
	}
	page := filepath.Join(dir, "page.cgi")
	if err := os.WriteFile(page, files[0].Data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := `{ cpanelresult => { result => { status => 0, errors => ['The fngx feature is not enabled for this account.'] } } }`
	if resp != nil {
		data, _ := json.Marshal(resp)
		result = `{ cpanelresult => { result => { status => 1, data => { response => '` + base64.StdEncoding.EncodeToString(data) + `' } } } }`
	}
	reqFile := filepath.Join(dir, "request")
	cmd := exec.Command(perl, "-I"+filepath.Join(dir, "lib"), page) //nolint:gosec // test page
	cmd.Env = []string{"PATH=/usr/bin:/bin", "FAKE_RESULT=" + result, "REQUEST_FILE=" + reqFile}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("page: %v\n%s", err, out)
	}
	r := liveRun{out: string(out)}
	if data, err := os.ReadFile(reqFile); err == nil { //nolint:gosec // test file
		parts := strings.SplitN(string(data), " ", 3)
		r.module = parts[0] + " " + parts[1]
		raw, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil || json.Unmarshal(raw, &r.request) != nil {
			t.Fatalf("request %q", data)
		}
	}
	return r
}

func TestLivePage(t *testing.T) {
	html := "text/html; charset=utf-8"
	r := runLive(t, map[string]string{"REQUEST_METHOD": "GET", "QUERY_STRING": "page=domain&name=a.example", "cp_security_token": "/cpsess123"}, "",
		map[string]any{"status": 200, "type": html, "title": "nginx: домены", "body": "<p>Привет</p>"})
	if r.module != "Fngx request" || r.request["method"] != "GET" || r.request["query"] != "page=domain&name=a.example" || r.request["session"] != "/cpsess123" || r.request["lang"] != "ru" || r.request["body"] != "" {
		t.Errorf("request: %s %v", r.module, r.request)
	}
	if !strings.HasPrefix(r.out, "Status: 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<HEADER nginx: домены><p>Привет</p><FOOTER>") {
		t.Errorf("output: %q", r.out)
	}

	// The session from the URL when the environment lacks it; a POST
	// passes the form.
	r = runLive(t, map[string]string{"REQUEST_METHOD": "POST", "CONTENT_LENGTH": "7", "CONTENT_TYPE": "application/x-www-form-urlencoded", "REQUEST_URI": "/cpsess456/frontend/jupiter/fngx/index.live.cgi"}, "a=b&c=d",
		map[string]any{"status": 303, "type": html, "location": "/cpsess456/frontend/jupiter/fngx/index.live.cgi?page=domains"})
	if r.request["session"] != "/cpsess456" || r.request["body"] != "a=b&c=d" {
		t.Errorf("post request: %v", r.request)
	}
	if r.out != "Status: 303 See Other\r\nLocation: /cpsess456/frontend/jupiter/fngx/index.live.cgi?page=domains\r\n\r\n" {
		t.Errorf("redirect: %q", r.out)
	}

	for name, loc := range map[string]string{
		"other site":    "https://evil.example/",
		"other session": "/cpsess999/frontend/jupiter/fngx/index.live.cgi",
		"header split":  "/cpsess456/frontend/jupiter/fngx/index.live.cgi?\r\nSet-Cookie: x=y",
		"other path":    "/cpsess456/frontend/jupiter/fngx/index.live.cgi/../../x",
	} {
		r = runLive(t, map[string]string{"REQUEST_METHOD": "GET", "cp_security_token": "/cpsess456"}, "", map[string]any{"status": 303, "type": html, "location": loc}) //nolint:gosec // a session path, not a credential
		if !strings.HasPrefix(r.out, "Status: 500") || strings.Contains(r.out, "Location") {
			t.Errorf("%s: %q", name, r.out)
		}
	}
	if r = runLive(t, map[string]string{"REQUEST_METHOD": "GET"}, "", map[string]any{"status": 200, "type": "application/javascript"}); !strings.HasPrefix(r.out, "Status: 500") {
		t.Errorf("bad type: %q", r.out)
	}
	// A refusal is shown inside cPanel's page, in the user's language.
	if r = runLive(t, map[string]string{"REQUEST_METHOD": "GET"}, "", nil); r.out != "Status: 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"+
		`<HEADER nginx><link rel="stylesheet" href="app.css"><div class="fngx"><div class="alert alert-danger" role="alert">`+
		"Раздел nginx не включён для вашего аккаунта. Если он нужен, обратитесь к хостинг-провайдеру.</div></div>\n<FOOTER>" {
		t.Errorf("uapi failed: %q", r.out)
	}
	// The title is escaped for cPanel's header; the status has its reason.
	r = runLive(t, map[string]string{"REQUEST_METHOD": "GET"}, "", map[string]any{"status": 404, "type": html, "title": `<b>"x"&`, "body": "y"})
	if !strings.HasPrefix(r.out, "Status: 404 Not Found\r\n") || !strings.Contains(r.out, "<HEADER &lt;b&gt;&quot;x&quot;&amp;>") {
		t.Errorf("title: %q", r.out)
	}
	if r = runLive(t, map[string]string{"REQUEST_METHOD": "GET"}, "", map[string]any{"status": 418, "type": html}); !strings.HasPrefix(r.out, "Status: 500") {
		t.Errorf("unknown status: %q", r.out)
	}
	// A form cut short or of another type is not passed on.
	form := map[string]string{"REQUEST_METHOD": "POST", "CONTENT_LENGTH": "20", "CONTENT_TYPE": "application/x-www-form-urlencoded"}
	if r = runLive(t, form, "a=b&rate=1", nil); !strings.HasPrefix(r.out, "Status: 400") || r.module != "" {
		t.Errorf("short form: %q", r.out)
	}
	form["CONTENT_TYPE"], form["CONTENT_LENGTH"] = "multipart/form-data; boundary=x", "3"
	if r = runLive(t, form, "a=b", nil); !strings.HasPrefix(r.out, "Status: 415") || r.module != "" {
		t.Errorf("multipart: %q", r.out)
	}
	if r = runLive(t, map[string]string{"REQUEST_METHOD": "PUT"}, "", nil); !strings.HasPrefix(r.out, "Status: 405") || r.module != "" {
		t.Errorf("put: %q", r.out)
	}
	for _, n := range []string{"9999999999", "-1", "1e3", "3145729"} {
		if r = runLive(t, map[string]string{"REQUEST_METHOD": "POST", "CONTENT_LENGTH": n}, "", nil); !strings.HasPrefix(r.out, "Status: 413") || r.module != "" {
			t.Errorf("content length %s: %q", n, r.out)
		}
	}
}

// Only the refusals written for the client are shown; other errors of
// UAPI or the admin module may name server files.
func TestLivePageErrors(t *testing.T) {
	internal := `{ cpanelresult => { result => { status => 0, errors => ['fork: Resource temporarily unavailable at /var/cpanel/perl/Cpanel/Admin/Modules/Fngx/Client.pm line 60.'] } } }`
	r := runLive(t, map[string]string{"REQUEST_METHOD": "GET", "FAKE_RESULT": internal, "LOCALE": "en"}, "", nil)
	if !strings.HasPrefix(r.out, "Status: 500 Internal Server Error\r\n") || strings.Contains(r.out, "/var/cpanel") ||
		!strings.Contains(r.out, "<HEADER nginx>") || !strings.Contains(r.out, "Something went wrong on the server.") || !strings.HasSuffix(r.out, "<FOOTER>") {
		t.Errorf("internal error shown: %q", r.out)
	}
	for _, c := range []struct{ message, locale, want string }{
		{"This feature is disabled in demo mode.", "en", "The nginx section is not available in demo mode."},
		{"The fngx section is available to the account owner only.", "ru", "Раздел nginx доступен только владельцу аккаунта."},
		{"The fngx section is not registered in cPanel.", "en", "The nginx section is not fully installed on this server."},
		// The base language when there is no file of the locale; English
		// when there is none of either.
		{"The fngx feature is not enabled for this account.", "ru-RU", "Раздел nginx не включён"},
		{"The fngx feature is not enabled for this account.", "pt_BR", "The nginx section is not enabled for your account."},
		// A refusal after an error of the server is still shown, also
		// inside text cPanel adds.
		{"(XID abc) The fngx section is not registered in cPanel.\\n", "ru", "Раздел nginx установлен на этом сервере не полностью."},
	} {
		res := `{ cpanelresult => { result => { status => 0, errors => [undef, ['x'], 'other', '` + c.message + `'] } } }`
		r := runLive(t, map[string]string{"REQUEST_METHOD": "GET", "FAKE_RESULT": res, "LOCALE": c.locale}, "", nil)
		if !strings.HasPrefix(r.out, "Status: 403 Forbidden\r\n") || !strings.Contains(r.out, c.want) {
			t.Errorf("%s (%s): %q", c.message, c.locale, r.out)
		}
	}
}

// The page's own texts exist in every bundled language and are escaped
// for HTML and for Perl.
func TestRefusalTexts(t *testing.T) {
	texts := refusalTexts()
	if got := perlQuote(`a'b\c`); got != `'a\'b\\c'` {
		t.Errorf("perlQuote = %s", got)
	}
	for _, lang := range i18n.Languages("") {
		if _, warns := i18n.Load(lang, ""); len(warns) != 0 {
			t.Errorf("%s: %v", lang, warns)
		}
		m, err := i18n.Bundled(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range refusals {
			if m[r.Key] == "" {
				t.Errorf("%s: no text of %s", lang, r.Key)
			}
		}
		for _, key := range pageTexts {
			if m[key] == "" {
				t.Errorf("%s: no text of %s", lang, key)
			}
		}
		if !strings.Contains(texts, "    '"+lang+"' => {\n") {
			t.Errorf("no texts of %s", lang)
		}
	}
	files, err := Files(Config{Program: "/usr/local/sbin/fngx", Registered: DynamicUIPath()})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range refusals {
		if strings.ContainsAny(r.Message, `'\`) {
			t.Errorf("message %q cannot be quoted for Perl", r.Message)
		}
		used := false
		for _, f := range files {
			used = used || strings.Contains(string(f.Data), "'"+r.Message+"'")
		}
		if !used {
			t.Errorf("no module gives %q", r.Message)
		}
	}
}
