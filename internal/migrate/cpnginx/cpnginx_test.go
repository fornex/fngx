// SPDX-License-Identifier: GPL-3.0-or-later

package cpnginx

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
)

// Server files in the format observed on the test server
// (docs/discovery/cpnginx-settings.md), names replaced.
const (
	settingsJSON = `{"WEB_SERVER":["hybrid"],"PHP_FPM":["php73"],"MAX_BODY_SIZE":["2000m"],
"USERDIR_STATUS":["0"],"DIRECTORY_LIST":["1"],"HOT_LINK_PROTECTION":["1"],"MOD_FLV":["0"],"MOD_MP4":["1"],
"PROXY_CACHE":["1"],"PROXY_CACHE_REVALIDATE":["off"],"PROXY_CACHE_MIN_USES":["5"],"PROXY_CACHE_LOCK":["off"],
"PROXY_CACHE_VALID":["1m"],"PROXY_CACHE_USE_STALE":["1"],"FASTCGI_CACHE":["0"],"FASTCGI_CACHE_REVALIDATE":["0"],
"FASTCGI_CACHE_VALID":["30m"],"FASTCGI_CACHE_MIN_USES":["3"],"FASTCGI_CACHE_LOCK":["1"],"FASTCGI_CACHE_USE_STALE":["1"],
"APACHE_HTTP_PORT":["9080"],"SSL_PROTOCOLS":["TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"],"HTTP2":["1"],"HTTP3":[null],
"HTTPS_REDIRECTION":["0"],"WWW_REDIRECTION":["none"],"GOOGLE_PAGE_SPEED":[0],"APPS":["none"],"MOD_SECURITY":["0"]}`
	firewallJSON = `{"LIMIT_CONN":["0"],"LIMIT_CONN_PERCLIENTIP":["10"],"LIMIT_CONN_PERVIRTUALSERVER":["100"],
"REQ_MODULE":["0"],"LIMIT_REQ_PERCLIENTIP":["5"],"LIMIT_REQ_PERVIRTUALSERVER":["10"],"SLOWLORIS_DOS":["0"],
"CLIENT_HEADER_TIMEOUT":["5s"],"CLIENT_BODY_TIMEOUT":["180s"],"RANGE_PROTECTION":["1"],"HTTP_METHOD_ENABLE":["1"],
"USER_AGENT_ATTACK_PROTECTION":["1"],"SCANNER_ATTACK_PROTECTION":["1"],"XSS_PROTECTION":["1"],
"XFRAME_ATTACK_PROTECTION":["1"],"PROTECT_SQL_INJECTION":["0"],"PROTECT_FILE_INJECT":["0"],
"PROTECT_COMMON_EXPLOITS":["0"],"REFERRER_SPAM_PROTECHTION":["0"],"KEEPALIVE_REQUEST":["100"],
"KEEPALIVE_TIMEOUT":["60s"],"SYMLINK_ATTACK":["off"]}`
	templatesJSON = `{"nginx":["nginx","x","vhost","4.0","0"],"hybrid":["hybrid","x","vhost","5.0","1"],
"wordpress":["wordpress","x","apps","4.0","0"],"Drupal7":["Drupal7","x","apps","4.0","0"],
"req_limit":["req_limit","x","custom","3.1","0"],"suspend":["suspend","x","custom","3.1","0"],"mine":["mine","x","custom","1","0"]}`
	fpmJSON = `{"ea-php56":["5","6","40","/a","/b","/c","d.service",0],"ea-php83":["8","3","37","/a","/b","/c","d.service",1]}`
)

func client(mode, extra string) string {
	return `{"WEB_SERVER":["` + mode + `"],"PHP_FPM":["ea-php56"],"DIRECTORY_LIST":["1"],"HOT_LINK_PROTECTION":["1"],
"MOD_FLV":["0"],"MOD_MP4":["1"],"GOOGLE_PAGE_SPEED":[0],"MOD_SECURITY":["0"],"PROXY_CACHE":["1"],"FASTCGI_CACHE":["0"],
"HTTPS_REDIRECTION":["0"],"WWW_REDIRECTION":["none"],"RANGE_PROTECTION":["1"],"HTTP_METHOD_ENABLE":["1"],
"USER_AGENT_ATTACK_PROTECTION":["1"],"SCANNER_ATTACK_PROTECTION":["1"],"XSS_PROTECTION":["1"],
"XFRAME_ATTACK_PROTECTION":["1"],"REFERRER_SPAM_PROTECHTION":["0"],"PROTECT_SQL_INJECTION":["0"],
"PROTECT_FILE_INJECT":["0"],"PROTECT_COMMON_EXPLOITS":["0"],"SYMLINK_ATTACK":["off"]` + extra + `}`
}

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s), Mode: 0o644} }

func serverFS() fstest.MapFS {
	return fstest.MapFS{
		"etc/cpnginx/data/settings.json":               file(settingsJSON),
		"etc/cpnginx/data/firewall.json":               file(firewallJSON),
		"etc/cpnginx/data/templates.json":              file(templatesJSON),
		"etc/cpnginx/data/fpm.json":                    file(fpmJSON),
		"etc/cpnginx/data/deny.json":                   file(`["192.0.2.0/24","203.0.113.7"]`),
		"etc/cpnginx/domains/example.com.json":         file(`{"MAX_BODY_SIZE":["2000m"],"PROXY_BUFFERING":["on"],"HTTP2":["1"],"HTTP3":[null]}`),
		"home/user1/.cpnginx/example.com.json":         file(client("proxy", "")),
		"home/user1/.cpnginx/shop.example.com.json":    file(client("wordpress", `,"FASTCGI_CACHE":["1"]`)),
		"home/user1/.cpnginx/limited.example.com.json": file(client("req_limit", "")),
		"home/user2/.cpnginx/blocked.example.org.json": file(client("suspend", "")),
		"home/user2/.cpnginx/odd.example.org.json":     file(client("mine", `,"USER_AGENT_ATTACK_PROTECTION":["0"]`)),
		// user2 writes a file for user1's domain: ignored (N-6).
		"home2/user2/.cpnginx/example.com.json":                 file(client("nginx", "")),
		"usr/local/nginx/conf/vhost.d/example.com.rewrite":      file("rewrite ^/old$ /new permanent;\n"),
		"usr/local/nginx/conf/vhost.ssl.d/example.com.include":  file("add_header X-Test 1;\n"),
		"usr/local/nginx/conf/vhost.d/gone.example.net.include": file("return 410;\n"),
	}
}

func accounts() Accounts {
	return Accounts{
		"user1": {"example.com", "shop.example.com", "limited.example.com", "plain.example.com"},
		"user2": {"blocked.example.org", "odd.example.org"},
	}
}

func notes(p *Plan, dom, key string) []Note {
	var out []Note
	for _, n := range p.Notes {
		if n.Domain == dom && (key == "" || n.Key == key) {
			out = append(out, n)
		}
	}
	return out
}

func mustPlan(t *testing.T, fsys fs.FS) *Plan {
	t.Helper()
	d, err := Read(fsys, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	return Map(d, accounts(), model.Server{}, nil)
}

// I-8: the server defaults of Cpnginx become the plugin's server layer.
func TestMapServer(t *testing.T) {
	p := mustPlan(t, serverFS())
	s := p.Server
	if s.Cache.Proxy == nil || !*s.Cache.Proxy || s.Cache.FastCGI == nil || *s.Cache.FastCGI {
		t.Errorf("cache switches: %+v", s.Cache)
	}
	c := s.Defaults.CacheSettings
	if *c.Valid != "1m" || *c.MinUses != 5 || *c.Lock || *c.Revalidate || !*c.UseStale {
		t.Errorf("cache settings: %+v", c)
	}
	f := s.Firewall
	if *f.ReqIPRate != "5r/s" || *f.ReqHostRate != "10r/s" || *f.ClientHeaderTimeout != 5 || *f.ClientBodyTimeout != 180 ||
		*f.KeepaliveTimeout != 60 || *f.KeepaliveRequests != 100 {
		t.Errorf("server firewall: %+v", f)
	}
	if f.Deny == nil || !slices.Equal(*f.Deny, []model.IPBlock{"192.0.2.0/24", "203.0.113.7"}) {
		t.Errorf("deny: %v", f.Deny)
	}
	fw := s.Defaults.FirewallSettings
	if *fw.ReqIP || *fw.ConnIP != 0 || !*fw.BadUA || !*fw.Scanners || *fw.SQLi || *fw.FrameOptions != model.FrameSameOrigin {
		t.Errorf("firewall defaults: %+v", fw)
	}
	// M-4: the default mode of new domains is the customer's decision, not
	// Cpnginx's.
	if s.Defaults.Mode != nil {
		t.Errorf("default mode set: %v", *s.Defaults.Mode)
	}
	// U-2, M-1: body limit, proxy values and protocols move.
	ts := s.Defaults.TuningSettings
	if *ts.MaxBodySize != "2000m" || len(notes(p, "", "MAX_BODY_SIZE")) != 0 {
		t.Errorf("body size: %v %+v", ts.MaxBodySize, notes(p, "", "MAX_BODY_SIZE"))
	}
	if s.TLS.Protocols == nil || !slices.Equal(*s.TLS.Protocols, []model.TLSProtocol{model.TLSv1, model.TLSv11, model.TLSv12, model.TLSv13}) {
		t.Errorf("protocols: %v", s.TLS.Protocols)
	}
	if n := notes(p, "", "SSL_PROTOCOLS"); len(n) != 1 || n[0].Level != LevelWarning || !strings.Contains(n[0].Msg, "security level 0") {
		t.Errorf("legacy TLS note: %+v", n)
	}
	// U-5, U-8, S-6 row 22: the site features and the XSS header move.
	ss := s.Defaults.SiteSettings
	if !*ss.Autoindex || !*ss.Hotlink || *ss.HTTPSRedirect || *ss.WWWRedirect != model.WWWNone || !*ss.MP4 || *ss.FLV {
		t.Errorf("site defaults: %+v", ss)
	}
	if ss.Userdir == nil || *ss.Userdir || len(notes(p, "", "USERDIR_STATUS")) != 0 {
		t.Errorf("userdir: %v %+v", ss.Userdir, notes(p, "", "USERDIR_STATUS"))
	}
	if fw.XSSHeader == nil || !*fw.XSSHeader {
		t.Errorf("XSS header: %v", fw.XSSHeader)
	}
	if n := notes(p, "", "HOT_LINK_PROTECTION"); len(n) != 1 || n[0].Level != LevelInfo {
		t.Errorf("hotlink note: %+v", n)
	}
	for _, key := range []string{"XSS_PROTECTION", "DIRECTORY_LIST", "MOD_MP4", "HTTPS_REDIRECTION", "WWW_REDIRECTION"} {
		if n := notes(p, "", key); len(n) != 0 {
			t.Errorf("%s moved but reported: %+v", key, n)
		}
	}
	for _, key := range []string{"RANGE_PROTECTION", "HTTP_METHOD_ENABLE", "SSL_PROTOCOLS"} {
		if len(notes(p, "", key)) == 0 {
			t.Errorf("no report line for %s", key)
		}
	}
	if len(notes(p, "", "FASTCGI_CACHE_VALID")) != 1 {
		t.Errorf("different FastCGI cache values not reported: %+v", p.Notes)
	}
}

// I-8, T-4: the template name of each domain becomes a mode, an app
// template or a domain state.
func TestMapDomains(t *testing.T) {
	p := mustPlan(t, serverFS())
	mode := func(d model.Domain) model.Mode {
		st, ok := p.Domains[d]
		if !ok || st.Mode == nil {
			t.Fatalf("%s not mapped: %+v", d, p.Notes)
		}
		return *st.Mode
	}
	if mode("example.com") != model.ModeProxy {
		t.Error("example.com")
	}
	if st := p.Domains["example.com"]; st.Cache == nil || !*st.Cache || st.PHPVersion != nil {
		t.Errorf("example.com: cache %v, php %v", st.Cache, st.PHPVersion)
	}
	// No file of its own: the server default.
	if mode("plain.example.com") != model.ModeHybrid || len(notes(p, "plain.example.com", "WEB_SERVER")) != 1 {
		t.Error("plain.example.com")
	}
	shop := p.Domains["shop.example.com"]
	if mode("shop.example.com") != model.ModeNginx || shop.AppTemplate == nil || *shop.AppTemplate != "wordpress" {
		t.Errorf("shop: %+v", shop)
	}
	// PHP in nginx mode; ea-php56 is the first of the list: flagged.
	if shop.PHPVersion == nil || *shop.PHPVersion != "ea-php56" || len(notes(p, "shop.example.com", "PHP_FPM")) != 1 {
		t.Errorf("shop PHP: %v %+v", shop.PHPVersion, notes(p, "shop.example.com", "PHP_FPM"))
	}
	// Cache of nginx mode is the FastCGI one; the server does not allow it.
	if shop.Cache == nil || !*shop.Cache || len(notes(p, "shop.example.com", "FASTCGI_CACHE")) != 1 {
		t.Errorf("shop cache: %v", shop.Cache)
	}
	if st := p.Domains["limited.example.com"]; mode("limited.example.com") != model.ModeHybrid || st.RequestLimited == nil || !*st.RequestLimited {
		t.Errorf("limited: %+v", st)
	}
	if st := p.Domains["blocked.example.org"]; st.Blocked == nil || !*st.Blocked {
		t.Errorf("blocked: %+v", st)
	}
	odd := p.Domains["odd.example.org"]
	// A custom template in the user's file: a warning for that domain only.
	if mode("odd.example.org") != model.ModeHybrid || notes(p, "odd.example.org", "WEB_SERVER")[0].Level != LevelWarning {
		t.Errorf("custom template: %+v", notes(p, "odd.example.org", ""))
	}
	// Only the switch that differs from the server default is written.
	if odd.BadUA == nil || *odd.BadUA || odd.Scanners != nil || odd.FrameOptions != nil {
		t.Errorf("odd firewall: %+v", odd.FirewallSettings)
	}
	// N-6: the file in another user's home is ignored.
	if len(notes(p, "example.com", "")) == 0 || mode("example.com") == model.ModeNginx {
		t.Error("foreign client file used")
	}
	found := false
	for _, n := range notes(p, "example.com", "") {
		found = found || strings.Contains(n.Msg, "home of another account")
	}
	if !found {
		t.Errorf("foreign file not reported: %+v", notes(p, "example.com", ""))
	}
	// T-6: rules move with the domain; rules of an unknown domain are
	// skipped.
	r := p.Rules["example.com"]
	if r.HTTPRewrite != "rewrite ^/old$ /new permanent;\n" || r.HTTPSInclude != "add_header X-Test 1;\n" || r.HTTPInclude != "" {
		t.Errorf("rules: %+v", r)
	}
	if _, ok := p.Rules["gone.example.net"]; ok || len(notes(p, "gone.example.net", "")) != 1 {
		t.Error("rules of an unknown domain")
	}
}

// N-6: bad values in the user-owned files are reported and not moved.
func TestMapBadValues(t *testing.T) {
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = file(client("proxy", `,"PROXY_CACHE":["maybe"],"XFRAME_ATTACK_PROTECTION":["{{evil}}"]`))
	fsys["home/user1/.cpnginx/shop.example.com.json"] = file(`{"WEB_SERVER":"nginx"}`)
	fsys["home/user1/.cpnginx/limited.example.com.json"] = file(client("nginx", `,"PHP_FPM":["../../etc"]`))
	fsys["etc/cpnginx/data/deny.json"] = file(`[{"ip":"1.2.3.4"},"not an ip"]`)
	p := mustPlan(t, fsys)
	if st := p.Domains["example.com"]; st.Cache != nil || st.FrameOptions != nil {
		t.Errorf("bad values moved: %+v", st)
	}
	if len(notes(p, "example.com", "PROXY_CACHE")) != 1 || len(notes(p, "example.com", "XFRAME_ATTACK_PROTECTION")) != 1 {
		t.Errorf("bad values not reported: %+v", notes(p, "example.com", ""))
	}
	// Malformed file: reported, the domain falls back to the server default.
	if *p.Domains["shop.example.com"].Mode != model.ModeHybrid {
		t.Error("malformed file used")
	}
	if p.Domains["limited.example.com"].PHPVersion != nil || len(notes(p, "limited.example.com", "PHP_FPM")) != 1 {
		t.Error("bad PHP version moved")
	}
	if p.Server.Firewall.Deny != nil || len(notes(p, "", "deny.json")) != 2 {
		t.Errorf("deny: %v %+v", p.Server.Firewall.Deny, notes(p, "", "deny.json"))
	}
	// Bad values in client files are the user's: warnings for that domain,
	// never errors that stop the migration (N-6). deny.json is root's.
	for _, n := range p.Notes {
		if n.Level == LevelError && n.Domain != "" {
			t.Errorf("client value counted as an error: %+v", n)
		}
	}
	if p.Count(LevelError) != 2 {
		t.Errorf("errors = %d, want the 2 of deny.json", p.Count(LevelError))
	}
}

// A client file through a symbolic link is not read.
func TestReadRefusesSymlinks(t *testing.T) {
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = &fstest.MapFile{Data: []byte("etc/shadow"), Mode: fs.ModeSymlink}
	d, err := Read(fsys, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Client["example.com"]; ok {
		t.Error("symlinked file read")
	}
	if len(d.DomainProblems["example.com"]) == 0 {
		t.Error("symlink not reported")
	}
}

func TestParseValues(t *testing.T) {
	v, err := parseValues([]byte(`{"A":["x"],"B":[0],"C":[null],"D":[1.5]}`))
	if err != nil {
		t.Fatal(err)
	}
	if v["A"].S != "x" || v["B"].S != "0" || !v["C"].Null || v["D"].S != "1.5" {
		t.Errorf("%+v", v)
	}
	for _, bad := range []string{`{"A":"x"}`, `{"A":["x","y"]}`, `{"A":[{}]}`, `[]`} {
		if _, err := parseValues([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// writeTree writes a MapFS to a directory.
func writeTree(t *testing.T, root string, m fstest.MapFS) {
	t.Helper()
	for name, f := range m {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// I-10: the backup holds the Cpnginx files and the plugin's settings;
// Apply writes the plan.
func TestBackupAndApply(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "server")
	writeTree(t, root, serverFS())
	writeTree(t, root, fstest.MapFS{"etc/cpnginx/templates/custom/proxy.conf": file("# admin template\n")})
	host, err := OpenHost(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	d, err := Read(host, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, "settings")
	st, err := store.Open(settings)
	if err != nil {
		t.Fatal(err)
	}
	// A domain blocked by the billing after the plugin was installed.
	if err := st.SaveDomain("example.com", model.Settings{DomainState: model.DomainState{Blocked: ptr(true)}}); err != nil {
		t.Fatal(err)
	}
	existing, err := st.LoadAllDomains()
	if err != nil {
		t.Fatal(err)
	}
	archive, err := Backup(d, []string{settings}, dir, time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(archive); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("archive: %v %v", fi, err)
	}
	names := tarNames(t, archive)
	for _, want := range []string{"etc/cpnginx/data/settings.json", "home/user1/.cpnginx/example.com.json",
		"usr/local/nginx/conf/vhost.d/example.com.rewrite", "etc/cpnginx/templates/custom/proxy.conf",
		strings.TrimPrefix(filepath.ToSlash(filepath.Join(settings, "domains", "example.com")), "/")} {
		if !slices.Contains(names, want) {
			t.Errorf("archive lacks %s: %v", want, names)
		}
	}
	// A file of a domain user2 does not own is not even read.
	if slices.Contains(names, "home2/user2/.cpnginx/example.com.json") {
		t.Error("foreign client file copied")
	}
	// A second run within the same second gets a numbered archive and
	// leaves the first one as it is.
	before, err := os.ReadFile(archive) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	second, err := Backup(d, nil, dir, time.Date(2026, 11, 28, 20, 0, 0, 0, time.UTC))
	if err != nil || second != strings.TrimSuffix(archive, ".tar.gz")+"-2.tar.gz" {
		t.Errorf("second archive: %q %v", second, err)
	}
	if after, err := os.ReadFile(archive); err != nil || !bytes.Equal(after, before) { //nolint:gosec // test file
		t.Error("existing archive overwritten")
	}

	plan := Map(d, accounts(), model.Server{}, existing)
	rules := adminrules.Open(filepath.Join(settings, "admin-rules"))
	if err := Apply(plan, st, rules); err != nil {
		t.Fatal(err)
	}
	got, err := st.LoadDomain("example.com")
	if err != nil || *got.Mode != model.ModeProxy || got.Blocked == nil || !*got.Blocked {
		t.Errorf("example.com: %+v %v (the billing's block must stay)", got, err)
	}
	srv, err := st.LoadServer()
	if err != nil || srv.Cache.Proxy == nil || !*srv.Cache.Proxy {
		t.Errorf("server: %+v %v", srv, err)
	}
	if r, err := rules.Load("example.com"); err != nil || r.HTTPRewrite == "" {
		t.Errorf("rules: %+v %v", r, err)
	}
	// A second run gives the same server settings (the deny list is not
	// doubled) and validates.
	srv2 := Map(d, accounts(), srv, nil).Server
	if err := srv2.Validate(); err != nil || len(*srv2.Firewall.Deny) != 2 {
		t.Errorf("second run: %v %v", err, srv2.Firewall.Deny)
	}
}

// N-6 on a real file system: symbolic links (to a file or as the
// .cpnginx directory) and FIFOs in a home are not read, and do not hang.
func TestHostRefusesLinksAndFIFOs(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, serverFS())
	secret := filepath.Join(root, "secret.json")
	if err := os.WriteFile(secret, []byte(`{"WEB_SERVER":["nginx"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Remove(filepath.Join(root, "home/user1/.cpnginx/example.com.json")))
	// A relative link stays inside the root: os.Root alone would follow it.
	must(os.Symlink("../../../secret.json", filepath.Join(root, "home/user1/.cpnginx/example.com.json")))
	must(os.Remove(filepath.Join(root, "home/user1/.cpnginx/shop.example.com.json")))
	must(syscall.Mkfifo(filepath.Join(root, "home/user1/.cpnginx/shop.example.com.json"), 0o600))
	must(os.RemoveAll(filepath.Join(root, "home/user2/.cpnginx")))
	must(os.MkdirAll(filepath.Join(root, "elsewhere"), 0o700))
	must(os.WriteFile(filepath.Join(root, "elsewhere/odd.example.org.json"), []byte(`{"WEB_SERVER":["nginx"]}`), 0o600))
	must(os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "home/user2/.cpnginx")))

	host, err := OpenHost(root)
	must(err)
	defer func() { _ = host.Close() }()
	d, err := Read(host, accounts().Owners())
	must(err)
	if _, ok := d.Files["secret.json"]; ok {
		t.Error("link target kept for the backup")
	}
	for p := range d.Files {
		if strings.Contains(p, "home/user1/.cpnginx/example.com") {
			t.Errorf("linked file kept: %s", p)
		}
	}
	for _, dom := range []string{"example.com", "shop.example.com", "odd.example.org"} {
		if _, ok := d.Client[dom]; ok {
			t.Errorf("%s: client file read", dom)
		}
		// Through a linked directory the file is not even listed.
		if dom != "odd.example.org" && len(d.DomainProblems[dom]) == 0 {
			t.Errorf("%s: not reported", dom)
		}
	}
}

// The report cannot be given extra lines through file contents.
func TestReportIsClean(t *testing.T) {
	d := &Data{Settings: Values{"WEB_SERVER": {S: "hybrid"}}, DomainProblems: map[string][]string{
		"example.com": {"x\nerror    victim.example: forged\x1b[2J"},
	}}
	p := Map(d, Accounts{"user1": {"example.com"}}, model.Server{}, nil)
	for _, n := range p.Notes {
		if strings.ContainsAny(n.Msg+n.Domain+n.Key, "\n\x1b") {
			t.Errorf("control characters in %q", n.Msg)
		}
	}
}

// Values the admin changed for one domain in Cpnginx move when the plugin
// has them (U-2) and are reported otherwise (I-10).
func TestAdminFileDifferences(t *testing.T) {
	fsys := serverFS()
	fsys["etc/cpnginx/domains/example.com.json"] = file(`{"MAX_BODY_SIZE":["4g"],"PROXY_READ_TIMEOUT":["600s"],"PROXY_BUFFERING":["on"],"HTTP2":["0"],"MOD_MP4":["1"],"USERDIR_STATUS":["1"]}`)
	p := mustPlan(t, fsys)
	ts := p.Domains["example.com"].TuningSettings
	if ts.MaxBodySize == nil || *ts.MaxBodySize != "4g" || ts.ProxyReadTimeout == nil || *ts.ProxyReadTimeout != 600 ||
		ts.ProxyBuffering == nil || !*ts.ProxyBuffering { // not in the server file: kept
		t.Errorf("admin tuning: %+v", ts)
	}
	if u := p.Domains["example.com"].Userdir; u == nil || !*u || len(notes(p, "example.com", "USERDIR_STATUS")) != 1 {
		t.Errorf("admin userdir: %v", u)
	}
	if len(notes(p, "example.com", "HTTP2")) != 1 || len(notes(p, "example.com", "MAX_BODY_SIZE")) != 0 {
		t.Errorf("admin notes: %+v", notes(p, "example.com", ""))
	}
	// Equal to the server value: not reported again for the domain.
	if len(notes(p, "example.com", "MOD_MP4")) != 0 {
		t.Error("value equal to the server's reported")
	}
}

// A domain in nginx mode without its own PHP version gets Cpnginx's
// server default, normalised.
func TestServerPHPFallback(t *testing.T) {
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = file(`{"WEB_SERVER":["nginx"]}`)
	p := mustPlan(t, fsys)
	if v := p.Domains["example.com"].PHPVersion; v == nil || *v != "ea-php73" {
		t.Errorf("php = %v", v)
	}
}

func tarNames(t *testing.T, name string) []string {
	t.Helper()
	f, err := os.Open(name) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var out []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, h.Name)
	}
}

// I-8: settings of names that are not cPanel domains are reported once
// each, in name order; an addon domain's service name is named as such.
func TestMapUnknownNames(t *testing.T) {
	fsys := serverFS()
	for _, n := range []string{"zz.example.net", "addon.example.com", "gone.example.net"} {
		fsys["etc/cpnginx/domains/"+n+".json"] = file(`{"MAX_BODY_SIZE":["10m"]}`)
		fsys["usr/local/nginx/conf/vhost.d/"+n+".rewrite"] = file("rewrite ^/a$ /b;\n")
	}
	d, err := Read(fsys, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	d.ServiceNames = map[string]model.Domain{"addon.example.com": "addon.example.org"}
	p := Map(d, accounts(), model.Server{}, nil)
	var got []string
	for _, n := range p.Notes {
		if strings.Contains(n.Msg, "has Cpnginx settings") {
			got = append(got, n.Domain)
		}
	}
	if !slices.Equal(got, []string{"addon.example.com", "gone.example.net", "zz.example.net"}) {
		t.Errorf("notes for %v", got)
	}
	if n := notes(p, "addon.example.com", ""); len(n) != 1 || !strings.Contains(n[0].Msg, "service name of addon domain addon.example.org") {
		t.Errorf("service name: %+v", n)
	}
}

// PHP-2: versions that domains in nginx mode get but that rebuild cannot
// use are reported once per version and reason, with the domains; the
// account's existing layer counts as in rebuild; set-up versions, other
// modes and domains without a version are not reported.
func TestCheckPHP(t *testing.T) {
	nginx, hybrid := model.ModeNginx, model.ModeHybrid
	v74, v81, v83, bad := model.PHPVersion("ea-php74"), model.PHPVersion("ea-php81"), model.PHPVersion("ea-php83"), model.PHPVersion("ea-php8.3")
	accts := Accounts{"user1": {"a.example.com", "b.example.com", "c.example.com"}, "user2": {"d.example.com", "e.example.com", "f.example.com"}}
	check := func(v model.PHPVersion) error {
		switch v {
		case v83:
			return nil
		case bad:
			return errors.New("want two or three digits")
		}
		return ErrPHPNotSetUp
	}
	plan := func() *Plan {
		p := &Plan{Domains: map[model.Domain]model.Settings{
			"b.example.com": {Mode: &nginx},
			"a.example.com": {Mode: &nginx},
			"c.example.com": {Mode: &nginx, PHPVersion: &v83},
			"d.example.com": {Mode: &hybrid},
			"e.example.com": {Mode: &nginx},
			"f.example.com": {Mode: &nginx, PHPVersion: &bad},
		}}
		p.Server.Defaults.PHPVersion = &v81
		return p
	}
	// user2's own version wins over the server's for e, as in rebuild.
	users := map[model.User]model.Settings{"user2": {PHPVersion: &v74}}
	p := plan()
	p.CheckPHP(accts, users, check, nil)
	var msgs []string
	for _, n := range p.Notes {
		if n.Level != LevelWarning || n.Key != "PHP_FPM" {
			t.Errorf("note %+v", n)
		}
		msgs = append(msgs, n.Msg)
	}
	if len(msgs) != 3 ||
		!strings.Contains(msgs[0], "ea-php74 is not set up") || !strings.Contains(msgs[0], "apply e.example.com until") ||
		!strings.Contains(msgs[1], "ea-php8.3 cannot be used") || !strings.Contains(msgs[1], "two or three digits") || !strings.Contains(msgs[1], "f.example.com") ||
		!strings.Contains(msgs[2], "ea-php81 is not set up") || !strings.Contains(msgs[2], "apply a.example.com, b.example.com until") || !strings.Contains(msgs[2], "php add ea-php81") {
		t.Errorf("notes: %q", msgs)
	}

	// A version locked to the server layer ignores the domain's own.
	p = plan()
	p.Server.Access = map[model.Field]model.Access{model.FieldPHPVersion: model.AccessLocked}
	p.CheckPHP(accts, nil, check, nil)
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0].Msg, "ea-php81 is not set up") ||
		!strings.Contains(p.Notes[0].Msg, "a.example.com, b.example.com, c.example.com, e.example.com, f.example.com") {
		t.Errorf("locked: %+v", p.Notes)
	}

	// Without a check, one note says why.
	p = plan()
	p.CheckPHP(accts, users, nil, errors.New("no manager"))
	if len(p.Notes) != 1 || !strings.Contains(p.Notes[0].Msg, "not checked: no manager") {
		t.Errorf("unchecked: %+v", p.Notes)
	}

	p = &Plan{Domains: map[model.Domain]model.Settings{"a.example.com": {Mode: &nginx}}}
	p.CheckPHP(accts, nil, check, errors.New("no manager"))
	if len(p.Notes) != 0 {
		t.Errorf("domain without a version: %+v", p.Notes)
	}
}

// U-5, U-8, I-11: site features of a client file move when they differ
// from the server's; an unknown www redirect value is reported, not guessed.
func TestMapSiteFeatures(t *testing.T) {
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = file(client("proxy",
		`,"DIRECTORY_LIST":["0"],"HTTPS_REDIRECTION":["1"],"MOD_FLV":["1"],"XSS_PROTECTION":["0"]`))
	fsys["home/user2/.cpnginx/odd.example.org.json"] = file(client("hybrid", `,"WWW_REDIRECTION":["nonwww"],"HOT_LINK_PROTECTION":["0"]`))
	p := mustPlan(t, fsys)
	st := p.Domains["example.com"]
	if st.Autoindex == nil || *st.Autoindex || st.HTTPSRedirect == nil || !*st.HTTPSRedirect ||
		st.FLV == nil || !*st.FLV || st.Hotlink != nil || st.MP4 != nil || st.WWWRedirect != nil {
		t.Errorf("example.com site: %+v", st.SiteSettings)
	}
	if st.XSSHeader == nil || *st.XSSHeader {
		t.Errorf("example.com XSS header: %v", st.XSSHeader)
	}
	odd := p.Domains["odd.example.org"]
	if odd.WWWRedirect != nil || odd.Hotlink == nil || *odd.Hotlink {
		t.Errorf("odd site: %+v", odd.SiteSettings)
	}
	if n := notes(p, "odd.example.org", "WWW_REDIRECTION"); len(n) != 1 || n[0].Level != LevelWarning {
		t.Errorf("unknown www value: %+v", n)
	}
	// Domains with the server's values get none of their own.
	if s := p.Domains["limited.example.com"].SiteSettings; s != (model.SiteSettings{}) {
		t.Errorf("limited: %+v", s)
	}
	if len(notes(p, "example.com", "HOT_LINK_PROTECTION")) != 0 {
		t.Error("hotlink note repeated for a domain with the server's value")
	}
}

// U-8, I-8: the www redirect values of Cpnginx's form move, in a client
// file and in the server's settings; a domain with "none" under a
// redirecting server value gets an explicit "none". A spelling Cpnginx
// does not store is reported, not guessed.
func TestMapWWWRedirect(t *testing.T) {
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = file(client("proxy", `,"WWW_REDIRECTION":["nontowww"]`))
	fsys["home/user2/.cpnginx/odd.example.org.json"] = file(client("hybrid", `,"WWW_REDIRECTION":["wwwtonon"]`))
	p := mustPlan(t, fsys)
	if w := p.Domains["example.com"].WWWRedirect; w == nil || *w != model.WWWToWWW {
		t.Errorf("nontowww: %v", w)
	}
	if w := p.Domains["odd.example.org"].WWWRedirect; w == nil || *w != model.WWWToBare {
		t.Errorf("wwwtonon: %v", w)
	}
	for _, d := range []string{"example.com", "odd.example.org"} {
		if n := notes(p, d, "WWW_REDIRECTION"); len(n) != 0 {
			t.Errorf("%s: unexpected notes %+v", d, n)
		}
	}

	fsys = serverFS()
	fsys["etc/cpnginx/data/settings.json"] = file(strings.Replace(settingsJSON,
		`"WWW_REDIRECTION":["none"]`, `"WWW_REDIRECTION":["nontowww"]`, 1))
	fsys["home/user1/.cpnginx/example.com.json"] = file(client("proxy", `,"WWW_REDIRECTION":["none"]`))
	fsys["home/user2/.cpnginx/odd.example.org.json"] = file(client("hybrid", `,"WWW_REDIRECTION":["WWWtoNON"]`))
	p = mustPlan(t, fsys)
	if w := p.Server.Defaults.WWWRedirect; w == nil || *w != model.WWWToWWW {
		t.Errorf("server nontowww: %v", w)
	}
	if w := p.Domains["example.com"].WWWRedirect; w == nil || *w != model.WWWNone {
		t.Errorf("none under a redirecting server: %v", w)
	}
	if w := p.Domains["odd.example.org"].WWWRedirect; w != nil {
		t.Errorf("unknown spelling moved: %v", *w)
	}
	if n := notes(p, "odd.example.org", "WWW_REDIRECTION"); len(n) != 1 {
		t.Errorf("unknown spelling: %+v", n)
	}
}

// U-2, M-1: bad tuning values and protocols are reported, not moved; buffer
// sizes that nginx would refuse together are reported.
func TestMapTuningBadValues(t *testing.T) {
	fsys := serverFS()
	bad := strings.Replace(settingsJSON, `"MAX_BODY_SIZE":["2000m"]`,
		`"MAX_BODY_SIZE":["2 GB"],"PROXY_BUFFERS":["32   64K"],"PROXY_READ_TIMEOUT":["0s"],"PROXY_HTTP_VERSION":["2.0"],"PROXY_BUSY_BUFFERS_SIZE":["8k"]`, 1)
	bad = strings.Replace(bad, `"SSL_PROTOCOLS":["TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"]`, `"SSL_PROTOCOLS":["TLSv1.2 SSLv3"]`, 1)
	fsys["etc/cpnginx/data/settings.json"] = file(bad)
	p := mustPlan(t, fsys)
	ts := p.Server.Defaults.TuningSettings
	if ts.MaxBodySize != nil || ts.ProxyReadTimeout != nil || ts.ProxyHTTPVersion != nil || p.Server.TLS.Protocols != nil {
		t.Errorf("bad values moved: %+v %v", ts, p.Server.TLS.Protocols)
	}
	if ts.ProxyBuffers == nil || *ts.ProxyBuffers != "32 64k" {
		t.Errorf("buffers not normalised: %v", ts.ProxyBuffers)
	}
	for _, key := range []string{"MAX_BODY_SIZE", "PROXY_READ_TIMEOUT", "PROXY_HTTP_VERSION", "SSL_PROTOCOLS"} {
		if n := notes(p, "", key); len(n) != 1 || n[0].Level != LevelError {
			t.Errorf("%s: %+v", key, n)
		}
	}
	// 8k busy buffers with 64k buffers: nginx -t would refuse it.
	if n := notes(p, "", "PROXY_BUFFERS"); len(n) != 1 || !strings.Contains(n[0].Msg, "do not fit") {
		t.Errorf("buffer relation: %+v", n)
	}
}

// U-2: tuning keys in a client's file are ignored and reported; buffering
// off with the proxy cache on is reported.
func TestMapTuningWarnings(t *testing.T) {
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = file(client("proxy", `,"MAX_BODY_SIZE":["9g"]`))
	fsys["etc/cpnginx/domains/example.com.json"] = file(`{"PROXY_BUFFERING":["off"]}`)
	p := mustPlan(t, fsys)
	if n := notes(p, "example.com", "MAX_BODY_SIZE"); len(n) != 1 || n[0].Level != LevelWarning {
		t.Errorf("client tuning key: %+v", n)
	}
	if st := p.Domains["example.com"]; st.MaxBodySize != nil || st.ProxyBuffering == nil || *st.ProxyBuffering {
		t.Errorf("tuning: %+v", st.TuningSettings)
	}
	if n := notes(p, "example.com", "PROXY_BUFFERING"); len(n) != 1 || !strings.Contains(n[0].Msg, "cache") {
		t.Errorf("buffering with cache: %+v", n)
	}
}

// S-2, decision 42: ModSecurity on in Cpnginx moves as the server switch
// and default, or as the domain's own value; the rule set itself does not.
func TestMapModSecurity(t *testing.T) {
	// Off everywhere, as observed: nothing is set.
	p := mustPlan(t, serverFS())
	if p.Server.ModSecurity.Allowed() || len(notes(p, "", "MOD_SECURITY")) != 0 {
		t.Errorf("off in Cpnginx: %+v %+v", p.Server.ModSecurity, notes(p, "", "MOD_SECURITY"))
	}

	// On for one domain only.
	fsys := serverFS()
	fsys["home/user1/.cpnginx/example.com.json"] = file(strings.Replace(client("proxy", ""), `"MOD_SECURITY":["0"]`, `"MOD_SECURITY":["1"]`, 1))
	p = mustPlan(t, fsys)
	if !p.Server.ModSecurity.Allowed() || p.Server.Defaults.ModSec == nil || *p.Server.Defaults.ModSec {
		t.Errorf("server after a domain with ModSecurity: %+v %v", p.Server.ModSecurity, p.Server.Defaults.ModSec)
	}
	if on := p.Domains["example.com"].ModSec; on == nil || !*on {
		t.Errorf("example.com: %v", on)
	}
	if on := p.Domains["shop.example.com"].ModSec; on != nil {
		t.Errorf("shop.example.com got a value of its own: %v", *on)
	}
	if n := notes(p, "example.com", "MOD_SECURITY"); len(n) != 1 || !strings.Contains(n[0].Msg, "crs install") {
		t.Errorf("notes: %+v", n)
	}

	// On on the server, off for one domain.
	fsys = serverFS()
	fsys["etc/cpnginx/data/settings.json"] = file(strings.Replace(settingsJSON, `"MOD_SECURITY":["0"]`, `"MOD_SECURITY":["1"]`, 1))
	fsys["home/user1/.cpnginx/shop.example.com.json"] = file(strings.Replace(client("wordpress", ""), `"MOD_SECURITY":["0"]`, `"MOD_SECURITY":["1"]`, 1))
	p = mustPlan(t, fsys)
	if !p.Server.ModSecurity.Allowed() || !*p.Server.Defaults.ModSec {
		t.Errorf("server on: %+v", p.Server.ModSecurity)
	}
	if on := p.Domains["example.com"].ModSec; on == nil || *on {
		t.Errorf("example.com off: %v", on)
	}
	if on := p.Domains["shop.example.com"].ModSec; on != nil {
		t.Errorf("shop.example.com like the server: %v", *on)
	}
}

// I-8, T-2: Cpnginx application templates become nginx mode with the
// equivalent built-in template; those without one keep hybrid mode with a
// warning (customer decision, 30.11.2026).
func TestAppTemplateMapping(t *testing.T) {
	d := &Data{Templates: map[string]string{}}
	for _, n := range []string{"wordpress", "JoomlaSEF", "Drupal7", "laravel", "OpenCart", "magento2", "XenForo", "Codeigniter", "yii", "Prestashop", "moodle"} {
		d.Templates[n] = "apps"
	}
	for name, want := range map[string]model.TemplateName{
		"wordpress": "wordpress", "JoomlaSEF": "joomla", "Drupal7": "drupal7", "laravel": "laravel", "OpenCart": "opencart",
		"magento2": "", "XenForo": "", "Codeigniter": "", "yii": "", "Prestashop": "", "moodle": "",
	} {
		p := &Plan{}
		mode, app, state := p.template(d, "example.com", name)
		if state != nil || len(p.Notes) != 1 {
			t.Errorf("%s: state %v, notes %+v", name, state != nil, p.Notes)
			continue
		}
		if want == "" {
			if mode != model.ModeHybrid || app != nil || p.Notes[0].Level != LevelWarning {
				t.Errorf("%s: %s %v %+v, want hybrid with a warning", name, mode, app, p.Notes)
			}
			continue
		}
		if mode != model.ModeNginx || app == nil || *app != want || p.Notes[0].Level != LevelInfo {
			t.Errorf("%s: %s %v %+v, want nginx with %s", name, mode, app, p.Notes, want)
		}
	}
}

// M-7, row 11: Cpnginx's STATIC_FILES becomes the server's static list;
// bad entries are left out with an error, and a domain value is reported.
func TestMapStaticFiles(t *testing.T) {
	fsys := serverFS()
	fsys["etc/cpnginx/data/settings.json"] = file(strings.Replace(settingsJSON, `"APPS":["none"]`,
		`"APPS":["none"],"STATIC_FILES":["jpg|JPEG| png |.css||js|jpg|we*b"]`, 1))
	fsys["etc/cpnginx/domains/example.com.json"] = file(`{"STATIC_FILES":["jpg||png|"]}`)
	p := mustPlan(t, fsys)
	got := p.Server.Site.StaticExtensions
	if got == nil || !slices.Equal(*got, []model.Extension{"jpg", "jpeg", "png", "css", "js"}) {
		t.Fatalf("static list: %v", got)
	}
	if err := p.Server.Validate(); err != nil {
		t.Error(err)
	}
	var levels []Level
	for _, n := range notes(p, "", "STATIC_FILES") {
		levels = append(levels, n.Level)
	}
	if !slices.Equal(levels, []Level{LevelError, LevelInfo}) {
		t.Errorf("server notes: %+v", notes(p, "", "STATIC_FILES"))
	}
	if n := notes(p, "example.com", "STATIC_FILES"); len(n) != 1 || n[0].Level != LevelWarning || !strings.Contains(n[0].Msg, " 2 extensions") {
		t.Errorf("domain note: %+v", n)
	}

	// Nothing usable: the plugin's list is kept.
	fsys["etc/cpnginx/data/settings.json"] = file(strings.Replace(settingsJSON, `"APPS":["none"]`,
		`"APPS":["none"],"STATIC_FILES":["|*|"]`, 1))
	p = mustPlan(t, fsys)
	if p.Server.Site.StaticExtensions != nil {
		t.Errorf("unusable list moved: %v", *p.Server.Site.StaticExtensions)
	}
	if n := notes(p, "", "STATIC_FILES"); len(n) != 2 || n[1].Level != LevelError {
		t.Errorf("unusable list notes: %+v", n)
	}

	// Empty in Cpnginx: kept, with a warning.
	fsys["etc/cpnginx/data/settings.json"] = file(strings.Replace(settingsJSON, `"APPS":["none"]`,
		`"APPS":["none"],"STATIC_FILES":[" | "]`, 1))
	p = mustPlan(t, fsys)
	if n := notes(p, "", "STATIC_FILES"); p.Server.Site.StaticExtensions != nil || len(n) != 1 || n[0].Level != LevelWarning {
		t.Errorf("empty list: %v %+v", p.Server.Site.StaticExtensions, n)
	}

	// Too many: kept, with an error.
	many := make([]string, model.MaxStaticExtensions+1)
	for i := range many {
		many[i] = "e" + strconv.Itoa(i)
	}
	fsys["etc/cpnginx/data/settings.json"] = file(strings.Replace(settingsJSON, `"APPS":["none"]`,
		`"APPS":["none"],"STATIC_FILES":["`+strings.Join(many, "|")+`"]`, 1))
	p = mustPlan(t, fsys)
	if n := notes(p, "", "STATIC_FILES"); p.Server.Site.StaticExtensions != nil || len(n) != 1 || n[0].Level != LevelError {
		t.Errorf("long list: %+v", n)
	}

	// No key: nothing moved, nothing said.
	p = mustPlan(t, serverFS())
	if p.Server.Site.StaticExtensions != nil || len(notes(p, "", "STATIC_FILES")) != 0 {
		t.Errorf("without STATIC_FILES: %v %+v", p.Server.Site.StaticExtensions, notes(p, "", "STATIC_FILES"))
	}
}

// PHP-3, I-8: the server php.ini values of fpmini.json and a user's
// <user>.fpm.json move into the admin php.ini lists of the server and the
// user; a user file is not taken for a domain, a value the plugin cannot
// write is reported, and the plugin's own entries for other directives
// stay.
func TestMapPHPINI(t *testing.T) {
	fsys := serverFS()
	fsys["etc/cpnginx/data/fpmini.json"] = file(`{"memory_limit":["256M"],"error_reporting":["E_ALL & ~E_NOTICE"],` +
		`"disable_functions":["show_source, system, exec"],"bad":["a;b"],"gone":[null]}`)
	// The page saves its whole form: values equal to the server's stay on
	// the server layer.
	fsys["etc/cpnginx/domains/user1.fpm.json"] = file(`{"memory_limit":["384M"],"max_input_time":[" 200 "],` +
		`"error_reporting":["E_ALL & ~E_NOTICE"],"short_open_tag":["a;b"],"gone":[null]}`)
	fsys["etc/cpnginx/domains/user2.fpm.json"] = file(`{"memory_limit":`)
	fsys["etc/cpnginx/domains/nobody9.fpm.json"] = file(`{"memory_limit":["1G"]}`)
	fsys["etc/cpnginx/domains/nobody8.fpm.json"] = file(`not json`)
	d, err := Read(fsys, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Admin["user1.fpm"]; ok {
		t.Error("user file read as a domain's admin file")
	}
	if _, ok := d.Files["etc/cpnginx/domains/user1.fpm.json"]; !ok {
		t.Error("user file not kept for the backup")
	}
	own := []model.INIEntry{"memory_limit=64M", "date.timezone=UTC"}
	srv := model.Server{}
	srv.Defaults.AdminINI = &own
	p := Map(d, accounts(), srv, nil)
	want := []model.INIEntry{"date.timezone=UTC", "disable_functions=show_source, system, exec",
		"error_reporting=E_ALL & ~E_NOTICE", "memory_limit=256M"}
	if got := p.Server.Defaults.AdminINI; got == nil || !slices.Equal(*got, want) {
		t.Errorf("server php_admin_ini: %v", got)
	}
	if err := p.Server.Validate(); err != nil {
		t.Errorf("server: %v", err)
	}
	if n := notes(p, "", "fpmini.json"); len(n) != 2 || n[0].Level != LevelError || !strings.Contains(n[0].Msg, `"bad"`) {
		t.Errorf("fpmini notes: %+v", n)
	}
	if got := p.UserAdminINI["user1"]; !slices.Equal(got, []model.INIEntry{"max_input_time=200", "memory_limit=384M"}) {
		t.Errorf("user1: %v", got)
	}
	// A bad value of a user is a warning, the moved values one more.
	if n := notes(p, "", "user1.fpm.json"); len(n) != 2 ||
		n[0].Level != LevelWarning || !strings.Contains(n[0].Msg, `"short_open_tag"`) ||
		n[1].Level != LevelWarning || !strings.Contains(n[1].Msg, "max_input_time, memory_limit") {
		t.Errorf("user1 notes: %+v", n)
	}
	// A broken file of a user does not stop the migration.
	if len(d.Problems) != 0 || p.Count(LevelError) != 1 {
		t.Errorf("problems %v, errors %d", d.Problems, p.Count(LevelError))
	}
	if _, ok := p.UserAdminINI["user2"]; ok {
		t.Error("values of an unreadable file moved")
	}
	if n := notes(p, "", "user2.fpm.json"); len(n) != 1 || n[0].Level != LevelWarning {
		t.Errorf("unreadable user file: %+v", n)
	}
	for _, u := range []model.User{"nobody9", "nobody8"} {
		if _, ok := p.UserAdminINI[u]; ok {
			t.Errorf("values of %s, not an account, moved", u)
		}
		if n := notes(p, "", string(u)+".fpm.json"); len(n) != 1 || n[0].Level != LevelInfo {
			t.Errorf("%s: %+v", u, n)
		}
	}
	if n := notes(p, "user1.fpm", ""); len(n) != 0 {
		t.Errorf("user file reported as a domain: %+v", n)
	}
	// A name with a dot before ".fpm.json" is not a user: read as the
	// admin file of a domain, as before.
	if _, ok := iniUser("shop.example.fpm.json"); ok {
		t.Error("dotted name taken for a user")
	}
}

// PHP-3: a user file with only the server's values or nulls moves
// nothing; with php_admin_ini locked to the server layer the moved values
// are reported as without effect; too many server entries are not moved.
func TestMapPHPINIEdges(t *testing.T) {
	fsys := serverFS()
	fsys["etc/cpnginx/data/fpmini.json"] = file(`{"memory_limit":["256M"]}`)
	fsys["etc/cpnginx/domains/user1.fpm.json"] = file(`{"memory_limit":["256M"],"gone":[null]}`)
	fsys["etc/cpnginx/domains/user2.fpm.json"] = file(`{"gone":[null]}`)
	d, err := Read(fsys, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	p := Map(d, accounts(), model.Server{}, nil)
	if len(p.UserAdminINI) != 0 {
		t.Errorf("moved: %v", p.UserAdminINI)
	}
	if n := notes(p, "", "user1.fpm.json"); len(n) != 1 || n[0].Level != LevelInfo {
		t.Errorf("user1: %+v", n)
	}
	if n := notes(p, "", "user2.fpm.json"); len(n) != 0 {
		t.Errorf("user2: %+v", n)
	}

	fsys["etc/cpnginx/domains/user1.fpm.json"] = file(`{"memory_limit":["384M"]}`)
	d, err = Read(fsys, accounts().Owners())
	if err != nil {
		t.Fatal(err)
	}
	locked := model.Server{Access: map[model.Field]model.Access{model.FieldPHPAdminINI: model.AccessLocked}}
	p = Map(d, accounts(), locked, nil)
	if n := notes(p, "", "user1.fpm.json"); len(n) != 2 || !strings.Contains(n[1].Msg, "no effect") {
		t.Errorf("locked: %+v", n)
	}

	many := make([]model.INIEntry, model.MaxINIEntries)
	for i := range many {
		many[i] = model.INIEntry(fmt.Sprintf("x%d=1", i))
	}
	full := model.Server{}
	full.Defaults.AdminINI = &many
	p = Map(d, accounts(), full, nil)
	if got := p.Server.Defaults.AdminINI; got == nil || len(*got) != model.MaxINIEntries {
		t.Errorf("server list changed: %d", len(*got))
	}
	if n := notes(p, "", "fpmini.json"); len(n) != 1 || n[0].Level != LevelError {
		t.Errorf("too many: %+v", n)
	}
}

// PHP-3: Apply merges a user's php.ini values into the user's layer and
// keeps the rest of it.
func TestApplyUserINI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "settings"))
	if err != nil {
		t.Fatal(err)
	}
	keep := []model.INIEntry{"memory_limit=64M", "date.timezone=UTC"}
	if err := st.SaveUser("user1", model.Settings{Mode: ptr(model.ModeHybrid), PHPSettings: model.PHPSettings{AdminINI: &keep}}); err != nil {
		t.Fatal(err)
	}
	p := &Plan{UserAdminINI: map[model.User][]model.INIEntry{
		"user1": {"memory_limit=384M"},
		"user2": {"max_input_time=200"},
	}}
	if err := Apply(p, st, adminrules.Open(filepath.Join(dir, "rules"))); err != nil {
		t.Fatal(err)
	}
	u1, err := st.LoadUser("user1")
	if err != nil || u1.Mode == nil || *u1.Mode != model.ModeHybrid || u1.AdminINI == nil ||
		!slices.Equal(*u1.AdminINI, []model.INIEntry{"date.timezone=UTC", "memory_limit=384M"}) {
		t.Errorf("user1: %+v %v", u1, err)
	}
	u2, err := st.LoadUser("user2")
	if err != nil || u2.AdminINI == nil || !slices.Equal(*u2.AdminINI, []model.INIEntry{"max_input_time=200"}) {
		t.Errorf("user2: %+v %v", u2, err)
	}
	// A second run leaves the layers as they are.
	if err := Apply(p, st, adminrules.Open(filepath.Join(dir, "rules"))); err != nil {
		t.Fatal(err)
	}
	again, err := st.LoadUser("user1")
	if err != nil || again.AdminINI == nil || !slices.Equal(*again.AdminINI, *u1.AdminINI) || *again.Mode != *u1.Mode {
		t.Errorf("second run: %+v %v", again, err)
	}
}
