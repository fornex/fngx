// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"net/netip"
	"strconv"
	"testing"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/userrules"
)

// env holds everything that differs between the golden files (fixed fake
// paths) and the integration tests (temporary directories, free ports).
type env struct {
	home       string // parent of document roots
	certDir    string // <domain>.crt and <domain>.key
	phpDir     string // <domain>.sock
	httpPort   int
	httpsPort  int
	apache     netip.AddrPort
	apacheTLS  netip.AddrPort
	dedicated4 netip.Addr
	dedicated6 netip.Addr
	server     func() Server // server input before per-case changes
}

func goldenEnv() *env {
	return &env{
		home:       "/home",
		certDir:    "/etc/ssl/test",
		phpDir:     "/run/php-fpm",
		httpPort:   80,
		httpsPort:  443,
		apache:     netip.MustParseAddrPort("127.0.0.1:8080"),
		apacheTLS:  netip.MustParseAddrPort("127.0.0.1:8443"),
		dedicated4: netip.MustParseAddr("192.0.2.10"),
		dedicated6: netip.MustParseAddr("2001:db8::10"),
		server:     DefaultServer,
	}
}

func (e *env) baseServer() Server {
	s := e.server()
	s.HTTPPort, s.HTTPSPort = e.httpPort, e.httpsPort
	s.Apache = &Apache{HTTP: e.apache}
	s.Dedicated = []netip.Addr{e.dedicated4, e.dedicated6}
	s.AppTemplates = map[model.TemplateName]string{
		"generic-php": "location / {\n    try_files $uri $uri/ /index.php?$args;\n}\n",
	}
	return s
}

func (e *env) domain(name string, mode model.Mode) Domain {
	return Domain{
		Name:      model.Domain(name),
		Kind:      KindMain,
		User:      "alice",
		DocRoot:   e.home + "/alice/" + name,
		Settings:  model.Effective{Mode: model.Resolved[model.Mode]{Value: mode}, AppTemplate: model.Resolved[model.TemplateName]{Value: model.TemplateNone}},
		PHPSocket: e.phpDir + "/" + name + ".sock",
	}
}

func (e *env) tls(name string) *TLS {
	return &TLS{Cert: e.certDir + "/" + name + ".crt", Key: e.certDir + "/" + name + ".key"}
}

const clientRulesText = `location = /teapot { return 418; }
add_header X-Client "yes it is";
rewrite ^/old/(.*)$ /new/$1 permanent;
location ~* \.png$ { expires 30d; }
deny 203.0.113.0/24;
location ^~ /app/ { expires 1h; }
`

// clientSimpleRulesText has no location blocks, which proxy and hybrid
// domains do not allow (T-8, customer decision 26).
const clientSimpleRulesText = `add_header X-Client "yes it is";
rewrite ^/old/(.*)$ /new/$1 permanent;
expires 1h;
deny 203.0.113.0/24;
`

// clientRules returns clientRulesText, for nginx-mode domains.
func clientRules(t testing.TB) *userrules.Rules {
	t.Helper()
	return parseClientRules(t, clientRulesText)
}

// clientSimpleRules returns clientSimpleRulesText, for any mode.
func clientSimpleRules(t testing.TB) *userrules.Rules {
	t.Helper()
	return parseClientRules(t, clientSimpleRulesText)
}

func parseClientRules(t testing.TB, text string) *userrules.Rules {
	t.Helper()
	v, err := userrules.New(userrules.Config{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Validate([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var adminRules = AdminRules{
	HTTPRewrite:  "rewrite ^/admin-old$ /admin-new permanent;",
	HTTPInclude:  "location = /admin-http { return 200 \"admin http\\n\"; }\ndeny 198.51.100.7;\n",
	HTTPSRewrite: "rewrite ^/admin-old$ /admin-new-tls permanent;\n",
	HTTPSInclude: "location = /admin-https { return 200 \"admin https\\n\"; }\n",
}

// renderCase is one golden case: a server and one domain.
type renderCase struct {
	name string
	// build returns the inputs for env e.
	build func(t testing.TB, e *env) (Server, Domain)
}

// cases cover each mode (T-1, Q-1) with and without TLS, aliases, a
// dedicated IP, client rules and admin includes.
var cases = []renderCase{
	{"proxy-plain", func(_ testing.TB, e *env) (Server, Domain) {
		return e.baseServer(), e.domain("example.com", model.ModeProxy)
	}},
	{"proxy-tls-aliases", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.Apache.HTTPS = e.apacheTLS
		d := e.domain("example.net", model.ModeProxy)
		d.Aliases = []model.Domain{"www.example.net", "parked.example", "www.example.net"}
		d.TLS = e.tls("example.net")
		return s, d
	}},
	{"proxy-dedicated-rules", func(t testing.TB, e *env) (Server, Domain) {
		d := e.domain("shop.example.org", model.ModeProxy)
		d.Kind = KindSub
		d.IPs = []netip.Addr{e.dedicated6, e.dedicated4}
		d.TLS = e.tls("shop.example.org")
		d.Admin = adminRules
		d.Client = clientSimpleRules(t)
		return e.baseServer(), d
	}},
	{"hybrid-plain", func(_ testing.TB, e *env) (Server, Domain) {
		return e.baseServer(), e.domain("example.com", model.ModeHybrid)
	}},
	{"hybrid-tls-rules", func(t testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.StaticExtensions = []string{"png", "css", "js", "png"}
		d := e.domain("example.net", model.ModeHybrid)
		d.Aliases = []model.Domain{"www.example.net"}
		d.TLS = e.tls("example.net")
		d.Client = clientSimpleRules(t)
		return s, d
	}},
	{"hybrid-dedicated-admin", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.HTTP3 = false
		d := e.domain("addon.example", model.ModeHybrid)
		d.Kind = KindAddon
		d.IPs = []netip.Addr{e.dedicated4}
		d.TLS = e.tls("addon.example")
		d.Admin = adminRules
		return s, d
	}},
	{"nginx-plain", func(_ testing.TB, e *env) (Server, Domain) {
		return e.baseServer(), e.domain("example.com", model.ModeNginx)
	}},
	{"nginx-tls-app-rules", func(t testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.net", model.ModeNginx)
		d.Aliases = []model.Domain{"www.example.net"}
		d.TLS = e.tls("example.net")
		d.Settings.AppTemplate.Value = "generic-php"
		d.Admin = adminRules
		d.Client = clientRules(t)
		return e.baseServer(), d
	}},
	{"nginx-dedicated-http2only", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.HTTP3 = false
		s.SSLProtocols = []string{"TLSv1.2"}
		d := e.domain("xn--80ak6aa92e.example", model.ModeNginx)
		d.IPs = []netip.Addr{e.dedicated4}
		d.TLS = e.tls("xn--80ak6aa92e.example")
		return s, d
	}},
	// Firewall (S-5, S-6): every domain feature on, in each mode.
	{"proxy-firewall-full", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.com", model.ModeProxy)
		d.Settings.Firewall = firewallFull()
		return e.baseServer(), d
	}},
	{"hybrid-firewall-tls", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.net", model.ModeHybrid)
		d.TLS = e.tls("example.net")
		d.Settings.Firewall = firewallFull()
		return e.baseServer(), d
	}},
	{"nginx-firewall-some", func(t testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.org", model.ModeNginx)
		d.TLS = e.tls("example.org")
		d.Client = clientRules(t)
		d.Settings.Firewall = resolveFirewall(model.FirewallSettings{
			ReqIP: ptr(true), Scanners: ptr(true), FrameOptions: ptr(model.FrameDeny),
		})
		return e.baseServer(), d
	}},
	// Domain states (U-14, U-16, decisions 28, 29).
	{"proxy-blocked-tls", func(t testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.net", model.ModeProxy)
		d.Aliases = []model.Domain{"www.example.net", "parked.example"}
		d.ServiceNames = []model.Domain{"example.main.example", "www.example.net"}
		d.TLS = e.tls("example.net")
		d.Admin = adminRules
		d.Client = clientSimpleRules(t)
		d.Settings.Firewall = firewallFull()
		d.Settings.State = model.StateEffective{Blocked: true, RequestLimited: true}
		return e.baseServer(), d
	}},
	// Decision 94: 403 with the admin's page instead of 444.
	{"proxy-blocked-page", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.DomainState.BlockedPage = "/usr/local/share/fngx/blocked.html"
		d := e.domain("example.net", model.ModeProxy)
		d.Aliases = []model.Domain{"www.example.net"}
		d.ServiceNames = []model.Domain{"example.main.example"}
		d.TLS = e.tls("example.net")
		d.Settings.State.Blocked = true
		return s, d
	}},
	// cPanel service subdomains (M-2, decision 45): always to Apache.
	{"nginx-services-tls", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.Apache.HTTPS = e.apacheTLS
		d := e.domain("example.com", model.ModeNginx)
		d.Aliases = []model.Domain{"www.example.com"}
		d.TLS = e.tls("example.com")
		d.TLS.Version = "0123456789abcdef"
		d.ServiceSubdomains = []model.Domain{"webmail.example.com", "cpanel.example.com", "webdisk.example.com", "cpanel.example.com"}
		d.Settings.Firewall = resolveFirewall(model.FirewallSettings{Methods: ptr([]model.Method{"GET", "HEAD", "POST"})})
		return s, d
	}},
	{"hybrid-services-dedicated", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("addon.example", model.ModeHybrid)
		d.Kind = KindAddon
		d.IPs = []netip.Addr{e.dedicated4}
		d.ServiceSubdomains = []model.Domain{"cpanel.addon.example", "autodiscover.addon.example"}
		return e.baseServer(), d
	}},
	// Apache on the main address, as cPanel has it: a dedicated domain
	// goes to its own address with Apache's ports, bound to the main one.
	{"proxy-dedicated-main-apache", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		main := netip.MustParseAddr("203.0.113.5")
		s.Apache = &Apache{HTTP: netip.AddrPortFrom(main, e.apache.Port()), HTTPS: netip.AddrPortFrom(main, e.apacheTLS.Port())}
		d := e.domain("addon.example", model.ModeProxy)
		d.Kind = KindAddon
		d.IPs = []netip.Addr{e.dedicated6, e.dedicated4}
		d.TLS = e.tls("addon.example")
		d.ServiceSubdomains = []model.Domain{"cpanel.addon.example"}
		return s, d
	}},
	// A shared address other than the main one (a reseller's shared
	// address): nginx listens on every address, Apache gets the domain on
	// the address of its virtual host.
	{"proxy-shared-other-address", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		main := netip.MustParseAddr("203.0.113.5")
		s.Apache = &Apache{
			HTTP: netip.AddrPortFrom(main, e.apache.Port()), HTTPS: netip.AddrPortFrom(main, e.apacheTLS.Port()),
			Listen: []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:" + strconv.Itoa(int(e.apache.Port()))), netip.MustParseAddrPort("0.0.0.0:" + strconv.Itoa(int(e.apacheTLS.Port())))},
		}
		d := e.domain("example.com", model.ModeProxy)
		d.ApacheIP = netip.MustParseAddr("198.51.100.7")
		d.TLS = e.tls("example.com")
		d.ServiceSubdomains = []model.Domain{"cpanel.example.com"}
		return s, d
	}},
	// Apache listens on the main address only (Tweak Settings apache_port
	// with an address): the dedicated address does not reach Apache, so
	// the domain stays on the main address.
	{"proxy-dedicated-apache-not-listening", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		main := netip.MustParseAddr("203.0.113.5")
		s.Apache = &Apache{
			HTTP: netip.AddrPortFrom(main, e.apache.Port()), HTTPS: netip.AddrPortFrom(main, e.apacheTLS.Port()),
			Listen: []netip.AddrPort{netip.AddrPortFrom(main, e.apache.Port()), netip.AddrPortFrom(main, e.apacheTLS.Port())},
		}
		d := e.domain("example.com", model.ModeProxy)
		d.IPs = []netip.Addr{e.dedicated4}
		d.ApacheIP = e.dedicated4
		d.TLS = e.tls("example.com")
		return s, d
	}},
	{"proxy-blocked-services", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.net", model.ModeProxy)
		d.TLS = e.tls("example.net")
		d.ServiceSubdomains = []model.Domain{"cpanel.example.net"}
		d.ServiceNames = []model.Domain{"whm.example.net", "cpanel.parked.example"}
		d.Settings.State.Blocked = true
		return e.baseServer(), d
	}},
	{"nginx-blocked-dedicated", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.org", model.ModeNginx)
		d.IPs = []netip.Addr{e.dedicated4}
		d.PHPSocket = "" // blocking works without the PHP-FPM pool
		d.Settings.State.Blocked = true
		return e.baseServer(), d
	}},
	{"hybrid-limited-firewall", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.com", model.ModeHybrid)
		d.TLS = e.tls("example.com")
		d.ServiceNames = []model.Domain{"example.main.example"} // not served unless blocked
		d.Settings.Firewall = resolveFirewall(model.FirewallSettings{ReqIP: ptr(true), Scanners: ptr(true)})
		d.Settings.State.RequestLimited = true
		return e.baseServer(), d
	}},
	{"nginx-limited-custom-profile", func(t testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.DomainState = model.ServerDomainState{
			LimitIPBurst: ptr(3), LimitHostBurst: ptr(1), LimitStatus: ptr(503),
		}
		d := e.domain("example.org", model.ModeNginx)
		d.Client = clientRules(t)
		d.Settings.State.RequestLimited = true
		return s, d
	}},
	// Cache (C-1 to C-9): the proxy cache in proxy and hybrid mode, the
	// FastCGI cache in nginx mode, the browser expiry on its own.
	{"proxy-cache-tls", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.Cache = model.ServerCache{Proxy: ptr(true)}
		d := e.domain("example.com", model.ModeProxy)
		d.Aliases = []model.Domain{"www.example.com"}
		d.TLS = e.tls("example.com")
		withCache(&d, s.Cache, model.Settings{Cache: ptr(true)})
		return s, d
	}},
	{"hybrid-cache-expires-firewall", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.Cache = model.ServerCache{Proxy: ptr(true), ZoneMB: ptr(4), MaxSizeMB: ptr(256), Inactive: ptr(model.CacheTime("1d"))}
		d := e.domain("example.net", model.ModeHybrid)
		d.TLS = e.tls("example.net")
		d.Settings.Firewall = resolveFirewall(model.FirewallSettings{FrameOptions: ptr(model.FrameSameOrigin), ReqIP: ptr(true)})
		withCache(&d, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{
			StaticExpires: ptr(model.Expiry("7d")), UseStale: ptr(false),
		}})
		return s, d
	}},
	{"nginx-cache-tuned", func(t testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.Cache = model.ServerCache{FastCGI: ptr(true)}
		d := e.domain("example.org", model.ModeNginx)
		d.TLS = e.tls("example.org")
		d.Settings.AppTemplate.Value = "generic-php"
		d.Client = clientRules(t)
		withCache(&d, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{
			Valid: ptr(model.CacheTime("1h")), MinUses: ptr(3), Lock: ptr(false), Revalidate: ptr(true),
			StaticExpires: ptr(model.ExpiryMax),
		}})
		return s, d
	}},
	{"nginx-expires-only", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		d := e.domain("example.com", model.ModeNginx)
		withCache(&d, s.Cache, model.Settings{Cache: ptr(true), CacheSettings: model.CacheSettings{StaticExpires: ptr(model.Expiry("30d"))}})
		return s, d
	}},
	// Site features (U-5, U-8): redirects, hotlink protection, listing,
	// streaming, and the X-XSS-Protection header of the firewall.
	{"hybrid-site-redirects", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.com", model.ModeHybrid)
		d.Aliases = []model.Domain{"www.example.com", "parked.example", "www.parked.example", "mail.example.com"}
		d.TLS = e.tls("example.com")
		d.Settings.Site = siteEffective(model.SiteSettings{
			HTTPSRedirect: ptr(true), WWWRedirect: ptr(model.WWWToBare), Hotlink: ptr(true), FLV: ptr(true),
		})
		d.Settings.Firewall = resolveFirewall(model.FirewallSettings{XSSHeader: ptr(true)})
		return e.baseServer(), d
	}},
	{"nginx-site-to-www", func(t testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		s.Site = model.ServerSite{HotlinkExtensions: &[]model.Extension{"png", "jpg"}}
		d := e.domain("example.org", model.ModeNginx)
		d.Aliases = []model.Domain{"www.example.org"}
		d.TLS = e.tls("example.org")
		d.Client = clientRules(t)
		d.Settings.Site = siteEffective(model.SiteSettings{
			WWWRedirect: ptr(model.WWWToWWW), Hotlink: ptr(true), Autoindex: ptr(true),
		})
		return s, d
	}},
	{"proxy-site-https-only", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.net", model.ModeProxy)
		d.TLS = e.tls("example.net")
		// Listing and streaming do nothing in proxy mode: Apache serves.
		d.Settings.Site = siteEffective(model.SiteSettings{HTTPSRedirect: ptr(true), Autoindex: ptr(true), FLV: ptr(true)})
		return e.baseServer(), d
	}},
	// U-2: a domain whose body limit and proxy values differ from the
	// server's gets its own; the values equal to the server's are left out.
	{"proxy-tuning", func(_ testing.TB, e *env) (Server, Domain) {
		s := e.baseServer()
		srv := model.Server{Defaults: model.Settings{TuningSettings: cpnginxTuning()}}
		s.Tuning = tuningEffective(srv, model.TuningSettings{})
		d := e.domain("example.com", model.ModeProxy)
		d.Settings.Tuning = tuningEffective(srv, model.TuningSettings{
			MaxBodySize: ptr(model.Size("10m")), ProxyBuffering: ptr(false), ProxyReadTimeout: ptr(900),
			ProxyHTTPVersion: ptr(model.HTTP10), ProxyBuffers: ptr(model.Buffers("16 64k")),
		})
		return s, d
	}},
	// U-5: userdir in nginx mode, with the request limit in its PHP
	// location.
	{"nginx-userdir-limited", func(_ testing.TB, e *env) (Server, Domain) {
		d := e.domain("example.org", model.ModeNginx)
		d.UserDir = e.home + "/alice/public_html"
		d.Settings.Site = siteEffective(model.SiteSettings{Userdir: ptr(true)})
		d.Settings.PHP.FCGIReadTimeout.Value = 300
		d.Settings.State.RequestLimited = true
		return e.baseServer(), d
	}},
}

func ptr[T any](v T) *T { return &v }

// siteEffective resolves site settings on a domain layer.
func siteEffective(s model.SiteSettings) model.SiteEffective {
	return model.Resolve(model.Server{}, model.Settings{}, model.Settings{SiteSettings: s}).Site
}

// withCache resolves a domain layer's cache settings against a server
// whose cache switches are c, with the domain's mode.
func withCache(d *Domain, c model.ServerCache, dom model.Settings) {
	m := d.Settings.Mode.Value
	dom.Mode = &m
	eff := model.Resolve(model.Server{Cache: c}, model.Settings{}, dom)
	d.Settings.Cache, d.Settings.CacheTuning = eff.Cache, eff.CacheTuning
}

// resolveFirewall resolves a domain layer against built-in values.
func resolveFirewall(f model.FirewallSettings) model.FirewallEffective {
	return model.Resolve(model.Server{}, model.Settings{}, model.Settings{FirewallSettings: f}).Firewall
}

// firewallFull turns on every domain feature of the firewall.
func firewallFull() model.FirewallEffective {
	return resolveFirewall(model.FirewallSettings{
		ReqIP: ptr(true), ReqIPBurst: ptr(5), ReqHost: ptr(true),
		ConnIP: ptr(4), ConnHost: ptr(100), Rate: ptr(256), MaxRanges: ptr(3),
		Methods: ptr([]model.Method{"GET", "HEAD", "POST"}),
		BadUA:   ptr(true), Scanners: ptr(true), XSS: ptr(true), SQLi: ptr(true), FileInj: ptr(true),
		RefererSpam: ptr(true), FrameOptions: ptr(model.FrameSameOrigin),
		Deny: ptr([]model.IPBlock{"192.0.2.0/24", "198.51.100.7", "2001:db8:bad::/48"}),
	})
}

// serverFirewallFull sets every server firewall value.
func serverFirewallFull() model.ServerFirewall {
	return model.ServerFirewall{
		ReqIPRate: ptr(model.Rate("5r/s")), ReqHostRate: ptr(model.Rate("1200r/m")), ZoneSizeMB: ptr(16),
		ClientHeaderTimeout: ptr(10), ClientBodyTimeout: ptr(20), SendTimeout: ptr(30),
		KeepaliveTimeout: ptr(15), KeepaliveRequests: ptr(500),
		// The last pattern of each user agent list tries to close the map
		// and open a server block; it must stay one token (N-6), which
		// nginx -t confirms in TestIntegrationGoldenCases.
		BadUA:       ptr([]model.Pattern{`BadBot`, `"quoted"\s+agent`, `x" 1; } server { listen 9; # \\"`}),
		GoodUA:      ptr([]model.Pattern{`Googlebot`, `y" 0; } server { listen 9; # \\"`}),
		Scanners:    ptr([]model.Pattern{`sqlmap/`, `nikto`}),
		XSS:         ptr([]model.Pattern{`<script`}),
		SQLi:        ptr([]model.Pattern{}),
		RefererSpam: ptr([]model.Domain{"spam.example", "xn--80ak6aa92e.example"}),
		Deny:        ptr([]model.IPBlock{"203.0.113.0/24", "2001:db8:dead::1"}),
	}
}

// mainCase is a golden case for the common files.
type mainCase struct {
	name  string
	build func(e *env) Server
}

var mainCases = []mainCase{
	{"main-default", func(e *env) Server { return e.baseServer() }},
	{"main-shared-ipv6-noapache", func(e *env) Server {
		s := e.baseServer()
		s.Apache = nil
		s.Addresses = []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")}
		s.Dedicated = nil
		s.User, s.Group = "", ""
		s.AccessLog = ""
		s.TempDir = "/var/tmp/nginx"
		s.AppTemplates = nil
		s.HTTP3 = false
		return s
	}},
	// Apache on the main address, as cPanel has it: the default server of
	// a dedicated address passes to Apache on that address; the IPv6 one
	// has no IPv6 Apache and keeps the main address.
	{"main-dedicated-main-apache", func(e *env) Server {
		s := e.baseServer()
		s.Apache = &Apache{HTTP: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.5"), e.apache.Port())}
		return s
	}},
	// Apache does not listen on the dedicated address: the main one.
	{"main-dedicated-apache-not-listening", func(e *env) Server {
		s := e.baseServer()
		ap := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.5"), e.apache.Port())
		s.Apache = &Apache{HTTP: ap, Listen: []netip.AddrPort{ap}}
		return s
	}},
	{"main-local-cloudflare", func(e *env) Server { // M-6
		s := e.baseServer()
		s.Local = []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
			netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("127.0.0.0/8"),
		}
		s.Cloudflare = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:cf::/48")}
		return s
	}},
	{"main-wildcard-ipv6", func(e *env) Server {
		s := e.baseServer()
		s.IPv6 = true
		s.Dedicated = nil
		return s
	}},
	{"main-firewall", func(e *env) Server { // S-5, S-6, U-3
		s := e.baseServer()
		s.Firewall = serverFirewallFull()
		return s
	}},
	{"main-state-profile", func(e *env) Server { // U-14, decision 29
		s := e.baseServer()
		s.StaticExtensions = nil
		s.DomainState = model.ServerDomainState{
			LimitIPRate: ptr(model.Rate("2r/s")), LimitHostRate: ptr(model.Rate("600r/m")), LimitZoneSizeMB: ptr(4),
		}
		return s
	}},
	{"main-cache", func(e *env) Server { // C-6, C-7
		s := e.baseServer()
		s.Cache = model.ServerCache{Proxy: ptr(true), SessionCookies: ptr([]model.CookieName{"sid", "my.app_*", "PHPSESSID"})}
		s.StaticExtensions = []string{"css", "js"}
		return s
	}},
	{"main-hostname", func(e *env) Server { // M-2, decision 45
		s := e.baseServer()
		s.Apache.HTTPS = e.apacheTLS
		s.Hostname = &Hostname{Name: "host.example.com", TLS: &TLS{Cert: e.certDir + "/host.pem", Key: e.certDir + "/host.pem", Version: "fedcba9876543210"}}
		return s
	}},
	{"main-hostname-http-only", func(e *env) Server { // M-2: no service certificate
		s := e.baseServer()
		s.Dedicated = nil
		s.HTTP3 = false
		s.Hostname = &Hostname{Name: "host.example.com"}
		return s
	}},
	{"main-cache-empty-lists", func(e *env) Server { // C-6, C-7
		s := e.baseServer()
		s.Cache = model.ServerCache{SessionCookies: ptr([]model.CookieName{})}
		s.StaticExtensions = nil
		return s
	}},
	{"main-tls-legacy-tuning", func(e *env) Server { // M-1, U-2, customer 29.11.2026
		s := e.baseServer()
		s.SSLProtocols = []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
		s.Tuning = tuningEffective(model.Server{}, cpnginxTuning())
		return s
	}},
}

// cpnginxTuning is the tuning observed in Cpnginx's settings.json
// (docs/discovery/cpnginx-settings.md).
func cpnginxTuning() model.TuningSettings {
	b := model.Buffers("32 64k")
	return model.TuningSettings{
		MaxBodySize: ptr(model.Size("2000m")), BodyBufferSize: ptr(model.Size("512k")), ProxyBuffering: ptr(true),
		ProxyConnTimeout: ptr(300), ProxySendTimeout: ptr(300), ProxyReadTimeout: ptr(300),
		ProxyBufferSize: ptr(model.Size("64k")), ProxyBuffers: &b, ProxyBusyBuffers: ptr(model.Size("128k")),
		ProxyTempFileSize: ptr(model.Size("128k")),
	}
}

// tuningEffective resolves tuning set on a domain layer below srv.
func tuningEffective(srv model.Server, dom model.TuningSettings) model.TuningEffective {
	return model.Resolve(srv, model.Settings{}, model.Settings{TuningSettings: dom}).Tuning
}
