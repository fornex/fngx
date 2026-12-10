// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/userrules"
)

// Server holds the server-wide input of the generator. The cPanel adapter
// fills it from cPanel data and the server settings; nothing here is read
// from cPanel files by this package.
type Server struct {
	// User is the account nginx worker processes run as ("user"
	// directive, https://nginx.org/en/docs/ngx_core_module.html#user).
	// Empty omits the directive. Default: NginxUser.
	User string
	// Group is the group of the worker processes, the second argument of
	// "user". Empty leaves nginx's default: the group named like User.
	Group string

	// PIDFile must equal apply.ExecNginx.PIDFile, which is how the apply
	// engine finds the master process to reload it.
	PIDFile string
	// ErrorLog is the main error log file.
	ErrorLog string
	// AccessLog is the http-level access log; empty turns it off.
	AccessLog string
	// DomLog, when set, makes nginx send the requests it answers itself
	// to cPanel's access logs of the domains (N-8, domlog.go). nil: off.
	DomLog *DomLog
	// MimeTypes is the absolute path of the MIME types map installed with
	// nginx. It lives outside the generated set.
	MimeTypes string
	// TempDir, when set, holds the client body and proxy/FastCGI temp
	// directories instead of the paths compiled into nginx.
	TempDir string
	// WorkerConnections is the "worker_connections" value.
	WorkerConnections int
	// Tuning holds the server's body limits and proxy values (U-2), as
	// model.Resolve returns them for the server layer alone. They go into
	// the http block of the main file; domains whose values differ get
	// their own. The nginx default body size of 1m would break uploads
	// that Apache accepts, so the built-in value is 2000m.
	Tuning model.TuningEffective

	// Addresses are the shared addresses nginx listens on. Empty means
	// all IPv4 addresses (and IPv6 with IPv6 set).
	Addresses []netip.Addr
	// IPv6 adds "[::]" when Addresses is empty.
	IPv6 bool
	// Dedicated lists every dedicated IP of the server (A-1). A domain may
	// only use addresses from this list. Each gets its own default server.
	Dedicated []netip.Addr

	// HTTPPort and HTTPSPort are 80 and 443 in production (M-1); tests use
	// unprivileged ports.
	HTTPPort  int
	HTTPSPort int
	// HTTP2 enables HTTP/2 on HTTPS servers, HTTP3 adds QUIC listeners and
	// the Alt-Svc header (M-1). HTTP/3 needs nginx built with
	// --with-http_v3_module.
	HTTP2 bool
	HTTP3 bool
	// SSLProtocols is the "ssl_protocols" list (M-1), from TLSv1, TLSv1.1,
	// TLSv1.2, TLSv1.3. HTTP/3 needs TLSv1.3. With TLSv1 or TLSv1.1 the
	// main file lowers OpenSSL's security level for the whole server,
	// which OpenSSL 3 needs for them (customer, 29.11.2026).
	SSLProtocols []string

	// Apache is the backend of proxy and hybrid domains (M-6). nil means
	// there is no Apache, and such domains are rejected.
	Apache *Apache
	// Hostname, when set, is the server's own name, passed to Apache with
	// its own certificate (M-2, services.go). It must not be a name of a
	// domain. Without Apache it is not rendered.
	Hostname *Hostname
	// Local are the addresses of this server (M-6). A request from one of
	// them comes from a program on the server, and Apache gets only that
	// address in X-Forwarded-For, never the header the program sent.
	// Apache's own addresses are always added.
	Local []netip.Prefix
	// Cloudflare are the ranges Apache trusts as Cloudflare's proxies
	// (M-6). A request from them passes CF-Connecting-IP to Apache
	// instead of the X-Forwarded-For it brought.
	Cloudflare []netip.Prefix

	// StaticExtensions are the file extensions nginx serves itself in
	// hybrid mode (M-7) and the files static_expires applies to (C-6):
	// lower-case letters and digits. This field is the only one the
	// generator uses; Site.StaticExtensions, the server setting it comes
	// from, is not read here (internal/pipeline copies it over).
	StaticExtensions []string

	// Firewall holds the server-wide firewall settings (S-5, S-6, U-3);
	// the zero value uses the built-in values.
	Firewall model.ServerFirewall

	// Cache holds the server-wide cache settings (C-1, C-2, C-7); the zero
	// value allows no cache.
	Cache model.ServerCache
	// CacheDir holds one cache directory per domain whose cache is on
	// (C-8). It must exist; nginx creates the domain directories in it.
	// Empty means no domain may have its cache on.
	CacheDir string
	// DomainState holds the request limit profile of the domain states
	// (U-14); the zero value uses the built-in values.
	DomainState model.ServerDomainState
	// Site holds the server-wide site settings (U-5): the extensions that
	// hotlink protection guards. The zero value uses the built-in list.
	Site model.ServerSite

	// ModSecurity holds the server-wide ModSecurity settings (S-2 to S-4);
	// the zero value does not allow ModSecurity (S-3).
	ModSecurity model.ServerModSecurity
	// ModSec says where the module, the active OWASP CRS release and the
	// audit log are (S-1). nil means ModSecurity is not available: nothing
	// of it is generated, and domains that switched it on render without
	// it.
	ModSec *ModSecInput

	// AppTemplates maps an application template name (T-2) to its text,
	// in addition to the renderer's built-in templates and the admin's in
	// the custom directory (Config.Custom); an entry here replaces one of
	// those with the same name. Each template becomes the common file
	// apps/<name>.conf, included by nginx-mode domains that select it.
	// The text is trusted admin input.
	AppTemplates map[model.TemplateName]string
}

// Apache describes where Apache listens after it is moved to local ports
// (M-6). Moving it is not part of this package.
type Apache struct {
	// HTTP receives plain HTTP requests.
	HTTP netip.AddrPort
	// HTTPS, when valid, receives requests that came to nginx over HTTPS;
	// nginx connects to it over TLS and passes the host name with SNI.
	// When it is the zero value, HTTPS requests go to HTTP as well and the
	// backend learns the original scheme only from X-Forwarded-Proto.
	HTTPS netip.AddrPort
	// Listen lists the addresses and ports Apache accepts connections on
	// (its "Listen" directives). An unspecified address stands for every
	// address of its family. Empty means unknown: Apache is taken to
	// accept connections on every address. A domain whose virtual host is
	// on another address than HTTP's or HTTPS's is passed to Apache on
	// that address only when Apache listens there (Domain.ApacheIP).
	Listen []netip.AddrPort
}

// listens reports whether Apache accepts connections on ap.
//
// An unspecified address covers only its own family: "Listen [::]:port"
// alone does not take IPv4 connections. cPanel's Apache is built with
// IPv4-mapped addresses disabled ("httpd -V": "APR_HAVE_IPV6 (IPv4-mapped
// addresses disabled)"), so its IPv6 sockets are IPv6-only; on the test
// server an Apache with only "Listen [::]:19080" refused connections to
// 127.0.0.1 and the main IPv4 address on that port. cPanel itself adds
// "[::]" only next to IPv4 addresses (docs/testing/server-checks-2.md).
func (a *Apache) listens(ap netip.AddrPort) bool {
	if len(a.Listen) == 0 {
		return true
	}
	for _, l := range a.Listen {
		if l.Port() != ap.Port() {
			continue
		}
		la := l.Addr().Unmap()
		if la == ap.Addr() || la.IsUnspecified() && la.Is4() == ap.Addr().Is4() {
			return true
		}
	}
	return false
}

// The account and group of nginx's worker processes in production (M-6).
// The workers have an account of their own so that the firewall rule of
// the installer can tell them from Apache and the programs of the accounts,
// which may run as "nobody" (internal/install/guard.go). The group is
// "nobody": cPanel gives it read access to the document roots, and the
// PHP-FPM sockets belong to it (PHP-2).
const (
	NginxUser  = product.Name + "-nginx"
	NginxGroup = "nobody"
)

// DefaultServer returns a Server with production defaults. Paths follow
// the installed layout of build/nginx (docs/build.md) and the PID file of
// internal/apply; all of them are assumptions until the installer exists.
func DefaultServer() Server {
	return Server{
		User:              NginxUser,
		Group:             NginxGroup,
		PIDFile:           apply.DefaultPIDFile,
		ErrorLog:          "/var/log/" + product.Name + "/nginx/error.log",
		AccessLog:         "/var/log/" + product.Name + "/nginx/access.log",
		MimeTypes:         "/etc/" + product.Name + "/nginx/mime.types",
		WorkerConnections: 4096,
		Tuning:            model.Resolve(model.Server{}, model.Settings{}, model.Settings{}).Tuning,
		HTTPPort:          80,
		HTTPSPort:         443,
		HTTP2:             true,
		HTTP3:             true,
		SSLProtocols:      []string{"TLSv1.2", "TLSv1.3"},
		StaticExtensions:  DefaultStaticExtensions(),
		CacheDir:          "/var/cache/" + product.Name,
	}
}

// DefaultStaticExtensions returns the built-in hybrid list (M-7),
// model.BuiltinStaticExtensions as strings. The server setting
// site.static_extensions replaces it (internal/pipeline).
func DefaultStaticExtensions() []string {
	b := model.BuiltinStaticExtensions()
	out := make([]string, len(b))
	for i, e := range b {
		out[i] = string(e)
	}
	return out
}

// Kind is how a domain is configured in cPanel. It is informational: the
// built-in templates treat all kinds alike. Parked domains are not a kind:
// they are aliases of the domain they are parked on.
type Kind string

// Kinds.
const (
	KindMain  Kind = "main"
	KindSub   Kind = "sub"
	KindAddon Kind = "addon"
)

// Domain is the per-domain input of the generator.
type Domain struct {
	// Name is the primary server name; it is also the unit ID.
	Name model.Domain
	// Aliases are additional server names: www., parked domains and
	// cPanel aliases as reported by cPanel.
	Aliases []model.Domain
	Kind    Kind
	// User owns the domain.
	User model.User
	// DocRoot is the absolute document root.
	DocRoot string
	// IPs, when set, are the domain's dedicated addresses (A-1); the
	// domain then listens only on them. Each must be in Server.Dedicated
	// or Server.Addresses.
	IPs []netip.Addr
	// ApacheIP, when valid, is the address of the domain's Apache virtual
	// host: a dedicated address, a shared address other than Apache's
	// own, or Apache's own. cPanel binds the virtual host to that address,
	// so nginx passes the domain to Apache there (see backendAddr). When
	// it is not valid, the first of IPs of Apache's family is taken.
	ApacheIP netip.Addr
	// TLS enables the HTTPS server; nil means HTTP only (M-2).
	TLS *TLS
	// Settings are the effective settings from model.Resolve.
	Settings model.Effective
	// PHPSocket is the PHP-FPM socket of the domain's pool; required in
	// nginx mode (M-9). Pools are created elsewhere (PHP-4).
	PHPSocket string
	// UserDir is the owner's public_html, served under /~<owner>/ when the
	// setting userdir is on (nginx mode, U-5). Empty: no userdir.
	UserDir string
	// Admin holds the admin's own rewrite rules and includes (T-6).
	Admin AdminRules
	// Client holds the client's rules (T-7). Only text produced by
	// userrules.Rules.ConfigText reaches the configuration. Rules with location
	// blocks are refused unless the domain is in nginx mode (T-8).
	Client *userrules.Rules
	// ServiceNames are further names the site opens under, such as the
	// cPanel service name ("servername" in the cPanel data of the domain).
	// They are served only while the domain is blocked, so that they too
	// answer 444 (U-16); otherwise they are not part of the vhost.
	ServiceNames []model.Domain
	// AccessLog and BytesLog are the access log (Apache's combined
	// format) and the bytes log of the domain's virtual host in cPanel's
	// data (customlog). With Server.DomLog, the requests nginx answers
	// itself go there (N-8). Empty: unknown.
	AccessLog, BytesLog string
	// ServiceSubdomains are the cPanel service subdomains of the domain
	// (cpanel., webmail. and so on) that Apache answers for it (M-2,
	// services.go). They get a server block of their own that passes
	// every request to Apache, whatever the mode, with the domain's
	// certificate; a blocked domain answers them with 444 like its other
	// names (U-16). None of them may be a name of the domain.
	ServiceSubdomains []model.Domain
}

// TLS holds the certificate files installed by cPanel (M-2).
type TLS struct {
	Cert string // certificate chain, PEM
	Key  string // private key, PEM
	// Names are the names the certificate is valid for (its subject
	// alternative names), when the caller knows them. The HTTPS redirect
	// (U-8) then sends only these names to HTTPS, so a name the
	// certificate lacks (for example a parked domain that failed AutoSSL)
	// keeps working over HTTP; a www redirect over HTTPS also only goes
	// to a covered name. nil sends every name. The caller lower-cases the
	// names and removes a trailing dot; "*.<name>" is a wildcard.
	Names []model.Domain
	// Version identifies the content of the files, for example a hash.
	// nginx reads the certificate only when it starts or reloads, and a
	// new certificate in the same file leaves the configuration text as
	// it was, so the engine would see no change and not reload. When
	// Version is set, it is written as a comment next to the certificate
	// (by the "tls" helper template), so a new certificate is a change.
	// Lower-case hexadecimal, 8 to 64 digits.
	Version string
}

// AdminRules are trusted texts written by the server admin (T-6), separate
// for the HTTP and HTTPS server. Each non-empty text becomes its own file
// that the server block includes, so an unbalanced brace in it cannot
// close the server block: nginx parses an included file on its own.
type AdminRules struct {
	HTTPRewrite  string
	HTTPInclude  string
	HTTPSRewrite string
	HTTPSInclude string
}

// Limits.
const (
	maxPathLen     = 4096
	maxAliases     = 1000
	maxAdminText   = 1 << 20
	maxExtLen      = 16
	maxExtensions  = 200
	maxIPsPerVhost = 16
	// maxApacheListen bounds Apache.Listen: cPanel writes one or two
	// lines per port, or one per address with Apache reserved addresses.
	maxApacheListen = 1024
)

var validProtocols = []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// checkPath accepts a clean absolute path made of characters that have no
// meaning in nginx configuration and in file name globbing (N-6). It is
// stricter than newArg, which would quote the rest, so that a path is always
// printed bare and reads the same to a human as to nginx.
func checkPath(what, p string) error {
	if p == "" {
		return fmt.Errorf("%s: empty: %w", what, errUnsafe)
	}
	if len(p) > maxPathLen {
		return fmt.Errorf("%s: longer than %d bytes: %w", what, maxPathLen, errUnsafe)
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%s %q: must be a clean absolute path: %w", what, p, errUnsafe)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("/._-+@,=~", c) >= 0
		if !ok {
			return fmt.Errorf("%s %q: character %q not allowed: %w", what, p, c, errUnsafe)
		}
	}
	return nil
}

func checkPort(what string, p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("%s %d: out of range", what, p)
	}
	return nil
}

func checkAddr(what string, a netip.Addr) error {
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.Is4In6() {
		return fmt.Errorf("%s %q: must be a specific IPv4 or IPv6 address without zone", what, a)
	}
	return nil
}

// checkExtension accepts 1 to 16 lower-case ASCII letters and digits, which
// are literal inside a regular expression.
func checkExtension(e string) error {
	if e == "" || len(e) > maxExtLen {
		return fmt.Errorf("static extension %q: 1 to %d characters", e, maxExtLen)
	}
	for i := 0; i < len(e); i++ {
		if c := e[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return fmt.Errorf("static extension %q: only a-z and 0-9", e)
		}
	}
	return nil
}

// checkAdminText accepts any valid UTF-8 text without NUL. Admin text is
// trusted (T-6); this only keeps binary garbage out of the files, and
// nginx -t (T-9) checks the rest.
func checkAdminText(what, s string) error {
	if len(s) > maxAdminText {
		return fmt.Errorf("%s: larger than %d bytes", what, maxAdminText)
	}
	if !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
		return fmt.Errorf("%s: must be UTF-8 text without NUL bytes", what)
	}
	return nil
}

// Validate checks the server input.
func (s *Server) Validate() error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if s.User != "" {
		add(model.User(s.User).Validate())
	}
	if s.Group != "" {
		if s.User == "" {
			add(errors.New("group without user"))
		}
		add(model.User(s.Group).Validate())
	}
	for _, list := range [][]netip.Prefix{s.Local, s.Cloudflare} {
		for _, p := range list {
			if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() {
				add(fmt.Errorf("address range %s: not a valid network", p))
			}
		}
	}
	add(checkPath("pid file", s.PIDFile))
	add(checkPath("error log", s.ErrorLog))
	if s.AccessLog != "" {
		add(checkPath("access log", s.AccessLog))
	}
	add(checkDomLog(s.DomLog))
	add(checkPath("mime types", s.MimeTypes))
	if s.TempDir != "" {
		add(checkPath("temp dir", s.TempDir))
	}
	if s.WorkerConnections < 1 || s.WorkerConnections > 1<<20 {
		add(fmt.Errorf("worker connections %d: out of range", s.WorkerConnections))
	}
	add(checkTuning("server tuning", s.Tuning))
	if s.Tuning.MaxBodySize.Value == "" {
		add(errors.New("server tuning: client max body size: empty"))
	}
	add(checkPort("http port", s.HTTPPort))
	add(checkPort("https port", s.HTTPSPort))
	if s.HTTPPort == s.HTTPSPort {
		add(errors.New("http and https ports must differ"))
	}
	seen := map[netip.Addr]string{}
	for _, list := range []struct {
		name  string
		addrs []netip.Addr
	}{{"address", s.Addresses}, {"dedicated address", s.Dedicated}} {
		for _, a := range list.addrs {
			add(checkAddr(list.name, a))
			if prev, ok := seen[a]; ok {
				add(fmt.Errorf("%s %s: already listed as %s", list.name, a, prev))
			}
			seen[a] = list.name
		}
	}
	if len(s.SSLProtocols) == 0 {
		add(errors.New("ssl protocols: empty"))
	}
	for _, p := range s.SSLProtocols {
		if !slices.Contains(validProtocols, p) {
			add(fmt.Errorf("ssl protocol %q: must be one of %s", p, strings.Join(validProtocols, ", ")))
		}
	}
	if s.HTTP3 && !slices.Contains(s.SSLProtocols, "TLSv1.3") {
		add(errors.New("HTTP/3 needs TLSv1.3 in ssl protocols"))
	}
	if a := s.Apache; a != nil {
		if !a.HTTP.IsValid() || checkAddr("apache http", a.HTTP.Addr()) != nil || a.HTTP.Port() == 0 {
			add(fmt.Errorf("apache http address %q: must be a specific address and port", a.HTTP))
		} else {
			add(s.checkNotListened("apache http", a.HTTP))
		}
		if a.HTTPS != (netip.AddrPort{}) {
			if !a.HTTPS.IsValid() || checkAddr("apache https", a.HTTPS.Addr()) != nil || a.HTTPS.Port() == 0 {
				add(fmt.Errorf("apache https address %q: must be a specific address and port", a.HTTPS))
			} else {
				add(s.checkNotListened("apache https", a.HTTPS))
			}
		}
		if len(a.Listen) > maxApacheListen {
			add(fmt.Errorf("apache listen: more than %d addresses", maxApacheListen))
		}
		for _, l := range a.Listen {
			if !l.IsValid() || l.Addr().Zone() != "" || l.Addr().Is4In6() || l.Port() == 0 {
				add(fmt.Errorf("apache listen address %q: must be an address without zone and a port", l))
			}
		}
	}
	if len(s.StaticExtensions) > maxExtensions {
		add(fmt.Errorf("static extensions: more than %d", maxExtensions))
	}
	for _, e := range s.StaticExtensions {
		add(checkExtension(e))
	}
	names := make([]model.TemplateName, 0, len(s.AppTemplates))
	for name := range s.AppTemplates {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		text := s.AppTemplates[name]
		if err := name.Validate(); err != nil || name == model.TemplateNone {
			add(fmt.Errorf("app template name %q: invalid", name))
		}
		add(checkAdminText("app template "+string(name), text))
	}
	add(s.Firewall.Validate())
	add(s.Cache.Validate())
	if s.CacheDir != "" {
		add(checkPath("cache dir", s.CacheDir))
	}
	add(s.DomainState.Validate())
	add(s.Site.Validate())
	add(s.ModSecurity.Validate())
	add(s.ModSec.validate())
	add(s.Hostname.validate())
	return errors.Join(errs...)
}

// checkNotListened refuses a backend address that nginx itself listens on:
// nginx would fail to bind at start (which nginx -t does not catch) or pass
// requests to itself.
func (s *Server) checkNotListened(what string, ap netip.AddrPort) error {
	p := int(ap.Port())
	if p != s.HTTPPort && p != s.HTTPSPort {
		return nil
	}
	if len(s.Addresses) == 0 || slices.Contains(s.Addresses, ap.Addr()) || slices.Contains(s.Dedicated, ap.Addr()) {
		return fmt.Errorf("%s address %s: nginx listens there itself", what, ap)
	}
	return nil
}

// reservedLocations are locations every built-in template defines. A client
// rule with the same location would make nginx -t fail with a duplicate
// location, so it is refused here with a clear message (T-9 would refuse it
// too, but only when the set is tested).
var reservedLocations = [][]string{{"/"}, {"^~", "/"}}

func checkClientRules(r *userrules.Rules, extra ...[]string) error {
	if r == nil {
		return nil
	}
	reserved := append(slices.Clone(reservedLocations), extra...)
	for _, d := range r.Directives {
		if d.Name != "location" {
			continue
		}
		for _, res := range reserved {
			// A prefix location and the same prefix with "^~" are one
			// location to nginx.
			if slices.Equal(prefixLocation(d.Args), prefixLocation(res)) {
				return fmt.Errorf("client rules: \"location %s\" is defined by the template; use a more specific location", strings.Join(d.Args, " "))
			}
		}
	}
	return nil
}

// appLocations are the top-level locations of the application template
// d selects in nginx mode (T-2): a client location with the same path or
// name would make nginx -t fail for the domain.
func appLocations(s *Server, d *Domain) [][]string {
	app := d.Settings.AppTemplate.Value
	if d.Settings.Mode.Value != model.ModeNginx || app == model.TemplateNone || app == "" {
		return nil
	}
	var heads [][]string
	if _, _, err := scanConfBlocks(s.AppTemplates[app], &heads, nil); err != nil {
		return nil // nginx -t reports the template's own error
	}
	var out [][]string
	for _, h := range heads {
		if len(h) < 2 || h[0] != "location" || h[1] == "~" || h[1] == "~*" {
			continue // regex locations may repeat
		}
		out = append(out, h[1:])
	}
	return out
}

// prefixLocation drops "^~" from location arguments: a prefix location
// and the same prefix with "^~" are one location to nginx.
func prefixLocation(args []string) []string {
	if len(args) == 2 && args[0] == "^~" {
		return args[1:]
	}
	return args
}

// userdirLocations are the locations of the userdir of d (U-5), when it is
// rendered: a client location with the same path would make nginx -t fail
// for the domain.
func userdirLocations(d *Domain) [][]string {
	if !userdirOn(d) {
		return nil
	}
	p := "/~" + string(d.User)
	return [][]string{{"^~", p + "/"}, {"=", p}}
}

// userdirOn reports whether d gets the userdir location.
func userdirOn(d *Domain) bool {
	return d.Settings.Site.Userdir.Value && d.Settings.Mode.Value == model.ModeNginx && d.UserDir != ""
}

// Validate checks the domain input against the server input.
func (d *Domain) Validate(s *Server) error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	add(d.Name.Validate())
	if len(d.Aliases) > maxAliases {
		add(fmt.Errorf("more than %d aliases", maxAliases))
	}
	for _, a := range d.Aliases {
		add(a.Validate())
	}
	switch d.Kind {
	case KindMain, KindSub, KindAddon:
	default:
		add(fmt.Errorf("kind %q: must be main, sub or addon", d.Kind))
	}
	add(d.User.Validate())
	add(checkPath("document root", d.DocRoot))
	if len(d.IPs) > maxIPsPerVhost {
		add(fmt.Errorf("more than %d addresses", maxIPsPerVhost))
	}
	for _, ip := range d.IPs {
		if !slices.Contains(s.Dedicated, ip) && !slices.Contains(s.Addresses, ip) {
			add(fmt.Errorf("address %s is not a server address", ip))
		}
	}
	// A loopback ApacheIP is accepted like a loopback address in IPs (the
	// integration tests stand in 127.0.0.2 for a dedicated address); the
	// cPanel source never sets one (internal/cpanel/account.go).
	if a := d.ApacheIP; a.IsValid() {
		if err := checkAddr("apache address", a); err != nil {
			add(err)
		} else if a.IsMulticast() {
			add(fmt.Errorf("apache address %s: must not be a multicast address", a))
		}
	}
	if d.TLS != nil {
		add(checkPath("certificate", d.TLS.Cert))
		add(checkPath("certificate key", d.TLS.Key))
		add(checkCertVersion(d.TLS.Version))
		if len(d.TLS.Names) > 2*maxAliases {
			add(fmt.Errorf("certificate names: more than %d", 2*maxAliases))
		}
		for _, n := range d.TLS.Names {
			// A wildcard name is only compared, never printed.
			add(model.Domain(strings.TrimPrefix(string(n), "*.")).Validate())
		}
	}
	add(checkServiceNames(d.ServiceNames))
	add(checkServiceSubdomains(d))
	if userdirOn(d) {
		// Checked only when used, so a home directory the generator cannot
		// print turns userdir off instead of failing the domain elsewhere.
		add(checkPath("userdir", d.UserDir))
	}
	mode := d.Settings.Mode.Value
	add(mode.Validate())
	if d.Settings.State.Blocked {
		// A blocked domain renders nothing of its mode, firewall or rules
		// (U-16), so blocking works even when, for example, the PHP-FPM
		// socket of an nginx-mode domain is missing.
		return errors.Join(errs...)
	}
	switch mode {
	case model.ModeProxy, model.ModeHybrid:
		if s.Apache == nil {
			add(fmt.Errorf("mode %s needs Apache, and the server has none", mode))
		}
	case model.ModeNginx:
		add(checkPath("PHP-FPM socket", d.PHPSocket))
		if app := d.Settings.AppTemplate.Value; app != model.TemplateNone {
			add(app.Validate())
			if _, ok := s.AppTemplates[app]; !ok {
				add(fmt.Errorf("app template %q does not exist", app))
			}
		}
	}
	if mode == model.ModeNginx {
		add(checkClientRules(d.Client, append(userdirLocations(d), appLocations(s, d)...)...))
	} else if err := d.Client.CheckNoLocation(); err != nil {
		// Last line of defense: rules accepted while the domain was in
		// nginx mode must not render once it is switched to proxy or
		// hybrid (T-8, customer decision 26). Locations are refused as a
		// whole here, so the reserved location check would only add a
		// misleading second error.
		add(fmt.Errorf("client rules in %s mode: %w", mode, err))
	}
	add(checkFirewall(d.Settings.Firewall))
	add(checkSite(d.Settings.Site))
	add(checkTuning("tuning", d.Settings.Tuning))
	add(d.Settings.ModSecurity.Validate())
	add(checkCache(s, d))
	add(checkAdminText("admin HTTP rewrite", d.Admin.HTTPRewrite))
	add(checkAdminText("admin HTTP include", d.Admin.HTTPInclude))
	add(checkAdminText("admin HTTPS rewrite", d.Admin.HTTPSRewrite))
	add(checkAdminText("admin HTTPS include", d.Admin.HTTPSInclude))
	return errors.Join(errs...)
}

// checkCertVersion keeps TLS.Version to a token that cannot change the
// configuration it is written into (N-6).
func checkCertVersion(v string) error {
	if v == "" {
		return nil
	}
	if len(v) < 8 || len(v) > 64 {
		return fmt.Errorf("certificate version: %d characters, want 8 to 64", len(v))
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("certificate version %q: not lower-case hexadecimal", v)
		}
	}
	return nil
}
