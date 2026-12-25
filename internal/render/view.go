// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// The types in this file are the data that templates see. Every field that
// templates can print is an Arg, an int or a list of them, so no input
// string can reach the output unchecked (N-6). docs/templates.md documents
// every field (T-5); TestTemplateDocs keeps the two in sync.

// VhostData is the root of a vhost template.
type VhostData struct {
	Product Arg   // product name
	Domain  Arg   // primary server name
	Names   []Arg // all server names: primary first, then aliases sorted
	User    Arg   // owner account
	Kind    Arg   // main, sub or addon
	Mode    Arg   // proxy, hybrid or nginx
	Root    Arg   // document root

	// Servers has the HTTP server and, with a certificate, the HTTPS
	// server, in this order.
	Servers []ServerData

	// Apache is set in proxy and hybrid mode.
	Apache *ApacheData
	// Static is set in hybrid mode.
	Static *StaticData
	// PHP is set in nginx mode.
	PHP *PHPData
	// App is the include path of the application template (T-2); set in
	// nginx mode when the domain selects one.
	App *Arg
	// FirewallHTTP is the include path of the domain's http-level firewall
	// file, or nil (S-6). It must be included outside the server blocks.
	FirewallHTTP *Arg
	// CacheHTTP is the include path of the domain's http-level cache file,
	// or nil (C-1, C-6). It must be included outside the server blocks.
	CacheHTTP *Arg
	// Media lists the MP4 and FLV pseudo-streaming locations (U-5), or nil;
	// set in hybrid and nginx mode. Use the "media" helper.
	Media *MediaData
}

// ServerData is one server block: HTTP or HTTPS.
type ServerData struct {
	Scheme Arg   // http or https
	TLS    bool  // HTTPS server
	Listen []Arg // address:port pairs for "listen"
	// QUIC lists address:port pairs for "listen ... quic"; empty unless
	// HTTP/3 is on and this is the HTTPS server.
	QUIC []Arg
	// AltSvc is the value of the Alt-Svc header advertising HTTP/3, or nil.
	AltSvc *Arg
	HTTP2  bool
	Cert   *Arg // certificate file (HTTPS only)
	Key    *Arg // key file (HTTPS only)
	// CertVersion is TLS.Version, written as a comment (HTTPS only).
	CertVersion string

	// Backend is the proxy_pass URL of Apache for this scheme (proxy and
	// hybrid mode), BackendTLS whether it is an https:// URL.
	Backend    *Arg
	BackendTLS bool
	// BackendBind is the source address for "proxy_bind", or nil. It is
	// set when Backend is a dedicated address of the domain: Apache
	// trusts X-Forwarded-For only from its own address (mod_remoteip,
	// internal/install/remoteip.go), so nginx connects from that one.
	BackendBind *Arg

	// Include files, relative to the main file, or nil when empty (T-6,
	// T-7). See docs/templates.md for the positions the built-in templates
	// use and why.
	AdminRewrite *Arg
	AdminInclude *Arg
	ClientRules  *Arg
	// Firewall lists the firewall include files of the server block (S-5,
	// S-6): the common one first, then the domain's own, if any.
	Firewall []Arg
	// Limit is the include path of the request limit file of a
	// request-limited domain, or nil (U-14). It goes into every location
	// that passes requests to Apache or PHP-FPM; use the "limit" helper.
	Limit *Arg
	// Cache is the include path of the domain's server-level cache file,
	// or nil when the domain has neither the cache nor a browser expiry
	// (C-1 to C-9).
	Cache *Arg
	// Redirect is the include path of the block's redirect file (HTTP to
	// HTTPS, www), or nil (U-8). Site is the include path of the domain's
	// hotlink protection and listing file, or nil (U-5). Use the "site"
	// helper.
	Redirect *Arg
	Site     *Arg
	// Tuning is the include path of this block's body limit and proxy
	// values that differ from the server's, or nil (U-2). Use the "site"
	// helper.
	Tuning *Arg
	// ModSecurity is the include path of the domain's ModSecurity file, or
	// nil when ModSecurity is off for the domain (S-2, S-4). Use the
	// "modsecurity" helper.
	ModSecurity *Arg
	// DomLog names the domain's cPanel access log for the requests nginx
	// answers itself, or nil (N-8). Use the "domlog" helper first in the
	// server block.
	DomLog *DomLogData
}

// ApacheData describes the backend (M-6).
type ApacheData struct {
	HTTP  Arg  // http://address:port
	HTTPS *Arg // https://address:port, or nil when HTTPS goes to HTTP
	// HTTPBind and HTTPSBind are the "proxy_bind" addresses for HTTP and
	// HTTPS, or nil (ServerData.BackendBind).
	HTTPBind, HTTPSBind *Arg
}

// vhostAddrs returns the addresses backendAddr picks the address of d's
// Apache virtual host from: ApacheIP, or else the dedicated addresses.
func vhostAddrs(d *Domain) []netip.Addr {
	if d.ApacheIP.IsValid() {
		return []netip.Addr{d.ApacheIP}
	}
	return d.IPs
}

// apacheData returns the backend of a domain whose Apache virtual host is
// on the first address of vhost of Apache's family (none: Apache's own).
func apacheData(s *Server, vhost []netip.Addr) *ApacheData {
	a := s.Apache
	ap, bind, _ := backendAddr(s, a.HTTP, vhost)
	v := &ApacheData{HTTP: mustArg("apache", "http://"+ap.String()), HTTPBind: bind}
	if a.HTTPS.IsValid() {
		ap, bind, _ := backendAddr(s, a.HTTPS, vhost)
		v.HTTPS = argPtr(mustArg("apache", "https://"+ap.String()))
		v.HTTPSBind = bind
	}
	return v
}

// backend sets the backend of the server block sd: HTTPS when sd is the
// HTTPS block and Apache has a TLS port, HTTP otherwise.
func (a *ApacheData) backend(sd *ServerData) {
	sd.Backend, sd.BackendTLS, sd.BackendBind = &a.HTTP, false, a.HTTPBind
	if sd.TLS && a.HTTPS != nil {
		sd.Backend, sd.BackendTLS, sd.BackendBind = a.HTTPS, true, a.HTTPSBind
	}
}

// backendAddr returns the address nginx connects to for Apache's address
// ap and a virtual host on the first address of vhost of ap's family, and
// the "proxy_bind" address, or nil. miss is valid when the virtual host's
// address is one Apache does not listen on.
//
// cPanel binds the virtual host of a domain to the domain's address and
// Apache's port, whether the address is dedicated or a shared one other
// than the main address (observed: after "setsiteip" the vhosts were
// "<VirtualHost 10.x.x.x:9080>", and a request to the main address got
// the server's default page). So nginx passes such a domain to its own
// address with Apache's port. The source is pinned to ap's address, the
// one Apache trusts as a proxy. A loopback Apache listens only there, and
// a virtual host without an address of ap's family keeps ap. So does an
// Apache on one of nginx's ports, which on the other address would be
// nginx itself.
//
// When Apache does not listen on the virtual host's address (Tweak
// Settings "apache_port" with a specific address makes Apache listen on
// that address and the loopback one only, observed), no address reaches
// the virtual host. Then ap is kept, where Apache answers with its
// default virtual host, and miss is that address, for a warning.
func backendAddr(s *Server, ap netip.AddrPort, vhost []netip.Addr) (to netip.AddrPort, bind *Arg, miss netip.AddrPort) {
	a := ap.Addr().Unmap()
	if a.IsLoopback() || a.IsUnspecified() || int(ap.Port()) == s.HTTPPort || int(ap.Port()) == s.HTTPSPort {
		return ap, nil, netip.AddrPort{}
	}
	for _, ip := range vhost {
		ip = ip.Unmap()
		if ip.Is4() != a.Is4() {
			continue
		}
		if ip == a {
			break
		}
		to := netip.AddrPortFrom(ip, ap.Port())
		if !s.Apache.listens(to) {
			return ap, nil, to
		}
		return to, argPtr(mustArg("proxy bind", a.String())), netip.AddrPort{}
	}
	return ap, nil, netip.AddrPort{}
}

// StaticData lists the extensions nginx serves itself in hybrid mode (M-7).
type StaticData struct {
	Extensions []Arg
	// Regex is a case-insensitive location regex matching them, for
	// "location ~* {{.Static.Regex}}".
	Regex Arg
}

// PHPData describes the PHP-FPM pool (M-9).
type PHPData struct {
	Pass Arg // fastcgi_pass target: unix:/path/to/socket
	// ReadTimeout is the fastcgi_read_timeout value ("60s", PHP-5); nil
	// leaves the nginx default.
	ReadTimeout *Arg
}

// MainData is the root of the main file template.
type MainData struct {
	Product           Arg
	User              *Arg
	Group             *Arg
	PIDFile           Arg
	ErrorLog          Arg
	AccessLog         *Arg
	MimeTypes         Arg
	Temp              *TempData
	WorkerConnections int
	WorkerNoFile      int // worker_rlimit_nofile: twice WorkerConnections
	// Tuning lists the server's body limit and proxy directives (U-2).
	Tuning       []Directive
	SSLProtocols []Arg
	// SSLCiphers is set when SSLProtocols include TLSv1 or TLSv1.1: nginx's
	// default cipher list at OpenSSL security level 0.
	SSLCiphers *Arg
	// Defaults is the include path of the default servers.
	Defaults Arg
	// Hostname is the include path of the server block of the server's own
	// name, or nil (M-2).
	Hostname *Arg
	// Inserts are the include paths of the admin's http-level files.
	Inserts []Arg
	// Local and Cloudflare are the networks of the geo block that picks
	// the X-Forwarded-For for Apache (M-6).
	Local, Cloudflare []Arg
	// ModSecModule is the ModSecurity module to load, or nil (S-1, S-3).
	// ModSecHTTP is the include path of the http-level ModSecurity file,
	// set with it.
	ModSecModule *Arg
	ModSecHTTP   *Arg
	// DomLog is set when nginx sends the requests it answers itself to
	// cPanel's access logs (N-8).
	DomLog *DomLogMainData
	// NameHash sizes server_names_hash_*.
	NameHash NameHash
}

// NameHash sizes nginx's hash tables of host names: server_names in the
// main file and the referer names of hotlink protection (site.conf). With
// nginx's default 64-byte bucket, a name of 47 characters or more fails
// nginx -t (seen with nginx 1.30 on 64-bit Linux). These values fit names
// of up to 253 characters, 10,000 domains in the main file and maxAliases
// names in one server block without nginx's "could not build optimal"
// warning (N-1).
type NameHash struct {
	MaxSize, BucketSize int
}

var nameHash = NameHash{MaxSize: 131072, BucketSize: 512}

// TempData holds the temporary directories, set when Server.TempDir is.
type TempData struct {
	ClientBody, Proxy, FastCGI, UWSGI, SCGI Arg
}

// DefaultData is a default server for one address.
type DefaultData struct {
	TLS    bool
	Listen Arg
	QUIC   *Arg
	// Apache is the backend URL of an HTTP default server, nil without
	// Apache: requests with an unknown name go where Apache would send
	// them on that address. Bind is its "proxy_bind" address, or nil.
	Apache, Bind *Arg
}

func listenAddr(a netip.Addr, port int) string {
	return netip.AddrPortFrom(a, uint16(port)).String() //nolint:gosec // port range checked in Validate
}

// listenSet returns the listen arguments for a port. Empty addrs means all
// addresses: "port" for IPv4 and "[::]:port" for IPv6.
func listenSet(addrs []netip.Addr, ipv6 bool, port int) []Arg {
	if len(addrs) == 0 {
		out := []Arg{mustArg("listen", strconv.Itoa(port))}
		if ipv6 {
			out = append(out, mustArg("listen", "[::]:"+strconv.Itoa(port)))
		}
		return out
	}
	sorted := sortedAddrs(addrs)
	out := make([]Arg, len(sorted))
	for i, a := range sorted {
		out[i] = mustArg("listen", listenAddr(a, port))
	}
	return out
}

// sortedAddrs returns addrs sorted, without duplicates.
func sortedAddrs(addrs []netip.Addr) []netip.Addr {
	sorted := slices.Clone(addrs)
	slices.SortFunc(sorted, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(sorted)
}

func altSvc(port int) *Arg {
	// Value format from the example in
	// https://nginx.org/en/docs/http/ngx_http_v3_module.html#example
	return argPtr(rawArg(fmt.Sprintf(`'h3=":%d"; ma=86400'`, port)))
}

// staticRegex builds "\.(?:ext1|ext2)$" from validated extensions.
func staticRegex(exts []string) Arg {
	return rawArg(`"\.(?:` + strings.Join(exts, "|") + `)$"`)
}

func normExtensions(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// Paths in the generated set, relative to the main file.
const (
	mainFile     = "nginx.conf"
	proxySnippet = "snippets/proxy.conf"
	fcgiSnippet  = "snippets/fastcgi.conf"
	// fcgiUserdirSnippet is fcgiSnippet for userdir locations (U-5), which
	// map the URI with alias: the script is $request_filename there.
	fcgiUserdirSnippet = "snippets/fastcgi-userdir.conf"
)

func vhostPath(d model.Domain) string { return "vhosts/" + string(d) + ".conf" }

// domainDir holds a domain's include files. It is outside vhosts/ so that
// the "vhosts/*.conf" glob never matches a directory, even for a domain
// whose name ends in ".conf".
func domainDir(d model.Domain) string { return "domains/" + string(d) }

func appPath(t model.TemplateName) string { return "apps/" + string(t) + ".conf" }

// includeFile is one per-domain include file.
type includeFile struct {
	path string
	data string
}

// vhostInput is a validated domain turned into template data plus the
// extra files of its unit.
func buildVhost(s *Server, d *Domain) (*VhostData, []includeFile, error) {
	mode := d.Settings.Mode.Value
	names := []Arg{mustArg("server name", string(d.Name))}
	aliases := slices.Clone(d.Aliases)
	slices.Sort(aliases)
	aliases = slices.Compact(aliases)
	for _, a := range aliases {
		if a != d.Name {
			names = append(names, mustArg("server name", string(a)))
		}
	}
	v := &VhostData{
		Product: mustArg("product", product.Name),
		Domain:  names[0],
		Names:   names,
		User:    mustArg("user", string(d.User)),
		Kind:    mustArg("kind", string(d.Kind)),
		Mode:    mustArg("mode", string(mode)),
		Root:    mustArg("document root", d.DocRoot),
	}
	if mode == model.ModeProxy || mode == model.ModeHybrid {
		v.Apache = apacheData(s, vhostAddrs(d))
	}
	if mode == model.ModeHybrid && len(s.StaticExtensions) > 0 {
		exts := normExtensions(s.StaticExtensions)
		st := &StaticData{Regex: staticRegex(exts)}
		for _, e := range exts {
			st.Extensions = append(st.Extensions, mustArg("extension", e))
		}
		v.Static = st
	}
	if mode == model.ModeNginx {
		v.PHP = &PHPData{Pass: mustArg("php socket", "unix:"+d.PHPSocket)}
		if t := d.Settings.PHP.FCGIReadTimeout.Value; t > 0 {
			v.PHP.ReadTimeout = argPtr(mustArg("fastcgi read timeout", strconv.Itoa(t)+"s"))
		}
		if app := d.Settings.AppTemplate.Value; app != model.TemplateNone {
			v.App = argPtr(mustArg("app template", appPath(app)))
		}
	}

	addrs, ipv6 := s.Addresses, s.IPv6
	if len(d.IPs) > 0 {
		addrs, ipv6 = d.IPs, false
	}
	dir := domainDir(d.Name)
	files, fwHTTP, fwServer, err := buildFirewallDomain(d)
	if err != nil {
		return nil, nil, err
	}
	limitFiles, limitInc, err := buildLimitDomain(s, d)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, limitFiles...)
	v.FirewallHTTP = fwHTTP
	cacheFiles, cacheHTTP, cacheServer, err := buildCacheDomain(s, d)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, cacheFiles...)
	v.CacheHTTP = cacheHTTP
	siteFiles, siteInc, httpRedirect, httpsRedirect, media, err := buildSiteDomain(s, d, limitInc)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, siteFiles...)
	v.Media = media
	msFiles, msInc, err := buildModSecDomain(s, d)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, msFiles...)
	tuneFile := func(scheme string, admin ...string) (*Arg, error) {
		f, inc, err := buildTuningDomain(s, d, scheme, admin...)
		if f != nil {
			files = append(files, *f)
		}
		return inc, err
	}
	httpTuning, err := tuneFile("http", d.Admin.HTTPRewrite, d.Admin.HTTPInclude)
	if err != nil {
		return nil, nil, err
	}
	var httpsTuning *Arg
	if d.TLS != nil {
		if httpsTuning, err = tuneFile("https", d.Admin.HTTPSRewrite, d.Admin.HTTPSInclude); err != nil {
			return nil, nil, err
		}
	}
	file := func(name, text string) *Arg {
		if strings.TrimSpace(text) == "" {
			return nil
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		p := dir + "/" + name
		files = append(files, includeFile{p, text})
		return argPtr(mustArg("include", p))
	}
	domLog := buildDomLog(s, d)
	var client *Arg
	if d.Client != nil {
		client = file("client.conf", d.Client.ConfigText())
	}

	httpSrv := ServerData{
		Scheme:       mustArg("scheme", "http"),
		Listen:       listenSet(addrs, ipv6, s.HTTPPort),
		AdminRewrite: file("http-rewrite.conf", d.Admin.HTTPRewrite),
		AdminInclude: file("http-include.conf", d.Admin.HTTPInclude),
		ClientRules:  client,
		Firewall:     fwServer,
		Limit:        limitInc,
		Cache:        cacheServer,
		Redirect:     httpRedirect,
		Site:         siteInc,
		Tuning:       httpTuning,
		ModSecurity:  msInc,
		DomLog:       domLog,
	}
	if v.Apache != nil {
		v.Apache.backend(&httpSrv)
	}
	v.Servers = append(v.Servers, httpSrv)

	if d.TLS != nil {
		tlsSrv := ServerData{
			Scheme:       mustArg("scheme", "https"),
			TLS:          true,
			Listen:       listenSet(addrs, ipv6, s.HTTPSPort),
			HTTP2:        s.HTTP2,
			Cert:         argPtr(mustArg("certificate", d.TLS.Cert)),
			Key:          argPtr(mustArg("certificate key", d.TLS.Key)),
			CertVersion:  d.TLS.Version,
			AdminRewrite: file("https-rewrite.conf", d.Admin.HTTPSRewrite),
			AdminInclude: file("https-include.conf", d.Admin.HTTPSInclude),
			ClientRules:  client,
			Firewall:     fwServer,
			Limit:        limitInc,
			Cache:        cacheServer,
			Redirect:     httpsRedirect,
			Site:         siteInc,
			Tuning:       httpsTuning,
			ModSecurity:  msInc,
			DomLog:       domLog,
		}
		if s.HTTP3 {
			tlsSrv.QUIC = tlsSrv.Listen
			tlsSrv.AltSvc = altSvc(s.HTTPSPort)
		}
		if v.Apache != nil {
			v.Apache.backend(&tlsSrv)
		}
		v.Servers = append(v.Servers, tlsSrv)
	}
	return v, files, nil
}

// buildMain returns the data of the main file; shared are the files of
// sharedFiles, which it includes.
func buildMain(s *Server, shared []apply.File) *MainData {
	m := &MainData{
		Product:           mustArg("product", product.Name),
		PIDFile:           mustArg("pid file", s.PIDFile),
		ErrorLog:          mustArg("error log", s.ErrorLog),
		MimeTypes:         mustArg("mime types", s.MimeTypes),
		WorkerConnections: s.WorkerConnections,
		WorkerNoFile:      2 * s.WorkerConnections,
		Tuning:            tuningDirectives(s.Tuning),
		NameHash:          nameHash,
		Defaults:          mustArg("include", defaultFile),
	}
	for _, f := range shared {
		if strings.HasPrefix(f.Path, InsertsDir+"/") {
			m.Inserts = append(m.Inserts, mustArg("include", f.Path))
		}
	}
	if s.User != "" {
		m.User = argPtr(mustArg("user", s.User))
	}
	if s.Group != "" {
		m.Group = argPtr(mustArg("group", s.Group))
	}
	local := slices.Clone(s.Local)
	if s.Apache != nil {
		for _, ap := range []netip.AddrPort{s.Apache.HTTP, s.Apache.HTTPS} {
			if ap.IsValid() {
				a := ap.Addr().Unmap()
				local = append(local, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	m.Local = prefixArgs(local)
	m.Cloudflare = prefixArgs(s.Cloudflare)
	if s.AccessLog != "" {
		m.AccessLog = argPtr(mustArg("access log", s.AccessLog))
	}
	m.DomLog = buildDomLogMain(s)
	if s.TempDir != "" {
		t := func(name string) Arg { return mustArg("temp dir", s.TempDir+"/"+name) }
		m.Temp = &TempData{
			ClientBody: t("client_body"), Proxy: t("proxy"), FastCGI: t("fastcgi"),
			UWSGI: t("uwsgi"), SCGI: t("scgi"),
		}
	}
	for _, p := range s.SSLProtocols {
		m.SSLProtocols = append(m.SSLProtocols, mustArg("ssl protocol", p))
	}
	if hasLegacyTLS(s.SSLProtocols) {
		m.SSLCiphers = argPtr(mustArg("ssl ciphers", legacyCiphers))
	}
	if modsecActive(s) {
		m.ModSecModule = argPtr(mustArg("modsecurity module", s.ModSec.Module))
		m.ModSecHTTP = argPtr(mustArg("include", modsecHTTPFile))
	}
	if buildHostname(s) != nil {
		m.Hostname = argPtr(mustArg("include", hostnameFile))
	}
	return m
}

// defaultServers returns one default server per address nginx listens on:
// the shared set and every dedicated address. An HTTP default server on a
// dedicated address passes requests to Apache on that address, which
// answers with its first virtual host there, as it did before nginx (A-1).
func defaultServers(s *Server) []DefaultData {
	var out []DefaultData
	var apache *Arg
	if s.Apache != nil {
		apache = argPtr(mustArg("apache", "http://"+s.Apache.HTTP.String()))
	}
	for _, a := range listenSet(s.Addresses, s.IPv6, s.HTTPPort) {
		out = append(out, DefaultData{Listen: a, Apache: apache})
	}
	for _, ip := range sortedAddrs(s.Dedicated) {
		dd := DefaultData{Listen: mustArg("listen", listenAddr(ip, s.HTTPPort))}
		if s.Apache != nil {
			ap, bind, _ := backendAddr(s, s.Apache.HTTP, []netip.Addr{ip})
			dd.Apache, dd.Bind = argPtr(mustArg("apache", "http://"+ap.String())), bind
		}
		out = append(out, dd)
	}
	tlsSets := [][]Arg{listenSet(s.Addresses, s.IPv6, s.HTTPSPort), listenSet(s.Dedicated, false, s.HTTPSPort)}
	if len(s.Dedicated) == 0 {
		tlsSets = tlsSets[:1]
	}
	for _, set := range tlsSets {
		for _, a := range set {
			dd := DefaultData{TLS: true, Listen: a}
			if s.HTTP3 {
				dd.QUIC = argPtr(a)
			}
			out = append(out, dd)
		}
	}
	return out
}

// prefixArgs returns the networks sorted, without duplicates, as
// arguments of a geo block (an address alone for a single host).
func prefixArgs(ps []netip.Prefix) []Arg {
	ps = slices.Clone(ps)
	for i, p := range ps {
		ps[i] = p.Masked()
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	ps = slices.Compact(ps)
	out := make([]Arg, 0, len(ps))
	for _, p := range ps {
		s := p.String()
		if p.IsSingleIP() {
			s = p.Addr().String()
		}
		out = append(out, mustArg("network", s))
	}
	return out
}
