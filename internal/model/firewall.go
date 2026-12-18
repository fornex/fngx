// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The nginx firewall (S-5, S-6, U-3): rows 12-26 of the parity list in
// section 17 of the requirements. docs/firewall.md maps each row to the
// settings below and to the nginx directives that implement it.
//
// Settings that nginx can apply per server block are domain settings
// ([FirewallSettings], fields "fw_*" in every layer, with an access level
// each, S-5). Settings that nginx only accepts in the http context (zone
// rates and sizes, timeouts) and the lists the admin maintains (signatures,
// blocked addresses) are server settings ([ServerFirewall]).

// Firewall fields. Each equals the JSON key in settings files.
const (
	FieldFwReqIP        Field = "fw_req_ip"         // row 15: request rate per visitor address
	FieldFwReqIPBurst   Field = "fw_req_ip_burst"   // row 15
	FieldFwReqHost      Field = "fw_req_host"       // row 15: request rate per domain
	FieldFwReqHostBurst Field = "fw_req_host_burst" // row 15
	FieldFwConnIP       Field = "fw_conn_ip"        // rows 12, 13: connections per visitor address
	FieldFwConnHost     Field = "fw_conn_host"      // rows 12, 14: connections per domain
	FieldFwRate         Field = "fw_rate"           // rows 13, 14: bandwidth per request
	FieldFwMaxRanges    Field = "fw_max_ranges"     // row 18
	FieldFwMethods      Field = "fw_methods"        // row 19
	FieldFwBadUA        Field = "fw_bad_ua"         // row 20
	FieldFwScanners     Field = "fw_scanners"       // row 21
	FieldFwXSS          Field = "fw_xss"            // row 22
	FieldFwSQLi         Field = "fw_sqli"           // row 22
	FieldFwFileInj      Field = "fw_file_injection" // row 22
	FieldFwFrameOptions Field = "fw_frame_options"  // row 23
	FieldFwXSSHeader    Field = "fw_xss_header"     // row 22: X-XSS-Protection header
	FieldFwRefererSpam  Field = "fw_referer_spam"   // row 24
	FieldFwDeny         Field = "fw_deny"           // row 26, U-3
)

func firewallFields() []Field {
	return []Field{
		FieldFwReqIP, FieldFwReqIPBurst, FieldFwReqHost, FieldFwReqHostBurst,
		FieldFwConnIP, FieldFwConnHost, FieldFwRate, FieldFwMaxRanges,
		FieldFwMethods, FieldFwBadUA, FieldFwScanners, FieldFwXSS, FieldFwSQLi,
		FieldFwFileInj, FieldFwRefererSpam, FieldFwFrameOptions, FieldFwXSSHeader, FieldFwDeny,
	}
}

// Limits of firewall values.
const (
	MaxBurst       = 100000
	MaxConnections = 100000
	// MaxRateKB is the largest bandwidth limit, in kilobytes per second.
	MaxRateKB    = 10000000
	MaxRanges    = 1000
	maxMethods   = 16
	maxMethodLen = 20
	// MaxDomainDeny is the largest per-domain (or per-user) address list.
	// It keeps a domain file well under MaxFileSize.
	MaxDomainDeny = 500
	// MaxServerList is the largest server-wide list.
	MaxServerList = 20000
	maxPatternLen = 256
	maxRate       = 100000
	maxZoneMB     = 1024
	maxTimeout    = 3600
	maxKeepalive  = 1000000
)

// Method is an HTTP request method name, as in RFC 9110 section 9:
// the built-in list is upper case, and so is every method this package
// accepts.
type Method string

// ParseMethod validates a method name from untrusted input (N-6).
func ParseMethod(s string) (Method, error) {
	m := Method(s)
	return m, m.Validate()
}

// Validate accepts 1 to 20 upper-case ASCII letters.
func (m Method) Validate() error {
	if m == "" || len(m) > maxMethodLen {
		return invalid("method", string(m), fmt.Sprintf("must be 1 to %d characters", maxMethodLen))
	}
	for i := 0; i < len(m); i++ {
		if c := m[i]; c < 'A' || c > 'Z' {
			return invalid("method", string(m), "only A-Z allowed")
		}
	}
	return nil
}

// FrameOptions is the X-Frame-Options value against clickjacking (row 23).
type FrameOptions string

// Frame options.
const (
	FrameOff        FrameOptions = "off"
	FrameSameOrigin FrameOptions = "sameorigin"
	FrameDeny       FrameOptions = "deny"
)

// Validate reports whether o is a known value.
func (o FrameOptions) Validate() error {
	switch o {
	case FrameOff, FrameSameOrigin, FrameDeny:
		return nil
	}
	return invalid("frame options", string(o), "must be off, sameorigin or deny")
}

// IPBlock is a blocked address or network in canonical form: an address
// ("192.0.2.1", "2001:db8::1") or a network with the host bits cleared
// ("192.0.2.0/24", "2001:db8::/32"). A network of full length is written
// as an address.
type IPBlock string

// ParseIPBlock validates an address or network from untrusted input (N-6)
// and returns its canonical form. Host bits of a network are cleared, so
// "192.0.2.7/24" becomes "192.0.2.0/24".
func ParseIPBlock(s string) (IPBlock, error) {
	if len(s) > 64 {
		return "", invalid("address", s, "too long")
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return "", invalid("address", s, "not an IPv4 or IPv6 address or network")
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return "", invalid("address", s, "not an IPv4 or IPv6 address or network")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return "", invalid("address", s, "IPv4-mapped IPv6 addresses are not allowed; use the IPv4 form")
	}
	p = p.Masked()
	if p.Bits() == p.Addr().BitLen() {
		return IPBlock(p.Addr().String()), nil
	}
	return IPBlock(p.String()), nil
}

// Validate reports whether b is a valid address or network in canonical
// form.
func (b IPBlock) Validate() error {
	c, err := ParseIPBlock(string(b))
	if err != nil {
		return err
	}
	if c != b {
		return invalid("address", string(b), "not in canonical form "+quote(string(c)))
	}
	return nil
}

// Prefix returns b as a network.
func (b IPBlock) Prefix() netip.Prefix {
	if p, err := netip.ParsePrefix(string(b)); err == nil {
		return p
	}
	a, _ := netip.ParseAddr(string(b))
	return netip.PrefixFrom(a, a.BitLen())
}

// Pattern is a case-insensitive regular expression for the signature lists
// (rows 20-22). It must compile with Go's regexp package (RE2 syntax, which
// nginx's PCRE also accepts for the common constructs). Refused as well:
//   - '$': the map module documentation does not say whether '$' in a regex
//     key is a variable or literal, and the generator does not rely on
//     undocumented behaviour;
//   - named groups, which nginx turns into variables that may clash;
//   - \p, \P and \x{...} escapes, which PCRE without UTF mode treats
//     differently or rejects, and "{,", a literal for RE2 but a quantifier
//     for recent PCRE2; a failure in the common http-level file would
//     block every change of every domain;
//   - control and non-ASCII characters.
type Pattern string

// ParsePattern validates a signature pattern.
func ParsePattern(s string) (Pattern, error) {
	p := Pattern(s)
	return p, p.Validate()
}

// Validate checks the character set and the syntax.
func (p Pattern) Validate() error {
	if p == "" || len(p) > maxPatternLen {
		return invalid("pattern", string(p), fmt.Sprintf("must be 1 to %d characters", maxPatternLen))
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c >= 0x7f {
			return invalid("pattern", string(p), "only printable ASCII allowed")
		}
		if c == '$' {
			return invalid("pattern", string(p), "'$' is not allowed")
		}
	}
	for _, bad := range []string{`(?P<`, `(?<`, `(?'`, `\p`, `\P`, `\x{`, `{,`} {
		if strings.Contains(string(p), bad) {
			return invalid("pattern", string(p), bad+" is not allowed")
		}
	}
	if _, err := regexp.Compile("(?i)" + string(p)); err != nil {
		return invalid("pattern", string(p), "not a valid regular expression")
	}
	return nil
}

// Rate is a request rate for nginx's limit_req_zone: "<n>r/s" or "<n>r/m"
// (https://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req_zone).
type Rate string

// Validate accepts 1 to 100000 requests per second or per minute.
func (r Rate) Validate() error {
	n, unit, ok := strings.Cut(string(r), "r/")
	if !ok || (unit != "s" && unit != "m") || n == "" || n[0] == '0' {
		return invalid("rate", string(r), `must be "<n>r/s" or "<n>r/m"`)
	}
	v, err := strconv.Atoi(n)
	if err != nil || v < 1 || v > maxRate || strconv.Itoa(v) != n {
		return invalid("rate", string(r), fmt.Sprintf("count must be 1 to %d", maxRate))
	}
	return nil
}

// FirewallSettings is the firewall part of one settings layer. Like the
// rest of [Settings], a nil field is inherited. Lists replace the list of
// the layer above; they are not merged.
type FirewallSettings struct {
	// ReqIP limits the request rate of one visitor address on the domain;
	// the rate is ServerFirewall.ReqIPRate, ReqIPBurst the requests above
	// it that are still served at once.
	ReqIP      *bool `json:"fw_req_ip,omitempty"`
	ReqIPBurst *int  `json:"fw_req_ip_burst,omitempty"`
	// ReqHost limits the request rate of the domain as a whole.
	ReqHost      *bool `json:"fw_req_host,omitempty"`
	ReqHostBurst *int  `json:"fw_req_host_burst,omitempty"`
	// ConnIP and ConnHost limit simultaneous connections of one visitor
	// address on the domain and of the domain as a whole; 0 is no limit.
	ConnIP   *int `json:"fw_conn_ip,omitempty"`
	ConnHost *int `json:"fw_conn_host,omitempty"`
	// Rate limits the bandwidth of each response, in kilobytes per second;
	// 0 is no limit.
	Rate *int `json:"fw_rate,omitempty"`
	// MaxRanges rejects byte-range requests with more ranges; 0 is no limit.
	MaxRanges *int `json:"fw_max_ranges,omitempty"`
	// Methods lists the allowed request methods; an empty list allows all.
	Methods *[]Method `json:"fw_methods,omitempty"`
	// The signature filters use the server lists.
	BadUA       *bool `json:"fw_bad_ua,omitempty"`
	Scanners    *bool `json:"fw_scanners,omitempty"`
	XSS         *bool `json:"fw_xss,omitempty"`
	SQLi        *bool `json:"fw_sqli,omitempty"`
	FileInj     *bool `json:"fw_file_injection,omitempty"`
	RefererSpam *bool `json:"fw_referer_spam,omitempty"`
	// FrameOptions sets the X-Frame-Options header.
	FrameOptions *FrameOptions `json:"fw_frame_options,omitempty"`
	// XSSHeader sends "X-XSS-Protection: 1; mode=block" unless the
	// backend sent the header (Cpnginx's XSS_PROTECTION).
	XSSHeader *bool `json:"fw_xss_header,omitempty"`
	// Deny lists addresses blocked on this domain, in addition to the
	// server list.
	Deny *[]IPBlock `json:"fw_deny,omitempty"`
}

func checkInt(f Field, v *int, lo, hi int) error {
	if v != nil && (*v < lo || *v > hi) {
		return invalid(string(f), strconv.Itoa(*v), fmt.Sprintf("must be %d to %d", lo, hi))
	}
	return nil
}

func checkList[T interface {
	~string
	Validate() error
}](what string, list []T, limit int) error {
	if len(list) > limit {
		return fmt.Errorf("%w: %s: more than %d entries", ErrInvalid, what, limit)
	}
	seen := make(map[T]struct{}, len(list))
	var errs []error
	for _, v := range list {
		if err := v.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
			continue
		}
		if _, dup := seen[v]; dup {
			errs = append(errs, invalid(what, string(v), "listed twice"))
		}
		seen[v] = struct{}{}
	}
	return errors.Join(errs...)
}

func (s FirewallSettings) validate() error {
	errs := []error{
		checkInt(FieldFwReqIPBurst, s.ReqIPBurst, 0, MaxBurst),
		checkInt(FieldFwReqHostBurst, s.ReqHostBurst, 0, MaxBurst),
		checkInt(FieldFwConnIP, s.ConnIP, 0, MaxConnections),
		checkInt(FieldFwConnHost, s.ConnHost, 0, MaxConnections),
		checkInt(FieldFwRate, s.Rate, 0, MaxRateKB),
		checkInt(FieldFwMaxRanges, s.MaxRanges, 0, MaxRanges),
	}
	if s.Methods != nil {
		errs = append(errs, checkList(string(FieldFwMethods), *s.Methods, maxMethods))
	}
	if s.FrameOptions != nil {
		errs = append(errs, s.FrameOptions.Validate())
	}
	if s.Deny != nil {
		errs = append(errs, checkList(string(FieldFwDeny), *s.Deny, MaxDomainDeny))
	}
	return errors.Join(errs...)
}

func eqList[T comparable](a, b *[]T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(*a, *b)
}

func (s FirewallSettings) diff(o FirewallSettings) []Field {
	var out []Field
	add := func(f Field, same bool) {
		if !same {
			out = append(out, f)
		}
	}
	add(FieldFwReqIP, eqPtr(s.ReqIP, o.ReqIP))
	add(FieldFwReqIPBurst, eqPtr(s.ReqIPBurst, o.ReqIPBurst))
	add(FieldFwReqHost, eqPtr(s.ReqHost, o.ReqHost))
	add(FieldFwReqHostBurst, eqPtr(s.ReqHostBurst, o.ReqHostBurst))
	add(FieldFwConnIP, eqPtr(s.ConnIP, o.ConnIP))
	add(FieldFwConnHost, eqPtr(s.ConnHost, o.ConnHost))
	add(FieldFwRate, eqPtr(s.Rate, o.Rate))
	add(FieldFwMaxRanges, eqPtr(s.MaxRanges, o.MaxRanges))
	add(FieldFwMethods, eqList(s.Methods, o.Methods))
	add(FieldFwBadUA, eqPtr(s.BadUA, o.BadUA))
	add(FieldFwScanners, eqPtr(s.Scanners, o.Scanners))
	add(FieldFwXSS, eqPtr(s.XSS, o.XSS))
	add(FieldFwSQLi, eqPtr(s.SQLi, o.SQLi))
	add(FieldFwFileInj, eqPtr(s.FileInj, o.FileInj))
	add(FieldFwRefererSpam, eqPtr(s.RefererSpam, o.RefererSpam))
	add(FieldFwFrameOptions, eqPtr(s.FrameOptions, o.FrameOptions))
	add(FieldFwXSSHeader, eqPtr(s.XSSHeader, o.XSSHeader))
	add(FieldFwDeny, eqList(s.Deny, o.Deny))
	return out
}

// Built-in firewall values: everything is off after installation, so that
// installing the plugin does not change how sites answer (I-10). The
// bursts are the developer's proposal for when a limit is switched on.
const (
	BuiltinFwReqIPBurst   = 20
	BuiltinFwReqHostBurst = 200
)

// FirewallEffective is the resolved firewall of a domain.
type FirewallEffective struct {
	ReqIP        Resolved[bool]
	ReqIPBurst   Resolved[int]
	ReqHost      Resolved[bool]
	ReqHostBurst Resolved[int]
	ConnIP       Resolved[int]
	ConnHost     Resolved[int]
	Rate         Resolved[int]
	MaxRanges    Resolved[int]
	Methods      Resolved[[]Method]
	BadUA        Resolved[bool]
	Scanners     Resolved[bool]
	XSS          Resolved[bool]
	SQLi         Resolved[bool]
	FileInj      Resolved[bool]
	FrameOptions Resolved[FrameOptions]
	XSSHeader    Resolved[bool]
	RefererSpam  Resolved[bool]
	Deny         Resolved[[]IPBlock]
}

func resolveFirewall(srv Server, u, d FirewallSettings) FirewallEffective {
	s := srv.Defaults.FirewallSettings
	a := srv.AccessFor
	return FirewallEffective{
		ReqIP:        pick(a(FieldFwReqIP), false, s.ReqIP, u.ReqIP, d.ReqIP),
		ReqIPBurst:   pick(a(FieldFwReqIPBurst), BuiltinFwReqIPBurst, s.ReqIPBurst, u.ReqIPBurst, d.ReqIPBurst),
		ReqHost:      pick(a(FieldFwReqHost), false, s.ReqHost, u.ReqHost, d.ReqHost),
		ReqHostBurst: pick(a(FieldFwReqHostBurst), BuiltinFwReqHostBurst, s.ReqHostBurst, u.ReqHostBurst, d.ReqHostBurst),
		ConnIP:       pick(a(FieldFwConnIP), 0, s.ConnIP, u.ConnIP, d.ConnIP),
		ConnHost:     pick(a(FieldFwConnHost), 0, s.ConnHost, u.ConnHost, d.ConnHost),
		Rate:         pick(a(FieldFwRate), 0, s.Rate, u.Rate, d.Rate),
		MaxRanges:    pick(a(FieldFwMaxRanges), 0, s.MaxRanges, u.MaxRanges, d.MaxRanges),
		Methods:      pick(a(FieldFwMethods), nil, s.Methods, u.Methods, d.Methods),
		BadUA:        pick(a(FieldFwBadUA), false, s.BadUA, u.BadUA, d.BadUA),
		Scanners:     pick(a(FieldFwScanners), false, s.Scanners, u.Scanners, d.Scanners),
		XSS:          pick(a(FieldFwXSS), false, s.XSS, u.XSS, d.XSS),
		SQLi:         pick(a(FieldFwSQLi), false, s.SQLi, u.SQLi, d.SQLi),
		FileInj:      pick(a(FieldFwFileInj), false, s.FileInj, u.FileInj, d.FileInj),
		FrameOptions: pick(a(FieldFwFrameOptions), FrameOff, s.FrameOptions, u.FrameOptions, d.FrameOptions),
		XSSHeader:    pick(a(FieldFwXSSHeader), false, s.XSSHeader, u.XSSHeader, d.XSSHeader),
		RefererSpam:  pick(a(FieldFwRefererSpam), false, s.RefererSpam, u.RefererSpam, d.RefererSpam),
		Deny:         pick(a(FieldFwDeny), nil, s.Deny, u.Deny, d.Deny),
	}
}

// ServerFirewall holds the firewall settings that exist only on the
// server: nginx accepts them only in the http context, or they are lists
// the admin maintains for every domain. A nil field takes the built-in
// value (see [ServerFirewall.Values]).
type ServerFirewall struct {
	// ReqIPRate and ReqHostRate are the rates of the per-address and
	// per-domain request limits (row 15).
	ReqIPRate   *Rate `json:"req_ip_rate,omitempty"`
	ReqHostRate *Rate `json:"req_host_rate,omitempty"`
	// ZoneSizeMB is the size of each shared memory zone that keeps limit
	// states, in megabytes.
	ZoneSizeMB *int `json:"zone_size_mb,omitempty"`
	// Timeouts in seconds and keep-alive (rows 16, 17); nil keeps the
	// nginx default.
	ClientHeaderTimeout *int `json:"client_header_timeout,omitempty"`
	ClientBodyTimeout   *int `json:"client_body_timeout,omitempty"`
	SendTimeout         *int `json:"send_timeout,omitempty"`
	KeepaliveTimeout    *int `json:"keepalive_timeout,omitempty"`
	KeepaliveRequests   *int `json:"keepalive_requests,omitempty"`
	// Signature lists (rows 20-22, 24); nil is the built-in list, an empty
	// list is no entries.
	BadUA       *[]Pattern `json:"bad_user_agents,omitempty"`
	Scanners    *[]Pattern `json:"scanners,omitempty"`
	XSS         *[]Pattern `json:"xss,omitempty"`
	SQLi        *[]Pattern `json:"sqli,omitempty"`
	FileInj     *[]Pattern `json:"file_injection,omitempty"`
	RefererSpam *[]Domain  `json:"referer_spam,omitempty"`
	// GoodUA lifts the BadUA and Scanners blocks from the user agents it
	// matches, and nothing else: a user agent is easy to forge, so request
	// limits and the other checks still apply (customer decision 96). It
	// has no built-in entries.
	GoodUA *[]Pattern `json:"good_user_agents,omitempty"`
	// Deny lists addresses blocked on every domain (row 26, U-3).
	Deny *[]IPBlock `json:"deny,omitempty"`
}

// Validate checks every value that is set.
func (f ServerFirewall) Validate() error {
	var errs []error
	for _, r := range []*Rate{f.ReqIPRate, f.ReqHostRate} {
		if r != nil {
			errs = append(errs, r.Validate())
		}
	}
	errs = append(errs,
		checkInt("zone_size_mb", f.ZoneSizeMB, 1, maxZoneMB),
		checkInt("client_header_timeout", f.ClientHeaderTimeout, 1, maxTimeout),
		checkInt("client_body_timeout", f.ClientBodyTimeout, 1, maxTimeout),
		checkInt("send_timeout", f.SendTimeout, 1, maxTimeout),
		checkInt("keepalive_timeout", f.KeepaliveTimeout, 0, maxTimeout),
		checkInt("keepalive_requests", f.KeepaliveRequests, 1, maxKeepalive),
	)
	for _, l := range []struct {
		name string
		list *[]Pattern
	}{{"bad_user_agents", f.BadUA}, {"good_user_agents", f.GoodUA}, {"scanners", f.Scanners}, {"xss", f.XSS}, {"sqli", f.SQLi}, {"file_injection", f.FileInj}} {
		if l.list != nil {
			errs = append(errs, checkList(l.name, *l.list, MaxServerList))
		}
	}
	if f.RefererSpam != nil {
		errs = append(errs, checkList("referer_spam", *f.RefererSpam, MaxServerList))
	}
	if f.Deny != nil {
		errs = append(errs, checkList("deny", *f.Deny, MaxServerList))
	}
	return errors.Join(errs...)
}

// FirewallValues is a ServerFirewall with built-in values filled in. A
// zero timeout or keep-alive count means the nginx default.
type FirewallValues struct {
	ReqIPRate, ReqHostRate                              Rate
	ZoneSizeMB                                          int
	ClientHeaderTimeout, ClientBodyTimeout, SendTimeout int
	KeepaliveTimeout                                    *int // 0 disables keep-alive, so nil is "nginx default"
	KeepaliveRequests                                   int
	BadUA, GoodUA, Scanners, XSS, SQLi, FileInj         []Pattern
	RefererSpam                                         []Domain
	Deny                                                []IPBlock
}

// Built-in server firewall values. The rates and the zone size are the
// developer's proposal; docs/firewall.md explains the signature lists.
const (
	BuiltinFwReqIPRate   Rate = "10r/s"
	BuiltinFwReqHostRate Rate = "100r/s"
	BuiltinFwZoneSizeMB       = 10
)

// BuiltinScanners returns the built-in scanner list (row 21): only tools
// whose default User-Agent is documented by the tool itself.
//
//   - sqlmap: DEFAULT_USER_AGENT in lib/core/settings.py
//     (https://github.com/sqlmapproject/sqlmap) starts with "sqlmap/".
//   - Nmap Scripting Engine: the default of http.useragent
//     (https://nmap.org/nsedoc/lib/http.html).
func BuiltinScanners() []Pattern {
	return []Pattern{`sqlmap/`, `Nmap Scripting Engine`}
}

// BuiltinXSS returns the built-in cross-site scripting signatures (row 22),
// matched against the raw request URI with arguments ($request_uri), so
// each also
// matches its percent-encoded form. Script tags and the javascript: scheme
// are the basic reflected XSS payloads in
// https://owasp.org/www-community/attacks/xss/.
func BuiltinXSS() []Pattern {
	return []Pattern{`(?:<|%3c)(?:\s|%20|\+)*script`, `javascript(?::|%3a)`}
}

// BuiltinSQLi returns the built-in SQL injection signatures (row 22):
// UNION-based injection and access to the schema catalogue, as described
// in https://owasp.org/www-community/attacks/SQL_Injection.
//
// The alternatives of the repeated separator cannot match the same text
// in two ways: a plain comment is the unrolled C comment form, and an
// encoded one cannot contain "%2a" before its end. PCRE, which backtracks,
// therefore needs linear time on a long run of comments.
func BuiltinSQLi() []Pattern {
	return []Pattern{
		`union(?:\s|\+|%20|%09|%0a|/\*[^*]*\*+(?:[^*/][^*]*\*+)*/|%2f%2a(?:[^%]|%[^2]|%2[^a])*%2a%2f)+(?:all(?:\s|\+|%20|%09|%0a)+)?select`,
		`information_schema`,
	}
}

// BuiltinFileInj returns the built-in file injection signatures (row 22):
// path traversal in its plain and encoded forms from
// https://owasp.org/www-community/attacks/Path_Traversal, and PHP stream
// wrappers used for local and remote file inclusion
// (https://www.php.net/manual/en/wrappers.php).
func BuiltinFileInj() []Pattern {
	return []Pattern{
		`(?:\.|%2e)(?:\.|%2e)(?:/|%2f|\\|%5c)`,
		`(?:php|phar|zip|data|expect)(?::|%3a)(?:/|%2f)(?:/|%2f)`,
	}
}

// Values returns the settings with built-in values filled in. The bad and
// good user agent lists and the referrer spam list are empty unless the
// admin fills them: there is no list whose entries are documented by their
// source.
func (f ServerFirewall) Values() FirewallValues {
	v := FirewallValues{
		ReqIPRate:        BuiltinFwReqIPRate,
		ReqHostRate:      BuiltinFwReqHostRate,
		ZoneSizeMB:       BuiltinFwZoneSizeMB,
		KeepaliveTimeout: f.KeepaliveTimeout,
		Scanners:         BuiltinScanners(),
		XSS:              BuiltinXSS(),
		SQLi:             BuiltinSQLi(),
		FileInj:          BuiltinFileInj(),
	}
	set := func(dst *int, src *int) {
		if src != nil {
			*dst = *src
		}
	}
	if f.ReqIPRate != nil {
		v.ReqIPRate = *f.ReqIPRate
	}
	if f.ReqHostRate != nil {
		v.ReqHostRate = *f.ReqHostRate
	}
	set(&v.ZoneSizeMB, f.ZoneSizeMB)
	set(&v.ClientHeaderTimeout, f.ClientHeaderTimeout)
	set(&v.ClientBodyTimeout, f.ClientBodyTimeout)
	set(&v.SendTimeout, f.SendTimeout)
	set(&v.KeepaliveRequests, f.KeepaliveRequests)
	list := func(dst *[]Pattern, src *[]Pattern) {
		if src != nil {
			*dst = slices.Clone(*src)
		}
	}
	list(&v.BadUA, f.BadUA)
	list(&v.GoodUA, f.GoodUA)
	list(&v.Scanners, f.Scanners)
	list(&v.XSS, f.XSS)
	list(&v.SQLi, f.SQLi)
	list(&v.FileInj, f.FileInj)
	if f.RefererSpam != nil {
		v.RefererSpam = slices.Clone(*f.RefererSpam)
	}
	if f.Deny != nil {
		v.Deny = slices.Clone(*f.Deny)
	}
	return v
}

// Validate checks resolved values, for consumers that receive an
// Effective from elsewhere (the generator checks again before writing).
func (e FirewallEffective) Validate() error {
	return FirewallSettings{
		ReqIPBurst: &e.ReqIPBurst.Value, ReqHostBurst: &e.ReqHostBurst.Value,
		ConnIP: &e.ConnIP.Value, ConnHost: &e.ConnHost.Value, Rate: &e.Rate.Value,
		MaxRanges: &e.MaxRanges.Value, Methods: &e.Methods.Value,
		FrameOptions: &e.FrameOptions.Value, Deny: &e.Deny.Value,
	}.validate()
}
