// SPDX-License-Identifier: GPL-3.0-or-later

package cpnginx

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

// Level of a note in the migration report (I-10).
type Level string

// Levels: "error" means a setting could not be moved and a decision is
// needed; "warning" means the site may answer differently after the
// switch; "info" describes what was done or left out without effect.
const (
	LevelError   Level = "error"
	LevelWarning Level = "warning"
	LevelInfo    Level = "info"
)

// Note is one line of the migration report.
type Note struct {
	Level  Level  `json:"level"`
	Domain string `json:"domain,omitempty"`
	Key    string `json:"key,omitempty"`
	Msg    string `json:"message"`
}

// Plan is the result of mapping: what the migration writes, and the
// report.
type Plan struct {
	Server  model.Server                       `json:"server"`
	Domains map[model.Domain]model.Settings    `json:"domains"`
	Rules   map[model.Domain]render.AdminRules `json:"rules,omitempty"`
	// UserAdminINI is the php.ini list (php_admin_ini) to set on each
	// user's layer; Apply merges it into the layer, per directive.
	UserAdminINI map[model.User][]model.INIEntry `json:"user_php_admin_ini,omitempty"`
	Notes        []Note                          `json:"notes"`
	counts       map[Level]int
	// client is set while values of a client file are mapped: what a
	// cPanel user wrote can only make its own domain fall back, never stop
	// the migration, so errors become warnings.
	client bool
}

// Count returns how many notes have level l.
func (p *Plan) Count(l Level) int { return p.counts[l] }

func (p *Plan) note(l Level, dom, key, format string, a ...any) {
	if p.client && l == LevelError {
		l = LevelWarning
	}
	// Domain names, keys and messages may carry text from files a cPanel
	// user controls: no control characters reach the report.
	p.Notes = append(p.Notes, Note{Level: l, Domain: clean(dom), Key: clean(key), Msg: clean(fmt.Sprintf(format, a...))})
	if p.counts == nil {
		p.counts = map[Level]int{}
	}
	p.counts[l]++
}

// Accounts are the cPanel accounts and the primary names of their domains.
type Accounts map[model.User][]model.Domain

// Owners returns the owner of every domain of the accounts, for Read.
func (a Accounts) Owners() Owners {
	o := Owners{}
	for u, doms := range a {
		for _, d := range doms {
			o[string(d)] = string(u)
		}
	}
	return o
}

// Map turns the Cpnginx data into settings of the plugin. srv is the
// plugin's current server layer and existing its current domain layers;
// the migrated values are set on copies.
func Map(d *Data, accounts Accounts, srv model.Server, existing map[model.Domain]model.Settings) *Plan {
	p := &Plan{
		Server:  srv,
		Domains: map[model.Domain]model.Settings{},
		Rules:   map[model.Domain]render.AdminRules{},

		UserAdminINI: map[model.User][]model.INIEntry{},
	}
	for _, pr := range d.Problems {
		p.note(LevelError, "", "", "not read: %s", pr)
	}
	if d.Skipped > 0 {
		p.note(LevelInfo, "", "", "%d client files skipped: not named after a domain of the account whose home they are in", d.Skipped)
	}
	owner := map[string]model.User{}
	for u, doms := range accounts {
		for _, dom := range doms {
			owner[string(dom)] = u
		}
	}
	p.mapServer(d)
	p.mapPHPINI(d, accounts)
	defaultMode := p.serverMode(d)

	names := make([]string, 0, len(owner))
	for n := range owner {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		p.mapDomain(d, model.Domain(n), owner[n], defaultMode, existing)
	}
	unknown := map[string]bool{}
	for _, src := range []map[string]bool{keys(d.Admin), keys(d.Client), keys(d.Rules)} {
		for n := range src {
			if _, ok := owner[n]; !ok {
				unknown[n] = true
			}
		}
	}
	for _, n := range slices.Sorted(maps.Keys(unknown)) {
		if addon, ok := d.ServiceNames[n]; ok {
			p.note(LevelInfo, n, "", "has Cpnginx settings but is the service name of addon domain %s, not a domain of its own; its settings are not moved (the addon domain's are)", addon)
			continue
		}
		p.note(LevelInfo, n, "", "has Cpnginx settings but is not a domain in cPanel; skipped")
	}
	if err := p.Server.Validate(); err != nil {
		p.note(LevelError, "", "", "server settings: %v", err)
	}
	return p
}

// mapPHPINI moves the php.ini values of the server (fpmini.json) and of
// the users (<user>.fpm.json) into the admin's php.ini list of the
// server and user layers (PHP-3). On the test server Cpnginx 13.7 wrote
// the server values into its PHP-FPM pools so that a site could not change
// them with ini_set, which is what php_admin_ini does; the user values
// were not seen in the pools (docs/discovery/cpnginx-settings.md). The
// user values are moved anyway, with a warning: the admin set them for
// that user (customer decision 89, 9 December 2026).
func (p *Plan) mapPHPINI(d *Data, accounts Accounts) {
	if len(d.ServerINI) > 0 {
		list := p.iniEntries(d.ServerINI, LevelError, "fpmini.json")
		if len(list) > 0 {
			srv := &p.Server.Defaults.PHPSettings
			var cur []model.INIEntry
			if srv.AdminINI != nil {
				cur = *srv.AdminINI
			}
			merged := mergeINI(cur, list)
			if len(merged) > model.MaxINIEntries {
				p.note(LevelError, "", "fpmini.json", "%d server php.ini entries with the plugin's own; more than %d, not moved", len(merged), model.MaxINIEntries)
			} else {
				srv.AdminINI = &merged
				p.note(LevelInfo, "", "fpmini.json", "%d server php.ini values moved to the server's php_admin_ini; they apply to PHP of domains in nginx mode, as in Cpnginx", len(list))
			}
		}
	}
	users := make([]string, 0, len(d.UserINI)+len(d.UserINIProblems))
	for u := range d.UserINI {
		users = append(users, u)
	}
	for u := range d.UserINIProblems {
		users = append(users, u)
	}
	slices.Sort(users)
	userLayer := p.Server.AccessFor(model.FieldPHPAdminINI)
	for _, u := range users {
		key := u + ".fpm.json"
		if _, ok := accounts[model.User(u)]; !ok {
			p.note(LevelInfo, "", key, "php.ini values of %q, which is not a cPanel account; skipped", u)
			continue
		}
		if pr, ok := d.UserINIProblems[u]; ok {
			p.note(LevelWarning, "", key, "not read, so the php.ini values of user %q are not moved: %s", u, pr)
			continue
		}
		// The page saves its whole form: values equal to the server's are
		// left to the server layer, so a later server change reaches the
		// user.
		own := map[string]string{}
		for k, v := range d.UserINI[u] {
			if sv, ok := d.ServerINI[k]; !ok || strings.TrimSpace(sv) != strings.TrimSpace(v) {
				own[k] = v
			}
		}
		list := p.iniEntries(own, LevelWarning, key)
		if len(list) == 0 {
			if len(own) == 0 && len(d.UserINI[u]) > 0 {
				p.note(LevelInfo, "", key, "php.ini values of user %q are those of the server; nothing of the user's own to move", u)
			}
			continue
		}
		p.UserAdminINI[model.User(u)] = list
		p.note(LevelWarning, "", key, "%d php.ini values of user %q that differ from the server's moved to the user's php_admin_ini (%s); Cpnginx 13.7 did not apply such values on the test server, so PHP of this user's domains in nginx mode may change", len(list), u, iniNames(list))
		if userLayer != model.AccessAdmin && userLayer != model.AccessClient {
			p.note(LevelWarning, "", key, "php_admin_ini is set on the server layer only (access %q), so the values of user %q have no effect", userLayer, u)
		}
	}
}

// iniEntries turns php.ini values into entries sorted by directive. A
// value the plugin cannot write is reported at level l and left out.
func (p *Plan) iniEntries(m map[string]string, l Level, key string) []model.INIEntry {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	var out []model.INIEntry
	for _, n := range names {
		e := model.INIEntry(n + "=" + strings.TrimSpace(m[n]))
		if err := e.Validate(); err != nil {
			p.note(l, "", key, "php.ini value %q not moved: %v", short(n), err)
			continue
		}
		out = append(out, e)
	}
	return out
}

// iniNames lists the directives of list, comma-separated.
func iniNames(list []model.INIEntry) string {
	names := make([]string, len(list))
	for i, e := range list {
		n, _ := e.Split()
		names[i] = string(n)
	}
	return strings.Join(names, ", ")
}

// mergeINI returns cur with the directives of add set to add's values:
// entries of cur for other directives are kept (PHP-3 merges per
// directive).
func mergeINI(cur, add []model.INIEntry) []model.INIEntry {
	set := map[model.ININame]bool{}
	for _, e := range add {
		n, _ := e.Split()
		set[n] = true
	}
	out := make([]model.INIEntry, 0, len(cur)+len(add))
	for _, e := range cur {
		if n, _ := e.Split(); !set[n] {
			out = append(out, e)
		}
	}
	return append(out, add...)
}

// ErrPHPNotSetUp is what the check given to CheckPHP returns for a
// version that is not set up for nginx mode.
var ErrPHPNotSetUp = errors.New("not set up")

// CheckPHP reports the PHP versions that domains in nginx mode get from
// the plan, with their accounts' existing settings, but that rebuild
// cannot use (PHP-2): versions that are not set up yet, which "php add"
// sets up, and names that are no PHP version of nginx mode. check returns
// nil for a usable version and ErrPHPNotSetUp for one that is not set up;
// checkErr, when not nil, says why no version could be checked. A domain
// without a version from any layer uses the version MultiPHP gives it,
// which is not known here.
func (p *Plan) CheckPHP(accounts Accounts, users map[model.User]model.Settings, check func(model.PHPVersion) error, checkErr error) {
	type problem struct {
		v      model.PHPVersion
		reason string
	}
	owner := map[model.Domain]model.User{}
	for u, doms := range accounts {
		for _, d := range doms {
			owner[d] = u
		}
	}
	bad := map[problem][]string{}
	for dom, s := range p.Domains {
		e := model.Resolve(p.Server, users[owner[dom]], s)
		v := e.PHPVersion.Value
		if e.Mode.Value != model.ModeNginx || v == "" {
			continue
		}
		if checkErr != nil {
			bad[problem{v, ""}] = append(bad[problem{v, ""}], string(dom))
			continue
		}
		err := check(v)
		switch {
		case err == nil:
			continue
		case errors.Is(err, ErrPHPNotSetUp):
			bad[problem{v, ErrPHPNotSetUp.Error()}] = append(bad[problem{v, ErrPHPNotSetUp.Error()}], string(dom))
		default:
			bad[problem{v, err.Error()}] = append(bad[problem{v, err.Error()}], string(dom))
		}
	}
	if checkErr != nil && len(bad) > 0 {
		p.note(LevelWarning, "", "PHP_FPM", "PHP versions of domains in nginx mode not checked: %v", checkErr)
		return
	}
	keys := slices.SortedFunc(maps.Keys(bad), func(a, b problem) int {
		return strings.Compare(string(a.v)+"\x00"+a.reason, string(b.v)+"\x00"+b.reason)
	})
	for _, k := range keys {
		doms := bad[k]
		slices.Sort(doms)
		list := strings.Join(doms, ", ")
		if k.reason == ErrPHPNotSetUp.Error() {
			p.note(LevelWarning, "", "PHP_FPM", "%s is not set up for nginx mode; rebuild cannot apply %s until \"%s php add %s\" sets it up", k.v, list, product.Name, k.v)
			continue
		}
		p.note(LevelWarning, "", "PHP_FPM", "%s cannot be used in nginx mode (%s); rebuild cannot apply %s until another version is set", k.v, k.reason, list)
	}
}

func keys[V any](m map[string]V) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func parseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "on", "yes", "true":
		return true, true
	case "0", "off", "no", "false", "":
		return false, true
	}
	return false, false
}

// seconds parses "5s", "5" or "1m" into seconds.
func seconds(s string) (int, bool) {
	s = strings.TrimSpace(s)
	mult := 1
	switch {
	case strings.HasSuffix(s, "s"):
		s = strings.TrimSuffix(s, "s")
	case strings.HasSuffix(s, "m"):
		s, mult = strings.TrimSuffix(s, "m"), 60
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 86400/mult {
		return 0, false
	}
	return n * mult, true
}

func ptr[T any](v T) *T { return &v }

// boolKey sets *dst from a switch; a bad value is reported.
func (p *Plan) boolKey(v Values, dom, key string, dst **bool) bool {
	s, ok := v.get(key)
	if !ok {
		return false
	}
	b, ok := parseBool(s)
	if !ok {
		p.note(LevelError, dom, key, "value %q is not on or off; not moved", short(s))
		return false
	}
	*dst = ptr(b)
	return true
}

// clean replaces control characters, so text from files cannot add lines
// to the report or control a terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// short keeps report values short and printable whatever a file holds.
func short(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 60 {
		s = s[:60] + "..."
	}
	return s
}

func (p *Plan) mapServer(d *Data) {
	st, fw := d.Settings, d.Firewall
	srv := &p.Server

	// Cache (C-1 to C-5, docs/cache.md "Not done yet").
	p.boolKey(st, "", "PROXY_CACHE", &srv.Cache.Proxy)
	p.boolKey(st, "", "FASTCGI_CACHE", &srv.Cache.FastCGI)
	cs := &srv.Defaults.CacheSettings
	if s, ok := st.get("PROXY_CACHE_VALID"); ok {
		if t := model.CacheTime(s); t.Validate() == nil {
			cs.Valid = &t
		} else {
			p.note(LevelError, "", "PROXY_CACHE_VALID", "value %q is not a time; not moved", short(s))
		}
	}
	if s, ok := st.get("PROXY_CACHE_MIN_USES"); ok {
		if n, err := strconv.Atoi(s); err == nil && n >= 1 {
			cs.MinUses = &n
		} else {
			p.note(LevelError, "", "PROXY_CACHE_MIN_USES", "value %q is not a positive number; not moved", short(s))
		}
	}
	p.boolKey(st, "", "PROXY_CACHE_LOCK", &cs.Lock)
	p.boolKey(st, "", "PROXY_CACHE_REVALIDATE", &cs.Revalidate)
	p.boolKey(st, "", "PROXY_CACHE_USE_STALE", &cs.UseStale)
	for _, k := range []string{"VALID", "MIN_USES", "LOCK", "REVALIDATE", "USE_STALE"} {
		a, aok := st.get("PROXY_CACHE_" + k)
		b, bok := st.get("FASTCGI_CACHE_" + k)
		if bok && (!aok || !sameSetting(a, b)) {
			p.note(LevelWarning, "", "FASTCGI_CACHE_"+k,
				"the plugin has one value for both caches; the proxy cache value %q is used, not %q", short(a), short(b))
		}
	}

	// Firewall, server part (S-5, S-6; docs/firewall.md).
	f := &srv.Firewall
	if s, ok := fw.get("LIMIT_REQ_PERCLIENTIP"); ok {
		p.rate(s, "LIMIT_REQ_PERCLIENTIP", &f.ReqIPRate)
	}
	if s, ok := fw.get("LIMIT_REQ_PERVIRTUALSERVER"); ok {
		p.rate(s, "LIMIT_REQ_PERVIRTUALSERVER", &f.ReqHostRate)
	}
	for _, t := range []struct {
		key string
		dst **int
	}{
		{"CLIENT_HEADER_TIMEOUT", &f.ClientHeaderTimeout},
		{"CLIENT_BODY_TIMEOUT", &f.ClientBodyTimeout},
		{"KEEPALIVE_TIMEOUT", &f.KeepaliveTimeout},
	} {
		if s, ok := fw.get(t.key); ok {
			if n, ok := seconds(s); ok {
				*t.dst = ptr(n)
			} else {
				p.note(LevelError, "", t.key, "value %q is not a time; not moved", short(s))
			}
		}
	}
	if s, ok := fw.get("KEEPALIVE_REQUEST"); ok {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			f.KeepaliveRequests = ptr(n)
		} else {
			p.note(LevelError, "", "KEEPALIVE_REQUEST", "value %q is not a number; not moved", short(s))
		}
	}
	if len(d.Deny) > 0 {
		f.Deny = nil // the list of Cpnginx replaces the plugin's, so a second run gives the same result
	}
	seen := map[model.IPBlock]bool{}
	for _, raw := range d.Deny {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			p.note(LevelError, "", "deny.json", "entry %s has an unknown format; not moved", short(string(raw)))
			continue
		}
		b, err := model.ParseIPBlock(s)
		if err != nil {
			p.note(LevelError, "", "deny.json", "entry %q: %v; not moved", short(s), err)
			continue
		}
		if seen[b] {
			continue
		}
		seen[b] = true
		if f.Deny == nil {
			f.Deny = &[]model.IPBlock{}
		}
		*f.Deny = append(*f.Deny, b)
	}

	// Firewall switches: server defaults of the domain settings.
	p.firewallSwitches(fw, "", &srv.Defaults.FirewallSettings, fw)
	// Site features (U-5, U-8): server defaults of the domain settings.
	p.siteSwitches(st, "", &srv.Defaults.SiteSettings)
	p.hotlinkNote("", srv.Defaults.Hotlink)
	p.userdir(st, "", &srv.Defaults.SiteSettings)
	// Body limit and proxy values (U-2), SSL protocols (M-1).
	p.tuningKeys(st, "", &srv.Defaults.TuningSettings)
	p.checkTuning("", model.Resolve(*srv, model.Settings{}, model.Settings{}).Tuning)
	if b := srv.Defaults.ProxyBuffering; b != nil && !*b && srv.Cache.Proxy != nil && *srv.Cache.Proxy {
		p.note(LevelWarning, "", "PROXY_BUFFERING", "off: nginx does not use the proxy cache without buffering, so the cache stays off for domains that keep this value")
	}
	p.sslProtocols(st, &srv.TLS)
	p.staticFiles(st, &srv.Site)
	// ModSecurity (S-2): on in Cpnginx's server settings means allowed and
	// on for domains without a value of their own (decision 42).
	if p.boolKey(st, "", "MOD_SECURITY", &srv.Defaults.ModSec) && *srv.Defaults.ModSec {
		srv.ModSecurity.Enabled = ptr(true)
		p.note(LevelWarning, "", "MOD_SECURITY", "on in Cpnginx: allowed on the server and on by default; %s", modsecNote)
	}
	p.unsupported(st, fw, "")
}

// eqBool reports whether a and b mean the same, an unset value meaning
// off.
func eqBool(a, b *bool) bool { return (a != nil && *a) == (b != nil && *b) }

// modsecNote is the part of the ModSecurity notes about the rule set.
const modsecNote = "install the OWASP CRS with \"modsecurity crs install\", until then ModSecurity stays off; Cpnginx's own rule set and rule exclusions are not moved"

// sameSetting compares two Cpnginx values the way they mean.
func sameSetting(a, b string) bool {
	if x, ok := parseBool(a); ok {
		if y, ok := parseBool(b); ok {
			return x == y
		}
	}
	return a == b
}

func (p *Plan) rate(s, key string, dst **model.Rate) {
	// Cpnginx stores a number; its form labels it per second
	// (docs/discovery/cpnginx-settings.md: assumption).
	r := model.Rate(s + "r/s")
	if r.Validate() != nil {
		p.note(LevelError, "", key, "value %q is not a request rate; not moved", short(s))
		return
	}
	*dst = &r
}

// firewallSwitches maps the on/off switches of v into fs. srv are the
// server's firewall values, for the limits behind the switches.
func (p *Plan) firewallSwitches(v Values, dom string, fs *model.FirewallSettings, srv Values) {
	if s, ok := v.get("REQ_MODULE"); ok {
		if b, ok := parseBool(s); ok {
			fs.ReqIP, fs.ReqHost = ptr(b), ptr(b)
		}
	}
	if s, ok := v.get("LIMIT_CONN"); ok {
		if b, ok := parseBool(s); ok {
			ip, host := 0, 0
			var e1, e2 error
			if b {
				ip, e1 = strconv.Atoi(get(srv, "LIMIT_CONN_PERCLIENTIP"))
				host, e2 = strconv.Atoi(get(srv, "LIMIT_CONN_PERVIRTUALSERVER"))
			}
			if e1 != nil || e2 != nil || ip < 0 || host < 0 {
				p.note(LevelError, dom, "LIMIT_CONN", "the connection limits are not numbers; not moved")
			} else {
				fs.ConnIP, fs.ConnHost = ptr(ip), ptr(host)
			}
		}
	}
	p.boolKey(v, dom, "USER_AGENT_ATTACK_PROTECTION", &fs.BadUA)
	p.boolKey(v, dom, "SCANNER_ATTACK_PROTECTION", &fs.Scanners)
	p.boolKey(v, dom, "PROTECT_SQL_INJECTION", &fs.SQLi)
	p.boolKey(v, dom, "PROTECT_FILE_INJECT", &fs.FileInj)
	p.boolKey(v, dom, "REFERRER_SPAM_PROTECHTION", &fs.RefererSpam) // spelled so by Cpnginx
	// Cpnginx sends "X-XSS-Protection: 1; mode=block" when it is on
	// (docs/discovery/cpnginx-behaviour.md).
	p.boolKey(v, dom, "XSS_PROTECTION", &fs.XSSHeader)
	var frame *bool
	if p.boolKey(v, dom, "XFRAME_ATTACK_PROTECTION", &frame) {
		// Cpnginx sends "X-Frame-Options: SAMEORIGIN" when it is on
		// (docs/discovery/cpnginx-behaviour.md).
		o := model.FrameOff
		if *frame {
			o = model.FrameSameOrigin
		}
		fs.FrameOptions = &o
	}
}

// siteSwitches maps the site features of v into ss (U-5, U-8).
func (p *Plan) siteSwitches(v Values, dom string, ss *model.SiteSettings) {
	p.boolKey(v, dom, "DIRECTORY_LIST", &ss.Autoindex)
	p.boolKey(v, dom, "HOT_LINK_PROTECTION", &ss.Hotlink)
	p.boolKey(v, dom, "HTTPS_REDIRECTION", &ss.HTTPSRedirect)
	p.boolKey(v, dom, "MOD_MP4", &ss.MP4)
	p.boolKey(v, dom, "MOD_FLV", &ss.FLV)
	if s, ok := v.get("WWW_REDIRECTION"); ok {
		// The three values of Cpnginx's domain form, as Cpnginx 13.7 stores
		// them (docs/discovery/cpnginx-settings.md): "nontowww" redirected
		// the bare name to www, "wwwtonon" the www name to the bare one.
		// Anything else is reported, not guessed.
		if w, ok := wwwRedirect(s); ok {
			ss.WWWRedirect = ptr(w)
		} else {
			p.note(LevelError, dom, "WWW_REDIRECTION", "value %q is not known to the migration; not moved, set www_redirect (to_bare or to_www) by hand", short(s))
		}
	}
}

// wwwRedirect maps a WWW_REDIRECTION value of Cpnginx to the plugin's.
// "none" is matched loosely, as before, since it can only turn a redirect
// off; the redirecting values only as Cpnginx stores them, so a hand-edited
// spelling that Cpnginx may not have honoured does not add a redirect.
func wwwRedirect(s string) (model.WWWRedirect, bool) {
	switch {
	case s == "" || strings.ToLower(strings.TrimSpace(s)) == "none":
		return model.WWWNone, true
	case s == "nontowww":
		return model.WWWToWWW, true
	case s == "wwwtonon":
		return model.WWWToBare, true
	}
	return "", false
}

// tuningKeyNames are the Cpnginx keys of the body limit and proxy values.
var tuningKeyNames = []string{
	"MAX_BODY_SIZE", "BODY_BUFFER_SIZE", "PROXY_BUFFERING", "PROXY_CONNECT_TIMEOUT", "PROXY_SEND_TIMEOUT",
	"PROXY_READ_TIMEOUT", "PROXY_BUFFER_SIZE", "PROXY_BUFFERS", "PROXY_BUSY_BUFFERS_SIZE",
	"PROXY_TEMP_FILE_WRITE_SIZE", "PROXY_HTTP_VERSION",
}

// tuningKeys maps the body limit and proxy values of v into ts (U-2).
// Cpnginx writes nginx's own syntax (docs/discovery/cpnginx-settings.md).
func (p *Plan) tuningKeys(v Values, dom string, ts *model.TuningSettings) {
	size := func(key string, dst **model.Size, positive bool) {
		s, ok := v.get(key)
		if !ok {
			return
		}
		z := model.Size(strings.ToLower(strings.TrimSpace(s)))
		n, err := z.Bytes()
		if err != nil || positive && n == 0 {
			p.note(LevelError, dom, key, "value %q is not a size; not moved", short(s))
			return
		}
		*dst = &z
	}
	secs := func(key string, dst **int) {
		s, ok := v.get(key)
		if !ok {
			return
		}
		n, ok := seconds(s)
		if !ok || n < 1 || n > model.MaxProxyTimeout {
			p.note(LevelError, dom, key, "value %q is not a time of 1 second to 1 day; not moved", short(s))
			return
		}
		*dst = &n
	}
	size("MAX_BODY_SIZE", &ts.MaxBodySize, false)
	size("BODY_BUFFER_SIZE", &ts.BodyBufferSize, true)
	p.boolKey(v, dom, "PROXY_BUFFERING", &ts.ProxyBuffering)
	secs("PROXY_CONNECT_TIMEOUT", &ts.ProxyConnTimeout)
	secs("PROXY_SEND_TIMEOUT", &ts.ProxySendTimeout)
	secs("PROXY_READ_TIMEOUT", &ts.ProxyReadTimeout)
	size("PROXY_BUFFER_SIZE", &ts.ProxyBufferSize, true)
	size("PROXY_BUSY_BUFFERS_SIZE", &ts.ProxyBusyBuffers, true)
	size("PROXY_TEMP_FILE_WRITE_SIZE", &ts.ProxyTempFileSize, true)
	if s, ok := v.get("PROXY_BUFFERS"); ok {
		b := model.Buffers(strings.ToLower(strings.Join(strings.Fields(s), " ")))
		if b.Validate() != nil {
			p.note(LevelError, dom, "PROXY_BUFFERS", "value %q is not \"<count> <size>\"; not moved", short(s))
		} else {
			ts.ProxyBuffers = &b
		}
	}
	if s, ok := v.get("PROXY_HTTP_VERSION"); ok {
		hv := model.HTTPVersion(strings.TrimSpace(s))
		if hv.Validate() != nil {
			p.note(LevelError, dom, "PROXY_HTTP_VERSION", "value %q is not 1.0 or 1.1; not moved", short(s))
		} else {
			ts.ProxyHTTPVersion = &hv
		}
	}
	if s, ok := v.get("PROXY_SET_HEADER_CONNECTION"); ok && !sameSetting(s, "0") {
		p.note(LevelInfo, dom, "PROXY_SET_HEADER_CONNECTION", "%q in Cpnginx; the plugin always sets Connection for the WebSocket upgrade (snippets/proxy.conf)", short(s))
	}
}

// checkTuning reports resolved buffer sizes that do not fit together as
// nginx requires; the domain or server would fail nginx -t.
func (p *Plan) checkTuning(dom string, e model.TuningEffective) {
	if err := e.Validate(); err != nil {
		p.note(LevelError, dom, "PROXY_BUFFERS", "the proxy buffer sizes do not fit together: %v; fix them in the plugin's settings", err)
	}
}

// sslProtocols maps SSL_PROTOCOLS into the server's TLS settings (M-1).
// TLS 1.0 and 1.1 are kept: the generator lowers OpenSSL's security level
// for them (customer, 29.11.2026).
func (p *Plan) sslProtocols(v Values, t *model.ServerTLS) {
	s, ok := v.get("SSL_PROTOCOLS")
	if !ok {
		return
	}
	var list []model.TLSProtocol
	for _, f := range strings.Fields(s) {
		pr := model.TLSProtocol(f)
		if pr.Validate() != nil {
			p.note(LevelError, "", "SSL_PROTOCOLS", "protocol %q is not supported; the protocols are not moved", short(f))
			return
		}
		if !slices.Contains(list, pr) {
			list = append(list, pr)
		}
	}
	if len(list) == 0 {
		p.note(LevelError, "", "SSL_PROTOCOLS", "empty; the protocols are not moved")
		return
	}
	t.Protocols = &list
	if slices.ContainsFunc(list, model.TLSProtocol.Legacy) {
		p.note(LevelWarning, "", "SSL_PROTOCOLS", "%q moved; TLS 1.0 and 1.1 need OpenSSL's security level 0, which the plugin sets for the whole server (weaker keys and SHA-1 signatures are then accepted for every protocol)", short(s))
	}
	if !slices.Contains(list, model.TLSv13) {
		p.note(LevelWarning, "", "SSL_PROTOCOLS", "no TLSv1.3: HTTP/3 is turned off")
	}
}

// staticFiles maps STATIC_FILES, the extensions nginx serves itself in
// hybrid mode, into the server's static list (M-7): extensions joined by
// "|" (docs/discovery/cpnginx-settings.md). Letters are lower-cased and a
// leading dot is removed; an extension the plugin cannot take is left out
// with an error, and an empty result is not moved. The list replaces the
// plugin's, so a second run gives the same result.
func (p *Plan) staticFiles(v Values, site *model.ServerSite) {
	s, ok := v.get("STATIC_FILES")
	if !ok {
		return
	}
	entries := staticEntries(s)
	if len(entries) == 0 {
		// What Cpnginx does with an empty list is not documented.
		p.note(LevelWarning, "", "STATIC_FILES", "empty in Cpnginx; the plugin's list is kept (set site.static_extensions to [] to have Apache serve every file of hybrid domains)")
		return
	}
	var list []model.Extension
	seen := map[model.Extension]bool{}
	for _, f := range entries {
		e := model.Extension(f)
		if err := e.Validate(); err != nil {
			p.note(LevelError, "", "STATIC_FILES", "extension %q: %v; left out", short(f), err)
			continue
		}
		if !seen[e] {
			seen[e] = true
			list = append(list, e)
		}
	}
	if len(list) == 0 {
		p.note(LevelError, "", "STATIC_FILES", "no usable extension; the plugin's list is kept")
		return
	}
	if len(list) > model.MaxStaticExtensions {
		p.note(LevelError, "", "STATIC_FILES", "%d extensions, more than %d; the plugin's list is kept", len(list), model.MaxStaticExtensions)
		return
	}
	site.StaticExtensions = &list
	p.note(LevelInfo, "", "STATIC_FILES", "moved: nginx serves %d extensions itself in hybrid mode (site.static_extensions in the server file)", len(list))
}

// staticEntries splits a STATIC_FILES value into its non-empty entries,
// lower-cased and without a leading dot.
func staticEntries(s string) []string {
	var out []string
	for _, f := range strings.Split(s, "|") {
		if f = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f)), "."); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// userdir maps USERDIR_STATUS (admin's file and server, U-5).
func (p *Plan) userdir(v Values, dom string, ss *model.SiteSettings) {
	if p.boolKey(v, dom, "USERDIR_STATUS", &ss.Userdir) && *ss.Userdir {
		p.note(LevelInfo, dom, "USERDIR_STATUS", "moved; in proxy and hybrid mode Apache's mod_userdir decides as before, in nginx mode only the domain owner's /~<user>/ is served (customer, 29.11.2026)")
	}
}

// hotlinkNote says which files the plugin's hotlink protection guards:
// Cpnginx's list is not documented.
func (p *Plan) hotlinkNote(dom string, on *bool) {
	if on == nil || !*on {
		return
	}
	exts := p.Server.Site.Values().HotlinkExtensions
	list := make([]string, len(exts))
	for i, e := range exts {
		list[i] = string(e)
	}
	p.note(LevelInfo, dom, "HOT_LINK_PROTECTION", "moved; the plugin guards files with the extensions %s (site.hotlink_extensions in the server file); Cpnginx's list is not documented", strings.Join(list, ", "))
}

// diffSite keeps the values of ss that differ from the defaults def.
func diffSite(def, ss model.SiteSettings) model.SiteSettings {
	var out model.SiteSettings
	setIf := func(d, v *bool, dst **bool) {
		if v != nil && (d == nil || *d != *v) {
			*dst = v
		}
	}
	setIf(def.Autoindex, ss.Autoindex, &out.Autoindex)
	setIf(def.Hotlink, ss.Hotlink, &out.Hotlink)
	setIf(def.HTTPSRedirect, ss.HTTPSRedirect, &out.HTTPSRedirect)
	setIf(def.MP4, ss.MP4, &out.MP4)
	setIf(def.FLV, ss.FLV, &out.FLV)
	if ss.WWWRedirect != nil && (def.WWWRedirect == nil || *def.WWWRedirect != *ss.WWWRedirect) {
		out.WWWRedirect = ss.WWWRedirect
	}
	return out
}

func get(v Values, key string) string {
	s, _ := v.get(key)
	return s
}

// Cpnginx switches without an equivalent in the plugin. Reported when on.
var noEquivalent = map[string]string{
	"PROTECT_COMMON_EXPLOITS": "no equivalent filter in the plugin",
	"RANGE_PROTECTION":        "Cpnginx's limit is not documented; set fw_max_ranges by hand if needed",
	"HTTP_METHOD_ENABLE":      "Cpnginx's method list is not documented; set fw_methods by hand if needed",
	"SLOWLORIS_DOS":           "the plugin has the timeouts, not a separate switch",
	"SYMLINK_ATTACK":          "no equivalent in the plugin yet",
}

// Settings the plugin does not have yet. Reported when their value differs
// from the plugin's behaviour.
var notYet = []struct {
	key, off, why string
	level         Level
}{}

// unsupported reports the values of v (and the firewall switches of fw)
// the plugin cannot represent. For a domain, v holds only the values that
// differ from the server's, so each difference is reported once.
func (p *Plan) unsupported(v, fw Values, dom string) {
	for _, key := range sortedKeys(noEquivalent) {
		if s, ok := fw.get(key); ok {
			if b, ok := parseBool(s); ok && b {
				p.note(LevelWarning, dom, key, "on in Cpnginx; %s", noEquivalent[key])
			}
		}
	}
	for _, n := range notYet {
		if s, ok := v.get(n.key); ok && !sameSetting(s, n.off) {
			p.note(n.level, dom, n.key, "%q in Cpnginx; %s", short(s), n.why)
		}
	}
	if s, ok := v.get("HTTP2"); ok && sameSetting(s, "0") {
		p.note(LevelWarning, dom, "HTTP2", "off in Cpnginx; the plugin always offers HTTP/2")
	}
	if s, ok := v.get("HTTP3"); ok && sameSetting(s, "0") {
		p.note(LevelInfo, dom, "HTTP3", "off in Cpnginx; the plugin offers HTTP/3")
	}
	if s, ok := v.get("APPS"); ok && s != "none" && s != "" {
		p.note(LevelWarning, dom, "APPS", "Cpnginx default application template %q is not moved", short(s))
	}
	if s, ok := v.get("STATIC_FILES"); ok && dom != "" {
		// Cpnginx keeps the list in its server settings; a domain value is
		// not documented, and the plugin has a server list only.
		p.note(LevelWarning, dom, "STATIC_FILES", "Cpnginx has %d extensions for this domain; the plugin has one list for the server (site.static_extensions), which this domain uses", len(staticEntries(s)))
	}
	if dom == "" {
		if s, ok := v.get("PHP_FPM"); ok {
			p.note(LevelInfo, "", "PHP_FPM", "Cpnginx default PHP %q is used for domains in nginx mode without their own version", short(normalizePHP(s)))
		}
	}
}

// serverMode is the mode of domains without their own Cpnginx file.
func (p *Plan) serverMode(d *Data) string {
	if s, ok := d.Settings.get("WEB_SERVER"); ok {
		switch {
		case s == "proxy" || s == "hybrid" || s == "nginx", d.Templates[s] == "apps":
			return s
		}
		p.note(LevelError, "", "WEB_SERVER", "server default template %q is not a mode or an application template; hybrid is used for domains without their own file", short(s))
		return "hybrid"
	}
	p.note(LevelWarning, "", "WEB_SERVER", "no server default mode in Cpnginx; hybrid is assumed")
	return "hybrid"
}

// Templates of group "custom" that the customer's billing uses as domain
// states (SPEC U-14 to U-16). The mode under them is not stored by
// Cpnginx; they get hybrid mode, what the billing sets when it lifts them
// (customer decision, 28 November 2026).
var stateTemplates = map[string]func(*model.DomainState){
	"req_limit": func(s *model.DomainState) { s.RequestLimited = ptr(true) },
	"suspend":   func(s *model.DomainState) { s.Blocked = ptr(true) },
}

func (p *Plan) mapDomain(d *Data, dom model.Domain, u model.User, defaultMode string, existing map[model.Domain]model.Settings) {
	n := string(dom)
	for _, msg := range d.DomainProblems[n] {
		p.note(LevelWarning, n, "", "%s", msg)
	}
	client := Values{}
	if cf, ok := d.Client[n]; ok && cf.User == string(u) {
		client = cf.Values
	}
	var st model.Settings

	p.client = true
	// Mode (M-3, T-4). The client part holds a template name.
	tmpl, own := client.get("WEB_SERVER")
	if !own {
		tmpl = defaultMode
	}
	mode, app, state := p.template(d, n, tmpl)
	st.Mode = &mode
	if app != nil {
		st.AppTemplate = app
	}
	if state != nil {
		state(&st.DomainState)
	}
	if !own {
		p.note(LevelInfo, n, "WEB_SERVER", "no mode in its own Cpnginx settings; the server default %q is used", short(tmpl))
	}

	// PHP version, only meaningful in nginx mode (PHP-1); the server
	// default applies when the domain has none.
	php, ownPHP := client.get("PHP_FPM")
	if !ownPHP {
		php, ownPHP = d.Settings.get("PHP_FPM")
		p.client = false // a bad server value is root's error
	}
	if ownPHP && mode == model.ModeNginx {
		v := normalizePHP(php)
		if pv, err := model.ParsePHPVersion(v); err != nil {
			p.note(LevelError, n, "PHP_FPM", "value %q: %v; not moved", short(php), err)
		} else {
			st.PHPVersion = &pv
			if len(d.PHPVersions) > 0 && v == d.PHPVersions[0] {
				p.note(LevelWarning, n, "PHP_FPM", "%s is the first version in Cpnginx's list; its form may have stored it without the admin choosing it", v)
			}
		}
	}

	p.client = true

	// Cache of the domain's mode (C-2).
	cacheKey, allowed := "PROXY_CACHE", p.Server.Cache.Proxy
	if mode == model.ModeNginx {
		cacheKey, allowed = "FASTCGI_CACHE", p.Server.Cache.FastCGI
	}
	var cache *bool
	if p.boolKey(client, n, cacheKey, &cache) && *cache {
		st.Cache = cache
		if allowed == nil || !*allowed {
			p.note(LevelWarning, n, cacheKey, "on for the domain but not allowed on the server; stays off until the server allows it")
		}
	}

	// ModSecurity of the domain (S-2), when it differs from the server's.
	// A domain with it on keeps it on: the server switch is set as well.
	var ms *bool
	if p.boolKey(client, n, "MOD_SECURITY", &ms) && !eqBool(ms, p.Server.Defaults.ModSec) {
		st.ModSec = ms
		if *ms && !p.Server.ModSecurity.Allowed() {
			p.Server.ModSecurity.Enabled = ptr(true)
			p.note(LevelWarning, n, "MOD_SECURITY", "on for the domain in Cpnginx: ModSecurity is allowed on the server, off for domains without a value of their own; %s", modsecNote)
		}
	}

	// Tuning values are the admin's (U-2): in the client's file they are
	// ignored, and reported, since Cpnginx does not write them there.
	for _, k := range tuningKeyNames {
		if _, ok := client.get(k); ok {
			p.note(LevelWarning, n, k, "found in the client's own file, where Cpnginx does not keep it; ignored")
		}
	}

	// Firewall switches: only those that differ from the server defaults.
	var fs model.FirewallSettings
	p.firewallSwitches(client, n, &fs, d.Firewall)
	st.FirewallSettings = diffFirewall(p.Server.Defaults.FirewallSettings, fs)
	// Site features: likewise.
	var ss model.SiteSettings
	p.siteSwitches(client, n, &ss)
	st.SiteSettings = diffSite(p.Server.Defaults.SiteSettings, ss)
	p.hotlinkNote(n, st.Hotlink)
	p.unsupported(diffValues(client, d.Settings, d.Firewall), diffValues(client, d.Settings, d.Firewall), n)
	p.client = false

	// Admin part: values the admin changed for this domain (I-10). The
	// body limit and proxy values move (U-2); the rest is reported.
	if admin, ok := d.Admin[n]; ok {
		diff := diffValues(admin, d.Settings, nil)
		p.tuningKeys(diff, n, &st.TuningSettings)
		p.userdir(diff, n, &st.SiteSettings)
		p.unsupported(diff, Values{}, n)
		if st.TuningSettings != (model.TuningSettings{}) {
			eff := model.Resolve(p.Server, model.Settings{}, st)
			p.checkTuning(n, eff.Tuning)
			if eff.Cache.Value && !eff.Tuning.ProxyBuffering.Value && *st.Mode != model.ModeNginx {
				p.note(LevelWarning, n, "PROXY_BUFFERING", "off for a domain with the proxy cache on: nginx does not use the cache without buffering")
			}
		}
	}

	// States set in the plugin since its installation (billing, U-14) stay.
	if cur, ok := existing[dom]; ok {
		if cur.Blocked != nil && st.Blocked == nil {
			st.Blocked = cur.Blocked
		}
		if cur.RequestLimited != nil && st.RequestLimited == nil {
			st.RequestLimited = cur.RequestLimited
		}
		if changed := cur.Diff(st); len(changed) > 0 {
			p.note(LevelInfo, n, "", "replaces the plugin's current settings of the domain (changed: %v); the current ones are in the backup", changed)
		}
	}

	if err := st.Validate(); err != nil {
		p.note(LevelError, n, "", "settings: %v; not moved, nor its admin rules", err)
		return
	}
	p.Domains[dom] = st

	if r, ok := d.Rules[n]; ok {
		p.Rules[dom] = render.AdminRules{
			HTTPRewrite: r["http.rewrite"], HTTPInclude: r["http.include"],
			HTTPSRewrite: r["https.rewrite"], HTTPSInclude: r["https.include"],
		}
		p.note(LevelInfo, n, "rules", "admin rules moved: %s", strings.Join(sortedKeys(r), ", "))
		for kind, text := range r {
			if strings.Contains(text, "/usr/local/nginx") || strings.Contains(strings.ToLower(text), "cpnginx") {
				p.note(LevelWarning, n, "rules", "%s refers to Cpnginx's files, which go away when Cpnginx is removed; check it", kind)
			}
		}
	}
}

// diffValues keeps the values of v that differ from the same key in
// either server file (a key missing from both is kept).
func diffValues(v, server, firewall Values) Values {
	out := Values{}
	for k, x := range v {
		same := false
		for _, src := range []Values{server, firewall} {
			if y, ok := src[k]; ok && y.Null == x.Null && sameSetting(y.S, x.S) {
				same = true
			}
		}
		if !same {
			out[k] = x
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// diffFirewall keeps the values of fs that differ from the defaults def.
func diffFirewall(def, fs model.FirewallSettings) model.FirewallSettings {
	var out model.FirewallSettings
	setIf := func(d, v *bool, dst **bool) {
		if v != nil && (d == nil || *d != *v) {
			*dst = v
		}
	}
	setIntIf := func(d, v *int, dst **int) {
		if v != nil && (d == nil || *d != *v) {
			*dst = v
		}
	}
	setIf(def.ReqIP, fs.ReqIP, &out.ReqIP)
	setIf(def.ReqHost, fs.ReqHost, &out.ReqHost)
	setIntIf(def.ConnIP, fs.ConnIP, &out.ConnIP)
	setIntIf(def.ConnHost, fs.ConnHost, &out.ConnHost)
	setIf(def.BadUA, fs.BadUA, &out.BadUA)
	setIf(def.Scanners, fs.Scanners, &out.Scanners)
	setIf(def.SQLi, fs.SQLi, &out.SQLi)
	setIf(def.FileInj, fs.FileInj, &out.FileInj)
	setIf(def.RefererSpam, fs.RefererSpam, &out.RefererSpam)
	setIf(def.XSSHeader, fs.XSSHeader, &out.XSSHeader)
	if fs.FrameOptions != nil && (def.FrameOptions == nil || *def.FrameOptions != *fs.FrameOptions) {
		out.FrameOptions = fs.FrameOptions
	}
	return out
}

// template maps a Cpnginx template name to a mode, an application template
// and a domain state.
func (p *Plan) template(d *Data, dom, name string) (model.Mode, *model.TemplateName, func(*model.DomainState)) {
	switch name {
	case "proxy":
		return model.ModeProxy, nil, nil
	case "hybrid":
		return model.ModeHybrid, nil, nil
	case "nginx":
		return model.ModeNginx, nil, nil
	}
	if set, ok := stateTemplates[name]; ok {
		p.note(LevelInfo, dom, "WEB_SERVER", "template %q becomes hybrid mode with the domain state it stands for (customer decision, 28.11.2026)", name)
		return model.ModeHybrid, nil, set
	}
	switch d.Templates[name] {
	case "apps":
		t, ok := appTemplates[strings.ToLower(name)]
		if !ok {
			p.note(LevelWarning, dom, "WEB_SERVER", "application template %q has no equivalent; hybrid mode used, so Apache and .htaccess serve the site (customer decision, 30.11.2026)", short(name))
			return model.ModeHybrid, nil, nil
		}
		msg := "application template %q: nginx mode with application template %q (T-2); PHP runs in the domain's PHP-FPM pool"
		if t == "wordpress" {
			msg += "; a WordPress network with sites in subdirectories needs \"wordpress-multisite\" instead"
		}
		p.note(LevelInfo, dom, "WEB_SERVER", msg, name, t)
		return model.ModeNginx, &t, nil
	case "custom":
		p.note(LevelError, dom, "WEB_SERVER", "custom template %q has no equivalent; hybrid mode used, decide by hand (T-3)", short(name))
		return model.ModeHybrid, nil, nil
	}
	p.note(LevelError, dom, "WEB_SERVER", "unknown template %q; hybrid mode used", short(name))
	return model.ModeHybrid, nil, nil
}

// appTemplates maps Cpnginx application templates (templates.json group
// "apps", names compared in lower case) to the built-in application
// templates (T-2, I-8). Only the names were read from the server
// (docs/discovery/cpnginx-settings.md); the mapping follows the
// application each name stands for. The others (magento2, XenForo,
// Codeigniter, yii, Prestashop, moodle) have no equivalent: such domains
// keep hybrid mode, where Apache and the application's .htaccess serve
// them (customer decision, 30.11.2026).
var appTemplates = map[string]model.TemplateName{
	"wordpress": "wordpress",
	"joomlasef": "joomla",
	"drupal7":   "drupal7",
	"laravel":   "laravel",
	"opencart":  "opencart",
}

// normalizePHP turns "php73" into "ea-php73"; settings.json uses the short
// form while the domain files and fpm.json use the package name.
func normalizePHP(s string) string {
	if strings.HasPrefix(s, "php") {
		return "ea-" + s
	}
	return s
}
