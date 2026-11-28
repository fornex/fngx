// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/cache"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// The nginx cache (C-1 to C-9). Like the firewall, its configuration lives
// in files of its own that the vhost templates only include:
//
//	cache/http.conf              http level, common: the session cookie
//	                             and static file maps
//	domains/<d>/cache-http.conf  http level, per domain: the cache
//	                             directory and keys zone, and the browser
//	                             expiry map
//	domains/<d>/cache.conf       server level, per domain: the cache
//	                             directives and the expiry
//
// Each domain with the cache on has a cache directory of its own
// (cache.DomainDir), so that internal/cache can remove its entries without
// touching another domain's (C-8).
//
// The per-domain files exist only for a domain whose cache is on or whose
// static files get a browser expiry. docs/cache.md describes the settings
// and the directives; the cache templates are built-in only.

// cacheHTTPFile is the common http-level cache file.
const cacheHTTPFile = "cache/http.conf"

// CacheHeader is the response header with the cache state (C-9).
const CacheHeader = "X-Cache-Status"

func cacheDomainPath(d model.Domain) string     { return domainDir(d) + "/cache.conf" }
func cacheDomainHTTPPath(d model.Domain) string { return domainDir(d) + "/cache-http.conf" }

// CacheNames are the variables the common cache file defines, with the
// leading '$'.
type CacheNames struct {
	Session Arg // map: 1 when the request carries a session cookie
	Static  Arg // map: 1 when the URI ends in a static file extension
}

func cacheNames() CacheNames {
	return CacheNames{
		Session: rawArg("$" + fwPrefix + "_cache_session"),
		Static:  rawArg("$" + fwPrefix + "_static"),
	}
}

// domainHash names a domain's global nginx objects (keys zone, expiry
// variable) with 64 bits of SHA-256, which keeps the names short and valid
// for any domain name; All refuses the second domain of a collision.
func domainHash(d model.Domain) string {
	sum := sha256.Sum256([]byte(d))
	return hex.EncodeToString(sum[:8])
}

// CacheHTTPData is the root of cache/http.conf.
type CacheHTTPData struct {
	Product Arg
	Names   CacheNames
	// SessionCookies are map keys: one case-sensitive regular expression
	// per session cookie, "~" included.
	SessionCookies []Arg
	// Static is a case-insensitive map key matching the static file
	// extensions, or nil when there are none.
	Static *Arg
}

// CacheDomainHTTPData is the root of domains/<d>/cache-http.conf.
type CacheDomainHTTPData struct {
	Product Arg
	Domain  Arg
	Names   CacheNames
	// Proxy selects proxy_cache_path, otherwise fastcgi_cache_path.
	Proxy bool
	// Path is the domain's cache directory, or nil when the cache is off.
	Path *Arg
	// Zone, ZoneSize, Inactive and MaxSize are set with Path.
	Zone, ZoneSize, Inactive, MaxSize Arg
	// Expires is set when static files get a browser expiry.
	Expires *CacheExpiresData
}

// CacheExpiresData is the browser expiry map of a domain.
type CacheExpiresData struct {
	Var  Arg // the domain's variable, with '$'
	Time Arg // "max" or a time
}

// CacheDomainData is the root of domains/<d>/cache.conf.
type CacheDomainData struct {
	Product Arg
	Domain  Arg
	Names   CacheNames
	Header  Arg
	// Zone is the keys zone, or nil when the cache is off.
	Zone *Arg
	// Proxy selects the proxy cache, otherwise the FastCGI cache.
	Proxy                      bool
	Valid                      Arg
	MinUses                    int
	Lock, Revalidate, UseStale bool
	// Expires is the domain's expiry variable, or nil.
	Expires *Arg
}

// sessionCookieRegex matches cookie c at the start of the Cookie header or
// after a ';' (RFC 6265 section 4.2.1: pairs are separated by "; "). c is
// validated: only letters, digits, '_', '.', '-' and a trailing '*', so
// only '.' needs escaping. A prefix matches any rest of the name.
func sessionCookieRegex(c model.CookieName) Arg {
	name, prefix := c.Prefix()
	re := `~(?:^|;\s*)` + strings.ReplaceAll(name, ".", `\.`)
	if prefix {
		re += `[^=;\s]*`
	}
	return mustArg("cookie pattern", re+"=")
}

// staticMapRegex matches a URI that ends in one of the validated
// extensions. It ends with \z rather than '$': the map documentation does
// not say how '$' in a regex key is read (see model.Pattern).
func staticMapRegex(exts []string) Arg {
	return mustArg("static pattern", `~*\.(?:`+strings.Join(exts, "|")+`)\z`)
}

func buildCacheHTTP(s *Server) *CacheHTTPData {
	v := s.Cache.Values()
	d := &CacheHTTPData{Product: mustArg("product", product.Name), Names: cacheNames()}
	for _, c := range v.SessionCookies {
		d.SessionCookies = append(d.SessionCookies, sessionCookieRegex(c))
	}
	if len(s.StaticExtensions) > 0 {
		d.Static = argPtr(staticMapRegex(normExtensions(s.StaticExtensions)))
	}
	return d
}

// cacheActive reports whether d's cache is on: the resolved setting, and
// the server input allows the kind of d's mode. The second check repeats
// the one in model.Resolve, so that a caller that forgets the server
// switch gets no cache rather than one the admin did not allow.
func cacheActive(s *Server, d *Domain) bool {
	return d.Settings.Cache.Value && s.Cache.Allows(d.Settings.Mode.Value)
}

// cacheTuning returns d's resolved tuning. The zero value means the
// built-in values, so that a caller that sets none gets those.
func cacheTuning(d *Domain) model.CacheEffective {
	if d.Settings.CacheTuning == (model.CacheEffective{}) {
		return model.Resolve(model.Server{}, model.Settings{}, model.Settings{}).CacheTuning
	}
	return d.Settings.CacheTuning
}

// checkCache checks a domain's cache input (N-6): the values normally come
// from model.Resolve, which only sees validated layers, but the generator
// does not rely on that.
func checkCache(s *Server, d *Domain) error {
	if err := cacheTuning(d).Validate(); err != nil {
		return fmt.Errorf("cache: %w", err)
	}
	if cacheActive(s, d) && s.CacheDir == "" {
		return errors.New("cache: the cache is on, but the server has no cache directory")
	}
	if expiresActive(s, d) && d.Client != nil {
		// nginx refuses a second "expires" in the same block, so the
		// domain would fail nginx -t (T-9) with a less clear message.
		for _, dir := range d.Client.Directives {
			if dir.Name == "expires" {
				return fmt.Errorf("cache: client rules set \"expires\" at server level (line %d), which conflicts with the browser expiry of static files (static_expires); set one or the other", dir.Line)
			}
		}
	}
	return nil
}

// expiresActive reports whether d's static files get a browser expiry
// (C-6). Without static extensions there is nothing to match.
func expiresActive(s *Server, d *Domain) bool {
	return cacheTuning(d).StaticExpires.Value != model.ExpiryOff && len(s.StaticExtensions) > 0
}

// buildCacheDomain returns the per-domain cache files of d and their
// include paths: http level and server level, each nil when not needed.
func buildCacheDomain(s *Server, d *Domain) (files []includeFile, httpInc, serverInc *Arg, err error) {
	t := cacheTuning(d)
	active := cacheActive(s, d)
	expires := expiresActive(s, d)
	if !active && !expires {
		return nil, nil, nil, nil
	}
	h := domainHash(d.Name)
	proxy := d.Settings.Mode.Value != model.ModeNginx
	common := struct{ product, domain Arg }{mustArg("product", product.Name), mustArg("server name", string(d.Name))}
	hd := &CacheDomainHTTPData{Product: common.product, Domain: common.domain, Names: cacheNames(), Proxy: proxy}
	sd := &CacheDomainData{
		Product: common.product, Domain: common.domain, Names: cacheNames(),
		Header: mustArg("header", CacheHeader), Proxy: proxy,
	}
	if active {
		v := s.Cache.Values()
		zone := mustArg("zone", fwPrefix+"_cache_"+h)
		hd.Path = argPtr(mustArg("cache path", cache.DomainDir(s.CacheDir, d.Name)))
		hd.Zone = zone
		hd.ZoneSize = mustArg("zone size", strconv.Itoa(v.ZoneMB)+"m")
		hd.Inactive = mustArg("inactive", string(v.Inactive))
		hd.MaxSize = mustArg("max size", strconv.Itoa(v.MaxSizeMB)+"m")
		sd.Zone = &zone
		sd.Valid = mustArg("cache valid", string(t.Valid.Value))
		sd.MinUses = t.MinUses.Value
		sd.Lock, sd.Revalidate, sd.UseStale = t.Lock.Value, t.Revalidate.Value, t.UseStale.Value
	}
	if expires {
		v := rawArg("$" + fwPrefix + "_expires_" + h)
		hd.Expires = &CacheExpiresData{Var: v, Time: mustArg("expiry", string(t.StaticExpires.Value))}
		sd.Expires = &v
	}
	text, err := execCache("domain-http.conf.tmpl", hd)
	if err != nil {
		return nil, nil, nil, err
	}
	files = append(files, includeFile{cacheDomainHTTPPath(d.Name), text})
	text, err = execCache("domain.conf.tmpl", sd)
	if err != nil {
		return nil, nil, nil, err
	}
	files = append(files, includeFile{cacheDomainPath(d.Name), text})
	return files, argPtr(mustArg("include", cacheDomainHTTPPath(d.Name))), argPtr(mustArg("include", cacheDomainPath(d.Name))), nil
}

// usesDomainHash reports whether d's configuration defines global nginx
// objects named by domainHash.
func usesDomainHash(s *Server, d *Domain) bool {
	return cacheActive(s, d) || expiresActive(s, d)
}

func execCache(name string, data any) (string, error) {
	var b strings.Builder
	if err := cacheTemplates.ExecuteTemplate(&b, name, data); err != nil {
		return "", fmt.Errorf("render: cache %s: %w", name, err)
	}
	return b.String(), nil
}

// checkCacheIncluded refuses a vhost whose template left out a cache
// include: a custom template (T-3) written before the cache, or one that
// drops it, would otherwise leave the cache off, or the http-level file
// out, which nginx -t reports only as an unknown zone or variable. Every
// top-level server block must include the domain's server-level file
// directly, and the http-level file must be included at top level before
// the first server block. Comments do not count.
func checkCacheIncluded(out []byte, v *VhostData) error {
	if v.CacheHTTP == nil && (len(v.Servers) == 0 || v.Servers[0].Cache == nil) {
		return nil
	}
	stmts, servers, err := scanConf(string(out))
	if err != nil {
		return fmt.Errorf("cannot check the cache includes: %w", err)
	}
	isInclude := func(st confStmt, path *Arg) bool {
		return len(st.words) == 2 && st.words[0] == "include" && st.words[1] == path.String()
	}
	if v.CacheHTTP != nil {
		ok := false
		for _, st := range stmts {
			if st.block >= 0 {
				break
			}
			if st.depth == 0 && isInclude(st, v.CacheHTTP) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("the cache file %s must be included before the first server block (use the \"cache_http\" helper, docs/templates.md)", v.CacheHTTP)
		}
	}
	inc := v.Servers[0].Cache
	if inc == nil {
		return nil
	}
	for b := range servers {
		found := false
		for _, st := range stmts {
			if st.block == b && st.depth == 1 && isInclude(st, inc) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("server block %d does not include the cache file %s at server level (use the \"cache\" helper, docs/templates.md)", b+1, inc)
		}
	}
	return nil
}
