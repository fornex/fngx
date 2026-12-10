// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// mainFile is /var/cpanel/userdata/<user>/main (observed):
//
//	main_domain: example.com
//	sub_domains: [shop.example.com, addon.example.com]
//	addon_domains: {example.org: addon.example.com}
//	parked_domains: [example.net]
//
// An addon domain is served by the virtual host of a subdomain of the
// main domain, which addon_domains names; that subdomain is listed in
// sub_domains as well. Parked domains are aliases of the main domain.
type mainFile struct {
	MainDomain    string            `yaml:"main_domain"`
	SubDomains    []string          `yaml:"sub_domains"`
	AddonDomains  map[string]string `yaml:"addon_domains"`
	ParkedDomains []string          `yaml:"parked_domains"`
}

// vhostFile is the part of /var/cpanel/userdata/<user>/<vhost> this
// package uses (observed).
type vhostFile struct {
	ServerName   string `yaml:"servername"`
	ServerAlias  string `yaml:"serveralias"` // names separated by spaces
	DocumentRoot string `yaml:"documentroot"`
	HomeDir      string `yaml:"homedir"`
	IP           string `yaml:"ip"`
	User         string `yaml:"user"`
	// CustomLog lists the domain's log files (logs.go).
	CustomLog []customLog `yaml:"customlog"`
}

// Account implements pipeline.Source. An error reading the account
// itself fails the whole account; an error in one domain is reported in
// that domain's Err and the other domains are returned normally (N-4).
func (s *Source) Account(ctx context.Context, u model.User) (pipeline.Account, error) {
	a := pipeline.Account{User: u}
	if err := u.Validate(); err != nil {
		return a, err
	}
	data, err := s.readFile(path.Join(usersDir, string(u)))
	if errors.Is(err, fs.ErrNotExist) {
		return a, fmt.Errorf("account %q: %w", u, pipeline.ErrNotFound)
	}
	if err != nil {
		return a, fmt.Errorf("account %q: %w", u, err)
	}
	kv, err := parseKeyValue(data)
	if err != nil {
		return a, fmt.Errorf("account %q: /%s/%s: %w", u, usersDir, u, err)
	}
	if v, ok := kv["USER"]; ok && v != string(u) {
		return a, fmt.Errorf("account %q: /%s/%s names user %q", u, usersDir, u, v)
	}
	a.Suspended, err = s.suspended(u, kv)
	if err != nil {
		return a, fmt.Errorf("account %q: %w", u, err)
	}

	var mf mainFile
	mainPath := path.Join(userdataDir, string(u), "main")
	if err := s.readYAML(mainPath, &mf); err != nil {
		return a, fmt.Errorf("account %q: %w", u, err)
	}
	mainName, err := model.ParseDomain(mf.MainDomain)
	if err != nil {
		return a, fmt.Errorf("account %q: /%s: main domain: %w", u, mainPath, err)
	}
	ded, all, err := s.dedicatedAddrs(ctx)
	if err != nil {
		return a, fmt.Errorf("account %q: %w", u, err)
	}

	// Each domain with the virtual host that serves it.
	type entry struct {
		name  string
		kind  render.Kind
		vhost string
	}
	entries := []entry{{string(mainName), render.KindMain, string(mainName)}}
	addonVhosts := map[string]bool{}
	addons := make([]string, 0, len(mf.AddonDomains))
	for name := range mf.AddonDomains {
		addons = append(addons, name)
	}
	slices.Sort(addons)
	for _, name := range addons {
		vhost := mf.AddonDomains[name]
		addonVhosts[strings.ToLower(vhost)] = true
		entries = append(entries, entry{name, render.KindAddon, vhost})
	}
	subs := slices.Clone(mf.SubDomains)
	slices.Sort(subs)
	for _, name := range subs {
		if addonVhosts[strings.ToLower(name)] {
			continue // served under the addon domain's name
		}
		if strings.HasPrefix(name, "*.") {
			// A wildcard subdomain: nginx serves only valid host names
			// (model.Domain), so it can never be configured, and skipping
			// it removes nothing. Reporting it as failed would make every
			// "rebuild all" on the server end with an error.
			continue
		}
		entries = append(entries, entry{name, render.KindSub, name})
	}

	served, dnsOnly, err := s.serviceLabels()
	if err != nil {
		return a, fmt.Errorf("account %q: %w", u, err)
	}
	var parked []model.Domain
	for _, p := range mf.ParkedDomains {
		if n, err := model.ParseDomain(p); err == nil {
			parked = append(parked, n)
		}
	}

	seen := map[model.Domain]bool{}
	for _, e := range entries {
		var d pipeline.Domain
		if e.kind == render.KindAddon && strings.EqualFold(e.vhost, string(mainName)) {
			// The main domain's names would become the addon's as well.
			d = pipeline.Domain{Name: displayName(e.name), Kind: e.kind,
				Err: fmt.Errorf("/%s: addon domain served by the main domain's virtual host", mainPath)}
		} else {
			d = s.domain(u, e.name, e.kind, e.vhost, ded, all)
		}
		if seen[d.Name] {
			// The pipeline would silently keep the first; fail the name
			// instead, so neither copy wins by accident of order.
			for i := range a.Domains {
				if a.Domains[i].Name == d.Name {
					a.Domains[i] = pipeline.Domain{Name: d.Name, Kind: a.Domains[i].Kind,
						Err: fmt.Errorf("listed more than once in /%s", mainPath)}
				}
			}
			continue
		}
		seen[d.Name] = true
		if d.DocRoot != "" && (e.kind == render.KindMain || e.kind == render.KindAddon) {
			s.addServiceNames(&d, e.kind, served, dnsOnly, parked)
		}
		a.Domains = append(a.Domains, d)
	}
	return a, nil
}

// displayName is the name of a domain for the report: the canonical name
// if it is valid, otherwise the raw text quoted, so control characters
// from a file never reach the output unescaped.
func displayName(raw string) model.Domain {
	if d, err := model.ParseDomain(raw); err == nil {
		return d
	}
	return model.Domain(strconv.Quote(raw))
}

// domain reads one domain from the file of its virtual host. A problem
// is returned in Err. When the names and the document root were read but
// the address or the certificate could not be, they stay set next to Err:
// the pipeline can still block such a domain (U-16), which needs only its
// names.
func (s *Source) domain(u model.User, rawName string, kind render.Kind, rawVhost string, dedicated, all []netip.Addr) pipeline.Domain {
	d := pipeline.Domain{Name: displayName(rawName), Kind: kind}
	fail := func(err error) pipeline.Domain {
		return pipeline.Domain{Name: d.Name, Kind: kind, Err: err}
	}
	name, err := model.ParseDomain(rawName)
	if err != nil {
		return fail(err)
	}
	d.Name = name
	// The virtual host name becomes a path; only a valid domain name is
	// safe there (no '/', no "..").
	vhost, err := model.ParseDomain(rawVhost)
	if err != nil {
		return fail(fmt.Errorf("virtual host %q: %w", rawVhost, err))
	}
	vhPath := path.Join(userdataDir, string(u), string(vhost))
	var vh vhostFile
	if err := s.readYAML(vhPath, &vh); err != nil {
		return fail(err)
	}
	where := "/" + vhPath
	if vh.User != "" && vh.User != string(u) {
		return fail(fmt.Errorf("%s: belongs to user %q", where, vh.User))
	}

	if vh.ServerName != "" {
		sn, err := model.ParseDomain(vh.ServerName)
		if err != nil {
			return fail(fmt.Errorf("%s: servername: %w", where, err))
		}
		if sn != name {
			// For an addon domain this is the subdomain behind it (U-16).
			d.ServiceName = sn
		}
	}

	for _, f := range strings.Fields(vh.ServerAlias) {
		a, err := model.ParseDomain(f)
		if err != nil {
			return fail(fmt.Errorf("%s: serveralias: %w", where, err))
		}
		// The service name is not an alias: the pipeline checks it before
		// blocking it with the domain (U-16).
		if a == name || a == d.ServiceName || slices.Contains(d.Aliases, a) {
			continue
		}
		d.Aliases = append(d.Aliases, a)
	}

	root := vh.DocumentRoot
	if root == "" || !path.IsAbs(root) || path.Clean(root) != root {
		return fail(fmt.Errorf("%s: documentroot %q: not a clean absolute path", where, root))
	}
	d.DocRoot = root
	// The home directory is only used for userdir (U-5); a bad value turns
	// userdir off for the domain instead of failing it.
	if h := vh.HomeDir; h != "" && path.IsAbs(h) && path.Clean(h) == h && strings.Trim(h, pathChars) == "" {
		d.HomeDir = h
	}

	// From here on, an error keeps the names.
	if vh.IP != "" {
		ip, err := netip.ParseAddr(vh.IP)
		if err != nil {
			d.Err = fmt.Errorf("%s: ip: %w", where, err)
			return d
		}
		ip = ip.Unmap()
		if slices.Contains(dedicated, ip) {
			d.IPs = []netip.Addr{ip}
		}
		// cPanel binds the virtual host to this address, dedicated or
		// shared (observed for a reseller's shared address). Only an
		// address of this server is taken: one left in the userdata by a
		// restored account or a removed address would send the visitors
		// elsewhere; such a domain stays on Apache's own address.
		if slices.Contains(all, ip) && !ip.IsLoopback() {
			d.ApacheIP = ip
		}
	}

	d.AccessLog, d.BytesLog = vhostLogTargets(vhost, vh.CustomLog)

	ssl, err := s.isRegular(vhPath + "_SSL")
	if err != nil {
		d.Err = err
		return d
	}
	if ssl {
		cert := path.Join(tlsDir, string(vhost), "combined")
		ok, err := s.isRegular(cert)
		if err != nil {
			d.Err = err
			return d
		}
		if !ok {
			d.Err = fmt.Errorf("%s_SSL exists, but /%s does not", where, cert)
			return d
		}
		// The file holds the key followed by the certificate chain
		// (observed); nginx accepts the key and the certificate in
		// one file.
		p := filepath.Join(s.cfg.Root, filepath.FromSlash(cert))
		d.TLS = &render.TLS{Cert: p, Key: p}
		// A renewed or replaced certificate lands in the same file; its
		// hash makes the new one a change, so nginx reloads (A-2).
		data, err := s.readFile(cert)
		if err != nil {
			d.Err = err
			return d
		}
		sum := sha256.Sum256(data)
		d.TLS.Version = hex.EncodeToString(sum[:16])
	}
	return d
}

// suspended reports whether cPanel has the account suspended. Suspending
// an account on the test server ("whmapi1 suspendacct") added
// SUSPENDED=1 to /var/cpanel/users/<user> and created
// /var/cpanel/suspended/<user> holding the reason; unsuspending removed
// both and left SUSPENDTIME behind, so SUSPENDTIME alone means nothing.
// Either marker counts. The WHM API reports the same state as
// "suspended" in listaccts (docs/cpanel-source.md).
func (s *Source) suspended(u model.User, kv map[string]string) (bool, error) {
	if kv["SUSPENDED"] == "1" {
		return true, nil
	}
	return s.isRegular(path.Join(suspendedDir, string(u)))
}

// pathChars are the characters the generator prints in a path
// (render.checkPath); a home directory with others gets no userdir.
const pathChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+@,=~"
