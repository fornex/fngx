// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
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
	IP           string `yaml:"ip"`
	User         string `yaml:"user"`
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
	ded, err := s.dedicatedAddrs(ctx)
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
		entries = append(entries, entry{name, render.KindSub, name})
	}

	seen := map[model.Domain]bool{}
	for _, e := range entries {
		d := s.domain(u, e.name, e.kind, e.vhost, ded)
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
		a.Domains = append(a.Domains, d)
	}
	return a, nil
}

// domain reads one domain from the file of its virtual host. A problem
// is returned in Err.
func (s *Source) domain(u model.User, rawName string, kind render.Kind, rawVhost string, dedicated []netip.Addr) pipeline.Domain {
	d := pipeline.Domain{Name: model.Domain(rawName), Kind: kind}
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
		return fail(fmt.Errorf("virtual host: %w", err))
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
			// For an addon domain this is the subdomain behind it. Apache
			// serves the domain under this name too, so it is also an
			// alias; blocking the domain blocks it with the aliases (U-16).
			d.ServiceName = sn
			d.Aliases = append(d.Aliases, sn)
		}
	}

	for _, f := range strings.Fields(vh.ServerAlias) {
		a, err := model.ParseDomain(f)
		if err != nil {
			return fail(fmt.Errorf("%s: serveralias: %w", where, err))
		}
		if a == name || slices.Contains(d.Aliases, a) {
			continue
		}
		d.Aliases = append(d.Aliases, a)
	}

	root := vh.DocumentRoot
	if root == "" || !path.IsAbs(root) || path.Clean(root) != root {
		return fail(fmt.Errorf("%s: documentroot %q: not a clean absolute path", where, root))
	}
	d.DocRoot = root

	if vh.IP != "" {
		ip, err := netip.ParseAddr(vh.IP)
		if err != nil {
			return fail(fmt.Errorf("%s: ip: %w", where, err))
		}
		if ip = ip.Unmap(); slices.Contains(dedicated, ip) {
			d.IPs = []netip.Addr{ip}
		}
	}

	ssl, err := s.isRegular(vhPath + "_SSL")
	if err != nil {
		return fail(err)
	}
	if ssl {
		cert := path.Join(tlsDir, string(vhost), "combined")
		ok, err := s.isRegular(cert)
		if err != nil {
			return fail(err)
		}
		if !ok {
			return fail(fmt.Errorf("%s_SSL exists, but /%s does not", where, cert))
		}
		// The file holds the key followed by the certificate chain
		// (observed); nginx accepts the key and the certificate in
		// one file.
		p := filepath.Join(s.cfg.Root, filepath.FromSlash(cert))
		d.TLS = &render.TLS{Cert: p, Key: p}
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
