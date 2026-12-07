// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// Names cPanel answers in Apache that are not domains of an account (M-2,
// customer decision 45, docs/cpanel-source.md "Service subdomains and the
// hostname").
//
// Service subdomains: with the Tweak Setting "Service subdomains"
// (proxysubdomains, default on) cPanel answers cpanel.<domain>,
// webmail.<domain> and so on in Apache and sends them to its own services.
// cPanel does not write them into userdata; it adds them to the virtual
// hosts when it writes httpd.conf. Observed on the test server (cPanel 134)
// with the setting on:
//
//   - the SSL virtual host of a main domain and of an addon domain gets the
//     aliases cpanel., webmail., webdisk., cpcalendars. and cpcontacts. of
//     its own name, and autodiscover. and autoconfig. while
//     autodiscover_proxy_subdomains is on, whatever names the certificate
//     covers; whm. is not among them (cPanel's documentation: only for
//     resellers);
//   - a subdomain gets none, and a parked domain none in the SSL virtual
//     host, although its zone, like the main domain's and the addon
//     domain's, gets DNS records for all eight names, whm. included;
//   - plain HTTP for any name starting with one of the eight labels goes to
//     a catch-all virtual host ("ServerAlias cpanel.* whm.* ..."), which
//     nginx reaches through its HTTP default server anyway.
//
// A name that is a domain, subdomain or alias of an account in
// /etc/userdomains is a site, not a service name (cPanel's "Service
// subdomain override"), and is left out.

// Tweak Settings keys in cpanel.config (docs.cpanel.net, "The cpanel.config
// file"): both default to on.
const (
	keyProxySubdomains       = "proxysubdomains"
	keyAutodiscoverSubdomain = "autodiscover_proxy_subdomains"
)

// Service subdomain labels.
var (
	// servedLabels are the labels of the SSL virtual host of a main or
	// addon domain (observed).
	servedLabels = []string{"cpanel", "webmail", "webdisk", "cpcalendars", "cpcontacts"}
	// discoveryLabels follow autodiscover_proxy_subdomains.
	discoveryLabels = []string{"autodiscover", "autoconfig"}
	// dnsOnlyLabels have DNS records but no alias in the SSL virtual host
	// of an ordinary account.
	dnsOnlyLabels = []string{"whm"}
)

// Paths of the hostname and of the certificate cPanel installs for its
// services, which Apache's virtual host for the hostname uses (observed in
// httpd.conf and in cPanel's template ea4_main.default: mycpanel.pem
// first, then cpanel.pem, each holding the key and the chain).
const (
	hostnameFile = "proc/sys/kernel/hostname"
	serviceCert  = "var/cpanel/ssl/cpanel/mycpanel.pem"
	serviceCert2 = "var/cpanel/ssl/cpanel/cpanel.pem"
)

// serviceLabels returns the labels cPanel serves for a main or addon
// domain and the further labels that only have DNS records. Both are nil
// while service subdomains are off.
func (s *Source) serviceLabels() (served, dnsOnly []string, err error) {
	kv, err := s.cpanelConfig()
	if err != nil {
		return nil, nil, err
	}
	if !tweakOn(kv, keyProxySubdomains) {
		return nil, nil, nil
	}
	served = append(served, servedLabels...)
	if tweakOn(kv, keyAutodiscoverSubdomain) {
		served = append(served, discoveryLabels...)
	}
	return served, dnsOnlyLabels, nil
}

// tweakOn reads a boolean Tweak Setting that defaults to on: only "0"
// turns it off.
func tweakOn(kv map[string]string, key string) bool {
	return strings.TrimSpace(kv[key]) != "0"
}

// serviceNames returns label.<zone> for every label and zone, without the
// names that are sites of an account or that the domain itself has.
func (s *Source) serviceNames(labels []string, zones []model.Domain, own map[model.Domain]bool) []model.Domain {
	if len(labels) == 0 || len(zones) == 0 {
		return nil
	}
	owners, err := s.ownerMap()
	if err != nil {
		// Without the list of sites a service name could take a site's
		// name; leaving the service names out keeps the sites working.
		return nil
	}
	s.mu.Lock()
	host := s.host
	s.mu.Unlock()
	var out []model.Domain
	for _, z := range zones {
		for _, l := range labels {
			n, err := model.ParseDomain(l + "." + string(z))
			if err != nil {
				continue // too long a name
			}
			// The hostname is not a service subdomain: cPanel's rewrite
			// rules for them exclude it ("RewriteCond %{HTTP_HOST}
			// !^<hostname>$" in httpd.conf).
			if _, site := owners[n]; site || own[n] || n == host {
				continue
			}
			out = append(out, n)
		}
	}
	return out
}

// addServiceNames sets the service names of a main or addon domain d
// whose names were read: the served ones of its own name, and for blocking
// the DNS-only ones of its own name and, for the main domain, all of its
// parked domains'.
func (s *Source) addServiceNames(d *pipeline.Domain, kind render.Kind, served, dnsOnly []string, parked []model.Domain) {
	own := map[model.Domain]bool{d.Name: true}
	for _, a := range d.Aliases {
		own[a] = true
	}
	if d.ServiceName != "" {
		own[d.ServiceName] = true
	}
	self := []model.Domain{d.Name}
	d.ServiceSubdomains = s.serviceNames(served, self, own)
	d.OtherServiceNames = s.serviceNames(dnsOnly, self, own)
	if kind == render.KindMain && len(served) > 0 {
		all := append(append([]string{}, served...), dnsOnly...)
		d.OtherServiceNames = append(d.OtherServiceNames, s.serviceNames(all, parked, own)...)
	}
}

// ownerMap returns /etc/userdomains, read once per Source. Unlike Owner,
// which falls back to the accounts, a file that cannot be read is an
// error here.
func (s *Source) ownerMap() (map[model.Domain]model.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sites == nil && s.sitesErr == nil {
		s.sites, s.sitesErr = s.readOwners()
	}
	return s.sites, s.sitesErr
}

// hostname returns the server's own name with the service certificate,
// or nil when the name is not a valid host name or is a name of a site:
// the site's own server block serves it. A site's name is a name in
// /etc/userdomains or the www. or mail. alias cPanel gives each of them.
// warnings says why a hostname or its certificate was left out.
func (s *Source) hostname() (h *render.Hostname, warnings []string) {
	data, err := s.readFile(hostnameFile)
	if err != nil {
		return nil, []string{fmt.Sprintf("the server's hostname is not served over HTTPS: %v", err)}
	}
	name, err := model.ParseDomain(string(bytes.TrimSpace(data)))
	if err != nil || !strings.Contains(string(name), ".") {
		return nil, []string{fmt.Sprintf("the server's hostname %q is not a host name; it is not served over HTTPS", bytes.TrimSpace(data))}
	}
	if site, err := s.isSiteName(name); err != nil {
		return nil, []string{fmt.Sprintf("the server's hostname is not served over HTTPS: cannot check the names of the sites: %v", err)}
	} else if site {
		return nil, nil
	}
	h = &render.Hostname{Name: name}
	for _, c := range []string{serviceCert, serviceCert2} {
		cert, err := s.readFile(c)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			// nginx reads the key and the chain from the one file; a
			// file it cannot use would fail every apply (hostname.conf is
			// common to all domains).
			_, err = tls.X509KeyPair(cert, cert)
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("certificate of the hostname /%s not used: %v", c, err))
			continue
		}
		p := filepath.Join(s.cfg.Root, filepath.FromSlash(c))
		sum := sha256.Sum256(cert)
		h.TLS = &render.TLS{Cert: p, Key: p, Version: hex.EncodeToString(sum[:16])}
		break
	}
	if h.TLS == nil {
		warnings = append(warnings, fmt.Sprintf("the server's hostname %s has no usable certificate of cPanel's services; it is served over HTTP only", name))
	}
	return h, warnings
}

// isSiteName reports whether name is a name of a site: listed in
// /etc/userdomains, or www. or mail. of a name listed there.
func (s *Source) isSiteName(name model.Domain) (bool, error) {
	owners, err := s.ownerMap()
	if err != nil {
		return false, err
	}
	if _, ok := owners[name]; ok {
		return true, nil
	}
	for _, p := range []string{"www.", "mail."} {
		if rest, ok := strings.CutPrefix(string(name), p); ok {
			if _, ok := owners[model.Domain(rest)]; ok {
				return true, nil
			}
		}
	}
	return false, nil
}
