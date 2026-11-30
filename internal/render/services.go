// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Names of cPanel that are not domains of an account (M-2, customer
// decision 45, docs/templates.md "cPanel service names"): the server's
// own name, and the service subdomains (cpanel., webmail. and so on) that
// cPanel answers in Apache for the domains of the accounts. Before nginx,
// Apache answered both on 443; nginx has no certificate for a name without
// a server block and refuses the handshake. Both are always passed to
// Apache, whatever the domain's mode, with the original Host, so that
// cPanel's own virtual hosts and rewrite rules in Apache handle them.

// servicesTemplate is the built-in template of a domain's service
// subdomains. It cannot be overridden: the block only passes requests to
// Apache, which decides what the name serves.
const servicesTemplate = "services.conf.tmpl"

// maxServiceSubdomains bounds Domain.ServiceSubdomains.
const maxServiceSubdomains = 64

// Hostname is the server's own name with the certificate cPanel installed
// for its services (M-2).
type Hostname struct {
	Name model.Domain
	// TLS is the hostname's certificate; nil leaves HTTPS for the name
	// refused, as for any name without a server block. TLS.Names is not
	// used.
	TLS *TLS
}

func (h *Hostname) validate() error {
	if h == nil {
		return nil
	}
	errs := []error{h.Name.Validate()}
	if h.TLS != nil {
		errs = append(errs, checkPath("hostname certificate", h.TLS.Cert), checkPath("hostname certificate key", h.TLS.Key),
			checkCertVersion(h.TLS.Version))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("hostname: %w", err)
	}
	return nil
}

// checkServiceSubdomains checks Domain.ServiceSubdomains: valid names,
// none of them one of the domain's own names.
func checkServiceSubdomains(d *Domain) error {
	if len(d.ServiceSubdomains) > maxServiceSubdomains {
		return fmt.Errorf("more than %d service subdomains", maxServiceSubdomains)
	}
	var errs []error
	for _, n := range d.ServiceSubdomains {
		if err := n.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("service subdomain: %w", err))
			continue
		}
		if n == d.Name || slices.Contains(d.Aliases, n) {
			errs = append(errs, fmt.Errorf("service subdomain %q is a name of the domain", n))
		}
	}
	return errors.Join(errs...)
}

// ServicesData is the root of the service subdomain template.
type ServicesData struct {
	Product Arg
	Domain  Arg
	// Names are the service subdomains, sorted.
	Names []Arg
	// Servers are the HTTP server and, with the domain's certificate, the
	// HTTPS server. Only the listen, TLS, firewall and backend fields are
	// set.
	Servers []ServerData
}

// hostnameFile is the common file with the server blocks of the server's
// own name, and hostnameTemplate its built-in template.
const (
	hostnameFile     = "hostname.conf"
	hostnameTemplate = "hostname.conf.tmpl"
)

// HostnameData is the root of the hostname template.
type HostnameData struct {
	Product Arg
	Name    Arg
	// Servers are the HTTP server and, with the hostname's certificate,
	// the HTTPS server, listening on every address of the default servers.
	Servers []ServerData
}

// apacheServer fills the fields of a server block that only passes
// requests to Apache: the backend of its scheme and the common firewall
// file, which every server block includes (row 26, U-3).
func apacheServer(s *Server, sd ServerData) ServerData {
	sd.Firewall = []Arg{mustArg("include", fwServerFile)}
	sd.Backend = argPtr(mustArg("apache", "http://"+s.Apache.HTTP.String()))
	if sd.TLS && s.Apache.HTTPS.IsValid() {
		sd.Backend, sd.BackendTLS = argPtr(mustArg("apache", "https://"+s.Apache.HTTPS.String())), true
	}
	return sd
}

// tlsServer returns the listen and certificate part of an HTTPS server
// block on the addresses of listen.
func tlsServer(s *Server, listen []Arg, t *TLS) ServerData {
	sd := ServerData{
		Scheme:      mustArg("scheme", "https"),
		TLS:         true,
		Listen:      listen,
		HTTP2:       s.HTTP2,
		Cert:        argPtr(mustArg("certificate", t.Cert)),
		Key:         argPtr(mustArg("certificate key", t.Key)),
		CertVersion: t.Version,
	}
	if s.HTTP3 {
		sd.QUIC = listen
		sd.AltSvc = altSvc(s.HTTPSPort)
	}
	return sd
}

// buildServices returns the data of d's service subdomain block, or nil
// when it has none or there is no Apache to pass them to. v is d's vhost
// data, whose server blocks give the addresses.
func buildServices(s *Server, d *Domain, v *VhostData) *ServicesData {
	if len(d.ServiceSubdomains) == 0 || s.Apache == nil {
		return nil
	}
	sd := &ServicesData{Product: mustArg("product", product.Name), Domain: mustArg("domain", string(d.Name))}
	names := slices.Clone(d.ServiceSubdomains)
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		sd.Names = append(sd.Names, mustArg("server name", string(n)))
	}
	for _, srv := range v.Servers {
		b := ServerData{Scheme: srv.Scheme, Listen: srv.Listen}
		if srv.TLS {
			b = tlsServer(s, srv.Listen, d.TLS)
		}
		sd.Servers = append(sd.Servers, apacheServer(s, b))
	}
	return sd
}

// renderServices appends d's service subdomain block to buf.
func (r *Renderer) renderServices(s *Server, d *Domain, v *VhostData, buf *bytes.Buffer) error {
	sd := buildServices(s, d, v)
	if sd == nil {
		return nil
	}
	if n := buf.Len(); n > 0 && buf.Bytes()[n-1] != '\n' {
		buf.WriteByte('\n')
	}
	return r.services.Execute(buf, sd)
}

// buildHostname returns the data of the hostname's server blocks, or nil.
func buildHostname(s *Server) *HostnameData {
	h := s.Hostname
	if h == nil || s.Apache == nil {
		return nil
	}
	hd := &HostnameData{Product: mustArg("product", product.Name), Name: mustArg("server name", string(h.Name))}
	// Every address nginx listens on, as Apache's hostname virtual host
	// listens on every address.
	all := func(port int) []Arg {
		return append(listenSet(s.Addresses, s.IPv6, port), dedicatedListen(s, port)...)
	}
	hd.Servers = append(hd.Servers, apacheServer(s, ServerData{Scheme: mustArg("scheme", "http"), Listen: all(s.HTTPPort)}))
	if h.TLS != nil {
		hd.Servers = append(hd.Servers, apacheServer(s, tlsServer(s, all(s.HTTPSPort), h.TLS)))
	}
	return hd
}
