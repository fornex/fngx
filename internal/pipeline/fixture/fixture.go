// SPDX-License-Identifier: GPL-3.0-or-later

// Package fixture is a pipeline.Source and pipeline.Extras backed by one
// JSON file. It exists for tests and for trying the rebuild command without
// cPanel (the real reader is internal/cpanel). The file format is this
// project's own; it is not a cPanel format.
//
//	{
//	  "server": {
//	    "addresses": ["192.0.2.1"],
//	    "ipv6": false,
//	    "dedicated": ["192.0.2.10"],
//	    "apache": {"http": "127.0.0.1:8080", "https": "127.0.0.1:8443", "listen": ["0.0.0.0:8080"]},
//	    "app_templates": {"wordpress": "location = /xmlrpc.php { deny all; }"}
//	  },
//	  "accounts": [{
//	    "user": "alice",
//	    "suspended": false,
//	    "domains": [{
//	      "name": "example.com",
//	      "aliases": ["www.example.com"],
//	      "kind": "main",
//	      "docroot": "/home/alice/public_html",
//	      "homedir": "/home/alice",
//	      "ips": [],
//	      "apache_ip": "192.0.2.1",
//	      "tls": {"cert": "/path/cert.pem", "key": "/path/key.pem"},
//	      "service_name": "example.main.example",
//	      "php_socket": "/path/php.sock",
//	      "admin": {"http_rewrite": "", "http_include": "", "https_rewrite": "", "https_include": ""},
//	      "client_rules": "expires 1h;"
//	    }]
//	  }]
//	}
//
// Everything except "accounts[].user" and "domains[].name" is optional;
// "kind" defaults to "main". Client rules go through userrules like rules
// saved by a client would (T-7).
package fixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
	"github.com/fornex/fngx/internal/userrules"
)

// maxFileSize bounds the fixture file.
const maxFileSize = 64 << 20

type fileServer struct {
	Addresses    []netip.Addr      `json:"addresses"`
	IPv6         bool              `json:"ipv6"`
	Dedicated    []netip.Addr      `json:"dedicated"`
	Apache       *fileApache       `json:"apache"`
	AppTemplates map[string]string `json:"app_templates"`
	// Hostname is the server's own name, with TLS its service
	// certificate (M-2).
	Hostname *render.Hostname `json:"hostname"`
}

type fileApache struct {
	HTTP  netip.AddrPort `json:"http"`
	HTTPS string         `json:"https"`
	// Listen are Apache's Listen addresses (render.Apache.Listen).
	Listen []netip.AddrPort `json:"listen"`
}

type fileAccount struct {
	User    string       `json:"user"`
	Domains []fileDomain `json:"domains"`
	// Suspended: cPanel has the account suspended (PHP-8).
	Suspended bool `json:"suspended"`
}

type fileDomain struct {
	Name        string       `json:"name"`
	Aliases     []string     `json:"aliases"`
	Kind        string       `json:"kind"`
	DocRoot     string       `json:"docroot"`
	HomeDir     string       `json:"homedir"`
	IPs         []netip.Addr `json:"ips"`
	ApacheIP    netip.Addr   `json:"apache_ip"`
	TLS         *render.TLS  `json:"tls"`
	ServiceName string       `json:"service_name"`
	// cPanel service subdomains (M-2): served, and blocked only.
	ServiceSubdomains []model.Domain `json:"service_subdomains"`
	OtherServiceNames []model.Domain `json:"other_service_names"`
	PHPSocket         string         `json:"php_socket"`
	Admin             *fileAdmin     `json:"admin"`
	ClientRules       string         `json:"client_rules"`
}

type fileAdmin struct {
	HTTPRewrite  string `json:"http_rewrite"`
	HTTPInclude  string `json:"http_include"`
	HTTPSRewrite string `json:"https_rewrite"`
	HTTPSInclude string `json:"https_include"`
}

type file struct {
	Server   fileServer    `json:"server"`
	Accounts []fileAccount `json:"accounts"`
}

// Source is the data of one fixture file. It implements pipeline.Source
// and pipeline.Extras.
type Source struct {
	server   pipeline.ServerData
	apps     map[model.TemplateName]string
	order    []model.User
	accounts map[model.User]pipeline.Account
	owner    map[model.Domain]model.User
	shared   map[model.Domain]bool // listed by more than one account
	extras   map[ownedDomain]pipeline.DomainExtras
}

type ownedDomain struct {
	user   model.User
	domain model.Domain
}

var (
	_ pipeline.Source = (*Source)(nil)
	_ pipeline.Extras = (*Source)(nil)
)

// Load reads a fixture file.
func Load(path string) (*Source, error) {
	f, err := os.Open(path) //nolint:gosec // path is chosen by the admin or test
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, maxFileSize)
	}
	s, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Parse reads fixture data. Unknown fields are errors, so a typo does not
// silently drop a setting.
func Parse(data []byte) (*Source, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var in file
	if err := dec.Decode(&in); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after the JSON object")
	}
	v, err := userrules.New(userrules.Config{})
	if err != nil {
		return nil, err
	}
	s := &Source{
		server:   pipeline.ServerData{Addresses: in.Server.Addresses, IPv6: in.Server.IPv6, Dedicated: in.Server.Dedicated, Hostname: in.Server.Hostname},
		apps:     map[model.TemplateName]string{},
		accounts: map[model.User]pipeline.Account{},
		owner:    map[model.Domain]model.User{},
		shared:   map[model.Domain]bool{},
		extras:   map[ownedDomain]pipeline.DomainExtras{},
	}
	if a := in.Server.Apache; a != nil {
		s.server.Apache = &render.Apache{HTTP: a.HTTP, Listen: a.Listen}
		if a.HTTPS != "" {
			ap, err := netip.ParseAddrPort(a.HTTPS)
			if err != nil {
				return nil, fmt.Errorf("server.apache.https: %w", err)
			}
			s.server.Apache.HTTPS = ap
		}
	}
	for name, text := range in.Server.AppTemplates {
		n, err := model.ParseTemplateName(name)
		if err != nil {
			return nil, fmt.Errorf("server.app_templates: %w", err)
		}
		s.apps[n] = text
	}
	for i, fa := range in.Accounts {
		u, err := model.ParseUser(fa.User)
		if err != nil {
			return nil, fmt.Errorf("accounts[%d]: %w", i, err)
		}
		if _, dup := s.accounts[u]; dup {
			return nil, fmt.Errorf("accounts[%d]: user %q listed twice", i, u)
		}
		acct := pipeline.Account{User: u, Suspended: fa.Suspended}
		for j, fd := range in.Accounts[i].Domains {
			where := fmt.Sprintf("accounts[%d].domains[%d]", i, j)
			// Names are passed through unchecked on purpose: the pipeline
			// must cope with bad data from a source (N-4), and tests feed
			// it some. Only the client rules are parsed here, because
			// that is how they reach the pipeline in production.
			d := pipeline.Domain{
				Name:     model.Domain(fd.Name),
				Kind:     render.Kind(fd.Kind),
				DocRoot:  fd.DocRoot,
				HomeDir:  fd.HomeDir,
				IPs:      fd.IPs,
				ApacheIP: fd.ApacheIP,
				TLS:      fd.TLS,
				// The cPanel service name (U-16).
				ServiceName:       model.Domain(fd.ServiceName),
				ServiceSubdomains: fd.ServiceSubdomains,
				OtherServiceNames: fd.OtherServiceNames,
			}
			if d.Kind == "" {
				d.Kind = render.KindMain
			}
			for _, a := range fd.Aliases {
				d.Aliases = append(d.Aliases, model.Domain(a))
			}
			ex := pipeline.DomainExtras{PHPSocket: fd.PHPSocket}
			if fd.Admin != nil {
				ex.Admin = render.AdminRules{
					HTTPRewrite: fd.Admin.HTTPRewrite, HTTPInclude: fd.Admin.HTTPInclude,
					HTTPSRewrite: fd.Admin.HTTPSRewrite, HTTPSInclude: fd.Admin.HTTPSInclude,
				}
			}
			if fd.ClientRules != "" {
				r, err := v.Validate([]byte(fd.ClientRules))
				if err != nil {
					return nil, fmt.Errorf("%s: client rules: %w", where, err)
				}
				ex.Client = r
			}
			acct.Domains = append(acct.Domains, d)
			// A domain in two accounts is kept as test data for the
			// pipeline's conflict handling; Owner reports it.
			if prev, ok := s.owner[d.Name]; !ok {
				s.owner[d.Name] = u
			} else if prev != u {
				s.shared[d.Name] = true
			}
			s.extras[ownedDomain{u, d.Name}] = ex
		}
		s.accounts[u] = acct
		s.order = append(s.order, u)
	}
	return s, nil
}

// Server implements pipeline.Source.
func (s *Source) Server(context.Context) (pipeline.ServerData, error) { return s.server, nil }

// Users implements pipeline.Source.
func (s *Source) Users(context.Context) ([]model.User, error) { return slices.Clone(s.order), nil }

// Account implements pipeline.Source.
func (s *Source) Account(_ context.Context, u model.User) (pipeline.Account, error) {
	a, ok := s.accounts[u]
	if !ok {
		return pipeline.Account{}, fmt.Errorf("account %q: %w", u, pipeline.ErrNotFound)
	}
	return a, nil
}

// Owner implements pipeline.Source.
func (s *Source) Owner(_ context.Context, d model.Domain) (model.User, error) {
	if s.shared[d] {
		return "", fmt.Errorf("domain %q is listed by more than one account", d)
	}
	u, ok := s.owner[d]
	if !ok {
		return "", fmt.Errorf("domain %q: %w", d, pipeline.ErrNotFound)
	}
	return u, nil
}

// NameOwner implements pipeline.NameResolver: the account that lists the
// name as a domain, an alias or a service name; a name listed by more
// than one account is an error.
func (s *Source) NameOwner(_ context.Context, name model.Domain) (model.User, error) {
	var found []model.User
	for _, u := range s.order {
		for _, d := range s.accounts[u].Domains {
			if d.Name == name || d.ServiceName == name || slices.Contains(d.Aliases, name) {
				found = append(found, u)
				break
			}
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("name %q: %w", name, pipeline.ErrNotFound)
	case 1:
		return found[0], nil
	}
	return "", fmt.Errorf("name %q is listed by more than one account", name)
}

// AppTemplates implements pipeline.Extras.
func (s *Source) AppTemplates(context.Context) (map[model.TemplateName]string, error) {
	out := make(map[model.TemplateName]string, len(s.apps))
	for k, v := range s.apps {
		out[k] = v
	}
	return out, nil
}

// Domain implements pipeline.Extras.
func (s *Source) Domain(_ context.Context, u model.User, d pipeline.Domain, _ model.Effective) (pipeline.DomainExtras, error) {
	return s.extras[ownedDomain{u, d.Name}], nil
}
