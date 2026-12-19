// SPDX-License-Identifier: GPL-3.0-or-later

package pipeline

import (
	"context"
	"errors"
	"net/netip"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/render"
	"github.com/fornex/fngx/internal/userrules"
)

// ErrNotFound is wrapped by Source methods when an account or domain does
// not exist in cPanel.
var ErrNotFound = errors.New("not found")

// Source provides the cPanel data the configuration is built from (A-1):
// accounts, domains, aliases, document roots, certificates and IP
// addresses. The reader of the real cPanel data is the cpanel package; the
// fixture package provides one backed by a JSON file for tests.
//
// Implementations must be safe to call from one goroutine at a time; the
// pipeline does not call them concurrently.
type Source interface {
	// Server returns the server-wide data.
	Server(ctx context.Context) (ServerData, error)
	// Users lists every account. The pipeline treats the list as complete:
	// a domain of an account that is not listed is removed from nginx by
	// "rebuild all".
	Users(ctx context.Context) ([]model.User, error)
	// Account returns one account and all its domains. A missing account
	// wraps ErrNotFound.
	Account(ctx context.Context, u model.User) (Account, error)
	// Owner returns the account that owns the domain with this primary
	// name. Aliases are not primary names. A missing domain wraps
	// ErrNotFound. A domain listed by more than one account is an error
	// (not ErrNotFound): no account may win by accident, which is also how
	// "rebuild all" treats it.
	Owner(ctx context.Context, d model.Domain) (model.User, error)
}

// ServerData is the server-wide part of the cPanel data.
type ServerData struct {
	// Addresses are the shared addresses nginx listens on; empty means
	// all addresses (render.Server.Addresses).
	Addresses []netip.Addr
	// IPv6 makes nginx also listen on the IPv6 wildcard address when
	// Addresses is empty (render.Server.IPv6, M-1).
	IPv6 bool
	// Dedicated are all dedicated addresses of the server.
	Dedicated []netip.Addr
	// Apache is where Apache listens for proxy and hybrid domains (M-6).
	// nil keeps Config.Server.Apache.
	Apache *render.Apache
	// Hostname is the server's own name with the certificate of cPanel's
	// services, nil if it has none or is a domain of an account (M-2).
	Hostname *render.Hostname
	// Warnings are problems with the server data that do not stop the
	// operation; they go into the report.
	Warnings []string
	// Local are the networks of this server and Cloudflare the ranges
	// Apache trusts as Cloudflare (render.Server.Local and Cloudflare,
	// M-6).
	Local, Cloudflare []netip.Prefix
}

// Account is one cPanel account.
type Account struct {
	User    model.User
	Domains []Domain
	// Suspended is true while cPanel has the account suspended. Its
	// domains need no services (ServiceDomain.Off, PHP-8) and are passed
	// to Apache, which shows cPanel's suspension page (customer decision
	// on suspended accounts, docs/hooks.md).
	Suspended bool
}

// Domain is the cPanel data of one domain: the main domain, a subdomain or
// an addon domain. Parked domains are aliases of the domain they are parked
// on.
type Domain struct {
	Name    model.Domain
	Aliases []model.Domain
	Kind    render.Kind
	DocRoot string
	// HomeDir is the owner's home directory, empty if unknown; its
	// public_html is served under /~<owner>/ with the setting userdir
	// (U-5, nginx mode).
	HomeDir string
	// IPs are the dedicated addresses of the domain, if any.
	IPs []netip.Addr
	// ApacheIP is the address of the domain's Apache virtual host, if
	// known (render.Domain.ApacheIP).
	ApacheIP netip.Addr
	// TLS is the installed certificate, nil if there is none.
	TLS *render.TLS
	// AccessLog and BytesLog are the access log and the bytes log of the
	// domain's virtual host in cPanel's data, empty if unknown
	// (render.Domain.AccessLog, N-8).
	AccessLog, BytesLog string
	// ServiceName is the cPanel service name of the domain, empty if it has
	// none or it equals Name: the "servername" of its cPanel virtual host,
	// which for an addon domain is the subdomain behind it (see
	// docs/cpanel-source.md). It answers like the domain while the domain
	// is blocked (U-16).
	ServiceName model.Domain
	// ServiceSubdomains are the cPanel service subdomains Apache answers
	// for the domain (cpanel., webmail. and so on; M-2, decision 45):
	// passed to Apache in every mode, and blocked with the domain (U-16).
	// None is a name of an account's site.
	ServiceSubdomains []model.Domain
	// OtherServiceNames are further service subdomains cPanel created DNS
	// records for but does not answer for this domain over HTTPS (whm.,
	// those of parked domains). Only a blocked domain uses them, so that
	// they too answer like the domain (customer, 30.11.2026).
	OtherServiceNames []model.Domain
	// Err, when set, means the cPanel data of this domain could not be
	// read or did not pass the checks. The pipeline fails the domain and
	// keeps its live configuration, while the other domains of the
	// account go on (N-4); leaving the domain out instead would make
	// "rebuild all" remove it. With an empty DocRoot only Name is
	// meaningful. A source that read the names and the document root but
	// not the rest (address, certificate) keeps them set: a blocked domain
	// is then still rendered blocked, with a warning (U-16).
	Err error
}

// NameResolver is implemented by a Source that can find the account of
// any name cPanel knows: a primary name, an alias, or the subdomain behind
// an addon domain. Reconcile uses it for names that come from cPanel
// hooks, such as the virtual host a certificate was installed on.
type NameResolver interface {
	// NameOwner returns the account of the name; a missing name wraps
	// ErrNotFound.
	NameOwner(ctx context.Context, name model.Domain) (model.User, error)
}

// Extras provides the generator input that comes neither from cPanel nor
// from the settings store: application templates (T-2), PHP-FPM sockets
// (PHP-4), the admin's rules (T-6) and the client's rules (T-7). The
// phpfpm package provides the sockets for the real server; templates and
// rules will come from their own parts of the plugin, and the fixture
// package provides all of them for tests. A nil Extras means none of them
// exist, so domains in nginx mode fail to render for lack of a PHP-FPM
// socket.
type Extras interface {
	// AppTemplates returns application templates (T-2) in addition to the
	// renderer's built-in and custom ones; an entry replaces the
	// renderer's template of the same name.
	AppTemplates(ctx context.Context) (map[model.TemplateName]string, error)
	// Domain returns the extra input of one domain. d is its cPanel data;
	// eff are its effective settings, which decide for example the PHP
	// version of the pool.
	Domain(ctx context.Context, u model.User, d Domain, eff model.Effective) (DomainExtras, error)
}

// DomainExtras is the extra input of one domain.
type DomainExtras struct {
	// PHPSocket is the PHP-FPM socket, required in nginx mode.
	PHPSocket string
	Admin     render.AdminRules
	// Client must come from userrules.Validator.Validate.
	Client *userrules.Rules
	// Warnings are problems that leave part of the input out without
	// failing the domain; they go into the operation's report.
	Warnings []string
}

// Services is implemented by an Extras that runs processes for the
// domains: the PHP-FPM pools of domains in nginx mode (PHP-4, PHP-8). The
// pipeline calls Prepare before it generates the configuration, so that a
// pool exists before nginx sends requests to it, and Cleanup after the
// configuration is applied, so that a pool the live configuration still
// uses is never removed.
type Services interface {
	// Prepare starts or updates what the domains need. domains are the
	// domains of the operation that are still going on after their input
	// was prepared. A domain in the returned map fails at StageExtras and
	// keeps its live configuration (N-4).
	Prepare(ctx context.Context, domains []ServiceDomain) map[model.Domain]error
	// Cleanup removes what the live configuration no longer needs, after
	// the operation applied its configuration or found it unchanged. It
	// returns warnings; nothing in it can fail the operation.
	Cleanup(ctx context.Context, c Cleanup) []string
}

// ServiceDomain is a domain as Services see it.
type ServiceDomain struct {
	Domain model.Domain
	User   model.User
	Mode   model.Mode
	// Off means the domain needs no service whatever its mode: it is
	// blocked (U-16), or its account is suspended (PHP-8).
	Off bool
}

// Cleanup says which domains the operation changed.
type Cleanup struct {
	// Live are the domains whose configuration the operation applied, and
	// the domains that need no service (Off) whatever happened to them.
	Live []ServiceDomain
	// Removed are the domains whose configuration was removed.
	Removed []model.Domain
	// Kept are the domains that failed: their live configuration is the
	// previous one, so what it uses must stay.
	Kept []model.Domain
	// All is set when the operation covered every domain of a complete
	// account list: whatever belongs to no domain in Live or Kept may go.
	All bool
}
