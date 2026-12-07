// SPDX-License-Identifier: GPL-3.0-or-later

// Package cpanel reads the cPanel data the nginx configuration is built
// from (A-1): accounts, their domains, aliases, document roots,
// certificates and IP addresses. It implements pipeline.Source.
//
// The data comes from the files cPanel itself keeps, not from WHM API 1
// calls per domain, so that a full rebuild of a server with 10 000 domains
// (N-1) costs a few file reads per account and one API call in total. The
// file formats are not published by cPanel; docs/discovery/cpanel.md
// records what was observed on a test server, and docs/cpanel-source.md
// lists which file each value comes from. Every value read is checked
// before it is used, either here or by the generator (N-6); no value is
// ever passed to a shell.
//
//   - /var/cpanel/users/<user>: one file per account; the list of
//     accounts and their suspension, with /var/cpanel/suspended/<user>.
//   - /var/cpanel/userdata/<user>/main: the domains of the account.
//   - /var/cpanel/userdata/<user>/<vhost> and <vhost>_SSL: document root,
//     aliases, address and service name of each Apache virtual host.
//   - /var/cpanel/ssl/apache_tls/<vhost>/combined: key and certificate
//     chain installed for an SSL virtual host.
//   - /etc/userdomains: the account that owns a name.
//   - /var/cpanel/cpanel.config and /var/cpanel/mainip: where Apache
//     listens.
//   - /etc/apache2/conf/httpd.conf: the address families Apache listens
//     on ("Listen" lines), which nginx takes over.
//   - "whmapi1 listips": which addresses are dedicated.
package cpanel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
)

// Paths of the cPanel files, relative to Config.Root.
const (
	usersDir     = "var/cpanel/users"
	suspendedDir = "var/cpanel/suspended"
	userdataDir  = "var/cpanel/userdata"
	tlsDir       = "var/cpanel/ssl/apache_tls"
	cpanelConfig = "var/cpanel/cpanel.config"
	mainIPFile   = "var/cpanel/mainip"
	httpdConf    = "etc/apache2/conf/httpd.conf"
	ifInet6      = "proc/net/if_inet6"
	// cPanel's mod_remoteip file for Cloudflare (docs/install.md).
	cloudflareConf = "etc/apache2/conf.d/includes/cloudflare.conf"
	userDomains    = "etc/userdomains"
)

// DefaultWHMAPI is the WHM API 1 command-line tool. The full path is
// required on CloudLinux (docs/discovery/cpanel.md, section 1).
const DefaultWHMAPI = "/usr/local/cpanel/bin/whmapi1"

// Runner runs a program with fixed arguments and returns its standard
// output. It never goes through a shell (N-6).
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner runs the program with os/exec.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output() //nolint:gosec // fixed program and arguments
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(ee.Stderr)))
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// Config configures a Source.
type Config struct {
	// Root is the directory the cPanel paths are relative to: "/" on a
	// server, a test tree in tests. Certificate paths handed to the
	// generator are under it too. Default "/".
	Root string
	// WHMAPI is the whmapi1 binary. Default DefaultWHMAPI.
	WHMAPI string
	// Run runs whmapi1. Default ExecRunner.
	Run Runner
}

// Source reads the cPanel data of one server. Server-wide lists (dedicated
// addresses, the owner of each name) are read once and kept, so a Source
// is meant to live for one operation; a new operation opens a new one.
// It is safe for concurrent use: the lists read once are guarded, so
// that the WHM domain list can read accounts in parallel (ops.ListDomains).
type Source struct {
	cfg  Config
	root *os.Root // os.Root is safe for concurrent use

	// mu guards owners, sites, config and host; dedMu the addresses from
	// whmapi1 and primaryMu the index of every account, which are held
	// while they are built: building them reads accounts, which take mu
	// and dedMu, never primaryMu.
	mu        sync.Mutex
	dedMu     sync.Mutex
	primaryMu sync.Mutex

	owners     map[model.Domain]model.User   // from /etc/userdomains, read on first use
	primary    map[model.Domain][]model.User // from every account, built on first need
	primaryErr error
	dedicated  []netip.Addr // from whmapi1 listips, read on first use
	addrs      []netip.Addr // every address listips lists
	dedLoaded  bool

	sites    map[model.Domain]model.User // /etc/userdomains for service names
	sitesErr error
	config   map[string]string // cpanel.config, read on first use
	host     model.Domain      // the hostname, once read; excluded from service names
}

var (
	_ pipeline.Source       = (*Source)(nil)
	_ pipeline.NameResolver = (*Source)(nil)
)

// ConcurrentReads reports that Account and the other methods may be
// called from several goroutines at once (ops.ConcurrentSource).
func (s *Source) ConcurrentReads() bool { return true }

// New opens a Source. Close releases it.
func New(cfg Config) (*Source, error) {
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	if cfg.WHMAPI == "" {
		cfg.WHMAPI = DefaultWHMAPI
	}
	if cfg.Run == nil {
		cfg.Run = ExecRunner
	}
	// Certificate paths go into the nginx configuration, which takes
	// only absolute paths.
	abs, err := filepath.Abs(cfg.Root)
	if err != nil {
		return nil, fmt.Errorf("cpanel: %w", err)
	}
	cfg.Root = abs
	r, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return nil, fmt.Errorf("cpanel: %w", err)
	}
	return &Source{cfg: cfg, root: r}, nil
}

// Close releases the Source.
func (s *Source) Close() error { return s.root.Close() }

// Users implements pipeline.Source: every file in /var/cpanel/users whose
// name is a valid account name. Other entries (for example editor backup
// files or a name this project does not accept) are skipped; such a name
// can never have been configured, so skipping it removes nothing.
func (s *Source) Users(context.Context) ([]model.User, error) {
	entries, err := fs.ReadDir(s.root.FS(), usersDir)
	if err != nil {
		return nil, fmt.Errorf("cpanel: accounts: %w", err)
	}
	var out []model.User
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		u, err := model.ParseUser(e.Name())
		if err != nil {
			continue
		}
		out = append(out, u)
	}
	slices.Sort(out)
	return out, nil
}

// Owner implements pipeline.Source. /etc/userdomains names the account of
// every name cPanel knows, including aliases and the subdomains behind
// addon domains; it is the fast path. The answer always comes from the
// account's own domain list, as "rebuild all" sees it: when
// /etc/userdomains does not lead to an account listing the name (the
// file is stale, or the name is an alias), every account is read once
// and searched. Only a name no account lists is ErrNotFound; an account
// that cannot be read in that search is an error, so a domain is never
// removed because of a read error (N-4).
func (s *Source) Owner(ctx context.Context, d model.Domain) (model.User, error) {
	if u, ok := s.fastOwners()[d]; ok {
		if a, err := s.Account(ctx, u); err == nil && hasDomain(a, d) {
			return u, nil
		}
	}
	s.primaryMu.Lock()
	if s.primary == nil && s.primaryErr == nil {
		s.primary, s.primaryErr = s.primaryIndex(ctx)
	}
	primary, perr := s.primary, s.primaryErr
	s.primaryMu.Unlock()
	if perr != nil {
		return "", fmt.Errorf("domain %q: %w", d, perr)
	}
	switch us := primary[d]; len(us) {
	case 0:
		return "", fmt.Errorf("domain %q: %w", d, pipeline.ErrNotFound)
	case 1:
		return us[0], nil
	default:
		return "", fmt.Errorf("domain %q is listed by accounts %q", d, us)
	}
}

// NameOwner implements pipeline.NameResolver: the account of any name in
// /etc/userdomains, which lists aliases and the subdomains behind addon
// domains too (docs/discovery/cpanel.md). A name of a primary domain
// that the file lacks is found through Owner. The answer only chooses
// which account to rebuild, so the file is trusted as long as the account
// exists.
func (s *Source) NameOwner(ctx context.Context, name model.Domain) (model.User, error) {
	if u, ok := s.fastOwners()[name]; ok {
		if _, err := s.Account(ctx, u); err == nil {
			return u, nil
		}
	}
	return s.Owner(ctx, name)
}

// fastOwners returns /etc/userdomains, read once per Source; a file that
// cannot be read gives an empty map: only the fast path of Owner is lost,
// the answer still comes from the account lists, just more slowly. The
// Source has no logger to report it to.
func (s *Source) fastOwners() map[model.Domain]model.User {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owners == nil {
		owners, err := s.readOwners()
		if err != nil {
			owners = map[model.Domain]model.User{}
		}
		s.owners = owners
	}
	return s.owners
}

func hasDomain(a pipeline.Account, d model.Domain) bool {
	for _, dom := range a.Domains {
		if dom.Name == d {
			return true
		}
	}
	return false
}

// primaryIndex maps every domain of every account to the accounts that
// list it.
func (s *Source) primaryIndex(ctx context.Context) (map[model.Domain][]model.User, error) {
	users, err := s.Users(ctx)
	if err != nil {
		return nil, err
	}
	idx := map[model.Domain][]model.User{}
	for _, u := range users {
		a, err := s.Account(ctx, u)
		if err != nil {
			return nil, fmt.Errorf("account %q: %w", u, err)
		}
		for _, dom := range a.Domains {
			if !slices.Contains(idx[dom.Name], u) {
				idx[dom.Name] = append(idx[dom.Name], u)
			}
		}
	}
	return idx, nil
}

// readOwners parses /etc/userdomains: "name: user" lines. The line
// "*: nobody", lines naming the "nobody" account and lines with a name
// or user this project does not accept are skipped: the file is only a
// fast path, and Owner falls back to the accounts for anything it lacks.
func (s *Source) readOwners() (map[model.Domain]model.User, error) {
	data, err := s.readFile(userDomains)
	if err != nil {
		return nil, fmt.Errorf("cpanel: domain owners: %w", err)
	}
	owners := map[model.Domain]model.User{}
	err = parseColonList(data, func(name, user string) error {
		d, errD := model.ParseDomain(name)
		u, errU := model.ParseUser(user)
		if errD == nil && errU == nil && user != "nobody" {
			owners[d] = u
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cpanel: /%s: %w", userDomains, err)
	}
	return owners, nil
}
