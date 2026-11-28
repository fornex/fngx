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
	"path"
	"path/filepath"
	"slices"
	"strings"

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
	userDomains  = "etc/userdomains"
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
// It is not safe for concurrent use, as pipeline.Source allows.
type Source struct {
	cfg  Config
	root *os.Root

	owners    map[model.Domain]model.User // from /etc/userdomains, read on first use
	dedicated []netip.Addr                // from whmapi1 listips, read on first use
	dedLoaded bool
}

var _ pipeline.Source = (*Source)(nil)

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
// addon domains; the account must also list the name as one of its
// domains, otherwise it is not a primary name and Owner reports
// ErrNotFound.
func (s *Source) Owner(ctx context.Context, d model.Domain) (model.User, error) {
	if s.owners == nil {
		owners, err := s.readOwners()
		if err != nil {
			return "", err
		}
		s.owners = owners
	}
	u, ok := s.owners[d]
	if !ok {
		return "", fmt.Errorf("domain %q: %w", d, pipeline.ErrNotFound)
	}
	a, err := s.Account(ctx, u)
	if err != nil {
		return "", fmt.Errorf("domain %q: account %q: %w", d, u, err)
	}
	for _, dom := range a.Domains {
		if dom.Name == d {
			return u, nil
		}
	}
	return "", fmt.Errorf("domain %q: not a domain of account %q, only an alias or service name: %w", d, u, pipeline.ErrNotFound)
}

// readOwners parses /etc/userdomains: "name: user" lines. The line
// "*: nobody" and lines naming the "nobody" account are cPanel's own and
// skipped. A name or user that does not validate is an error: the file is
// cPanel's, and a bad line means it is not what this reader expects.
func (s *Source) readOwners() (map[model.Domain]model.User, error) {
	data, err := s.readFile(userDomains)
	if err != nil {
		return nil, fmt.Errorf("cpanel: domain owners: %w", err)
	}
	owners := map[model.Domain]model.User{}
	err = parseColonList(data, func(name, user string) error {
		if name == "*" || user == "nobody" {
			return nil
		}
		d, err := model.ParseDomain(name)
		if err != nil {
			// A wildcard subdomain or another name nginx cannot serve
			// by itself; it has no owner the pipeline could ask for.
			return nil //nolint:nilerr // skipped on purpose
		}
		u, err := model.ParseUser(user)
		if err != nil {
			return err
		}
		owners[d] = u
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cpanel: %s: %w", path.Join("/", userDomains), err)
	}
	return owners, nil
}
