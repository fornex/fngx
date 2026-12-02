// SPDX-License-Identifier: GPL-3.0-or-later

package phpfpm

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
)

var (
	_ pipeline.Extras   = (*Manager)(nil)
	_ pipeline.Services = (*Manager)(nil)
)

// AppTemplates implements pipeline.Extras. Application templates (T-2)
// are not part of this package: the renderer has the built-in ones and
// reads the admin's from its custom template directory.
func (m *Manager) AppTemplates(context.Context) (map[model.TemplateName]string, error) {
	return nil, nil
}

// Domain implements pipeline.Extras: it returns the socket of the domain's
// pool in nginx mode and remembers the pool for Prepare. Other modes need
// no pool.
func (m *Manager) Domain(ctx context.Context, u model.User, d pipeline.Domain, eff model.Effective) (pipeline.DomainExtras, error) {
	if eff.Mode.Value != model.ModeNginx {
		return pipeline.DomainExtras{}, nil
	}
	if m.tmplErr != nil {
		return pipeline.DomainExtras{}, m.tmplErr
	}
	name := eff.PHPVersion.Value
	if name == model.BuiltinPHPVersion {
		var err error
		if name, err = m.vhostVersion(ctx, d); err != nil {
			return pipeline.DomainExtras{}, err
		}
	}
	v, err := ParseVersion(name)
	if err != nil {
		return pipeline.DomainExtras{}, err
	}
	if !m.IsSetUp(v) {
		return pipeline.DomainExtras{}, fmt.Errorf("PHP version %s is not set up; run \"%s php add %s\"", v, product.Name, v)
	}
	if err := eff.PHP.Validate(); err != nil {
		return pipeline.DomainExtras{}, err
	}
	acct, err := m.cfg.Accounts(u)
	if err != nil {
		return pipeline.DomainExtras{}, fmt.Errorf("account %s: %w", u, err)
	}
	if acct.Home == "" || acct.Group == "" {
		return pipeline.DomainExtras{}, fmt.Errorf("account %s: no home directory or group", u)
	}
	sock := socketPath(m.cfg.RunDir, v, d.Name)
	php := eff.PHP
	admin := slices.Clone(php.AdminINI)
	if !hasINI(admin, "error_log") {
		admin = append(admin, model.INIEntry("error_log="+ErrorLog(acct.Home, d.Name)))
	}
	if !hasINI(admin, "log_errors") {
		admin = append(admin, "log_errors=on")
	}
	slices.Sort(admin)
	for _, e := range admin {
		if err := e.Validate(); err != nil {
			return pipeline.DomainExtras{}, err
		}
	}
	text, err := renderPool(m.tmpl, PoolData{
		Product: product.Name, Name: string(d.Name), Domain: string(d.Name), Version: v.String(),
		User: string(u), Group: acct.Group, Home: acct.Home, DocRoot: d.DocRoot,
		Socket: sock, ListenGroup: m.cfg.ListenGroup,
		MaxChildren: php.MaxChildren.Value, MaxRequests: php.MaxRequests.Value,
		IdleTimeout: php.IdleTimeout.Value, RequestTimeout: php.RequestTimeout.Value,
		AdminINI: iniList(admin), INI: iniList(php.INI),
	})
	if err != nil {
		return pipeline.DomainExtras{}, err
	}
	m.want[d.Name] = &pool{version: v, text: text}
	return pipeline.DomainExtras{PHPSocket: sock}, nil
}

func hasINI(list []model.INIEntry, name model.ININame) bool {
	for _, e := range list {
		if n, _ := e.Split(); n == name {
			return true
		}
	}
	return false
}

// vhostVersion is the version cPanel's MultiPHP assigns to the domain. An
// addon domain's virtual host is its service subdomain
// (docs/cpanel-source.md), so that name is tried second.
func (m *Manager) vhostVersion(ctx context.Context, d pipeline.Domain) (model.PHPVersion, error) {
	if m.cfg.Versions == nil {
		return "", errors.New("no PHP version set and cPanel's MultiPHP versions are not available")
	}
	if !m.vhostsSet {
		m.vhosts, m.vhostsErr = m.cfg.Versions.VhostVersions(ctx)
		m.vhostsSet = true
	}
	if m.vhostsErr != nil {
		return "", fmt.Errorf("PHP version from cPanel: %w", m.vhostsErr)
	}
	for _, n := range []model.Domain{d.Name, d.ServiceName} {
		if v, ok := m.vhosts[n]; ok && n != "" {
			return v, nil
		}
	}
	return "", fmt.Errorf("cPanel's MultiPHP lists no PHP version for %s", d.Name)
}

// change is one pool file written by Prepare, with what it replaced.
type change struct {
	domain model.Domain
	file   string
	old    []byte // nil: the file did not exist
}

// Prepare implements pipeline.Services: it writes the pools of the domains
// in nginx mode, tests each changed version with "php-fpm -t" and starts
// or reloads its master (PHP-4, PHP-6). A pool that fails the test is put
// back as it was and its domain fails; the other domains go on. Blocked
// domains and domains of suspended accounts get no pool (PHP-8).
func (m *Manager) Prepare(ctx context.Context, domains []pipeline.ServiceDomain) map[model.Domain]error {
	errs := map[model.Domain]error{}
	byVersion := map[string][]change{}
	versions := map[string]Version{}
	for _, sd := range domains {
		p, ok := m.want[sd.Domain]
		if !ok || sd.Off || sd.Mode != model.ModeNginx {
			continue
		}
		v := p.version
		versions[v.String()] = v
		file := m.cfg.fs(m.cfg.poolFile(v, sd.Domain))
		old, err := os.ReadFile(file) //nolint:gosec // path from the configuration and a validated domain name
		switch {
		case err == nil && string(old) == string(p.text):
			continue
		case errors.Is(err, fs.ErrNotExist):
			old = nil
		case err != nil:
			errs[sd.Domain] = err
			continue
		}
		if _, err := writeIfChanged(file, p.text, 0o600); err != nil {
			errs[sd.Domain] = err
			continue
		}
		byVersion[v.String()] = append(byVersion[v.String()], change{sd.Domain, file, old})
	}
	names := make([]string, 0, len(versions))
	for n := range versions {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		v, changes := versions[n], byVersion[n]
		if len(changes) == 0 {
			if !m.active(ctx, v) {
				if err := m.applyVersion(ctx, v, false); err != nil {
					m.log.Warn("master not running", "version", n, "error", err.Error())
				}
			}
			continue
		}
		if err := m.test(ctx, v); err != nil && m.isolate(ctx, v, changes, errs) == 0 {
			// Every change was put back: the version runs as before, and
			// its configuration on disk is the one that failed the test,
			// so the master must not be reloaded with it.
			m.log.Warn("no pool change accepted; master left as it is", "version", n)
			continue
		}
		// Tested: either all changes together, or the accepted ones, the
		// last of which passed (a rejected change after it was put back).
		if err := m.applyVersion(ctx, v, true); err != nil {
			// Put the old pools back so the master can run as before.
			for _, c := range changes {
				if errs[c.domain] == nil {
					m.restore(c)
					errs[c.domain] = err
				}
			}
			if err2 := m.applyVersion(ctx, v, false); err2 != nil {
				m.log.Error("master failed after restoring the pools", "version", n, "error", err2.Error())
			}
		}
	}
	return errs
}

// isolate finds the pools that make the version's configuration fail: it
// puts every change back, then adds them one at a time with a test after
// each. Only runs when the test of all changes together failed. It returns
// how many changes were accepted.
func (m *Manager) isolate(ctx context.Context, v Version, changes []change, errs map[model.Domain]error) int {
	accepted := 0
	for _, c := range changes {
		m.restore(c)
	}
	for _, c := range changes {
		if _, err := writeIfChanged(c.file, m.want[c.domain].text, 0o600); err != nil {
			errs[c.domain] = err
			continue
		}
		if err := m.test(ctx, v); err != nil {
			m.restore(c)
			errs[c.domain] = err
			m.log.Warn("pool rejected", "domain", c.domain, "version", v.String(), "error", err.Error())
			continue
		}
		accepted++
	}
	return accepted
}

func (m *Manager) restore(c change) {
	var err error
	if c.old == nil {
		err = os.Remove(c.file)
	} else {
		_, err = writeIfChanged(c.file, c.old, 0o600)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.log.Error("restoring a pool failed", "file", c.file, "error", err.Error())
	}
}

// Cleanup implements pipeline.Services: it removes the pools the live
// configuration no longer uses — of domains that left nginx mode, changed
// version, were blocked, removed or whose account is suspended (PHP-8) —
// and stops a master left without pools.
func (m *Manager) Cleanup(ctx context.Context, c pipeline.Cleanup) []string {
	versions, err := m.setUp()
	if err != nil {
		return []string{fmt.Sprintf("PHP-FPM cleanup: %v", err)}
	}
	keep := map[model.Domain]string{} // domain -> version whose pool stays; "" keeps all
	for _, d := range c.Kept {
		keep[d] = ""
	}
	for _, sd := range c.Live {
		if p, ok := m.want[sd.Domain]; ok && !sd.Off && sd.Mode == model.ModeNginx {
			keep[sd.Domain] = p.version.String()
		}
	}
	scope := map[model.Domain]bool{}
	for _, sd := range c.Live {
		scope[sd.Domain] = true
	}
	for _, d := range c.Removed {
		scope[d] = true
	}
	var warns []string
	for _, v := range versions {
		pools, err := m.pools(v)
		if err != nil {
			warns = append(warns, fmt.Sprintf("PHP-FPM %s: %v", v, err))
			continue
		}
		touched := false
		for _, d := range pools {
			kv, kept := keep[d]
			if kept && (kv == "" || kv == v.String()) {
				continue
			}
			if !kept && !scope[d] && !c.All {
				continue // not part of this operation
			}
			if err := os.Remove(m.cfg.fs(m.cfg.poolFile(v, d))); err != nil && !errors.Is(err, fs.ErrNotExist) {
				warns = append(warns, fmt.Sprintf("PHP-FPM pool of %s (%s): %v", d, v, err))
				continue
			}
			m.log.Info("pool removed", "domain", d, "version", v.String())
			touched = true
		}
		if touched {
			if err := m.applyVersion(ctx, v, false); err != nil {
				warns = append(warns, fmt.Sprintf("PHP-FPM %s: %v", v, err))
			}
		}
	}
	return warns
}
