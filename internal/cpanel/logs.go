// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/fornex/fngx/internal/model"
)

// logFile is the customlog part of a virtual host file. cPanel lists the
// access log in Apache's "combined" format and the "-bytes_log" it counts
// bandwidth from (observed on the test server,
// docs/discovery/cpnginx-behaviour.md).
type logFile struct {
	CustomLog []struct {
		Format string `yaml:"format"`
		Target string `yaml:"target"`
	} `yaml:"customlog"`
}

// AccessLogs returns the access logs cPanel's Apache writes for domain d
// of account u (U-7): the "combined" customlog targets of the domain's
// virtual host, first the HTTP one, then the HTTPS one if the domain has
// one. Only clean absolute paths are returned. It is not part of Account,
// so that a rebuild does not read the HTTPS file of every domain.
func (s *Source) AccessLogs(_ context.Context, u model.User, d model.Domain) ([]string, error) {
	if err := u.Validate(); err != nil {
		return nil, err
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	var mf mainFile
	mainPath := path.Join(userdataDir, string(u), "main")
	if err := s.readYAML(mainPath, &mf); err != nil {
		return nil, fmt.Errorf("account %q: %w", u, err)
	}
	vhost, ok := vhostOf(mf, d)
	if !ok {
		return nil, fmt.Errorf("%s is not a domain of account %q", d, u)
	}
	vh, err := model.ParseDomain(vhost)
	if err != nil {
		return nil, fmt.Errorf("virtual host %q: %w", vhost, err)
	}
	base := path.Join(userdataDir, string(u), string(vh))
	var out []string
	for _, f := range []string{base, base + "_SSL"} {
		ok, err := s.isRegular(f)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		var lf logFile
		if err := s.readYAML(f, &lf); err != nil {
			return nil, err
		}
		for _, l := range lf.CustomLog {
			t := l.Target
			if l.Format == "combined" && path.IsAbs(t) && path.Clean(t) == t {
				out = append(out, t)
			}
		}
	}
	return out, nil
}

// vhostOf returns the virtual host that serves d (Account): the main
// domain and subdomains have their own, an addon domain the subdomain
// addon_domains names.
func vhostOf(mf mainFile, d model.Domain) (string, bool) {
	same := func(s string) bool {
		n, err := model.ParseDomain(s)
		return err == nil && n == d
	}
	if same(mf.MainDomain) {
		return mf.MainDomain, true
	}
	for name, vhost := range mf.AddonDomains {
		if same(name) {
			return vhost, true
		}
	}
	for _, name := range mf.SubDomains {
		if !strings.HasPrefix(name, "*.") && same(name) {
			return name, true
		}
	}
	return "", false
}
