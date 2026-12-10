// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/fornex/fngx/internal/domlog"
	"github.com/fornex/fngx/internal/model"
)

// customLog is one entry of the customlog list of a virtual host file.
// cPanel lists the access log in Apache's "combined" format and the
// "-bytes_log" it counts bandwidth from, in the HTTP file only (observed
// with cPanel 134 on the test server, docs/discovery/cpanel.md):
//
//	customlog:
//	  - format: combined
//	    target: /etc/apache2/logs/domlogs/example.com
//	  - format: "\"%{%s}t %I .\\n%{%s}t %O .\""
//	    target: /etc/apache2/logs/domlogs/example.com-bytes_log
type customLog struct {
	Format string `yaml:"format"`
	Target string `yaml:"target"`
}

// logFile is the customlog part of a virtual host file.
type logFile struct {
	CustomLog []customLog `yaml:"customlog"`
}

// domlogsDir is where cPanel's Apache writes the access logs of the
// virtual hosts without a customlog of their own: httpd.conf pipes every
// request to "splitlogs --dir=/etc/apache2/logs/domlogs", once for the
// access log and once with "--suffix=-bytes_log", and splitlogs writes
// DIR/<virtual host>, DIR/<virtual host>-ssl_log for the TLS port and
// DIR/<virtual host>-bytes_log (docs/domlogs.md). cPanel 134 writes a
// customlog list only into the HTTP file of an account's main domain; the
// files of subdomains and of the subdomains behind addon domains, and
// every _SSL file, have none, and Apache still logged their requests
// there (observed, docs/testing/server-checks-2.md).
const domlogsDir = domlog.DefaultDir

// Suffixes splitlogs adds to the name of a virtual host.
const (
	sslLogSuffix   = "-ssl_log"
	bytesLogSuffix = "-bytes_log"
)

// vhostLogTargets returns the access log and the bytes log of a virtual
// host file: those its customlog list names, or, when the file has no
// customlog list at all, where splitlogs writes them (domlogsDir). A list
// that names other files is taken as it is (N-8).
func vhostLogTargets(vhost model.Domain, list []customLog) (access, bytes string) {
	if len(list) == 0 {
		access = path.Join(domlogsDir, string(vhost))
		return access, access + bytesLogSuffix
	}
	return logTargets(list)
}

// logTargets returns the access log (format "combined") and the bytes log
// (a format with Apache's %O, bytes sent) of a customlog list, as clean
// absolute paths, or "" for one that is missing (N-8).
func logTargets(list []customLog) (access, bytes string) {
	for _, l := range list {
		t := l.Target
		if !path.IsAbs(t) || path.Clean(t) != t {
			continue
		}
		switch {
		case l.Format == "combined" && access == "":
			access = t
		case strings.Contains(l.Format, "%O") && bytes == "":
			bytes = t
		}
	}
	return access, bytes
}

// AccessLogs returns the access logs cPanel's Apache writes for domain d
// of account u (U-7): the "combined" customlog targets of the domain's
// virtual host, first the HTTP one, then the HTTPS one if the domain has
// one; for a file without a customlog list, where splitlogs writes its
// log (domlogsDir). Only clean absolute paths are returned. It is not part of Account,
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
		if len(lf.CustomLog) == 0 {
			// Where splitlogs writes the log of this virtual host
			// (domlogsDir).
			t := path.Join(domlogsDir, string(vh))
			if f != base {
				t += sslLogSuffix
			}
			out = append(out, t)
			continue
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
