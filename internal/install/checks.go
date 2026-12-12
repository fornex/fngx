// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/product"
)

// Level is how serious a finding is.
type Level string

// Levels. An error stops install and enable; a warning is printed and the
// operation goes on; info only describes the server.
const (
	LevelError   Level = "error"
	LevelWarning Level = "warning"
	LevelInfo    Level = "info"
)

// Finding is one result of the checks.
type Finding struct {
	Level Level  `json:"level"`
	Code  string `json:"code"`
	Msg   string `json:"message"`
	// Fix tells the administrator what to do, if anything.
	Fix string `json:"fix,omitempty"`
}

// Findings is the result of the checks.
type Findings []Finding

// Errors returns the findings of level error.
func (f Findings) Errors() Findings {
	var out Findings
	for _, x := range f {
		if x.Level == LevelError {
			out = append(out, x)
		}
	}
	return out
}

func (f *Findings) add(l Level, code, fix, format string, a ...any) {
	*f = append(*f, Finding{Level: l, Code: code, Msg: fmt.Sprintf(format, a...), Fix: fix})
}

// Supported systems (SPEC section 3). cPanel itself supports these too
// (docs/discovery/cpanel.md, section 10).
var supportedOS = map[string][]string{
	"almalinux":  {"8", "9", "10"},
	"cloudlinux": {"8", "9", "10"},
	"ubuntu":     {"22.04", "24.04"},
}

// MinCPanelVersion is the oldest cPanel & WHM version the plugin is meant
// for: 134 is the current LTS (docs/discovery/cpanel.md). Older versions
// get a warning, not an error, because the customer has not named the
// versions on their servers. Proposal of the developer.
const MinCPanelVersion = 134

// checker runs the checks of install and enable.
type checker struct {
	sys System
	p   Paths
}

// osRelease parses /etc/os-release (KEY=value, values optionally quoted).
func parseOSRelease(data []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		} else {
			v = strings.Trim(v, `"'`)
		}
		m[k] = v
	}
	return m
}

func (c checker) checkOS(f *Findings) {
	data, err := c.sys.ReadFile(c.p.OSRelease)
	if err != nil {
		f.add(LevelError, "os", "", "cannot identify the operating system: %v", err)
		return
	}
	m := parseOSRelease(data)
	id, ver := m["ID"], m["VERSION_ID"]
	allowed, ok := supportedOS[id]
	if !ok {
		f.add(LevelError, "os", "", "operating system %q is not supported; supported: AlmaLinux 8-10, CloudLinux 8-10, Ubuntu 22.04 and 24.04", m["PRETTY_NAME"]+" ("+id+")")
		return
	}
	v := ver
	if id != "ubuntu" {
		v, _, _ = strings.Cut(ver, ".")
	}
	if !slices.Contains(allowed, v) {
		f.add(LevelError, "os", "", "%s %s is not supported; supported versions: %s", id, ver, strings.Join(allowed, ", "))
		return
	}
	f.add(LevelInfo, "os", "", "operating system: %s %s", id, ver)
}

// cpanelMajor parses /usr/local/cpanel/version, for example "11.134.0.78".
func cpanelMajor(data []byte) (int, error) {
	s := strings.TrimSpace(string(data))
	parts := strings.Split(s, ".")
	if len(parts) < 2 || parts[0] != "11" {
		return 0, fmt.Errorf("unexpected cPanel version %q", s)
	}
	return strconv.Atoi(parts[1])
}

func (c checker) checkCPanel(f *Findings) {
	data, err := c.sys.ReadFile(c.p.CPanelVersion)
	if err != nil {
		f.add(LevelError, "cpanel", "", "cPanel & WHM is not installed or its version cannot be read: %v", err)
		return
	}
	v, err := cpanelMajor(data)
	if err != nil {
		f.add(LevelError, "cpanel", "", "%v", err)
		return
	}
	if v < MinCPanelVersion {
		f.add(LevelWarning, "cpanel", "update cPanel & WHM to 134 (LTS) or later", "cPanel & WHM %d is older than %d and was not tested", v, MinCPanelVersion)
		return
	}
	f.add(LevelInfo, "cpanel", "", "cPanel & WHM %d", v)
}

// eaPackages lists the installed EasyApache 4 packages through the
// documented WHM API 1 function ea4_get_currently_installed_packages.
func (c checker) eaPackages(ctx context.Context) ([]string, error) {
	var out struct {
		Packages []string `json:"packages"`
	}
	if err := whmapi(ctx, c.sys, c.p, &out, "ea4_get_currently_installed_packages"); err != nil {
		return nil, err
	}
	return out.Packages, nil
}

// conflict is a product that cannot run next to the plugin.
type conflict struct {
	code, name, fix string
	paths           []string // any of them existing means installed
}

// Detection paths. ea-nginx: its configuration directory and control
// script (docs/discovery/cpanel.md, section 10), besides the package.
// Engintron: its install directory, WHM page and command, from its
// installer engintron.sh (v2.13). LiteSpeed: the directory of the
// uninstall scripts cPanel documents. Cpnginx: the paths its
// documentation names (SPEC I-9) and the ones its removal deleted on the
// test server (docs/install.md); only their existence is checked.
var conflicts = []conflict{
	{"ea-nginx", "ea-nginx (cPanel's NGINX with reverse proxy)", "remove ea-nginx (WHM > EasyApache 4) before installing",
		[]string{"/etc/nginx/conf.d/ea-nginx.conf", "/usr/local/cpanel/scripts/ea-nginx"}},
	{"engintron", "Engintron", "remove it with \"engintron remove\"",
		[]string{"/opt/engintron", "/usr/local/cpanel/whostmgr/docroot/cgi/engintron.php", "/usr/local/sbin/engintron"}},
	{"litespeed", "LiteSpeed Web Server", "switch back to Apache and uninstall LiteSpeed (cPanel: How to uninstall LiteSpeed Web Server)",
		[]string{"/usr/local/lsws"}},
	{"cpnginx", "Cpnginx", "in the release folder, run \"./" + product.Name + " migrate -dry-run cpnginx\" to see the report, then \"./" + product.Name + " migrate cpnginx\" to move its settings; then remove Cpnginx with its own command and install (docs/migrate.md in the release folder)",
		[]string{"/etc/cpnginx", "/usr/local/cpanel/scripts/cpnginx", "/usr/bin/nginxctl"}},
	// The default prefix of an nginx built from source; Cpnginx used it too.
	{"other-nginx", "Another nginx", "remove it, or make sure it never listens on ports 80 and 443",
		[]string{"/usr/local/nginx/sbin/nginx"}},
}

func (c checker) checkConflicts(f *Findings, eaPkgs []string) {
	for _, pkg := range eaPkgs {
		if pkg == "ea-nginx" || strings.HasPrefix(pkg, "ea-nginx-") {
			f.add(LevelError, "ea-nginx", "remove ea-nginx (WHM > EasyApache 4) before installing", "EasyApache 4 package %s is installed", pkg)
		}
	}
	for _, cf := range conflicts {
		for _, p := range cf.paths {
			if exists(c.sys, p) {
				f.add(LevelError, cf.code, cf.fix, "%s is installed (%s exists)", cf.name, p)
				break
			}
		}
	}
}

// Leftovers of a removed Cpnginx, as seen on the test server after its
// documented removal (docs/install.md). Movable ones are moved aside by
// -clean-cpnginx; the others are only reported.
var (
	movableLeftovers = []string{"/etc/cron.d/cpnginx-cron", "/etc/logrotate.d/cpnginx"}
	otherLeftovers   = []string{
		"/etc/ld.so.conf.d/cpnginx-quictls.conf", "/opt/cpnginx", "/var/cache/nginx",
		"/var/log/cpnginx*", "/home/cpnginx-*",
	}
)

// unitInfo is part of "systemctl show" for one unit.
type unitInfo struct {
	Load, Active, UnitFile, Fragment, ExecPath string
}

func parseShow(data []byte) unitInfo {
	var u unitInfo
	for _, line := range strings.Split(string(data), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "LoadState":
			u.Load = v
		case "ActiveState":
			u.Active = v
		case "UnitFileState":
			u.UnitFile = v
		case "FragmentPath":
			u.Fragment = v
		case "ExecStart":
			// "{ path=/usr/local/nginx/sbin/nginx ; argv[]=... }"
			if _, rest, ok := strings.Cut(v, "path="); ok {
				u.ExecPath, _, _ = strings.Cut(rest, " ")
				u.ExecPath = strings.TrimSuffix(u.ExecPath, ";")
			}
		}
	}
	return u
}

func showUnit(ctx context.Context, sys System, name string) (unitInfo, error) {
	out, err := sys.Run(ctx, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState,FragmentPath,ExecStart", "--", name)
	if err != nil {
		return unitInfo{}, err
	}
	return parseShow(out), nil
}

// foreignNginxUnit describes nginx.service, which is not the plugin's.
type foreignNginxUnit struct {
	info unitInfo
	// stale: enabled, inactive and its binary is gone, as Cpnginx left it.
	stale bool
}

func (c checker) nginxUnit(ctx context.Context) (*foreignNginxUnit, error) {
	u, err := showUnit(ctx, c.sys, "nginx.service")
	if err != nil {
		return nil, err
	}
	if u.Load != "loaded" {
		return nil, nil
	}
	n := &foreignNginxUnit{info: u}
	n.stale = u.Active != "active" && u.ExecPath != "" && !exists(c.sys, u.ExecPath)
	return n, nil
}

func (c checker) checkLeftovers(ctx context.Context, f *Findings) {
	const clean = "run install with -clean-cpnginx to move it aside"
	switch n, err := c.nginxUnit(ctx); {
	case err != nil:
		f.add(LevelWarning, "nginx-unit", "", "cannot read nginx.service: %v", err)
	case n == nil:
	case n.info.Active == "active":
		f.add(LevelError, "nginx-unit", "stop and remove the other nginx first", "another nginx runs as nginx.service (%s)", n.info.ExecPath)
	case n.stale && n.info.UnitFile != "enabled":
		f.add(LevelInfo, "cpnginx-leftover", "the plugin does not use it; remove it by hand if it is not needed",
			"nginx.service (%s, %s) starts %s, which does not exist: probably left by a removed Cpnginx", n.info.Fragment, n.info.UnitFile, n.info.ExecPath)
	case n.stale:
		f.add(LevelWarning, "cpnginx-leftover", "harmless for the plugin, which uses "+UnitName+"; "+clean,
			"nginx.service (%s, %s) starts %s, which does not exist: probably left by a removed Cpnginx", n.info.Fragment, n.info.UnitFile, n.info.ExecPath)
	default:
		f.add(LevelWarning, "nginx-unit", "make sure it is never started: it would take ports 80 and 443",
			"another nginx is installed as nginx.service (%s), not running", n.info.ExecPath)
	}
	for _, p := range movableLeftovers {
		if exists(c.sys, p) {
			f.add(LevelWarning, "cpnginx-leftover", clean, "%s is left by a removed Cpnginx", p)
		}
	}
	for _, pat := range otherLeftovers {
		m, _ := c.sys.Glob(pat)
		for _, p := range m {
			f.add(LevelInfo, "cpnginx-leftover", "the plugin does not use it; remove it by hand if it is not needed", "%s is left by a removed Cpnginx", p)
		}
	}
}

// listeners maps a TCP port to the names of the processes listening on it.
type listeners map[uint16][]string

// parseSS parses "ss -Hltnp": the local address is the fourth field, the
// process list the last one, as users:(("httpd",pid=1,fd=5),...).
func parseSS(data []byte) listeners {
	l := listeners{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		local := fields[3]
		i := strings.LastIndexByte(local, ':')
		if i < 0 {
			continue
		}
		port, err := strconv.ParseUint(local[i+1:], 10, 16)
		if err != nil {
			continue
		}
		name := "unknown process"
		if len(fields) >= 6 {
			if _, rest, ok := strings.Cut(fields[5], `(("`); ok {
				name, _, _ = strings.Cut(rest, `"`)
			}
		}
		if !slices.Contains(l[uint16(port)], name) {
			l[uint16(port)] = append(l[uint16(port)], name)
		}
	}
	return l
}

func (c checker) listeners(ctx context.Context) (listeners, error) {
	out, err := c.sys.Run(ctx, "ss", "-Hltnp")
	if err != nil {
		return nil, err
	}
	return parseSS(out), nil
}

// Process names of Apache: httpd on EL (observed); apache2 on Ubuntu is an
// assumption.
func isApache(name string) bool { return name == "httpd" || name == "apache2" }

// checkPorts checks who listens on the public and the internal ports.
// public: the processes allowed on 80 and 443 now.
func checkPorts(f *Findings, l listeners, publicOK func(string) bool, internal ...uint16) {
	for _, port := range []uint16{80, 443} {
		for _, name := range l[port] {
			if !publicOK(name) {
				f.add(LevelError, "port", "stop that program or move it to another port", "port %d is used by %s", port, name)
			}
		}
	}
	for _, port := range internal {
		for _, name := range l[port] {
			if !isApache(name) {
				f.add(LevelError, "port", "choose other ports with -apache-http-port and -apache-https-port", "port %d, planned for Apache, is used by %s", port, name)
			}
		}
	}
}
