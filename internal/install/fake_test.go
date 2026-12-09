// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/cpanelui/plugin"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// fakeServer is a cPanel server in a directory: files live under Root,
// commands are simulated. Its state follows what the real commands do as
// far as the installer depends on it.
type fakeServer struct {
	Host
	t *testing.T

	mu sync.Mutex
	// noPluginRecord makes install_plugin succeed without writing
	// cPanel's record of the item.
	noPluginRecord bool
	// Tweak Settings values, the values httpd.conf was built from, and the
	// ports Apache listens on.
	tweaks       map[string]string
	httpdConf    ApachePorts
	apacheListen []uint16
	apacheUp     bool
	eaPackages   []string
	units        map[string]*fakeUnit
	// other listeners: port -> process name
	others   map[uint16]string
	iptables string
	ufw      string // "ufw status" output; empty: ufw is not installed
	// fail makes a command fail: key is the command line, value how many
	// more calls fail (-1: always).
	fail map[string]int
	// writeFail makes WriteFile of these paths fail after it created the
	// parent directories, as a full disk would.
	writeFail map[string]bool
	// skip lets that many matching calls succeed before fail applies.
	skip  map[string]int
	calls []string
	// tweakRestarts: set_tweaksetting rebuilds httpd.conf and restarts
	// Apache at once, before it returns. cPanel queues the restart instead
	// (tweakQueues); the installer must work either way.
	tweakRestarts bool
	// tweakQueues: set_tweaksetting queues cPanel's Apache restart in
	// queueprocd's queue (observed on the test server); it runs after
	// queueTicks reads of the queue. queueStuck keeps it queued;
	// queueNoMove lets it finish without restarting Apache.
	tweakQueues bool
	queueStuck  bool
	queueNoMove bool
	// queueTrailing leaves a rebuild queued after the restart, as the
	// test server showed for a few seconds.
	queueTrailing bool
	queueTicks    int
	queueRestarts int
	// racedRestarts counts restarts of the installer while cPanel's
	// Apache task was still queued.
	racedRestarts int
	// rebuildAt records the call count at each rebuild, for order checks.
	rebuildAt []int
	// remoteIPAtRestart records, at each Apache restart, whether the
	// mod_remoteip file was there: what that Apache runs with.
	remoteIPAtRestart []bool
	// hooks are cPanel's hook registrations, as manage_hooks keeps them.
	hooks []fakeHook
	// users are the system accounts getent knows, besides root and
	// nobody; chowned the trees given to chown -R.
	users   map[string]bool
	chowned []string
	// guard is the firewall rule state per command (iptables -w ...).
	guard map[string]*fakeIPT
}

// fakeIPT is the part of iptables the guard uses: its chain (nil when
// absent) and the OUTPUT rules, as rule specifications.
type fakeIPT struct {
	chain  []string
	exists bool
	output []string
}

type fakeHook struct {
	category, event, stage, script string
	escalate                       bool
}

type fakeUnit struct {
	loaded, enabled, active bool
	// failed: systemd keeps a unit's "failed" state after it stops and
	// after its file is removed, until "systemctl reset-failed".
	failed     bool
	execPath   string
	startFails bool
	// runs: the content of the program when the unit was last started.
	runs string
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	s := &fakeServer{
		Host:         Host{Root: t.TempDir()},
		t:            t,
		tweaks:       map[string]string{keyApachePort: "0.0.0.0:80", keyApacheSSLPort: "0.0.0.0:443"},
		httpdConf:    ApachePorts{HTTP: "0.0.0.0:80", HTTPS: "0.0.0.0:443"},
		apacheListen: []uint16{80, 443},
		apacheUp:     true,
		eaPackages:   []string{"ea-apache24", "ea-apache24-mod_remoteip", "ea-php83-php-litespeed"},
		units:        map[string]*fakeUnit{},
		others:       map[uint16]string{8080: "crowdsec"},
		fail:         map[string]int{},
		skip:         map[string]int{},
		users:        map[string]bool{},
		guard:        map[string]*fakeIPT{},
	}
	p := DefaultPaths()
	s.write(p.OSRelease, "NAME=\"CloudLinux\"\nID=\"cloudlinux\"\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"CloudLinux 9.9\"\n")
	s.write(p.CPanelVersion, "11.134.0.78\n")
	s.write(p.Nginx, "nginx binary v1")
	s.write(p.ManageHooks, "#!/bin/sh\n")
	s.write(p.RegisterAppConfig, "#!/usr/bin/perl\n")
	s.write(p.UnregisterAppConfig, "#!/usr/bin/perl\n")
	s.write(p.Chkserv+"/chkservd.conf", "httpd:1\nnamed:0\nlfd:1\n")
	// TCP_IN of the test server: Apache's internal ports are not listed.
	s.write(p.CSFConf, "TESTING = \"0\"\nTCP_IN = \"20,21,25,53,80,110,143,443,465,587,993,995,2077,2078,2079,2080,2082,2083,2086,2095,2096,20022,49152:65534\"\nIPV6 = \"1\"\nTCP6_IN = \"20,21,80,443,49152:65534\"\n")
	s.iptables = "-P INPUT DROP\n-N ALLOWIN\n-A INPUT -j ALLOWIN\n"
	s.units["csf.service"] = &fakeUnit{loaded: true, enabled: true, active: true}
	return s
}

func (s *fakeServer) write(p, content string) {
	s.t.Helper()
	full := filepath.Join(s.Root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *fakeServer) read(p string) string {
	s.t.Helper()
	data, err := os.ReadFile(filepath.Join(s.Root, p)) //nolint:gosec // test fixture under t.TempDir
	if err != nil {
		return ""
	}
	return string(data)
}

func (s *fakeServer) has(p string) bool {
	_, err := os.Lstat(filepath.Join(s.Root, p))
	return err == nil
}

func (s *fakeServer) unit(name string) *fakeUnit {
	u, ok := s.units[name]
	if !ok {
		u = &fakeUnit{}
		s.units[name] = u
	}
	return u
}

func (s *fakeServer) called(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// Run simulates the commands the installer uses.
func (s *fakeServer) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
	s.calls = append(s.calls, line)
	for k, n := range s.fail {
		if strings.HasPrefix(line, k) && n != 0 {
			if s.skip[k] > 0 {
				s.skip[k]--
				continue
			}
			s.fail[k] = n - 1
			return nil, fmt.Errorf("%s: simulated failure", line)
		}
	}
	p := DefaultPaths()
	switch filepath.Base(name) {
	case "whmapi1":
		return s.whmapi(args)
	case filepath.Base(p.RebuildHTTPDConf):
		s.httpdConf = ApachePorts{HTTP: s.tweaks[keyApachePort], HTTPS: s.tweaks[keyApacheSSLPort]}
		return nil, nil
	case filepath.Base(p.RestartHTTPD):
		if s.queueTicks > 0 {
			s.racedRestarts++
		}
		s.remoteIPAtRestart = append(s.remoteIPAtRestart, s.has(p.RemoteIP))
		return nil, s.restartHTTPD()
	case "ufw":
		if s.ufw == "" {
			return nil, fmt.Errorf("ufw: not found")
		}
		return []byte(s.ufw), nil
	case filepath.Base(p.HTTPD):
		return []byte("Syntax OK\n"), nil
	case filepath.Base(p.RestartChkservd), "systemd-tmpfiles":
		return nil, nil
	case filepath.Base(p.Nginx):
		return []byte("nginx version: nginx/1.30.8\n"), nil
	case "ss":
		return []byte(s.ss()), nil
	case "readlink":
		// Only the relay's process (MainPID 4242) is known; a program
		// replaced since it started is "deleted" (proc(5)).
		a := strings.Join(args, " ")
		if a == "-f -- "+p.Program {
			return []byte(p.Program + "\n"), nil
		}
		u := s.units[DomLogServiceName]
		if a != "-- /proc/4242/exe" || u == nil || !u.active {
			return nil, fmt.Errorf("readlink: %v: no such file", args)
		}
		if u.runs != s.read(p.Program) {
			return []byte(p.Program + " (deleted)\n"), nil
		}
		return []byte(p.Program + "\n"), nil
	case "iptables", "ip6tables":
		if len(args) > 0 && args[0] == "-w" {
			return s.guardCmd(filepath.Base(name), args[1:])
		}
		return []byte(s.iptables), nil
	case "getent":
		if len(args) < 2 {
			return nil, fmt.Errorf("getent: want a database and a key")
		}
		if u := args[1]; u == "root" || u == "nobody" || s.users[u] {
			return []byte(u + ":x:1:1::/:/sbin/nologin\n"), nil
		}
		return nil, fmt.Errorf("exit status 2")
	case "useradd":
		u := args[len(args)-1]
		if s.users[u] {
			return nil, fmt.Errorf("useradd: user '%s' already exists", u)
		}
		s.users[u] = true
		return nil, nil
	case "userdel":
		delete(s.users, args[0])
		return nil, nil
	case "chown":
		s.chowned = append(s.chowned, args[len(args)-1])
		return nil, nil
	case "firewall-cmd":
		return []byte("no\n"), fmt.Errorf("exit status 1")
	case "systemctl":
		return s.systemctl(args)
	case filepath.Base(p.ManageHooks):
		return s.manageHooks(args)
	case filepath.Base(p.RegisterAppConfig):
		// cPanel copies the file into /var/cpanel/apps (and reloads
		// cpsrvd).
		data, err := os.ReadFile(filepath.Join(s.Root, args[0]))
		if err != nil {
			return nil, err
		}
		s.write(p.WHMRegistered, string(data))
		return nil, nil
	case filepath.Base(p.InstallPlugin), filepath.Base(p.UninstallPlugin):
		if _, err := os.Stat(filepath.Join(s.Root, args[0], "install.json")); err != nil {
			return nil, err
		}
		// cPanel keeps its own record of the item.
		if filepath.Base(name) == filepath.Base(p.InstallPlugin) {
			if s.noPluginRecord {
				return nil, nil
			}
			// The record follows the registered item: here a copy of
			// install.json, so tests can tell which one was registered.
			data, err := os.ReadFile(filepath.Join(s.Root, args[0], "install.json"))
			if err != nil {
				return nil, err
			}
			s.write(plugin.DynamicUIPath(), string(data))
		} else if err := os.Remove(filepath.Join(s.Root, plugin.DynamicUIPath())); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return nil, nil
	case filepath.Base(p.UnregisterAppConfig):
		return nil, os.Remove(filepath.Join(s.Root, p.WHMRegistered))
	}
	return nil, fmt.Errorf("unexpected command %q", line)
}

func (s *fakeServer) restartHTTPD() error {
	h, hs, err := s.httpdConf.ports()
	if err != nil {
		return err
	}
	for _, port := range []uint16{h, hs} {
		if s.portUsedByOther(port) {
			s.apacheUp, s.apacheListen = false, nil
			return fmt.Errorf("httpd: port %d in use", port)
		}
	}
	s.apacheUp, s.apacheListen = true, []uint16{h, hs}
	return nil
}

// fakeQueue is queueprocd's queue file with tasks deferred, as the test
// server showed it right after set_tweaksetting.
func fakeQueue(deferred ...string) string {
	return `["TaskQueue","3",{"nextid":5266,"waiting_queue":[],"processing_queue":[],"max_running":"10","deferral_queue":[` + strings.Join(deferred, ",") + `],"def_task_to":60}]`
}

// WriteFile fails for the paths in writeFail once the parent directories
// exist.
func (s *fakeServer) WriteFile(p string, data []byte, perm fs.FileMode) error {
	if s.writeFail[p] {
		if err := s.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		return fmt.Errorf("write %s: no space left on device", p)
	}
	return s.Host.WriteFile(p, data, perm)
}

// ReadFile reads queueprocd's queue as time passes: each read is a moment
// later, and the queued Apache task runs after queueTicks of them.
func (s *fakeServer) ReadFile(p string) ([]byte, error) {
	if p == DefaultPaths().ServersQueue {
		s.mu.Lock()
		if s.queueTicks > 0 && !s.queueStuck {
			s.queueTicks--
			if s.queueTicks == 0 {
				if !s.queueNoMove {
					s.httpdConf = ApachePorts{HTTP: s.tweaks[keyApachePort], HTTPS: s.tweaks[keyApacheSSLPort]}
					s.remoteIPAtRestart = append(s.remoteIPAtRestart, s.has(DefaultPaths().RemoteIP))
					_ = s.restartHTTPD() // a failed start leaves Apache down
					s.queueRestarts++
				}
				if s.queueTrailing {
					s.write(p, fakeQueue(`{"_command":"build_apache_conf","_args":[]}`))
				} else {
					s.write(p, fakeQueue())
				}
			}
		}
		s.mu.Unlock()
	}
	return s.Host.ReadFile(p)
}

func (s *fakeServer) portUsedByOther(port uint16) bool {
	if _, ok := s.others[port]; ok {
		return true
	}
	u := s.units[UnitName]
	return u != nil && u.active && (port == 80 || port == 443)
}

func (s *fakeServer) whmapi(args []string) ([]byte, error) {
	ok := func(data any) ([]byte, error) {
		return json.Marshal(map[string]any{"metadata": map[string]any{"result": 1, "reason": "OK"}, "data": data})
	}
	fn := args[1]
	kv := map[string]string{}
	for _, a := range args[2:] {
		k, v, _ := strings.Cut(a, "=")
		kv[k] = v
	}
	switch fn {
	case "ea4_get_currently_installed_packages":
		return ok(map[string]any{"packages": s.eaPackages})
	case "get_tweaksetting":
		return ok(map[string]any{"tweaksetting": map[string]any{"key": kv["key"], "value": s.tweaks[kv["key"]]}})
	case "set_tweaksetting":
		s.tweaks[kv["key"]] = kv["value"]
		if s.tweakQueues {
			s.write(DefaultPaths().ServersQueue, fakeQueue(`{"_command":"build_apache_conf","_args":[]}`, `{"_command":"apache_restart","_args":["--force"]}`))
			s.queueTicks = 3
		}
		if s.tweakRestarts {
			s.httpdConf = ApachePorts{HTTP: s.tweaks[keyApachePort], HTTPS: s.tweaks[keyApacheSSLPort]}
			if err := s.restartHTTPD(); err != nil {
				return nil, err
			}
		}
		return ok(nil)
	}
	return nil, fmt.Errorf("unexpected whmapi1 %s", fn)
}

func (s *fakeServer) ss() string {
	var b strings.Builder
	line := func(port uint16, proc string) {
		fmt.Fprintf(&b, "LISTEN 0      511          0.0.0.0:%d       0.0.0.0:*    users:((\"%s\",pid=1,fd=5),(\"%s\",pid=2,fd=5))\n", port, proc, proc)
		fmt.Fprintf(&b, "LISTEN 0      511             [::]:%d          [::]:*    users:((\"%s\",pid=1,fd=6))\n", port, proc)
	}
	if s.apacheUp {
		for _, port := range s.apacheListen {
			line(port, "httpd")
		}
	}
	if u := s.units[UnitName]; u != nil && u.active {
		line(80, "nginx")
		line(443, "nginx")
	}
	for port, proc := range s.others {
		line(port, proc)
	}
	return b.String()
}

func (s *fakeServer) systemctl(args []string) ([]byte, error) {
	units := slices.DeleteFunc(slices.Clone(args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") })
	switch args[0] {
	case "daemon-reload":
		p := DefaultPaths()
		for _, name := range []string{UnitName, QueuePathName, QueueServiceName, ReconcileServiceName, ReconcileTimerName, DomLogSocketName, DomLogServiceName} {
			u := s.unit(name)
			u.loaded = s.has(filepath.Join(p.SystemdDir, name))
			if !u.loaded {
				u.active, u.enabled = false, false
			}
		}
		return nil, nil
	case "show":
		if slices.Contains(args, "--property=MainPID") {
			if u := s.units[units[0]]; u != nil && u.active {
				return []byte("4242\n"), nil
			}
			return []byte("0\n"), nil
		}
		u := s.units[units[0]]
		if u == nil || !u.loaded {
			active := "inactive"
			if u != nil && u.failed {
				active = "failed"
			}
			return []byte("LoadState=not-found\nActiveState=" + active + "\nUnitFileState=\nFragmentPath=\nExecStart=\n"), nil
		}
		state := func(b bool, y, n string) string {
			if b {
				return y
			}
			return n
		}
		active := state(u.active, "active", "inactive")
		if u.failed && !u.active {
			active = "failed"
		}
		return []byte(fmt.Sprintf("LoadState=loaded\nActiveState=%s\nUnitFileState=%s\nFragmentPath=/etc/systemd/system/%s\nExecStart={ path=%s ; argv[]=%s ; ignore_errors=no }\n",
			active, state(u.enabled, "enabled", "disabled"), units[0], u.execPath, u.execPath)), nil
	case "reset-failed":
		u := s.units[units[0]]
		if u == nil || !u.loaded && !u.failed {
			return nil, fmt.Errorf("unit %s not loaded", units[0])
		}
		u.failed = false
		return nil, nil
	case "is-active":
		if u := s.units[units[0]]; u != nil && u.active {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), fmt.Errorf("exit status 3")
	case "enable", "disable", "restart", "start", "stop":
		for _, name := range units {
			u := s.units[name]
			if u == nil || !u.loaded {
				return nil, fmt.Errorf("Unit %s not found", name)
			}
			now := slices.Contains(args, "--now")
			switch args[0] {
			case "enable":
				u.enabled = true
			case "disable":
				u.enabled = false
			}
			if (args[0] == "enable" && now) || args[0] == "start" || args[0] == "restart" {
				if name == UnitName && (u.startFails || (s.apacheUp && (slices.Contains(s.apacheListen, 80) || slices.Contains(s.apacheListen, 443)))) {
					u.active = false
					return nil, fmt.Errorf("Job for %s failed", name)
				}
				u.active = true
				u.runs = s.read(DefaultPaths().Program)
			}
			if (args[0] == "disable" && now) || args[0] == "stop" {
				u.active = false
			}
		}
		return nil, nil
	}
	if args[0] == "is-active" {
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected systemctl %v", args)
}

// manageHooks simulates manage_hooks list, add and del as observed on the
// test server (docs/hooks.md).
func (s *fakeServer) manageHooks(args []string) ([]byte, error) {
	opt := map[string]string{}
	esc := false
	for _, a := range args {
		if a == "--escalateprivs" {
			esc = true
			continue
		}
		if k, v, ok := strings.Cut(strings.TrimPrefix(a, "--"), "="); ok && strings.HasPrefix(a, "--") {
			opt[k] = v
		}
	}
	switch args[0] {
	case "list":
		out := map[string]map[string][]map[string]string{}
		for _, h := range s.hooks {
			if out[h.category] == nil {
				out[h.category] = map[string][]map[string]string{}
			}
			e := "0"
			if h.escalate {
				e = "1"
			}
			out[h.category][h.event] = append(out[h.category][h.event], map[string]string{
				"hook": h.script, "stage": h.stage, "escalateprivs": e, "exectype": "script", "weight": "100",
			})
		}
		return json.Marshal(out)
	case "add":
		s.hooks = append(s.hooks, fakeHook{category: opt["category"], event: opt["event"], stage: opt["stage"], script: args[2], escalate: esc})
		return []byte("Added hook\n"), nil
	case "del":
		s.hooks = slices.DeleteFunc(s.hooks, func(h fakeHook) bool {
			return h.script == args[2] && h.category == opt["category"] && h.event == opt["event"]
		})
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected manage_hooks %v", args)
}

// fakeSource is the cPanel data: two accounts; Apache's address as the
// cPanel reader gives it before the move.
type fakeSource struct {
	accounts map[model.User][]model.Domain
	badUser  model.User
}

func newFakeSource() *fakeSource {
	return &fakeSource{accounts: map[model.User][]model.Domain{
		"user1": {"example.com", "shop.example.com"},
		"user2": {"example.org"},
	}}
}

func (f *fakeSource) Server(context.Context) (pipeline.ServerData, error) {
	return pipeline.ServerData{Apache: &render.Apache{
		HTTP:  netip.MustParseAddrPort("192.0.2.10:80"),
		HTTPS: netip.MustParseAddrPort("192.0.2.10:443"),
	}}, nil
}

func (f *fakeSource) Users(context.Context) ([]model.User, error) {
	var us []model.User
	for u := range f.accounts {
		us = append(us, u)
	}
	slices.Sort(us)
	return us, nil
}

func (f *fakeSource) Account(_ context.Context, u model.User) (pipeline.Account, error) {
	if u == f.badUser {
		return pipeline.Account{}, fmt.Errorf("account %s: broken userdata", u)
	}
	a := pipeline.Account{User: u}
	for _, d := range f.accounts[u] {
		a.Domains = append(a.Domains, pipeline.Domain{Name: d})
	}
	return a, nil
}

func (f *fakeSource) Owner(context.Context, model.Domain) (model.User, error) {
	return "", pipeline.ErrNotFound
}

// rig is an installer on a fake server.
type rig struct {
	srv     *fakeServer
	src     *fakeSource
	store   *store.Store
	journal *bytes.Buffer
	out     *bytes.Buffer
	// rebuilds records Apache's address each rebuild saw.
	rebuilds    []render.Apache
	rebuildFail error
	cfg         Config
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{srv: newFakeServer(t), src: newFakeSource(), journal: &bytes.Buffer{}, out: &bytes.Buffer{}}
	st, err := store.Open(filepath.Join(t.TempDir(), "settings"))
	if err != nil {
		t.Fatal(err)
	}
	r.store = st
	now := time.Date(2026, 11, 28, 18, 0, 0, 0, time.UTC)
	r.cfg = Config{
		Sys: r.srv, Paths: DefaultPaths(), Out: r.out, Source: r.src, Store: st,
		Log:   slog.New(slog.NewJSONHandler(r.journal, nil)),
		Now:   func() time.Time { now = now.Add(time.Second); return now },
		Sleep: func(context.Context, time.Duration) error { return nil },
		Rebuild: func(ctx context.Context, src pipeline.Source) (*pipeline.Report, error) {
			sd, err := src.Server(ctx)
			if err != nil {
				return nil, err
			}
			r.rebuilds = append(r.rebuilds, *sd.Apache)
			// What the real rebuild renders: the workers' account once it
			// exists (internal/cli, M-6).
			user := "nobody"
			if r.srv.users[render.NginxUser] {
				user = render.NginxUser + " " + render.NginxGroup
			}
			r.srv.write(filepath.Join(r.cfg.Paths.Config, "live", "nginx.conf"), "# Generated\nuser "+user+";\n")
			r.srv.rebuildAt = append(r.srv.rebuildAt, len(r.srv.calls))
			if r.rebuildFail != nil {
				return nil, r.rebuildFail
			}
			return &pipeline.Report{ID: "op1", Applied: true, Domains: []pipeline.DomainResult{
				{Domain: "example.com", Outcome: pipeline.OutcomeApplied},
			}}, nil
		},
	}
	return r
}

func (r *rig) installer(t *testing.T) *Installer {
	t.Helper()
	in, err := New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func (r *rig) state(t *testing.T) State {
	t.Helper()
	st, _, err := loadState(r.srv, DefaultPaths())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// guardCmd simulates the iptables commands of the guard.
func (s *fakeServer) guardCmd(tool string, args []string) ([]byte, error) {
	g := s.guard[tool]
	if g == nil {
		g = &fakeIPT{}
		s.guard[tool] = g
	}
	spec := func(from int) string { return strings.Join(args[from:], " ") }
	switch {
	case args[0] == "-S" && args[1] == "OUTPUT":
		var b strings.Builder
		b.WriteString("-P OUTPUT DROP\n")
		for _, r := range g.output {
			b.WriteString("-A OUTPUT " + r + "\n")
		}
		b.WriteString("-A OUTPUT -o lo -j ACCEPT\n")
		return []byte(b.String()), nil
	case args[0] == "-S":
		if !g.exists {
			return nil, fmt.Errorf("iptables: No chain/target/match by that name")
		}
		out := "-N " + args[1] + "\n"
		for _, r := range g.chain {
			out += "-A " + args[1] + " " + r + "\n"
		}
		return []byte(out), nil
	case args[0] == "-N":
		if g.exists {
			return nil, fmt.Errorf("iptables: Chain already exists")
		}
		g.exists = true
	case args[0] == "-F", args[0] == "-X":
		if !g.exists {
			return nil, fmt.Errorf("iptables: No chain/target/match by that name")
		}
		g.chain = nil
		if args[0] == "-X" {
			if len(g.output) > 0 {
				return nil, fmt.Errorf("iptables: Too many links")
			}
			g.exists = false
		}
	case args[0] == "-A":
		if !g.exists {
			return nil, fmt.Errorf("iptables: No chain/target/match by that name")
		}
		g.chain = append(g.chain, spec(2))
	case args[0] == "-C":
		if !slices.Contains(g.output, spec(2)) {
			return nil, fmt.Errorf("iptables: Bad rule")
		}
	case args[0] == "-I":
		if !g.exists {
			return nil, fmt.Errorf("iptables: Couldn't load target")
		}
		g.output = append([]string{spec(3)}, g.output...)
	case args[0] == "-D":
		i := slices.Index(g.output, spec(2))
		if i < 0 {
			return nil, fmt.Errorf("iptables: Bad rule")
		}
		g.output = slices.Delete(g.output, i, i+1)
	default:
		return nil, fmt.Errorf("unexpected iptables %v", args)
	}
	return nil, nil
}

// guardOn reports whether the rule is in place in iptables for ports.
func (s *fakeServer) guardOn(tool, ports string) bool {
	g := s.guard[tool]
	return g != nil && g.exists && len(g.chain) == 3 && len(g.output) == 1 && strings.Contains(g.output[0], "--dports "+ports+" ")
}
