// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/product"
)

// unitText is the systemd unit of the plugin's nginx. It follows the unit
// on the nginx wiki
// (https://www.nginx.com/resources/wiki/start/topics/examples/systemd/):
// Type=forking with a PID file, a configuration test before the start,
// HUP to reload and QUIT for a graceful stop. The engine reloads nginx
// itself through the same PID file (internal/apply).
//
// Restart=on-failure restarts nginx after a crash; cPanel's chkservd
// watches it as well and notifies the administrator. LimitNOFILE is a
// proposal of the developer (Cpnginx's unit on the test server set
// 128000). "guard apply" puts back the firewall rule for Apache's
// internal ports after a reboot (guard.go); its failure ("-") does not
// keep nginx from starting.
func unitText(p Paths) string {
	conf := path.Join(p.Config, "live", apply.DefaultMainFile)
	return fmt.Sprintf(`# Managed by %[1]s. Removed by "%[1]s uninstall"; do not edit.
[Unit]
Description=%[2]s: nginx in front of Apache for cPanel
Documentation=https://github.com/fornex/%[1]s/blob/main/docs/install.md
After=network-online.target remote-fs.target nss-lookup.target
Wants=network-online.target

[Service]
Type=forking
PIDFile=%[3]s
ExecStartPre=%[4]s -t -q -c %[5]s
ExecStartPre=-%[6]s guard %[7]s apply
ExecStart=%[4]s -c %[5]s
ExecReload=/bin/kill -s HUP $MAINPID
ExecStop=/bin/kill -s QUIT $MAINPID
TimeoutStopSec=30
Restart=on-failure
RestartSec=5
LimitNOFILE=131072

[Install]
WantedBy=multi-user.target
`, product.Name, product.FullName, p.PIDFile, p.Nginx, conf, p.Program, guardFlags(p))
}

// tmpfilesText creates the PID directory at boot. /run is a tmpfs
// (docs/build.md), and the engine runs "nginx -t", which writes there, also
// while the service is stopped, so RuntimeDirectory= (removed on stop) is
// not enough.
func tmpfilesText(p Paths) string {
	return fmt.Sprintf("# Managed by %s.\nd %s 0755 root root -\n", product.Name, p.RunDir)
}

// chkservText is the chkservd service file in the process-check form
// documented by cPanel (TailWatch, docs/discovery/cpanel.md section 7):
// service[name]=x,x,x,<restart command>,<process>,<user>. The same form is
// used by lfd and apache_php_fpm on the test server. chkservd looks for a
// process named nginx owned by root (the master process).
func chkservText() string {
	return fmt.Sprintf("service[%s]=x,x,x,/usr/bin/systemctl restart %s,nginx,root\n", MonitorName, UnitName)
}

// setChkservLine sets "name:value" in chkservd.conf. value "" removes the
// line. It returns the new content and whether it changed.
func setChkservLine(conf []byte, name, value string) ([]byte, bool) {
	var out bytes.Buffer
	found := false
	for _, line := range strings.SplitAfter(string(conf), "\n") {
		if line == "" {
			continue
		}
		k, _, _ := strings.Cut(strings.TrimRight(line, "\n"), ":")
		if k == name {
			if found || value == "" {
				continue
			}
			found = true
			line = name + ":" + value + "\n"
		}
		if !strings.HasSuffix(line, "\n") {
			line += "\n"
		}
		out.WriteString(line)
	}
	if !found && value != "" {
		out.WriteString(name + ":" + value + "\n")
	}
	return out.Bytes(), !bytes.Equal(out.Bytes(), conf)
}

// monitor turns chkservd monitoring of nginx on or off; remove deletes the
// service from chkservd. A change restarts chkservd so it reads its
// configuration again (assumption: it does not reread it on its own; the
// script exists on the test server).
type monitorState int

const (
	monitorRemoved monitorState = iota
	monitorOff
	monitorOn
)

func (s monitorState) value() string {
	switch s {
	case monitorOn:
		return "1"
	case monitorOff:
		return "0"
	}
	return ""
}

// currentMonitor reads the state from chkservd.conf.
func currentMonitor(sys System, p Paths) monitorState {
	data, err := sys.ReadFile(path.Join(p.Chkserv, "chkservd.conf"))
	if err != nil {
		return monitorRemoved
	}
	for _, line := range strings.Split(string(data), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
		if k == MonitorName {
			if v == "1" {
				return monitorOn
			}
			return monitorOff
		}
	}
	return monitorRemoved
}

func setMonitor(ctx context.Context, sys System, p Paths, s monitorState) (changed bool, err error) {
	svc := path.Join(p.Chkserv, MonitorName)
	confPath := path.Join(p.Chkserv, "chkservd.conf")
	conf, err := sys.ReadFile(confPath)
	if err != nil {
		if s == monitorRemoved && isNotExist(err) {
			return false, sys.Remove(svc)
		}
		return false, fmt.Errorf("chkservd: %w", err)
	}
	if s != monitorRemoved {
		want := []byte(chkservText())
		if cur, err := sys.ReadFile(svc); err != nil || !bytes.Equal(cur, want) {
			if err := sys.WriteFile(svc, want, 0o644); err != nil {
				return false, err
			}
			changed = true
		}
	}
	next, confChanged := setChkservLine(conf, MonitorName, s.value())
	if confChanged {
		mode := fs.FileMode(0o644)
		if fi, err := sys.Lstat(confPath); err == nil {
			mode = fi.Mode().Perm()
		}
		if err := sys.WriteFile(confPath, next, mode); err != nil {
			return changed, err
		}
		changed = true
	}
	if s == monitorRemoved && exists(sys, svc) {
		if err := sys.Remove(svc); err != nil {
			return changed, err
		}
		changed = true
	}
	if changed {
		if _, err := sys.Run(ctx, p.RestartChkservd); err != nil {
			return changed, err
		}
	}
	return changed, nil
}
