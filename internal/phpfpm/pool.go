// SPDX-License-Identifier: GPL-3.0-or-later

package phpfpm

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// builtinPool is the built-in pool template (PHP-4). The admin replaces it
// with Config.Root/pool.conf.tmpl.
//
//go:embed pool.conf.tmpl
var builtinPool string

// PoolData is the input of the pool template. docs/php-fpm.md lists the
// fields for custom templates.
type PoolData struct {
	Product string
	// Name is the pool name: the domain.
	Name    string
	Domain  string
	Version string
	// User and Group run the pool's processes: the domain owner and the
	// owner's primary group (PHP-6).
	User  string
	Group string
	// Home is the owner's home directory.
	Home string
	// DocRoot is the domain's document root.
	DocRoot string
	// Socket is the path nginx connects to; ListenGroup is nginx's group,
	// which gets access to it.
	Socket      string
	ListenGroup string
	// Pool parameters (PHP-5).
	MaxChildren    int
	MaxRequests    int
	IdleTimeout    int // seconds
	RequestTimeout int // seconds; 0: no limit
	// AdminINI are written as php_admin_value, INI as php_value (PHP-3).
	AdminINI []INI
	INI      []INI
}

// INI is one php.ini directive. Value is already in pool file syntax:
// unquoted, or "" when empty (model.INIEntry).
type INI struct {
	Name  string
	Value string
}

func iniList(entries []model.INIEntry) []INI {
	out := make([]INI, 0, len(entries))
	for _, e := range entries {
		n, v := e.Split()
		if v == "" {
			v = `""`
		}
		out = append(out, INI{Name: string(n), Value: v})
	}
	return out
}

// parseTemplate parses a pool template. missingkey=error and the strict
// data type make a typo in a custom template fail instead of writing an
// empty value.
func parseTemplate(name, text string) (*template.Template, error) {
	t, err := template.New(name).Option("missingkey=error").Parse(text)
	if err != nil {
		return nil, fmt.Errorf("pool template %s: %w", name, err)
	}
	return t, nil
}

// renderPool runs the template and checks that the output cannot break
// out of its pool: the only section header must be the pool's own.
func renderPool(t *template.Template, d PoolData) ([]byte, error) {
	var b bytes.Buffer
	if err := t.Execute(&b, d); err != nil {
		return nil, fmt.Errorf("pool template: %w", err)
	}
	headers := 0
	for _, line := range strings.Split(b.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if line != "["+d.Name+"]" {
				return nil, fmt.Errorf("pool template: section %q: only [%s] is allowed", line, d.Name)
			}
			headers++
		}
	}
	if headers != 1 {
		return nil, errors.New("pool template: the output must have exactly one section header [<pool name>]")
	}
	return b.Bytes(), nil
}

// maxSocketPath is the longest path of a Unix socket: sun_path holds 108
// bytes on Linux including the terminating zero (unix(7)).
const maxSocketPath = 107

// socketPath returns the socket of a domain's pool:
// <runDir>/<version>/<domain>.sock, or a hash of the domain instead of
// the name when the path would be too long for a Unix socket.
func socketPath(runDir string, v Version, d model.Domain) string {
	p := path.Join(runDir, v.String(), string(d)+".sock")
	if len(p) <= maxSocketPath {
		return p
	}
	sum := sha256.Sum256([]byte(d))
	return path.Join(runDir, v.String(), hex.EncodeToString(sum[:16])+".sock")
}

// ErrorLog is the PHP error log of a domain: the place cPanel's own pools
// use, <home>/logs/<domain with '.' replaced by '_'>.php.error.log
// (php_admin_value_error_log in "Configuration Values of PHP-FPM",
// https://docs.cpanel.net/knowledge-base/php-fpm/configuration-values-of-php-fpm/).
func ErrorLog(home string, d model.Domain) string {
	return path.Join(home, "logs", strings.ReplaceAll(string(d), ".", "_")+".php.error.log")
}

// mainConf is the php-fpm.conf of one version. The global values are the
// defaults cPanel documents for its own masters (system.yaml in
// "Configuration Values of PHP-FPM"), with the plugin's own pid file, log
// and pool directory.
func mainConf(c Config, v Version) string {
	return fmt.Sprintf(`; Managed by %[1]s: PHP-FPM %[2]s for domains in nginx mode.
; Rewritten by "%[1]s php add"; do not edit.
[global]
pid = %[3]s
error_log = %[4]s
log_level = notice
emergency_restart_interval = 0
emergency_restart_threshold = 0
process_control_timeout = 10
daemonize = no
include = %[5]s/*.conf
`, product.Name, v, path.Join(c.RunDir, v.String(), "php-fpm.pid"), c.logFile(v), c.poolDir(v))
}

// unitText is the systemd template unit; the instance is the version
// ("fngx-php-fpm@ea-php83.service"). It follows the units of the
// EasyApache 4 and alt-php packages on the test server (Type=notify,
// ExecReload with USR2, PrivateTmp; docs/php-fpm.md) and starts the
// version's binary through the link Config.Root/<version>/php-fpm with the
// plugin's own php-fpm.conf. RuntimeDirectory holds the pid file and the
// sockets; systemd creates it before the start and removes it on stop.
func unitText(c Config) string {
	return fmt.Sprintf(`# Managed by %[1]s. Removed by "%[1]s uninstall"; do not edit.
[Unit]
Description=%[2]s: PHP-FPM %%i for nginx mode
Documentation=https://github.com/fornex/%[1]s/blob/main/docs/php-fpm.md
After=network.target

[Service]
Type=notify
ExecStart=%[3]s/%%i/php-fpm --nodaemonize --fpm-config %[3]s/%%i/php-fpm.conf
ExecReload=/bin/kill -USR2 $MAINPID
RuntimeDirectory=%[4]s/%%i
PrivateTmp=true
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, product.Name, product.FullName, c.Root, strings.TrimPrefix(c.RunDir, "/run/"))
}

// logrotateText rotates the master logs weekly. php-fpm reopens its log on
// USR1, as the EasyApache 4 packages' own logrotate files do
// (/etc/logrotate.d/ea-php83-php-fpm on the test server: "kill -SIGUSR1"
// to the master's pid). "systemctl kill PATTERN" sends it to the main
// process of every running master of the template (systemctl(1) on the
// test server). The option is spelled --kill-who: systemd 252 on the test
// server documents --kill-whom but accepts both, and the older systemd of
// EL8 and Ubuntu 22.04 predates the new spelling. Errors are not hidden,
// so logrotate reports them. Weekly and four rotations are proposals of
// the developer.
func logrotateText(c Config) string {
	return fmt.Sprintf(`# Managed by %[1]s. Removed by "%[1]s uninstall"; do not edit.
%[2]s/php-fpm-*.log {
    weekly
    rotate 4
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /usr/bin/systemctl kill -s USR1 --kill-who=main '%[1]s-php-fpm@*.service'
    endscript
}
`, product.Name, c.LogDir)
}
