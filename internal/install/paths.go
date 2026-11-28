// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"path"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
)

// Names derived from the product name, so a rename changes them all.
const (
	// UnitName is the systemd unit of the plugin's nginx. It is not
	// "nginx.service": that name is taken by distribution packages and was
	// left behind, pointing to a deleted binary, when Cpnginx was removed
	// from the test server (docs/install.md).
	UnitName = product.Name + "-nginx.service"
	// MonitorName is the service name in cPanel's chkservd.
	MonitorName = product.Name + "-nginx"
)

// Default Apache ports while nginx is enabled (M-6). They are the ports
// Cpnginx uses on the customer's servers (docs/discovery/cpanel.md), so a
// firewall already set up for Cpnginx keeps them closed. Proposal of the
// developer.
const (
	DefaultApacheHTTPPort  = 9080
	DefaultApacheHTTPSPort = 9443
)

// Paths are the locations the installer reads and writes. Every field is
// an absolute path on the server.
type Paths struct {
	// Plugin's own files.
	Etc      string // /etc/fngx: settings and generated configuration
	Settings string
	Config   string // apply engine root; nginx runs with -c Config/live/nginx.conf
	Opt      string // /opt/fngx: nginx and libmodsecurity from build/nginx
	Nginx    string
	PIDFile  string
	RunDir   string
	Cache    string
	Journal  string // operation journal (N-9), shared with rebuild
	State    string // /var/lib/fngx: installer state and backups of moved files
	Backups  string // where uninstall writes its archive (I-7)

	// System files the plugin adds.
	Unit         string
	PHPUnit      string // systemd template unit of the PHP-FPM masters (PHP-2)
	PHPRoot      string // PHP-FPM configuration, one directory per version
	PHPLogrotate string // logrotate file of the PHP-FPM master logs
	TmpFiles     string
	Chkserv      string // /etc/chkserv.d
	// RemoteIP makes Apache take the visitor address from nginx (M-6).
	RemoteIP string

	// Files read for the checks.
	OSRelease     string
	CPanelVersion string
	CSFConf       string

	// cPanel commands.
	WHMAPI           string
	RebuildHTTPDConf string
	RestartHTTPD     string
	RestartChkservd  string
	// HTTPD is Apache's binary; "httpd -t" checks its configuration.
	HTTPD string
}

// DefaultPaths returns the paths of a production server. The layout under
// /opt, /etc, /var/log, /var/cache and /run is the one build/nginx installs
// (docs/build.md); the state directory and the backup location are
// proposals of the developer.
func DefaultPaths() Paths {
	n := product.Name
	return Paths{
		Etc:      "/etc/" + n,
		Settings: pipeline.DefaultSettingsRoot,
		Config:   apply.DefaultRoot,
		Opt:      "/opt/" + n,
		Nginx:    apply.DefaultNginxBinary,
		PIDFile:  apply.DefaultPIDFile,
		RunDir:   "/run/" + n,
		Cache:    "/var/cache/" + n,
		Journal:  apply.DefaultLogFile,
		State:    "/var/lib/" + n,
		Backups:  "/root",

		Unit:         "/etc/systemd/system/" + UnitName,
		PHPUnit:      path.Join(phpfpm.DefaultUnitDir, phpfpm.UnitTemplate),
		PHPRoot:      phpfpm.DefaultRoot,
		PHPLogrotate: phpfpm.DefaultLogrotate,
		TmpFiles:     "/etc/tmpfiles.d/" + n + ".conf",
		Chkserv:      "/etc/chkserv.d",
		// EasyApache 4 documents /etc/apache2/conf.d/ for custom
		// configuration files (docs/install.md, "Visitor address in
		// Apache").
		RemoteIP: "/etc/apache2/conf.d/" + n + "-remoteip.conf",

		OSRelease:     "/etc/os-release",
		CPanelVersion: "/usr/local/cpanel/version",
		CSFConf:       "/etc/csf/csf.conf",

		// Observed on the test server: /usr/sbin/whmapi1 is a link to this.
		WHMAPI:           "/usr/local/cpanel/bin/whmapi1",
		RebuildHTTPDConf: "/usr/local/cpanel/scripts/rebuildhttpdconf",
		RestartHTTPD:     "/usr/local/cpanel/scripts/restartsrv_httpd",
		RestartChkservd:  "/usr/local/cpanel/scripts/restartsrv_chkservd",
		// Observed on the test server: "httpd -V" names
		// /etc/apache2/conf/httpd.conf as its configuration.
		HTTPD: "/usr/sbin/httpd",
	}
}

func (p Paths) stateFile() string { return p.State + "/install.json" }
func (p Paths) lockFile() string  { return p.State + "/install.lock" }

// leftoversDir keeps Cpnginx leftovers moved aside by -clean-cpnginx.
func (p Paths) leftoversDir() string { return p.State + "/cpnginx-leftovers" }
