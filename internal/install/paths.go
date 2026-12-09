// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"path"

	"github.com/fornex/fngx/internal/apply"
	cpplugin "github.com/fornex/fngx/internal/cpanelui/plugin"
	"github.com/fornex/fngx/internal/hooks"
	"github.com/fornex/fngx/internal/modsec"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/whm/plugin"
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

	// Units of the hook queue and the periodic reconcile (A-2,
	// docs/hooks.md). The path unit starts the queue service whenever
	// the queue directory is not empty.
	QueuePathName        = product.Name + "-queue.path"
	QueueServiceName     = product.Name + "-queue.service"
	ReconcileServiceName = product.Name + "-reconcile.service"
	ReconcileTimerName   = product.Name + "-reconcile.timer"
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

	// Program is the installed fngx program, which the hook script and
	// the hook units run.
	Program string
	// DomLogSocket is the socket nginx sends the requests it answers
	// itself to, for cPanel's access logs (N-8, domlog.go).
	DomLogSocket string
	// Hook queue (A-2): entries in QueueDir, written in QueueTmp.
	QueueDir string
	QueueTmp string

	// System files the plugin adds.
	Unit         string
	PHPUnit      string // systemd template unit of the PHP-FPM masters (PHP-2)
	PHPRoot      string // PHP-FPM configuration, one directory per version
	PHPLogrotate string // logrotate file of the PHP-FPM master logs
	// ModSecLogrotate rotates the ModSecurity audit log (decision 44);
	// "modsecurity crs install" and "allow on" write it.
	ModSecLogrotate string
	TmpFiles        string
	Chkserv         string // /etc/chkserv.d
	// SystemdDir holds the units of the hook queue and the reconcile.
	SystemdDir string
	// HookScript is the script registered with cPanel (A-2).
	HookScript string
	// RemoteIP makes Apache take the visitor address from nginx (M-6).
	RemoteIP string
	// WHMAppConfig is the AppConfig file of the WHM plugin the installer
	// registers; WHMRegistered the copy cPanel keeps (docs/whm.md). The
	// plugin's other files are at cPanel's fixed places (package
	// whm/plugin).
	WHMAppConfig  string
	WHMRegistered string
	// CPanelPlugin is the directory with install.json and the icon of the
	// client's section, given to install_plugin (docs/cpanel.md). The
	// section's other files are at cPanel's fixed places (package
	// cpanelui/plugin).
	CPanelPlugin string

	// Files read for the checks.
	OSRelease     string
	CPanelVersion string
	CSFConf       string
	// IfInet6 lists the kernel's IPv6 addresses; it does not exist
	// without IPv6.
	IfInet6 string

	// Firewall rule for Apache's internal ports (M-6, guard.go).
	IPTables  string
	IP6Tables string
	// CSFPost is the csfpost.sh CSF prefers; CSFPostEtc the other place
	// it looks.
	CSFPost    string
	CSFPostEtc string

	// cPanel commands.
	WHMAPI           string
	RebuildHTTPDConf string
	RestartHTTPD     string
	RestartChkservd  string
	// ServersQueue is the queue of queueprocd, where cPanel puts the
	// Apache restart of a Tweak Settings change (apacheQueued).
	ServersQueue string
	ManageHooks  string
	// AppConfig registration of the WHM plugin.
	RegisterAppConfig   string
	UnregisterAppConfig string
	// Registration of the cPanel section.
	InstallPlugin   string
	UninstallPlugin string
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
		// install.sh copies the program here (docs/install.md).
		Program:      "/usr/local/sbin/" + n,
		DomLogSocket: "/run/" + n + "/domlog.sock",
		QueueDir:     hooks.DefaultQueueDir,
		QueueTmp:     hooks.DefaultQueueTmp,

		Unit:         "/etc/systemd/system/" + UnitName,
		PHPUnit:      path.Join(phpfpm.DefaultUnitDir, phpfpm.UnitTemplate),
		PHPRoot:      phpfpm.DefaultRoot,
		PHPLogrotate: phpfpm.DefaultLogrotate,
		// The OWASP CRS releases are under Opt (modsec.DefaultRoot).
		ModSecLogrotate: modsec.DefaultLogrotate,
		TmpFiles:        "/etc/tmpfiles.d/" + n + ".conf",
		Chkserv:         "/etc/chkserv.d",
		SystemdDir:      "/etc/systemd/system",
		HookScript:      hooks.DefaultScript,
		// EasyApache 4 documents /etc/apache2/conf.d/ for custom
		// configuration files (docs/install.md, "Visitor address in
		// Apache").
		RemoteIP: "/etc/apache2/conf.d/" + n + "-remoteip.conf",
		// The AppConfig file is kept with the installer's state.
		WHMAppConfig:  "/var/lib/" + n + "/whm/" + plugin.Name + ".conf",
		WHMRegistered: plugin.RegisteredPath(),
		CPanelPlugin:  "/var/lib/" + n + "/cpanel-plugin",

		OSRelease:     "/etc/os-release",
		CPanelVersion: "/usr/local/cpanel/version",
		CSFConf:       "/etc/csf/csf.conf",
		IfInet6:       "/proc/net/if_inet6",

		// Observed on the test server (CloudLinux 9, iptables 1.8.10
		// nf_tables); CSF calls the same commands.
		IPTables:   "/usr/sbin/iptables",
		IP6Tables:  "/usr/sbin/ip6tables",
		CSFPost:    "/usr/local/csf/bin/csfpost.sh",
		CSFPostEtc: "/etc/csf/csfpost.sh",

		// Observed on the test server: /usr/sbin/whmapi1 is a link to this.
		WHMAPI:           "/usr/local/cpanel/bin/whmapi1",
		RebuildHTTPDConf: "/usr/local/cpanel/scripts/rebuildhttpdconf",
		RestartHTTPD:     "/usr/local/cpanel/scripts/restartsrv_httpd",
		RestartChkservd:  "/usr/local/cpanel/scripts/restartsrv_chkservd",
		// Observed on the test server (cPanel 134).
		ServersQueue: "/var/cpanel/taskqueue/servers_queue.json",
		ManageHooks:  hooks.DefaultManageHooks,
		// cPanel's AppConfig commands (docs/discovery/cpanel.md, section 3).
		InstallPlugin:       cpplugin.InstallPlugin,
		UninstallPlugin:     cpplugin.UninstallPlugin,
		RegisterAppConfig:   plugin.RegisterAppConfig,
		UnregisterAppConfig: plugin.UnregisterAppConfig,
		// Observed on the test server: "httpd -V" names
		// /etc/apache2/conf/httpd.conf as its configuration.
		HTTPD: "/usr/sbin/httpd",
	}
}

func (p Paths) stateFile() string { return p.State + "/install.json" }
func (p Paths) lockFile() string  { return p.State + "/install.lock" }

// OperationLock is the lock file every lifecycle operation holds while it
// runs. The hook drain and the periodic reconcile take it too, so that
// they never render between the first rebuild of an enable and the move
// of Apache's ports, with the ports cPanel still lists (A-2, M-6).
func (p Paths) OperationLock() string { return p.lockFile() }

// leftoversDir keeps Cpnginx leftovers moved aside by -clean-cpnginx.
func (p Paths) leftoversDir() string { return p.State + "/cpnginx-leftovers" }
