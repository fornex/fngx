// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/pipeline/fixture"
	"github.com/fornex/fngx/internal/product"
)

// lifecycleFlags are the options of install, enable, disable and uninstall.
type lifecycleFlags struct {
	p                      paths
	source, templates      string
	httpPort, httpsPort    uint
	cleanCpnginx, noEnable bool
	check, asJSON          bool
	skipNginx              bool
}

func lifecycleUsage(name, text string) func(io.Writer) {
	return func(w io.Writer) {
		fmt.Fprintf(w, "Usage:\n  %s %s [options]\n\n%s\nOptions:\n", product.Name, name, text)
	}
}

const (
	installText = `Checks the server (I-4), gives the sites that exist now proxy mode (M-5),
installs the systemd unit ` + install.UnitName + ` and enables nginx: Apache moves to
internal ports through cPanel's Tweak Settings and nginx takes ports 80
and 443. Running it again updates the unit and restarts nginx when its
binary changed. On failure everything done by the run is undone.
With -check it only runs the checks and changes nothing.
`
	enableText = `Moves Apache to the internal ports, rebuilds the configuration of all
sites and starts nginx on ports 80 and 443 (I-6).
`
	disableText = `Stops nginx and moves Apache back to its original ports: the sites are
served by Apache alone (I-6). The plugin stays installed.
`
	uninstallText = `Disables the plugin, saves the settings and the generated configuration in
an archive and removes the plugin's files and services (I-7).
`
)

func (f *lifecycleFlags) register(fs *flag.FlagSet, name string) {
	f.p.register(fs)
	switch name {
	case "install", "enable":
		fs.StringVar(&f.source, "source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
		fs.StringVar(&f.templates, "templates", "", "directory with custom <mode>.conf.tmpl templates (T-3); default: the one given to install, \"none\" for the built-in ones")
		fs.UintVar(&f.httpPort, "apache-http-port", 0, fmt.Sprintf("Apache's HTTP port while nginx is enabled (default: the last one used, else %d)", install.DefaultApacheHTTPPort))
		fs.UintVar(&f.httpsPort, "apache-https-port", 0, fmt.Sprintf("Apache's HTTPS port while nginx is enabled (default: the last one used, else %d)", install.DefaultApacheHTTPSPort))
	}
	if name == "install" {
		fs.BoolVar(&f.check, "check", false, "only run the checks; change nothing")
		fs.BoolVar(&f.cleanCpnginx, "clean-cpnginx", false, "move leftovers of a removed Cpnginx aside and disable its nginx.service")
		fs.BoolVar(&f.noEnable, "no-enable", false, "install without enabling nginx")
		fs.BoolVar(&f.asJSON, "json", false, "print the check results as JSON (with -check)")
		fs.BoolVar(&f.skipNginx, "skip-nginx-check", false, "with -check: do not check that nginx is built (install.sh builds it after the checks)")
	}
}

func runInstall(args []string, stdout, stderr io.Writer) int {
	return runLifecycle("install", installText, args, stdout, stderr)
}

func runEnable(args []string, stdout, stderr io.Writer) int {
	return runLifecycle("enable", enableText, args, stdout, stderr)
}

func runDisable(args []string, stdout, stderr io.Writer) int {
	return runLifecycle("disable", disableText, args, stdout, stderr)
}

func runUninstall(args []string, stdout, stderr io.Writer) int {
	return runLifecycle("uninstall", uninstallText, args, stdout, stderr)
}

func runLifecycle(name, text string, args []string, stdout, stderr io.Writer) int {
	var f lifecycleFlags
	fs := newCmdFlags(name, stderr, lifecycleUsage(name, text))
	f.register(fs, name)
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s %s: %v\n", product.Name, name, err)
		return code
	}
	if fs.NArg() > 0 {
		return fail(ExitUsage, fmt.Errorf("unexpected arguments"))
	}
	if err := f.p.check(); err != nil {
		return fail(ExitUsage, err)
	}
	if f.httpPort > 65535 || f.httpsPort > 65535 {
		return fail(ExitUsage, fmt.Errorf("port out of range"))
	}
	needSource := (name == "install" && !f.check) || name == "enable"

	if f.check && f.source != "" {
		// install.sh runs the checks with the installation's options; a
		// wrong data file is found before nginx is built.
		if _, err := fixture.Load(f.source); err != nil {
			return fail(ExitError, fmt.Errorf("source: %w", err))
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A lost SSH session must not stop an operation halfway: the work goes
	// on (stop with SIGINT or SIGTERM, which undo what was done).
	// SIGPIPE too: output piped to a program that died with the session
	// (for example tee) must not kill the operation.
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)

	cfg := install.Config{
		Sys:            install.Host{},
		Paths:          installPaths(&f.p),
		Out:            stdout,
		HTTPPort:       uint16(f.httpPort),
		HTTPSPort:      uint16(f.httpsPort),
		CleanCpnginx:   f.cleanCpnginx,
		NoEnable:       f.noEnable,
		SkipNginxCheck: f.check && f.skipNginx,
		Templates:      f.templates,
	}
	if !f.check {
		_, closer, err := apply.OpenLog(f.p.log)
		if err != nil {
			return fail(ExitError, fmt.Errorf("journal: %w", err))
		}
		defer func() { _ = closer.Close() }()
		w, ok := closer.(io.Writer)
		if !ok {
			return fail(ExitError, fmt.Errorf("journal: not writable"))
		}
		cfg.Log = slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	if needSource {
		src, extras, closeSrc, err := openSource(&f.p, f.source)
		if err != nil {
			return fail(ExitError, fmt.Errorf("source: %w", err))
		}
		defer closeSrc()
		st, err := store.Open(f.p.settings)
		if err != nil {
			return fail(ExitError, fmt.Errorf("settings: %w", err))
		}
		p, templates := f.p, f.templates
		cfg.Source, cfg.Store = src, st
		cfg.Rebuild = func(ctx context.Context, s pipeline.Source) (*pipeline.Report, error) {
			// The source stays open for the rest of the operation.
			pl, closeLog, err := newPipelineFrom(&p, s, extras, func() {}, templates)
			if err != nil {
				return nil, err
			}
			defer closeLog()
			return pl.Rebuild(ctx, pipeline.Target{All: true})
		}
	}
	in, err := install.New(cfg)
	if err != nil {
		return fail(ExitUsage, err)
	}

	var findings install.Findings
	switch {
	case f.check:
		var st install.State
		findings, st, err = in.Check(ctx)
		if err == nil && f.asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(struct {
				State    install.State    `json:"state"`
				Findings install.Findings `json:"findings"`
			}{st, findings})
		} else if err == nil {
			fmt.Fprintf(stdout, "installed: %t, enabled: %t\n", st.Installed, st.Enabled)
			printFindings(stdout, findings)
		}
		if err == nil && len(findings.Errors()) > 0 {
			return ExitError
		}
	case name == "install":
		findings, err = in.Install(ctx)
		printFindings(stdout, findings)
	case name == "enable":
		findings, err = in.Enable(ctx)
		printFindings(stdout, findings)
	case name == "disable":
		err = in.Disable(ctx)
	case name == "uninstall":
		var archive string
		archive, err = in.Uninstall(ctx)
		if archive != "" {
			fmt.Fprintf(stdout, "settings and configuration saved in %s\n", archive)
		}
	}
	if err != nil {
		return fail(ExitError, err)
	}
	if !f.check {
		fmt.Fprintf(stdout, "%s %s: done\n", product.Name, name)
	}
	return ExitOK
}

func installPaths(p *paths) install.Paths {
	ip := install.DefaultPaths()
	ip.Settings, ip.Config, ip.Nginx, ip.PIDFile, ip.Journal = p.settings, p.root, p.nginx, p.pid, p.log
	return ip
}

func printFindings(w io.Writer, f install.Findings) {
	for _, x := range f {
		fmt.Fprintf(w, "%-8s %s\n", x.Level, x.Msg)
		if x.Fix != "" && x.Level != install.LevelInfo {
			fmt.Fprintf(w, "         fix: %s\n", x.Fix)
		}
	}
}

const guardText = `"apply" lets only nginx's worker processes and root connect to Apache's
internal ports on this server's addresses (iptables and ip6tables), for the
ports of the last enable; without them it removes the rule. "remove"
removes it. The nginx unit and CSF's csfpost.sh run "apply"; enable and
disable do the rest (M-6, docs/install.md).
`

func runGuard(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("guard", stderr, func(w io.Writer) {
		fmt.Fprintf(w, "Usage:\n  %s guard [options] apply|remove\n\n%s\nOptions:\n", product.Name, guardText)
	})
	p.register(fs)
	stateDir := fs.String("state", install.DefaultPaths().State, "installer state directory")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s guard: %v\n", product.Name, err)
		return code
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "apply" && fs.Arg(0) != "remove") {
		return fail(ExitUsage, fmt.Errorf("want \"apply\" or \"remove\""))
	}
	if err := p.check(); err != nil {
		return fail(ExitUsage, err)
	}
	if !filepath.IsAbs(*stateDir) {
		return fail(ExitUsage, fmt.Errorf("-state: %q is not an absolute path", *stateDir))
	}
	ip := installPaths(&p)
	ip.State = *stateDir
	in, err := install.New(install.Config{Sys: install.Host{}, Paths: ip, Out: stdout})
	if err != nil {
		return fail(ExitUsage, err)
	}
	if fs.Arg(0) == "apply" {
		err = in.GuardApply(context.Background())
	} else {
		err = in.GuardRemove(context.Background())
	}
	if err != nil {
		return fail(ExitError, err)
	}
	return ExitOK
}
