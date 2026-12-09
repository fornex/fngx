// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/services"
)

func serviceUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s service reload nginx [options]
  %[1]s service restart nginx [options]
  %[1]s service restart php-fpm [options] [VERSION...]

Reloads or restarts the plugin's nginx, or restarts the PHP-FPM masters of
nginx mode (U-6, U-11). Each waits for a running operation (a rebuild, a
cPanel hook) to finish and tests the configuration first: nginx -t for
nginx, php-fpm -t for a PHP version. A configuration that fails the test
is reported and the service is left running as it is.

A reload keeps the open connections; a restart ends them. Without a
version, "restart php-fpm" restarts every version that has domains.

Options:
`, product.Name)
}

// newNginxService returns the control of the real nginx; tests replace it.
var newNginxService = func(p *paths, log *slog.Logger) services.Nginx {
	cfg := apply.DefaultConfig()
	n := cfg.Nginx.(*apply.ExecNginx) //nolint:forcetypeassert // DefaultConfig always sets ExecNginx
	n.Binary, n.PIDFile = p.nginx, p.pid
	return services.Nginx{
		Nginx: n, Conf: filepath.Join(p.root, "live", apply.DefaultMainFile), Unit: install.UnitName,
		Run: apply.ExecRunner{}, LockPath: filepath.Join(p.settings, pipeline.LockName), Logger: log,
	}
}

func runService(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("service", stderr, serviceUsage)
	var p paths
	p.register(fs)
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		printHelp(fs, serviceUsage, stdout)
		return ExitOK
	}
	if len(args) < 2 {
		fs.Usage()
		return ExitUsage
	}
	action, what := args[0], args[1]
	switch {
	case (action == "reload" || action == "restart") && what == "nginx":
	case action == "restart" && what == "php-fpm":
	default:
		fmt.Fprintf(stderr, "%s service: want \"reload nginx\", \"restart nginx\" or \"restart php-fpm\"\n", product.Name)
		fs.Usage()
		return ExitUsage
	}
	if code, ok := parseFlags(fs, args[2:]); !ok {
		return code
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s service: %v\n", product.Name, err)
		return ExitUsage
	}
	if what == "nginx" && fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s service %s nginx: unexpected arguments\n", product.Name, action)
		return ExitUsage
	}
	var versions []phpfpm.Version
	for _, a := range fs.Args() {
		v, err := phpfpm.ParseVersion(model.PHPVersion(a))
		if err != nil {
			fmt.Fprintf(stderr, "%s service: %v\n", product.Name, err)
			return ExitUsage
		}
		versions = append(versions, v)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log, closeLog := journalLogger(p.log, stderr, "service")
	defer closeLog()

	var err error
	switch what {
	case "nginx":
		n := newNginxService(&p, log)
		if action == "reload" {
			err = n.Reload(ctx)
		} else {
			err = n.Restart(ctx)
		}
		if err == nil {
			fmt.Fprintf(stdout, "nginx: %s done\n", action)
		}
	default:
		var done []phpfpm.Version
		var php services.PHP
		if php, err = newPHPService(&p, log); err == nil {
			done, err = php.Restart(ctx, versions)
		}
		for _, v := range done {
			fmt.Fprintf(stdout, "%s: restarted\n", v)
		}
		if err == nil && len(done) == 0 {
			fmt.Fprintln(stdout, "no PHP-FPM master has domains; nothing to restart")
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s service: %v\n", product.Name, err)
		return ExitError
	}
	return ExitOK
}

// newPHPService returns the restart of the real PHP-FPM masters.
func newPHPService(p *paths, log *slog.Logger) (services.PHP, error) {
	m, err := newPHPManager(phpfpm.DefaultRoot)
	if err != nil {
		return services.PHP{}, err
	}
	m.SetLogger(log)
	return services.PHP{Manager: m, LockPath: filepath.Join(p.settings, pipeline.LockName), Logger: log}, nil
}
