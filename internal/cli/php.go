// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"text/tabwriter"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

func phpUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s php list [options]
  %[1]s php add [options] VERSION...|-installed
  %[1]s php remove [options] VERSION...

Manages the PHP versions that domains in nginx mode can use (PHP-2). A
version is an EasyApache 4 package (ea-php83) or, on CloudLinux, an alt-php
package (alt-php83); install the package first.

  list    shows the installed and the set-up versions, their pools and
          whether their PHP-FPM master runs.
  add     sets the versions up: the plugin's php-fpm configuration and its
          systemd unit %[2]s. Then "rebuild all" runs, so that
          domains waiting for the version get their pools (-no-rebuild
          skips it). -installed sets up every installed version.
  remove  stops the versions and removes their configuration. A version
          that domains still use is refused unless -force is given: those
          domains then answer 502 to PHP requests.

Options go before the versions:
`, product.Name, phpfpm.UnitTemplate)
}

func runPHP(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("php", stderr, phpUsage)
	var p paths
	p.register(fs)
	asJSON := fs.Bool("json", false, "print the result as JSON (list)")
	all := fs.Bool("installed", false, "add every installed version")
	noRebuild := fs.Bool("no-rebuild", false, "do not run \"rebuild all\" after add")
	force := fs.Bool("force", false, "remove versions that domains still use")
	if len(args) == 0 {
		fs.Usage()
		return ExitUsage
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "-h", "--help", "help":
		printHelp(fs, phpUsage, stdout)
		return ExitOK
	case "list", "add", "remove":
	default:
		fmt.Fprintf(stderr, "%s php: unknown subcommand %q: want list, add or remove\n", product.Name, sub)
		fs.Usage()
		return ExitUsage
	}
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s php: %v\n", product.Name, err)
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	m, err := newPHPManager(phpfpm.DefaultRoot)
	if err != nil {
		fmt.Fprintf(stderr, "%s php: %v\n", product.Name, err)
		return ExitError
	}

	if sub == "list" {
		if fs.NArg() > 0 || *all || *noRebuild || *force {
			fmt.Fprintf(stderr, "%s php list: takes only -json\n", product.Name)
			return ExitUsage
		}
		list, err := m.List(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "%s php list: %v\n", product.Name, err)
			return ExitError
		}
		printPHPList(stdout, list, *asJSON)
		return ExitOK
	}

	var versions []phpfpm.Version
	if *all {
		if sub != "add" || fs.NArg() > 0 {
			fmt.Fprintf(stderr, "%s php: -installed goes with add and no versions\n", product.Name)
			return ExitUsage
		}
		if versions, err = m.Installed(); err != nil {
			fmt.Fprintf(stderr, "%s php add: %v\n", product.Name, err)
			return ExitError
		}
		if len(versions) == 0 {
			fmt.Fprintf(stderr, "%s php add: no PHP-FPM package is installed\n", product.Name)
			return ExitError
		}
	}
	for _, a := range fs.Args() {
		v, err := phpfpm.ParseVersion(model.PHPVersion(a))
		if err != nil {
			fmt.Fprintf(stderr, "%s php %s: %v\n", product.Name, sub, err)
			return ExitUsage
		}
		versions = append(versions, v)
	}
	if len(versions) == 0 {
		fmt.Fprintf(stderr, "%s php %s: no versions given\n", product.Name, sub)
		return ExitUsage
	}
	if (*force && sub != "remove") || (*noRebuild && sub != "add") {
		fmt.Fprintf(stderr, "%s php %s: -force goes with remove, -no-rebuild with add\n", product.Name, sub)
		return ExitUsage
	}

	failed, done := false, 0
	// The lock of the pipeline keeps the pools from changing under a
	// rebuild (A-6).
	err = withPipelineLock(ctx, p.settings, func() error {
		for _, v := range versions {
			var err error
			if sub == "add" {
				err = m.Setup(ctx, v)
			} else {
				err = m.Remove(ctx, v, *force)
			}
			if err != nil {
				fmt.Fprintf(stderr, "%s php %s: %v\n", product.Name, sub, err)
				failed = true
				continue
			}
			done++
			fmt.Fprintf(stdout, "%s: %s\n", v, map[string]string{"add": "set up", "remove": "removed"}[sub])
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "%s php: %v\n", product.Name, err)
		return ExitError
	}
	// The versions that were set up are usable even if another failed.
	if sub == "add" && !*noRebuild && done > 0 {
		rep, err := rebuild(ctx, &p, "", "", pipeline.Target{All: true})
		if rep != nil {
			printReport(stdout, rep)
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s php add: rebuild: %v\n", product.Name, err)
			return ExitError
		}
		if !rep.OK() {
			failed = true
		}
	}
	if failed {
		return ExitError
	}
	return ExitOK
}

func withPipelineLock(ctx context.Context, settings string, f func() error) error {
	unlock, err := apply.Lock(ctx, filepath.Join(settings, pipeline.LockName))
	if err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	defer func() { _ = unlock() }()
	return f()
}

func printPHPList(w io.Writer, list []phpfpm.VersionStatus, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if list == nil {
			list = []phpfpm.VersionStatus{}
		}
		_ = enc.Encode(list)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tINSTALLED\tSET UP\tPOOLS\tRUNNING")
	yn := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	for _, s := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", s.Version, yn(s.Installed), yn(s.SetUp), s.Pools, yn(s.Active))
	}
	_ = tw.Flush()
}

// newPHPManager builds the PHP-FPM manager of the real server; tests
// replace it.
var newPHPManager = func(root string) (*phpfpm.Manager, error) {
	cfg := phpfpm.DefaultConfig()
	cfg.Root = root
	cfg.ListenGroup = render.DefaultServer().Group
	cfg.Run = phpfpm.ExecRunner{}
	cfg.Versions = phpfpm.WHMVersions{Run: cfg.Run}
	return phpfpm.New(cfg)
}
