// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/migrate/cpnginx"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

func migrateUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s migrate [options] cpnginx

Moves the settings of Cpnginx into the plugin (U-12, I-8 to I-10): the
mode, PHP version, application template, cache and firewall switches of
every domain, the server defaults, blocked addresses and the admin's
rewrite and include files. What has no equivalent is listed in the
report. Nothing is written with -dry-run. Otherwise the Cpnginx files are
first copied into a backup archive.

Run "%[1]s rebuild all" (or "%[1]s install") afterwards to apply the
settings to nginx.

Options go before "cpnginx":
`, product.Name)
}

func runMigrate(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("migrate", stderr, migrateUsage)
	p.register(fs)
	from := fs.String("from", "/", "root of the server files to read Cpnginx's settings from, for example an unpacked copy of another server")
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	dryRun := fs.Bool("dry-run", false, "only print the report; change nothing")
	force := fs.Bool("force", false, "write the settings although the report has errors")
	backupDir := fs.String("backup-dir", "/root", "directory of the backup archive of the Cpnginx settings")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "%s migrate: %v\n", product.Name, err)
		return code
	}
	if fs.NArg() != 1 || fs.Arg(0) != "cpnginx" {
		fs.Usage()
		return ExitUsage
	}
	if err := p.check(); err != nil {
		return fail(ExitUsage, err)
	}
	if !filepath.IsAbs(*from) || !filepath.IsAbs(*backupDir) {
		return fail(ExitUsage, errors.New("-from and -backup-dir must be absolute paths"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	host, err := cpnginx.OpenHost(*from)
	if err != nil {
		return fail(ExitError, err)
	}
	defer func() { _ = host.Close() }()
	if !cpnginx.Installed(host) {
		return fail(ExitError, fmt.Errorf("no Cpnginx settings under %s (etc/cpnginx/data/settings.json)", *from))
	}
	accounts, services, err := readAccounts(ctx, &p, *source)
	if err != nil {
		return fail(ExitError, fmt.Errorf("cPanel data: %w", err))
	}
	data, err := cpnginx.Read(host, accounts.Owners())
	if err != nil {
		return fail(ExitError, err)
	}
	data.ServiceNames = services
	st, err := store.Open(p.settings)
	if err != nil {
		return fail(ExitError, fmt.Errorf("settings: %w", err))
	}
	unlock, err := apply.Lock(ctx, filepath.Join(p.settings, ".lock"))
	if err != nil {
		return fail(ExitError, fmt.Errorf("settings lock: %w", err))
	}
	defer func() { _ = unlock() }()
	srv, err := st.LoadServer()
	if err != nil && !errors.Is(err, iofs.ErrNotExist) {
		return fail(ExitError, fmt.Errorf("settings: %w", err))
	}
	existing, err := st.LoadAllDomains()
	if err != nil {
		return fail(ExitError, fmt.Errorf("settings: %w", err))
	}
	plan := cpnginx.Map(data, accounts, srv, existing)
	userLayers, err := st.LoadAllUsers()
	if err != nil {
		return fail(ExitError, fmt.Errorf("settings: %w", err))
	}
	check, checkErr := phpCheck()
	plan.CheckPHP(accounts, userLayers, check, checkErr)
	printMigration(stdout, plan, *asJSON)

	errCount := plan.Count(cpnginx.LevelError)
	if *dryRun {
		if errCount > 0 {
			return ExitError
		}
		return ExitOK
	}
	if errCount > 0 && !*force {
		return fail(ExitError, fmt.Errorf("%d errors in the report; nothing written (fix them, or use -force to write the rest)", errCount))
	}
	archive, err := cpnginx.Backup(data, []string{p.settings}, *backupDir, time.Now())
	if err != nil {
		return fail(ExitError, fmt.Errorf("backup: %w; nothing written", err))
	}
	fmt.Fprintf(stdout, "Cpnginx settings and the plugin's current settings saved in %s\n", archive)
	if err := cpnginx.Apply(plan, st, adminrules.Open(adminRulesRoot(&p))); err != nil {
		return fail(ExitError, err)
	}
	users := ""
	if n := len(plan.UserAdminINI); n > 0 {
		users = fmt.Sprintf(" and the php.ini lists of %d users", n)
	}
	fmt.Fprintf(stdout, "%d domains%s written; run \"%s rebuild all\" to apply them\n", len(plan.Domains), users, product.Name)
	return ExitOK
}

// readAccounts lists the cPanel accounts and their domains, and the
// service names of the addon domains.
func readAccounts(ctx context.Context, p *paths, fixtureFile string) (cpnginx.Accounts, map[string]model.Domain, error) {
	src, _, closeSrc, err := openSource(p, fixtureFile)
	if err != nil {
		return nil, nil, err
	}
	defer closeSrc()
	users, err := src.Users(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := cpnginx.Accounts{}
	services := map[string]model.Domain{}
	var errs []error
	for _, u := range users {
		a, err := src.Account(ctx, u)
		if err != nil {
			errs = append(errs, fmt.Errorf("account %s: %w", u, err))
			continue
		}
		for _, d := range a.Domains {
			out[u] = append(out[u], d.Name)
			if d.Kind == render.KindAddon && d.ServiceName != "" {
				services[string(d.ServiceName)] = d.Name
			}
		}
		if out[u] == nil {
			out[u] = []model.Domain{}
		}
	}
	return out, services, errors.Join(errs...)
}

// phpCheck returns the check of PHP versions for the migration report:
// nil for a version set up for nginx mode, cpnginx.ErrPHPNotSetUp for one
// that is not, the parse error for a name that is no such version. The
// error says why no check is possible; tests replace it.
var phpCheck = func() (func(model.PHPVersion) error, error) {
	m, err := newPHPManager(phpfpm.DefaultRoot)
	if err != nil {
		return nil, err
	}
	return func(v model.PHPVersion) error {
		pv, err := phpfpm.ParseVersion(v)
		if err != nil {
			return err
		}
		if !m.IsSetUp(pv) {
			return cpnginx.ErrPHPNotSetUp
		}
		return nil
	}, nil
}

func printMigration(w io.Writer, p *cpnginx.Plan, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(p)
		return
	}
	for _, n := range p.Notes {
		where := ""
		if n.Domain != "" {
			where = n.Domain + ": "
		}
		key := ""
		if n.Key != "" {
			key = n.Key + ": "
		}
		fmt.Fprintf(w, "%-8s %s%s%s\n", n.Level, where, key, n.Msg)
	}
	fmt.Fprintf(w, "%d domains mapped, %d with admin rules; %d errors, %d warnings\n",
		len(p.Domains), len(p.Rules), p.Count(cpnginx.LevelError), p.Count(cpnginx.LevelWarning))
}
