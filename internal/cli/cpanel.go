// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/cpanelui"
	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
	"github.com/fornex/fngx/internal/whm"
)

// cpanelLockWait is how long a client's change waits for another
// operation (A-6), as in WHM.
const cpanelLockWait = whmLockWait

func cpanelUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s cpanel serve -user ACCOUNT [options]

The client's pages in cPanel (U-8, U-9; docs/cpanel.md). "serve" answers
one request of the cPanel plugin for ACCOUNT: it reads the request from
standard input and writes the page to standard output, both as base64 of
JSON. cPanel runs it as root through the plugin's admin module, which
takes ACCOUNT from the cPanel session (A-7); it is not meant to be run by
hand.

Options:
`, product.Name)
}

// cpanelStdin is where "cpanel serve" reads the request; tests replace it.
var cpanelStdin io.Reader = os.Stdin

func runCPanel(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("cpanel", stderr, cpanelUsage)
	var p paths
	p.register(fs)
	state := install.DefaultPaths().State
	secret := fs.String("secret", filepath.Join(state, "cpanel", "secret"), "key of the client's form tokens, created on first use")
	slots := fs.String("slots", filepath.Join(state, "cpanel", "slots"), "directory of the locks that bound concurrent requests")
	locale := fs.String("locale", filepath.Join(install.DefaultPaths().Etc, "locale"), "directory of the admin's language files (U-13)")
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	user := fs.String("user", "", "the cPanel account, as the admin module gives it")
	if len(args) == 0 {
		fs.Usage()
		return ExitUsage
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "-h", "--help", "help":
		printHelp(fs, cpanelUsage, stdout)
		return ExitOK
	case "serve":
	default:
		fmt.Fprintf(stderr, "%s cpanel: unknown subcommand %q: want serve\n", product.Name, sub)
		fs.Usage()
		return ExitUsage
	}
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s cpanel: %v\n", product.Name, err)
		return ExitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "%s cpanel serve: unexpected arguments\n", product.Name)
		return ExitUsage
	}
	u, err := model.ParseUser(*user)
	if err != nil {
		fmt.Fprintf(stderr, "%s cpanel serve: -user: %v\n", product.Name, err)
		return ExitUsage
	}
	// Only the admin module runs this, as root; anyone else could name any
	// account. Without root the settings cannot be read anyway, but the
	// refusal is explicit.
	if geteuid() != 0 {
		fmt.Fprintf(stderr, "%s cpanel serve: must run as root, through the cPanel admin module\n", product.Name)
		return ExitError
	}
	key, err := whm.LoadSecret(*secret)
	if err != nil {
		fmt.Fprintf(stderr, "%s cpanel: %v\n", product.Name, err)
		return ExitError
	}
	logger, closeLog := journalLogger(p.log, stderr, "cpanel")
	defer closeLog()
	h := &cpanelui.Handler{
		Core: &whmCore{p: &p, source: *source}, Secret: key, LocaleDir: *locale,
		LockWait: cpanelLockWait, Log: logger, AuditLog: p.modsecLog,
		ClientRules: clientrules.Open(clientRulesRoot(&p)), Acquire: cpanelSlots{dir: *slots}.acquire,
		Templates: func() ([]model.TemplateName, error) { return appTemplates(resolveTemplates("")) },
	}
	if err := cpanelui.Serve(h, u, cpanelStdin, stdout); err != nil {
		logger.Error("serve", "user", string(u), "error", err.Error())
		fmt.Fprintf(stderr, "%s cpanel serve: %v\n", product.Name, err)
		return ExitError
	}
	return ExitOK
}

// appTemplates lists the application templates of the renderer: the
// built-in ones and the admin's in dir (T-2, T-4).
func appTemplates(dir string) ([]model.TemplateName, error) {
	cfg := render.Config{}
	if dir != "" {
		cfg.Custom = os.DirFS(dir)
	}
	r, err := render.New(cfg)
	if err != nil {
		return nil, err
	}
	return r.AppTemplates(), nil
}
