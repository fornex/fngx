// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/clientrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
)

func clientRulesUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s client-rules show DOMAIN [options]
  %[1]s client-rules clear DOMAIN [options]

Shows or removes the nginx rules the domain's account wrote in cPanel
(T-7; docs/cpanel.md). clear rebuilds the domain. Clients change their
rules on the cPanel page; the limits are in the WHM server settings.

Options may also come before or between the arguments:
`, product.Name)
}

func runClientRules(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("client-rules", stderr, clientRulesUsage)
	p.register(fs)
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	pos, code, ok := parseInterleaved(fs, args)
	if !ok {
		return code
	}
	usageErr := func(err error) int {
		fmt.Fprintf(stderr, "%s client-rules: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	if len(pos) != 2 || (pos[0] != "show" && pos[0] != "clear") {
		return usageErr(errors.New(`want "show DOMAIN" or "clear DOMAIN"`))
	}
	d, err := model.ParseDomain(pos[1])
	if err != nil {
		return usageErr(err)
	}
	if err := p.check(); err != nil {
		return usageErr(err)
	}
	store := clientrules.Open(clientRulesRoot(&p))
	core := &whmCore{p: &p, source: *source}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s client-rules: %v\n", product.Name, err)
		if errors.Is(err, pipeline.ErrUnknownDomain) || errors.Is(err, pipeline.ErrNotFound) {
			return ExitUnknownDomain
		}
		return ExitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if pos[0] == "show" {
		src, done, err := core.Source()
		if err != nil {
			return fail(err)
		}
		u, err := src.Owner(ctx, d)
		done()
		if err != nil {
			return fail(err)
		}
		text, err := store.Load(u, d)
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(stdout, text)
		return ExitOK
	}
	res, err := ops.ClearClientRules(ctx, core, store, d, 365*24*time.Hour)
	if err != nil {
		return fail(err)
	}
	if !res.Changed {
		fmt.Fprintln(stdout, "nothing to change")
		return ExitOK
	}
	fmt.Fprintln(stdout, "applied")
	return ExitOK
}
