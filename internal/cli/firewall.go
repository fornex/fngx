// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fornex/fngx/internal/adminrules"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

func firewallUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s firewall deny list [-domain DOMAIN] [-search TEXT] [options]
  %[1]s firewall deny add|remove [-domain DOMAIN] ADDRESS... [options]

Lists, adds or removes blocked addresses and networks (row 26, U-3).
Without -domain the server's list, which blocks on every domain; with
-domain the domain's own list. A change rebuilds the domains it concerns
(every domain for the server's list) and is undone when the rebuild does
not apply. Addresses are written in canonical form (192.0.2.7/24 becomes
192.0.2.0/24). -search lists the entries that contain TEXT or, for an
address, the networks that hold it.

Options may also come before or between the arguments:
`, product.Name)
}

func runFirewall(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("firewall", stderr, firewallUsage)
	p.register(fs)
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	domain := fs.String("domain", "", "the domain whose own list to use")
	search := fs.String("search", "", "list only the entries that match")
	pos, code, ok := parseInterleaved(fs, args)
	if !ok {
		return code
	}
	usageErr := func(err error) int {
		fmt.Fprintf(stderr, "%s firewall: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	if len(pos) < 2 || pos[0] != "deny" {
		return usageErr(errors.New(`want "deny list", "deny add" or "deny remove"`))
	}
	action, addrs := pos[1], pos[2:]
	switch action {
	case "list":
		if len(addrs) != 0 {
			return usageErr(errors.New("list takes no addresses"))
		}
	case "add", "remove":
		if len(addrs) == 0 {
			return usageErr(fmt.Errorf("%s needs one or more addresses", action))
		}
	default:
		return usageErr(fmt.Errorf("unknown action %q: want list, add or remove", action))
	}
	blocks, err := ops.ParseBlocks(strings.Join(addrs, " "))
	if err != nil {
		return usageErr(err)
	}
	var d model.Domain
	if *domain != "" {
		if d, err = model.ParseDomain(*domain); err != nil {
			return usageErr(err)
		}
	}
	if err := p.check(); err != nil {
		return usageErr(err)
	}
	core := &whmCore{p: &p, source: *source}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s firewall: %v\n", product.Name, err)
		if errors.Is(err, pipeline.ErrUnknownDomain) {
			return ExitUnknownDomain
		}
		return ExitError
	}
	if action == "list" {
		list, err := denyList(context.Background(), core, d)
		if err != nil {
			return fail(err)
		}
		for _, b := range ops.SearchBlocks(list, *search) {
			fmt.Fprintln(stdout, b)
		}
		return ExitOK
	}
	var add, remove []model.IPBlock
	if action == "add" {
		add = blocks
	} else {
		remove = blocks
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var res *pipeline.ChangeResult
	if d == "" {
		res, err = changeServerDeny(ctx, core, add, remove)
	} else {
		// The command line waits for the lock as "rebuild" does.
		res, err = ops.ChangeDomainDeny(ctx, core, d, "", add, remove, 365*24*time.Hour)
	}
	if err != nil {
		return fail(err)
	}
	if res == nil || !res.Changed {
		fmt.Fprintln(stdout, "nothing to change")
		return ExitOK
	}
	fmt.Fprintln(stdout, "applied")
	return ExitOK
}

// denyList returns the server's list, or the domain's own one.
func denyList(ctx context.Context, c ops.Core, d model.Domain) ([]model.IPBlock, error) {
	if d == "" {
		st, err := c.Store()
		if err != nil {
			return nil, err
		}
		srv, err := ops.LoadServer(st)
		return ops.ServerDeny(srv), err
	}
	state, err := ops.LoadDomain(ctx, c, d)
	if err != nil {
		return nil, err
	}
	list, _ := ops.DomainDeny(state.Layer)
	return list, nil
}

// changeServerDeny edits the server's list and rebuilds every domain.
func changeServerDeny(ctx context.Context, c ops.Core, add, remove []model.IPBlock) (*pipeline.ChangeResult, error) {
	st, err := c.Store()
	if err != nil {
		return nil, err
	}
	srv, err := ops.LoadServer(st)
	if err != nil {
		return nil, err
	}
	edits, err := ops.ServerDenyEdits(srv, add, remove)
	if err != nil || edits == nil {
		return nil, err
	}
	return ops.ChangeServer(ctx, c, ops.Version(srv), edits)
}

func rulesUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s rules show DOMAIN [PART] [options]
  %[1]s rules set DOMAIN PART FILE [options]

Shows or replaces the administrator's own nginx rules of a domain (T-6,
U-5). PART is http-rewrite, http-include, https-rewrite or https-include;
FILE "-" reads standard input, and an empty file removes the part. set
rebuilds the domain; rules nginx refuses are put back as they were (A-5).

Options may also come before or between the arguments:
`, product.Name)
}

func runRules(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("rules", stderr, rulesUsage)
	p.register(fs)
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	pos, code, ok := parseInterleaved(fs, args)
	if !ok {
		return code
	}
	usageErr := func(err error) int {
		fmt.Fprintf(stderr, "%s rules: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	if len(pos) < 2 || (pos[0] == "show" && len(pos) > 3) || (pos[0] == "set" && len(pos) != 4) || (pos[0] != "show" && pos[0] != "set") {
		return usageErr(errors.New(`want "show DOMAIN [PART]" or "set DOMAIN PART FILE"`))
	}
	d, err := model.ParseDomain(pos[1])
	if err != nil {
		return usageErr(err)
	}
	var probe render.AdminRules
	part := ""
	if len(pos) > 2 {
		part = pos[2]
		if _, err := ops.RulePart(&probe, part); err != nil {
			return usageErr(err)
		}
	}
	if err := p.check(); err != nil {
		return usageErr(err)
	}
	store := adminrules.Open(adminRulesRoot(&p))
	cur, err := store.Load(d)
	if err != nil {
		fmt.Fprintf(stderr, "%s rules: %v\n", product.Name, err)
		return ExitError
	}
	if pos[0] == "show" {
		for _, name := range ops.RuleParts {
			if part != "" && name != part {
				continue
			}
			text, _ := ops.RulePart(&cur, name)
			if part != "" {
				fmt.Fprint(stdout, *text)
				continue
			}
			fmt.Fprintf(stdout, "# %s\n%s", name, *text)
			if *text != "" && !strings.HasSuffix(*text, "\n") {
				fmt.Fprintln(stdout)
			}
		}
		return ExitOK
	}
	var data []byte
	if pos[3] == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, adminrules.MaxSize+1))
	} else {
		data, err = os.ReadFile(pos[3])
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s rules: %v\n", product.Name, err)
		return ExitError
	}
	after := cur
	text, _ := ops.RulePart(&after, part)
	*text = string(data)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	core := &whmCore{p: &p, source: *source}
	res, err := ops.ChangeAdminRules(ctx, core, store, d, ops.Version(cur), after, 365*24*time.Hour)
	if err != nil {
		fmt.Fprintf(stderr, "%s rules: %v\n", product.Name, err)
		if errors.Is(err, pipeline.ErrUnknownDomain) {
			return ExitUnknownDomain
		}
		return ExitError
	}
	if !res.Changed {
		fmt.Fprintln(stdout, "nothing to change")
		return ExitOK
	}
	fmt.Fprintln(stdout, "applied")
	return ExitOK
}
