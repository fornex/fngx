// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/model/store"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/product"
)

// ExitUnknownDomain is returned by "domain" for a domain that has no
// settings or is not in the cPanel data.
const ExitUnknownDomain = 3

func domainUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s domain block on|off DOMAIN [options]
  %[1]s domain limit on|off DOMAIN [options]
  %[1]s domain state DOMAIN [options]
  %[1]s domain ssh

Blocks a domain (every name answers 444, or 403 with the page of
domain_state.blocked_page in server.json) or limits its requests, lifts
either again, or shows both states (U-14, U-16). block and limit change
only that state of the domain, then rebuild the domain as "rebuild domain"
does; when the rebuild does not apply, the change is undone. Switching on
a state that is on succeeds without a change. docs/domain-state.md
describes the JSON output and the exit codes: 0 done, 1 not applied or
error, 2 usage error, 3 unknown domain.

ssh is the forced command of an SSH key that may run only these commands:
it runs the one in SSH_ORIGINAL_COMMAND with -json and the default paths,
and refuses everything else with exit code 2 (docs/domain-ssh.md). It
takes no arguments and none of the options below.

Options may also come before or between the arguments:
`, product.Name)
}

// domainOutput is the output of "domain", also with -json.
type domainOutput struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	*pipeline.StateResult
}

func runDomain(args []string, stdout, stderr io.Writer) int {
	// "ssh" takes no options, so it is told apart before they are parsed.
	if len(args) > 0 && args[0] == "ssh" {
		return runDomainSSH(args[1:], stdout, stderr)
	}
	var p paths
	fs := newCmdFlags("domain", stderr, domainUsage)
	p.register(fs)
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	templates := fs.String("templates", "", "directory with custom <mode>.conf.tmpl templates (T-3); default: the one given to install, \"none\" for the built-in ones")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	pos, code, ok := parseInterleaved(fs, args)
	if !ok {
		return code
	}
	usageErr := func(err error) int {
		fmt.Fprintf(stderr, "%s domain: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	if len(pos) == 0 {
		return usageErr(errors.New("missing command: block, limit or state"))
	}
	var field model.Field
	var on bool
	var name string
	switch pos[0] {
	case "block", "limit":
		if len(pos) != 3 {
			return usageErr(fmt.Errorf("%q needs on or off and one domain name", pos[0]))
		}
		switch pos[1] {
		case "on":
			on = true
		case "off":
		default:
			return usageErr(fmt.Errorf("%q: want on or off", pos[1]))
		}
		field, name = model.FieldBlocked, pos[2]
		if pos[0] == "limit" {
			field = model.FieldRequestLimited
		}
	case "state":
		if len(pos) != 2 {
			return usageErr(errors.New(`"state" needs one domain name`))
		}
		name = pos[1]
	default:
		return usageErr(fmt.Errorf("unknown command %q: want block, limit or state", pos[0]))
	}
	d, err := model.ParseDomain(name)
	if err != nil {
		return usageErr(err)
	}
	if err := p.check(); err != nil {
		return usageErr(err)
	}

	var res *pipeline.StateResult
	if field == "" {
		res, err = domainState(&p, d)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		res, err = setDomainState(ctx, &p, *source, *templates, d, field, on)
	}
	out := domainOutput{OK: err == nil, StateResult: res}
	if err != nil {
		out.Error = err.Error()
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		printDomain(stdout, stderr, &out, err, field != "")
	}
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, pipeline.ErrUnknownDomain):
		return ExitUnknownDomain
	default:
		return ExitError
	}
}

// parseInterleaved parses options that may come before, between or after
// the positional arguments, which it returns in order.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, int, bool) {
	var pos []string
	for {
		if code, ok := parseFlags(fs, args); !ok {
			return nil, code, false
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, 0, true
		}
		pos, args = append(pos, args[0]), args[1:]
	}
}

func setDomainState(ctx context.Context, p *paths, source, templates string, d model.Domain, f model.Field, on bool) (*pipeline.StateResult, error) {
	res := &pipeline.StateResult{Domain: d}
	pl, closeLog, err := newPipeline(p, source, templates)
	if err != nil {
		return res, err
	}
	defer closeLog()
	return pl.SetState(ctx, d, f, on)
}

// domainState reads the states from the settings. Like status, it changes
// nothing: a missing settings directory is not created.
func domainState(p *paths, d model.Domain) (*pipeline.StateResult, error) {
	res := &pipeline.StateResult{Domain: d}
	unknown := fmt.Errorf("%w: %s has no settings file (not registered)", pipeline.ErrUnknownDomain, d)
	if _, err := os.Stat(filepath.Join(p.settings, "domains")); errors.Is(err, fs.ErrNotExist) {
		return res, unknown
	} else if err != nil {
		return res, err
	}
	st, err := store.Open(p.settings)
	if err != nil {
		return res, fmt.Errorf("settings: %w", err)
	}
	ds, err := st.LoadDomain(d)
	if errors.Is(err, fs.ErrNotExist) {
		return res, unknown
	}
	if err != nil {
		return res, fmt.Errorf("settings: %w", err)
	}
	eff := model.Resolve(model.Server{}, model.Settings{}, ds).State
	res.Blocked, res.RequestLimited = &eff.Blocked, &eff.RequestLimited
	return res, nil
}

func printDomain(stdout, stderr io.Writer, out *domainOutput, err error, changing bool) {
	r := out.StateResult
	if r.Rebuild != nil {
		printReport(stdout, r.Rebuild)
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s domain: %s\n", product.Name, oneLine(err.Error()))
		if r.Reverted {
			fmt.Fprintf(stderr, "%s domain: the change was undone\n", product.Name)
		}
		// The states are unknown when the operation stopped before
		// reading the settings.
		if r.Blocked == nil {
			return
		}
	}
	if r.Rebuild != nil {
		for _, w := range r.Warnings {
			if !slices.Contains(r.Rebuild.Warnings, w) {
				fmt.Fprintf(stdout, "  warning: %s\n", oneLine(w))
			}
		}
	}
	what := ""
	if changing {
		what = " (unchanged)"
		if r.Changed && !r.Reverted {
			what = " (changed)"
		}
	}
	fmt.Fprintf(stdout, "%s: blocked %s, request_limited %s%s\n", r.Domain, onOff(*r.Blocked), onOff(*r.RequestLimited), what)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
