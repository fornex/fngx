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

	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/tmplstore"
)

func templatesUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s templates list [options]
  %[1]s templates show NAME [-builtin] [options]
  %[1]s templates set NAME FILE [options]
  %[1]s templates remove NAME [options]

Lists, shows, replaces or removes the admin's own templates (T-3, U-4).
NAME is <mode>.conf.tmpl (proxy, hybrid or nginx), default.conf.tmpl
(the default servers), hostname.conf.tmpl (the server's own name),
apps/<name>.conf, or http/<name>.conf (an http-level file, no built-in).
show prints the template in use, or with -builtin the built-in one, to
copy as a starting point. set checks the text with the generator, saves
it and rebuilds every domain; remove goes back to the built-in template.
When the rebuild does not apply, the previous file is put back (A-5).
FILE "-" reads standard input. The templates directory is the one given
to install (-templates overrides it).

Options may also come before or between the arguments:
`, product.Name)
}

func runTemplates(args []string, stdout, stderr io.Writer) int {
	var p paths
	fs := newCmdFlags("templates", stderr, templatesUsage)
	p.register(fs)
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	templates := fs.String("templates", "", "directory of the custom templates; default: the one given to install")
	builtin := fs.Bool("builtin", false, "show the built-in template")
	pos, code, ok := parseInterleaved(fs, args)
	if !ok {
		return code
	}
	usageErr := func(err error) int {
		fmt.Fprintf(stderr, "%s templates: %v\n", product.Name, err)
		fs.Usage()
		return ExitUsage
	}
	want := map[string]int{"list": 1, "show": 2, "set": 3, "remove": 2}
	if len(pos) == 0 || want[pos[0]] == 0 {
		return usageErr(errors.New("want list, show, set or remove"))
	}
	if len(pos) != want[pos[0]] {
		return usageErr(fmt.Errorf("%s takes %d argument(s)", pos[0], want[pos[0]]-1))
	}
	if len(pos) > 1 {
		if _, err := tmplstore.ParseName(pos[1]); err != nil {
			return usageErr(err)
		}
	}
	if err := p.check(); err != nil {
		return usageErr(err)
	}
	dir := resolveTemplates(*templates)
	ts := tmplstore.Store{Dir: dir}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s templates: %v\n", product.Name, err)
		return ExitError
	}
	switch pos[0] {
	case "list":
		list, err := ts.List()
		if err != nil {
			return fail(err)
		}
		for _, t := range list {
			state := "built-in"
			switch {
			case t.Custom && t.Builtin:
				state = "admin's, replaces the built-in one"
			case t.Custom:
				state = "admin's"
			}
			fmt.Fprintf(stdout, "%-28s %s\n", t.Name, state)
		}
		if dir == "" {
			fmt.Fprintln(stdout, "(no custom template directory is set)")
		}
		return ExitOK
	case "show":
		text, custom, err := ts.Custom(pos[1])
		if err != nil {
			return fail(err)
		}
		if *builtin || !custom {
			var ok bool
			if text, ok = tmplstore.Builtin(pos[1]); !ok {
				return fail(fmt.Errorf("%s has no built-in template", pos[1]))
			}
		}
		fmt.Fprint(stdout, text)
		return ExitOK
	}
	before, had, err := ts.Custom(pos[1])
	if err != nil {
		return fail(err)
	}
	var text *string
	if pos[0] == "set" {
		var data []byte
		if pos[2] == "-" {
			data, err = io.ReadAll(io.LimitReader(os.Stdin, tmplstore.MaxSize+1))
		} else {
			data, err = os.ReadFile(pos[2])
		}
		if err != nil {
			return fail(err)
		}
		s := string(data)
		text = &s
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if dir == "" {
		return fail(tmplstore.ErrNoDir)
	}
	core := &whmCore{p: &p, source: *source, templates: dir}
	res, err := ops.ChangeTemplate(ctx, core, ts, pos[1], ops.TemplateVersion(before, had), text)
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
