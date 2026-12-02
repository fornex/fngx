// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/fornex/fngx/internal/logs"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/ops"
	"github.com/fornex/fngx/internal/product"
)

func logsUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s logs [options]                 list the server's logs
  %[1]s logs [options] ID              show the last lines of a log
  %[1]s logs -domain DOMAIN [options] [ID]

Shows the last lines of the logs the WHM page shows (U-7): nginx's error
and access logs, the operation journal, Apache's error log and the log of
each PHP-FPM master; for a domain its cPanel access logs, the lines of
nginx's error log for its names and its PHP error log. Only the last %[2]d
MB of a file are read.

Options:
`, product.Name, logs.MaxBytes>>20)
}

func runLogs(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("logs", stderr, logsUsage)
	var p paths
	p.register(fs)
	domain := fs.String("domain", "", "show the logs of this domain")
	n := fs.Int("n", logs.DefaultLines, "number of lines")
	grep := fs.String("grep", "", "only lines that contain this text, ignoring case")
	source := fs.String("source", "", "read the cPanel data from a fixture JSON file instead of cPanel (tests)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if err := p.check(); err != nil {
		fmt.Fprintf(stderr, "%s logs: %v\n", product.Name, err)
		return ExitUsage
	}
	if fs.NArg() > 1 || *n < 1 || *n > 100000 {
		fmt.Fprintf(stderr, "%s logs: want at most one log ID and -n from 1 to 100000\n", product.Name)
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	core := &whmCore{p: &p, source: *source}
	paths := logPaths()
	var list []logs.Log
	if *domain != "" {
		d, err := model.ParseDomain(*domain)
		if err != nil {
			fmt.Fprintf(stderr, "%s logs: %v\n", product.Name, err)
			return ExitUsage
		}
		ld, err := ops.DomainLogs(ctx, core, d)
		if err != nil {
			fmt.Fprintf(stderr, "%s logs: %v\n", product.Name, err)
			return ExitError
		}
		list = paths.Domain(ld)
	} else {
		versions, err := core.PHPVersions(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "%s logs: PHP versions: %v\n", product.Name, err)
		}
		list = paths.Server(versions)
	}
	if fs.NArg() == 0 {
		for _, l := range list {
			fmt.Fprintf(stdout, "%-24s %s\n", l.ID, l.Path)
		}
		return ExitOK
	}
	l, ok := logs.Find(list, fs.Arg(0))
	if !ok {
		fmt.Fprintf(stderr, "%s logs: no log %q; run without an ID for the list\n", product.Name, fs.Arg(0))
		return ExitUsage
	}
	res, err := logs.Tail(l.Path, logs.Query{Lines: *n, Filter: *grep}, l.Match)
	if err != nil {
		fmt.Fprintf(stderr, "%s logs: %v\n", product.Name, err)
		return ExitError
	}
	if res.Missing {
		fmt.Fprintf(stderr, "%s logs: %s does not exist\n", product.Name, l.Path)
		return ExitOK
	}
	for _, line := range res.Lines {
		fmt.Fprintln(stdout, line)
	}
	return ExitOK
}

// logPaths are the paths of the logs; tests replace them.
var logPaths = logs.DefaultPaths
