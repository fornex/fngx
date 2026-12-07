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
	"time"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/bench"
	"github.com/fornex/fngx/internal/product"
)

func benchUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s bench [options]

Measures full rebuilds, the change of one domain, nginx -t, reloads,
memory and the domain lists of WHM and cPanel on a synthetic server with
many domains (N-1, N-2; docs/scale.md). Everything is written inside the
work directory: no cPanel account, setting or running nginx of this
server is touched. The run starts its own nginx on the given ports of
127.0.0.1 and stops it at the end; the work directory is removed unless
-keep is given. Reloads need about 0.45 MB of memory per domain; with
less available memory the run refuses to start unless -force is given,
since the kernel could kill other processes of the server.

Options:
`, product.Name)
}

func runBench(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("bench", stderr, benchUsage)
	var opt bench.Options
	fs.IntVar(&opt.Domains, "domains", 10000, "number of domains")
	fs.StringVar(&opt.Nginx, "nginx", apply.DefaultNginxBinary, "nginx binary")
	fs.StringVar(&opt.Dir, "dir", "", "work directory, absolute, absent or empty (default: a new directory in /var/tmp)")
	fs.IntVar(&opt.HTTPPort, "http-port", 18080, "HTTP port of the benchmark's nginx")
	fs.IntVar(&opt.HTTPSPort, "https-port", 18443, "HTTPS port of the benchmark's nginx")
	fs.BoolVar(&opt.HTTP3, "http3", false, "add QUIC listeners, as in production (needs nginx with HTTP/3)")
	fs.IntVar(&opt.Repeat, "repeat", 3, "runs of each repeatable step")
	fs.IntVar(&opt.RulesEvery, "rules-every", 10, "give client rules to every n-th domain in nginx mode; 0 for none")
	fs.StringVar(&opt.WorkerUser, "worker-user", "nobody", "user of the nginx workers when run as root")
	keep := fs.Bool("keep", false, "keep the work directory")
	fs.BoolVar(&opt.Force, "force", false, "run even when the available memory looks too small for -domains")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s bench: unexpected argument %q\n", product.Name, fs.Arg(0))
		fs.Usage()
		return ExitUsage
	}
	// Only a directory this command made, or one the run accepted as
	// absent or empty, is removed at the end: never what -dir named when
	// the run refused it.
	made := opt.Dir == ""
	if opt.Dir == "" {
		d, err := os.MkdirTemp("/var/tmp", product.Name+"-bench-")
		if err != nil {
			fmt.Fprintf(stderr, "%s bench: %v\n", product.Name, err)
			return ExitError
		}
		opt.Dir = d
	}
	opt.Progress = stderr

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := bench.Run(ctx, opt)
	switch {
	case res == nil && !made:
	case !*keep && filepath.IsAbs(opt.Dir):
		if rerr := os.RemoveAll(opt.Dir); rerr != nil {
			fmt.Fprintf(stderr, "%s bench: remove %s: %v\n", product.Name, opt.Dir, rerr)
		}
	default:
		fmt.Fprintf(stderr, "work directory kept: %s\n", opt.Dir)
	}
	if res != nil {
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else {
			printBench(stdout, res)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "%s bench: %v\n", product.Name, err)
		return ExitError
	}
	return ExitOK
}

func printBench(w io.Writer, r *bench.Result) {
	fmt.Fprintf(w, "%d domains in %d accounts; %s/%s, %d CPUs; nginx %s; configuration %.1f MB\n",
		r.Domains, r.Accounts, r.OS, r.Arch, r.CPUs, r.Nginx, float64(r.ConfigBytes)/1e6)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "step\tmedian\tmin\tmax\tnginx -t\treload")
	ms := func(d time.Duration) string {
		if d == 0 {
			return "-"
		}
		return d.Round(time.Millisecond).String()
	}
	for _, s := range r.Steps {
		if len(s.Runs) == 0 {
			continue // the step failed on its first run
		}
		lo, hi := s.Runs[0].Total, s.Runs[0].Total
		for _, run := range s.Runs {
			lo, hi = min(lo, run.Total), max(hi, run.Total)
		}
		m := s.Median()
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Name, ms(m.Total), ms(lo), ms(hi), ms(m.Test), ms(m.Reload))
	}
	_ = tw.Flush()
	mb := func(n int64) string {
		if n == 0 {
			return "-"
		}
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	}
	kind := "PSS"
	if r.Memory.RSS {
		kind = "RSS, shared pages counted in every process: PSS needs CAP_SYS_PTRACE"
	}
	fmt.Fprintf(w, "memory (%s): nginx master %s after start, %s after the reloads; %d workers %s in all; largest nginx -t (RSS) %s; %s process (RSS) %s\n",
		kind, mb(r.Memory.StartMaster), mb(r.Memory.NginxMaster), r.Memory.Workers, mb(r.Memory.NginxWorkers), mb(r.Memory.NginxTestPeak), product.Name, mb(r.Memory.SelfPeak))
	if r.Memory.StartUsed != 0 {
		fmt.Fprintf(w, "available memory fell by %s while nginx started (master and workers; anything else running counts too)\n", mb(r.Memory.StartUsed))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", n)
	}
}
