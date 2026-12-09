// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"

	"github.com/fornex/fngx/internal/cache"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
	"github.com/fornex/fngx/internal/render"
)

func cacheUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  %[1]s cache purge [options] DOMAIN...

Removes every cached response of the given domains (C-8). Each domain has a
cache directory of its own, CACHE-DIR/DOMAIN; only its contents are removed,
so other domains keep their cache. The next request for a removed entry is
fetched from the backend again. nginx keeps running; no reload is needed.

Options go before the domains:
`, product.Name)
}

// purgeReport is the JSON output of "cache purge".
type purgeReport struct {
	Results []purgeResult `json:"results"`
}

type purgeResult struct {
	cache.Result
	Error string `json:"error,omitempty"`
}

func runCache(args []string, stdout, stderr io.Writer) int {
	fs := newCmdFlags("cache", stderr, cacheUsage)
	dir := fs.String("cache-dir", render.DefaultServer().CacheDir, "cache root directory")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if len(args) == 0 || args[0] != "purge" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			printHelp(fs, cacheUsage, stdout)
			return ExitOK
		}
		fmt.Fprintf(stderr, "%s cache: want \"purge\"\n", product.Name)
		fs.Usage()
		return ExitUsage
	}
	if code, ok := parseFlags(fs, args[1:]); !ok {
		return code
	}
	if fs.NArg() == 0 {
		fmt.Fprintf(stderr, "%s cache purge: at least one domain name is needed\n", product.Name)
		fs.Usage()
		return ExitUsage
	}
	if !filepath.IsAbs(*dir) {
		fmt.Fprintf(stderr, "%s cache purge: -cache-dir: %q is not an absolute path\n", product.Name, *dir)
		return ExitUsage
	}
	root := filepath.Clean(*dir)
	var domains []model.Domain
	for _, a := range fs.Args() {
		d, err := model.ParseDomain(a)
		if err != nil {
			fmt.Fprintf(stderr, "%s cache purge: %v\n", product.Name, err)
			return ExitUsage
		}
		domains = append(domains, d)
	}

	var rep purgeReport
	failed := false
	for _, d := range domains {
		res, err := cache.Purge(root, d)
		r := purgeResult{Result: res}
		if err != nil {
			failed = true
			r.Error = err.Error()
		}
		rep.Results = append(rep.Results, r)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, r := range rep.Results {
			switch {
			case r.Error != "":
				fmt.Fprintf(stdout, "%s: failed: %s\n", r.Domain, r.Error)
			case r.Missing:
				fmt.Fprintf(stdout, "%s: no cache directory, nothing to remove\n", r.Domain)
			default:
				fmt.Fprintf(stdout, "%s: removed %d files\n", r.Domain, r.Files)
			}
		}
	}
	if failed {
		fmt.Fprintf(stderr, "%s cache purge: some domains were not purged\n", product.Name)
		return ExitError
	}
	return ExitOK
}
