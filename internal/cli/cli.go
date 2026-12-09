// SPDX-License-Identifier: GPL-3.0-or-later

// Package cli implements the command-line interface (U-11).
package cli

import (
	"fmt"
	"io"

	"github.com/fornex/fngx/internal/product"
)

// Exit codes.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

func commands() []command {
	return []command{
		{name: "help", summary: "Show this help", run: runHelp},
		{name: "version", summary: "Print version information", run: runVersion},
		{name: "rebuild", summary: "Regenerate and apply nginx configuration (U-11)", run: runRebuild},
		{name: "status", summary: "Show the state of the configuration and nginx", run: runStatus},
		{name: "domain", summary: "Block a domain or limit its requests (U-14)", run: runDomain},
		{name: "respdiff", summary: "Record and compare how domains answer (I-11)", run: runRespdiff},
		{name: "hook", summary: "Apply cPanel account and domain changes (A-2)", run: runHook},
		{name: "php", summary: "Set up PHP versions for nginx mode (PHP-2)", run: runPHP},
		{name: "cache", summary: "Purge the nginx cache of domains (C-8)", run: runCache},
		{name: "modsecurity", summary: "Manage ModSecurity and the OWASP CRS (S-1 to S-4)", run: runModSec},
		{name: "install", summary: "Check the server, install and enable nginx (I-1, I-4, I-5)", run: runInstall},
		{name: "enable", summary: "Put nginx in front of Apache (I-6)", run: runEnable},
		{name: "disable", summary: "Serve the sites with Apache alone (I-6)", run: runDisable},
		{name: "migrate", summary: "Move the settings of Cpnginx into the plugin (U-12)", run: runMigrate},
		{name: "firewall", summary: "List, add or remove blocked addresses (U-3)", run: runFirewall},
		{name: "rules", summary: "Show or replace the admin's own nginx rules of a domain (T-6, U-5)", run: runRules},
		{name: "client-rules", summary: "Show or remove the nginx rules a client wrote in cPanel (T-7)", run: runClientRules},
		{name: "templates", summary: "List, show, replace or remove the admin's templates (T-3, U-4)", run: runTemplates},
		{name: "service", summary: "Reload or restart nginx, restart PHP-FPM (U-6)", run: runService},
		{name: "logs", summary: "Show the last lines of the logs (U-7)", run: runLogs},
		{name: "whm", summary: "Serve the WHM pages (U-1 to U-7)", run: runWHM},
		{name: "cpanel", summary: "Serve the client's pages in cPanel (U-8, U-9, A-7)", run: runCPanel},
		{name: "domlog", summary: "Write the requests nginx answers into cPanel's access logs (N-8)", run: runDomLog},
		{name: "guard", summary: "Apply or remove the firewall rule for Apache's internal ports (M-6)", run: runGuard},
		{name: "bench", summary: "Measure rebuilds and lists on a synthetic server (N-1, N-2)", run: runBench},
		{name: "uninstall", summary: "Remove the plugin, keeping a backup of its settings (I-7)", run: runUninstall},
	}
}

// Run executes the command line and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return ExitUsage
	}
	name := args[0]
	switch name {
	case "-h", "--help":
		name = "help"
	case "-v", "--version":
		name = "version"
	}
	for _, c := range commands() {
		if c.name == name {
			return c.run(args[1:], stdout, stderr)
		}
	}
	fmt.Fprintf(stderr, "%s: unknown command %q\n\n", product.Name, args[0])
	usage(stderr)
	return ExitUsage
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "Usage: %s <command> [arguments]\n\nCommands:\n", product.Name)
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-12s %s\n", c.name, c.summary)
	}
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "%s help: unexpected arguments; run '%s help'\n", product.Name, product.Name)
		return ExitUsage
	}
	usage(stdout)
	return ExitOK
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "%s version: unexpected arguments; run '%s help'\n", product.Name, product.Name)
		return ExitUsage
	}
	fmt.Fprintf(stdout, "%s %s (commit %s)\n", product.Name, product.Version, product.Commit)
	return ExitOK
}
