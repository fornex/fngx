// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

// docInvocations lists, for every command, the argument prefixes whose
// "-h" output shows its options: the command itself, or each subcommand
// where the options are defined per subcommand. TestCLIDocs fails for a
// command that is missing here, so a new command cannot skip docs/cli.md.
var docInvocations = map[string][][]string{
	"help":         {{"help"}},
	"version":      {{"version"}},
	"rebuild":      {{"rebuild"}},
	"status":       {{"status"}},
	"domain":       {{"domain", "block"}, {"domain", "limit"}, {"domain", "state"}, {"domain", "ssh"}},
	"respdiff":     {{"respdiff", "snapshot"}, {"respdiff", "compare"}, {"respdiff", "rules"}},
	"hook":         {{"hook", "event"}, {"hook", "drain"}, {"hook", "reconcile"}},
	"php":          {{"php", "list"}, {"php", "add"}, {"php", "remove"}},
	"cache":        {{"cache", "purge"}},
	"modsecurity":  {{"modsecurity", "status"}, {"modsecurity", "allow"}, {"modsecurity", "set"}, {"modsecurity", "engine"}, {"modsecurity", "rules"}, {"modsecurity", "crs"}},
	"install":      {{"install"}},
	"enable":       {{"enable"}},
	"disable":      {{"disable"}},
	"migrate":      {{"migrate"}},
	"firewall":     {{"firewall", "deny"}},
	"rules":        {{"rules", "show"}, {"rules", "set"}},
	"client-rules": {{"client-rules", "show"}, {"client-rules", "clear"}},
	"templates":    {{"templates", "list"}, {"templates", "show"}, {"templates", "set"}, {"templates", "remove"}},
	"service":      {{"service", "reload", "nginx"}, {"service", "restart", "nginx"}, {"service", "restart", "php-fpm"}},
	"logs":         {{"logs"}},
	"whm":          {{"whm", "cgi"}, {"whm", "job"}},
	"cpanel":       {{"cpanel", "serve"}},
	"guard":        {{"guard"}},
	"domlog":       {{"domlog"}},
	"bench":        {{"bench"}},
	"uninstall":    {{"uninstall"}},
}

// noOptions are the invocations that have no options: their "-h" is a
// usage error that prints no option list.
var noOptions = map[string]bool{"help": true, "version": true, "respdiff rules": true, "domain ssh": true}

// docOption matches an option written in docs/cli.md: "`-name" followed by
// a space or the closing backtick.
var docOption = regexp.MustCompile("`-([A-Za-z0-9][-A-Za-z0-9]*)[` ]")

// flagLine matches an option in the usage the flag package prints:
// "  -name type" or "  -name\tusage".
var flagLine = regexp.MustCompile(`(?m)^  -([A-Za-z0-9][-A-Za-z0-9]*)\b`)

// docSections splits docs/cli.md at its "## " headings.
func docSections(doc string) map[string]string {
	out := map[string]string{}
	parts := strings.Split("\n"+doc, "\n## ")
	for _, p := range parts[1:] {
		title, body, _ := strings.Cut(p, "\n")
		out[title] = body
	}
	return out
}

// N-10: docs/cli.md describes every command, the subcommands listed in
// docInvocations and every option of the program, as "fngx ... -h" prints
// them, each in the section of its command; and the options it names in a
// command's section exist for that command.
func TestCLIDocs(t *testing.T) {
	raw, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	sections := docSections(string(raw))
	known := map[string]bool{}
	for _, c := range commands() {
		known[c.name] = true
		title := "`fngx " + c.name + "`"
		sec, ok := sections[title]
		if !ok {
			t.Errorf("docs/cli.md has no section %q", "## "+title)
			continue
		}
		invs, ok := docInvocations[c.name]
		if !ok {
			t.Errorf("docInvocations has no entry for command %q", c.name)
			continue
		}
		opts := map[string]bool{}
		for _, inv := range invs {
			name := strings.Join(inv, " ")
			if len(inv) > 1 && !strings.Contains(sec, "fngx "+name) {
				t.Errorf("section %s does not show %q", title, "fngx "+name)
			}
			var out, errOut bytes.Buffer
			code := Run(append(append([]string{}, inv...), "-h"), &out, &errOut)
			found := flagLine.FindAllStringSubmatch(out.String()+errOut.String(), -1)
			switch {
			case noOptions[name]:
				if code != ExitUsage || len(found) != 0 {
					t.Errorf("%q -h: code %d with %d options; want a usage error without options", name, code, len(found))
				}
			case code != ExitOK || len(found) == 0:
				t.Errorf("%q -h: code %d with %d options; want %d and an option list", name, code, len(found), ExitOK)
			}
			for _, m := range found {
				opts[m[1]] = true
				opt := regexp.MustCompile("`-" + regexp.QuoteMeta(m[1]) + "[` ]")
				if !opt.MatchString(sec) {
					t.Errorf("docs/cli.md: option -%s of %q is not in section %s", m[1], name, title)
				}
			}
		}
		for _, m := range docOption.FindAllStringSubmatch(sec, -1) {
			if !opts[m[1]] {
				t.Errorf("docs/cli.md: section %s names -%s, which %q does not take", title, m[1], c.name)
			}
		}
	}
	for name := range docInvocations {
		if !known[name] {
			t.Errorf("docInvocations names %q, which is no command", name)
		}
	}
	for title := range sections {
		if name, ok := strings.CutPrefix(title, "`fngx "); ok && !known[strings.TrimSuffix(name, "`")] {
			t.Errorf("docs/cli.md has section %q for a command that does not exist", "## "+title)
		}
	}
}

// "fngx COMMAND -h" that shows an options heading lists the options under
// it (php, cache, service, whm and cpanel once printed an empty list).
func TestHelpOptionsNotEmpty(t *testing.T) {
	heading := regexp.MustCompile(`(?m)^Options[^\n]*:$`)
	for _, c := range commands() {
		var out, errOut bytes.Buffer
		code := Run([]string{c.name, "-h"}, &out, &errOut)
		help := out.String() + errOut.String()
		if heading.MatchString(help) && (code != ExitOK || !flagLine.MatchString(help)) {
			t.Errorf("%s -h: code %d, options heading without options:\n%s", c.name, code, help)
		}
	}
}
