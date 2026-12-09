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
	"domain":       {{"domain", "block"}, {"domain", "limit"}, {"domain", "state"}},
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
	"service":      {{"service", "reload"}, {"service", "restart"}},
	"logs":         {{"logs"}},
	"whm":          {{"whm", "cgi"}, {"whm", "job"}},
	"cpanel":       {{"cpanel", "serve"}},
	"guard":        {{"guard"}},
	"bench":        {{"bench"}},
	"uninstall":    {{"uninstall"}},
}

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

// N-10: docs/cli.md describes every command, subcommand and option of the
// program, as "fngx ... -h" prints them.
func TestCLIDocs(t *testing.T) {
	raw, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	sections := docSections(string(raw))
	common, ok := sections["Common options"]
	if !ok {
		t.Fatal(`docs/cli.md has no "## Common options" section`)
	}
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
		for _, inv := range invs {
			if len(inv) > 1 && !strings.Contains(sec, "fngx "+strings.Join(inv, " ")) {
				t.Errorf("section %s does not show %q", title, "fngx "+strings.Join(inv, " "))
			}
			var out, errOut bytes.Buffer
			Run(append(append([]string{}, inv...), "-h"), &out, &errOut)
			help := out.String() + errOut.String()
			for _, m := range flagLine.FindAllStringSubmatch(help, -1) {
				opt := regexp.MustCompile("`-" + regexp.QuoteMeta(m[1]) + "[` ]")
				if !opt.MatchString(sec) && !opt.MatchString(common) {
					t.Errorf("docs/cli.md: option -%s of %q is in neither section %s nor Common options", m[1], strings.Join(inv, " "), title)
				}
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
