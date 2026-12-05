// SPDX-License-Identifier: GPL-3.0-or-later

package modsec

import (
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/model"
)

// AuditEntry is one request of the audit log (customer decisions 44, 67):
// a request that triggered a rule or got an error status.
type AuditEntry struct {
	// Time is as the log writes it, "02/Dec/2026:10:00:00 +0000".
	Time   string
	ID     string
	Client string
	// Host is the request's Host header without the port, lower case.
	Host    string
	Request string
	// Status is the response status, 0 when the log has none.
	Status int
	Rules  []AuditRule
}

// AuditRule is a rule an audit entry names.
type AuditRule struct {
	ID  model.RuleID
	Msg string
	// Unsure: the message names other rule IDs too, which the client may
	// have sent; the ID is not certain.
	Unsure bool
}

// maxRequest bounds the request line an entry keeps.
const maxRequest = 300

var (
	// auditPart is the boundary of a part in the Serial format of
	// libmodsecurity 3: "---Ab12Cd34---A--".
	auditPart = regexp.MustCompile(`^---[A-Za-z0-9]+---([A-Z])--$`)
	// ruleID and ruleMsg are the "[id "..."]" and "[msg "..."]" of a
	// message (part H).
	ruleID = regexp.MustCompile(`\[id "(\d{1,9})"\]`)
	// ruleDetails is the start of a rule's details: file, line and ID.
	ruleDetails = regexp.MustCompile(`\[file "[^"]*"\] \[line "\d+"\] \[id "(\d{1,9})"\]`)
	ruleMsg     = regexp.MustCompile(`\[msg "((?:[^"\\]|\\.)*)"\]`)
)

// ParseAudit reads the entries of audit log lines (SecAuditLogType
// Serial, parts A, B, F and H, as the generator sets them), oldest first.
// Lines before the first part A, as at the start of a window into the
// file, are skipped; unknown parts are ignored.
func ParseAudit(lines []string) []AuditEntry {
	var out []AuditEntry
	var cur *AuditEntry
	part := byte(0)
	first := false
	for _, l := range lines {
		l = strings.TrimRight(l, "\r")
		if m := auditPart.FindStringSubmatch(l); m != nil {
			part, first = m[1][0], true
			if part == 'A' {
				out = append(out, AuditEntry{})
				cur = &out[len(out)-1]
			}
			continue
		}
		if cur == nil || l == "" {
			continue
		}
		switch part {
		case 'A':
			// [time] unique-id client-ip client-port server-ip server-port
			if t, rest, ok := strings.Cut(strings.TrimPrefix(l, "["), "] "); ok {
				cur.Time = t
				f := strings.Fields(rest)
				if len(f) > 0 {
					cur.ID = f[0]
				}
				if len(f) > 1 && net.ParseIP(f[1]) != nil {
					cur.Client = f[1]
				}
			}
		case 'B':
			if first {
				cur.Request = truncate(l, maxRequest)
			} else if name, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "host") {
				cur.Host = hostOnly(strings.TrimSpace(v))
			}
		case 'F':
			if first {
				if f := strings.Fields(l); len(f) > 1 {
					cur.Status, _ = strconv.Atoi(f[1])
				}
			}
		case 'H':
			addRule(cur, l)
		}
		first = false
	}
	return out
}

// addRule adds the rule a message of part H names, once per entry. A
// message holds text the client chose (the value that matched, before
// the rule's details and again in its "data"), which may itself look like
// "[id "..."]". A message with more than one rule ID is therefore kept as
// Unsure, with the ID of its "[file ...] [line ...] [id ...]" details, so
// that a page does not offer to remove a rule the client named.
func addRule(e *AuditEntry, l string) {
	ids := map[string]bool{}
	for _, m := range ruleID.FindAllStringSubmatch(l, -1) {
		ids[m[1]] = true
	}
	if len(ids) == 0 {
		return
	}
	at := ruleDetails.FindStringSubmatchIndex(l)
	if at == nil {
		at = ruleID.FindStringSubmatchIndex(l)
	}
	r := AuditRule{ID: model.RuleID(l[at[2]:at[3]]), Unsure: len(ids) > 1}
	if r.ID.Validate() != nil {
		return
	}
	if m := ruleMsg.FindStringSubmatch(l[at[1]:]); m != nil {
		r.Msg = truncate(strings.ReplaceAll(m[1], `\"`, `"`), maxRequest)
	}
	for i, x := range e.Rules {
		if x.ID == r.ID {
			e.Rules[i].Unsure = x.Unsure || r.Unsure
			return
		}
	}
	e.Rules = append(e.Rules, r)
}

// hostOnly drops the port of a Host header and lowers its case.
func hostOnly(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			return asciiLower(h[1:i])
		}
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return asciiLower(strings.TrimSuffix(h, "."))
}

// asciiLower lowercases the ASCII letters of s only, as nginx matches
// server names: strings.ToLower would fold a sign such as U+212A (Kelvin)
// to "k" and so give a host nginx did not serve the name of a domain.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + " …"
}
