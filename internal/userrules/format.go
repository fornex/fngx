// SPDX-License-Identifier: GPL-3.0-or-later

package userrules

import (
	"strconv"
	"strings"
)

// Format returns the normalized text of r, the form shown to people and
// read back by Validate. It is built from the parsed tree only; comments
// and original spacing are dropped. The text ends with a line feed unless
// r is empty.
func (r *Rules) Format() string {
	var b strings.Builder
	writeList(&b, r.Directives, 0, false)
	return b.String()
}

// ConfigText returns the text that goes into the nginx configuration:
// Format with "(*LIMIT_MATCH=N)" in front of every regular expression,
// which bounds the time one match may take (regexMatchLimit, Q-6). The
// option is not a group, so the numbers of the captures stay the same.
// Validate rejects such options in client input, so ConfigText is not
// meant to be read back.
func (r *Rules) ConfigText() string {
	var b strings.Builder
	writeList(&b, r.Directives, 0, true)
	return b.String()
}

// matchLimit is the option ConfigText puts in front of a regex.
var matchLimit = "(*LIMIT_MATCH=" + strconv.Itoa(regexMatchLimit) + ")"

// regexArg returns the index of the regex argument of d, or -1.
func regexArg(d *Directive) int {
	switch {
	case d.Name == "rewrite" && len(d.Args) >= 1:
		return 0
	case d.Name == "location" && len(d.Args) == 2 && (d.Args[0] == "~" || d.Args[0] == "~*"):
		return 1
	}
	return -1
}

func writeList(b *strings.Builder, list []*Directive, depth int, limit bool) {
	for _, d := range list {
		indent := strings.Repeat("    ", depth)
		b.WriteString(indent)
		b.WriteString(d.Name)
		re := -1
		if limit {
			re = regexArg(d)
		}
		for i, a := range d.Args {
			b.WriteByte(' ')
			if i == re {
				a = matchLimit + a
			}
			b.WriteString(formatArg(a))
		}
		if !d.Block {
			b.WriteString(";\n")
			continue
		}
		b.WriteString(" {\n")
		writeList(b, d.Children, depth+1, limit)
		b.WriteString(indent)
		b.WriteString("}\n")
	}
}

// bareByte reports bytes that have no special meaning to the nginx
// tokenizer in a bare word.
func bareByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("/._-~:?&=%+,@!*^|$()[]<>", c) >= 0
}

// canBeBare reports whether s can be printed without quotes and read back
// unchanged. A backslash is kept literally by nginx before any character
// except a quote, a backslash and the control escapes t, r, n, so it may stay bare
// only before a bare byte other than those.
func canBeBare(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return false
			}
			n := s[i+1]
			if !bareByte(n) || n == 't' || n == 'r' || n == 'n' {
				return false
			}
			continue
		}
		if !bareByte(c) {
			return false
		}
	}
	return true
}

// formatArg prints s so that nginx and this package read it back as s.
func formatArg(s string) string {
	if canBeBare(s) {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}
