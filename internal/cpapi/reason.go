// SPDX-License-Identifier: GPL-3.0-or-later

// Package cpapi explains failed WHM API 1 replies in error messages.
package cpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxShown bounds the text of a reply copied into a message.
const maxShown = 200

// Reason says why the WHM API 1 reply raw failed, for a message such as
// "whmapi1 get_tweaksetting failed: <reason>". It is metadata.reason when
// that is set, else the top-level statusmsg, else a short piece of the
// output.
//
// A reply without "metadata" was observed with an expired licence on
// cPanel 134: whmapi1 printed {"statusmsg":"Cannot Read License File","status":0}
// and exited 0. Callers treat it as a failure because metadata.result is
// not 1.
func Reason(raw []byte) string {
	var r struct {
		Metadata struct {
			Reason string `json:"reason"`
		} `json:"metadata"`
		StatusMsg string `json:"statusmsg"`
	}
	if json.Unmarshal(raw, &r) == nil {
		for _, s := range []string{r.Metadata.Reason, r.StatusMsg} {
			if s = strings.TrimSpace(s); s != "" {
				return clip(strings.Map(noControl, s))
			}
		}
	}
	return "no reason given; " + Output(raw)
}

// DecodeError adds a short piece of the output to err, the error of
// decoding the reply raw as JSON.
func DecodeError(raw []byte, err error) error {
	return fmt.Errorf("%w; %s", err, Output(raw))
}

// Output describes the output raw in a few words: "no output", or
// "output: " and its first bytes, quoted.
func Output(raw []byte) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "no output"
	}
	return fmt.Sprintf("output: %q", clip(string(raw)))
}

// noControl turns control characters, such as a newline or an escape,
// into spaces, so a reason stays on one line of the log.
func noControl(r rune) rune {
	if unicode.IsControl(r) {
		return ' '
	}
	return r
}

// clip cuts s to at most maxShown bytes, at a rune boundary, and marks the
// cut with "...".
func clip(s string) string {
	if len(s) <= maxShown {
		return s
	}
	n := maxShown
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}
