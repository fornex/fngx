// SPDX-License-Identifier: GPL-3.0-or-later

// Package domlog writes the requests nginx answers itself into cPanel's
// access logs of the domains (N-8, docs/domlogs.md).
//
// nginx sends one syslog datagram per request to a Unix socket (the
// access_log of the main file, internal/render/domlog.go). The relay
// takes each line apart and hands it to two of cPanel's own splitlogs
// processes, the way Apache's piped logs do (httpd.conf on the test
// server):
//
//	splitlogs --dir=DIR --sslport=443       "<name>:<port> <combined line>"
//	splitlogs --dir=DIR --suffix=-bytes_log "<name> <time> <bytes in> ."
//	                                        "<name> <time> <bytes out> ."
//
// splitlogs writes DIR/<name>, DIR/<name>-ssl_log for port 443 and
// DIR/<name>-bytes_log, appending whole lines (O_APPEND), as for Apache.
// cPanel's log processing renames these files and then sends SIGHUP to
// every process named splitlogs (Cpanel::Logd, observed with strace on the
// test server); splitlogs then writes out its buffer and opens the files
// again by name. So the relay's lines follow the rotation like Apache's,
// and nginx holds no file of the logs open.
package domlog

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// Line is one request nginx answered itself.
type Line struct {
	// Name is the log name (DIR/<name>), Port 80 or 443.
	Name, Port string
	// Time is the request's end in seconds since the epoch, In and Out
	// the bytes received and sent with headers (Apache's %I and %O).
	Time, In, Out string
	// Combined is the rest: Apache's combined format.
	Combined string
}

// MaxDatagram is the largest datagram read; nginx's line of a request
// with a long URL and headers fits.
const MaxDatagram = 64 << 10

// Parse takes apart a datagram of nginx's syslog access log with tag:
//
//	<PRI>TIMESTAMP TAG: NAME PORT MSEC IN OUT COMBINED
//
// (https://nginx.org/en/docs/syslog.html, nohostname). The values come
// from the configuration and nginx's own variables, except within
// COMBINED, where nginx escapes quotes, backslashes and control
// characters ("escape=default"), so a line never holds a newline.
func Parse(dgram []byte, tag string) (Line, error) {
	var l Line
	if len(dgram) == 0 || dgram[0] != '<' {
		return l, errors.New("not a syslog message")
	}
	i := bytes.Index(dgram, []byte(" "+tag+": "))
	if i < 0 {
		return l, fmt.Errorf("no tag %q", tag)
	}
	msg := string(dgram[i+len(tag)+3:])
	msg = strings.TrimSuffix(msg, "\n")
	if strings.ContainsAny(msg, "\n\r\x00") {
		return l, errors.New("control character in the line")
	}
	fields := strings.SplitN(msg, " ", 6)
	if len(fields) != 6 {
		return l, errors.New("too few fields")
	}
	l.Name, l.Port, l.In, l.Out, l.Combined = fields[0], fields[1], fields[3], fields[4], fields[5]
	if !validName(l.Name) {
		return l, fmt.Errorf("log name %q: not a lower-case domain name", l.Name)
	}
	if l.Port != "80" && l.Port != "443" {
		return l, fmt.Errorf("port %q: want 80 or 443", l.Port)
	}
	sec, frac, _ := strings.Cut(fields[2], ".")
	if !digits(sec) || frac != "" && !digits(frac) {
		return l, fmt.Errorf("time %q: not seconds", fields[2])
	}
	l.Time = sec
	if !digits(l.In) || !digits(l.Out) {
		return l, fmt.Errorf("bytes %q %q: not numbers", l.In, l.Out)
	}
	if l.Combined == "" {
		return l, errors.New("empty line")
	}
	return l, nil
}

// Access returns the line for the splitlogs of the access logs.
func (l Line) Access() []byte {
	return []byte(l.Name + ":" + l.Port + " " + l.Combined + "\n")
}

// Bytes returns the lines for the splitlogs of the bytes log, in the
// format of cPanel's customlog: "%{%s}t %I .\n%{%s}t %O .", after the
// name that splitlogs removes.
func (l Line) Bytes() []byte {
	return []byte(l.Name + " " + l.Time + " " + l.In + " .\n" + l.Name + " " + l.Time + " " + l.Out + " .\n")
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

func digits(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validName accepts what the renderer puts into the variable: a
// lower-case domain name (model.ParseDomain), which splitlogs turns into
// a file name in its directory. Checked again here, since the relay
// writes as root.
func validName(s string) bool {
	if s == "" || len(s) > 253 || strings.Contains(s, "..") || !alnum(s[0]) || !alnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !alnum(c) && c != '-' && c != '.' && c != '_' {
			return false
		}
	}
	return true
}
