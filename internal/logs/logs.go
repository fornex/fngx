// SPDX-License-Identifier: GPL-3.0-or-later

// Package logs reads the last lines of the logs the WHM pages and the
// command line show (U-7, customer decisions 61 and 62). Only a fixed set
// of files is offered: the server's logs by name, and for one domain its
// cPanel access logs, the lines of nginx's error log for its names and its
// PHP error log. A request never names a path.
//
// Only the end of a file is read, at most MaxBytes, so a large log costs
// no more than a small one. Files are opened without following a symbolic
// link in the last component and must be regular files. A domain's PHP
// log is in the owner's home directory, which is opened as an os.Root so
// that no link leads out of it, and must also have one link: a hard link
// to another file there must not feed the reader. A FIFO or a device must
// not block or feed it anywhere.
// Control characters are replaced, since the lines may come from an
// account's code and the command line prints them to root's terminal.
package logs

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/phpfpm"
	"github.com/fornex/fngx/internal/product"
)

// Limits of a query (decision 61).
const (
	// MaxBytes is how much of the end of a file is read.
	MaxBytes = 2 << 20
	// DefaultLines is the number of lines shown without a choice.
	DefaultLines = 200
	// MaxLineBytes cuts longer lines for display.
	MaxLineBytes = 4096
	// MaxFilter is the longest filter.
	MaxFilter = 200
)

// LineChoices are the numbers of lines a page offers.
var LineChoices = []int{100, DefaultLines, 500, 2000}

// Query selects lines: the last Lines lines that contain Filter, ignoring
// case. An empty Filter takes every line.
type Query struct {
	Lines  int
	Filter string
	// LineBytes, when set, replaces MaxLineBytes, for a caller that
	// parses long lines rather than shows them.
	LineBytes int
}

// Check validates q from untrusted input (N-6).
func (q Query) Check() error {
	if !slices.Contains(LineChoices, q.Lines) {
		return fmt.Errorf("lines: %d is not one of %v", q.Lines, LineChoices)
	}
	if len(q.Filter) > MaxFilter {
		return fmt.Errorf("filter: longer than %d bytes", MaxFilter)
	}
	if !utf8.ValidString(q.Filter) || strings.ContainsFunc(q.Filter, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errors.New("filter: only printable text allowed")
	}
	return nil
}

// Result is what Tail read.
type Result struct {
	Lines []string
	// Missing: the file does not exist (yet).
	Missing bool
	Size    int64
	ModTime time.Time
	// Partial: the file is larger than MaxBytes, so older lines were not
	// searched.
	Partial bool
}

// Tail returns the last lines of the file at p that match q and the
// implicit filter match (nil takes every line).
func Tail(p string, q Query, match func(string) bool) (*Result, error) {
	return Log{Path: p, Match: match}.Tail(q)
}

// openFlags open a log without following a symbolic link in the last
// component and without blocking on a FIFO.
const openFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC

// open opens the file of l: Path, or with Root the file Path inside Root,
// where no symbolic link may lead out of Root.
func (l Log) open() (*os.File, error) {
	if l.Root == "" {
		return os.OpenFile(l.Path, openFlags, 0)
	}
	root, err := os.OpenRoot(l.Root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.OpenFile(l.Path, openFlags, 0)
}

// File is the full path of the file of l.
func (l Log) File() string {
	if l.Root != "" {
		return filepath.Join(l.Root, l.Path)
	}
	return l.Path
}

// Tail returns the last lines of l that match q and l.Match.
func (l Log) Tail(q Query) (*Result, error) {
	p, match := l.File(), l.Match
	f, err := l.open()
	if errors.Is(err, fs.ErrNotExist) {
		return &Result{Missing: true}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", p)
	}
	// In a directory an account owns, a second hard link may be another
	// file of the system that the account linked there. Outside one, only
	// root writes the directories, and cPanel itself keeps a second link
	// of each access log (domlogs/<user>/<domain>, observed with cPanel
	// 134), so the link count says nothing there.
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && l.Root != "" && st.Nlink > 1 {
		return nil, fmt.Errorf("%s: has %d hard links", p, st.Nlink)
	}
	res := &Result{Size: fi.Size(), ModTime: fi.ModTime()}
	off := max(fi.Size()-MaxBytes, 0)
	res.Partial = off > 0
	// One byte before the window says whether its first line is whole.
	start := max(off-1, 0)
	data, err := io.ReadAll(io.NewSectionReader(f, start, fi.Size()-start))
	if err != nil {
		return nil, err
	}
	if off > 0 {
		// Drop the line the window cuts; a window that starts a line
		// keeps it, since the byte before it is the newline.
		if i := strings.IndexByte(string(data), '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return res, nil
	}
	filter := strings.ToLower(q.Filter)
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0 && len(res.Lines) < q.Lines; i-- {
		l := strings.TrimSuffix(lines[i], "\r")
		if match != nil && !match(l) {
			continue
		}
		if filter != "" && !strings.Contains(strings.ToLower(l), filter) {
			continue
		}
		if limit := cmp.Or(q.LineBytes, MaxLineBytes); len(l) > limit {
			l = l[:limit] + " …"
		}
		res.Lines = append(res.Lines, Clean(l))
	}
	slices.Reverse(res.Lines)
	return res, nil
}

// Clean makes a line safe to show: invalid UTF-8 and control characters
// other than a tab become U+FFFD, so that a line an account wrote cannot
// send escape sequences to a terminal.
func Clean(l string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\t') || (r >= 0x7f && r < 0xa0) {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(l, "\uFFFD"))
}

// Log is one log a page offers.
type Log struct {
	// ID names the log in a request and in translations ("nginx-error",
	// "php-fpm:ea-php83", "access:0").
	ID string
	// Path is the file; with Root it is relative to Root.
	Path string
	// Root, if set, is a directory the file must stay in: its parts may
	// belong to an account, so no symbolic link may lead out of it.
	Root string
	// Arg is the variable part of the name (the PHP version).
	Arg string
	// Match is the implicit filter; nil takes every line.
	Match func(string) bool
}

// Paths are the locations of the logs.
type Paths struct {
	// NginxDir holds nginx's access.log and error.log
	// (render.DefaultServer).
	NginxDir string
	// Journal is the operation journal (N-9).
	Journal string
	// PHPDir holds the PHP-FPM masters' logs php-fpm-<version>.log
	// (phpfpm.Config.LogDir).
	PHPDir string
	// ApacheError is Apache's error log.
	ApacheError string
	// DomLogs are the directories the access logs of domains may be in;
	// a customlog target elsewhere is not read.
	DomLogs []string
}

// DefaultPaths returns the paths on a cPanel server. Apache's logs are
// cPanel's (/etc/apache2/logs, observed on the test server; it is a link
// to /var/log/apache2).
func DefaultPaths() Paths {
	return Paths{
		NginxDir:    "/var/log/" + product.Name + "/nginx",
		Journal:     "/var/log/" + product.Name + "/apply.log",
		PHPDir:      "/var/log/" + product.Name,
		ApacheError: "/etc/apache2/logs/error_log",
		DomLogs:     []string{"/etc/apache2/logs/domlogs", "/var/log/apache2/domlogs", "/usr/local/apache/domlogs"},
	}
}

// Server returns the server's logs, with a PHP-FPM master log for each of
// versions.
func (p Paths) Server(versions []model.PHPVersion) []Log {
	out := []Log{
		{ID: "nginx-error", Path: filepath.Join(p.NginxDir, "error.log")},
		{ID: "nginx-access", Path: filepath.Join(p.NginxDir, "access.log")},
		{ID: "journal", Path: p.Journal},
		{ID: "apache-error", Path: p.ApacheError},
	}
	for _, v := range versions {
		if v.Validate() != nil {
			continue
		}
		out = append(out, Log{ID: "php-fpm:" + string(v), Arg: string(v), Path: filepath.Join(p.PHPDir, "php-fpm-"+string(v)+".log")})
	}
	return out
}

// Domain is what the logs of a domain depend on.
type Domain struct {
	Name model.Domain
	// Names are every name nginx serves the domain under (the domain,
	// its aliases); the lines of nginx's error log for them are the
	// domain's.
	Names []model.Domain
	// AccessLogs are cPanel's access logs of the domain
	// (cpanel.Source.AccessLogs).
	AccessLogs []string
	// Home is the owner's home directory, empty if unknown.
	Home string
}

// Domain returns the logs of a domain (decision 62): its access logs, the
// lines of nginx's error log with one of its names as the host, and its
// PHP error log, which the PHP-FPM pool writes in nginx mode
// (docs/php-fpm.md).
func (p Paths) Domain(d Domain) []Log {
	var out []Log
	n := 0
	for _, a := range d.AccessLogs {
		if !p.allowed(a) {
			continue
		}
		out = append(out, Log{ID: fmt.Sprintf("access:%d", n), Arg: path.Base(a), Path: a})
		n++
	}
	hosts := map[string]bool{}
	for _, name := range append([]model.Domain{d.Name}, d.Names...) {
		hosts[strings.ToLower(string(name))] = true
	}
	out = append(out, Log{ID: "nginx-error", Path: filepath.Join(p.NginxDir, "error.log"), Match: func(l string) bool {
		return hosts[errorHost(l)]
	}})
	if h := d.Home; h != "" && path.IsAbs(h) && path.Clean(h) == h {
		// The log is in a directory the account owns, so it is opened
		// inside the home directory: a link there may not lead out.
		rel, err := filepath.Rel(h, phpfpm.ErrorLog(h, d.Name))
		if err == nil && filepath.IsLocal(rel) {
			out = append(out, Log{ID: "php", Root: h, Path: rel})
		}
	}
	return out
}

// errorHost returns the host of a line of nginx's error log: the Host
// header as the client sent it, in lower case and without a port.
func errorHost(l string) string {
	const key = `, host: "`
	i := strings.LastIndex(l, key)
	if i < 0 {
		return ""
	}
	h, _, ok := strings.Cut(l[i+len(key):], `"`)
	if !ok {
		return ""
	}
	h = strings.ToLower(h)
	if j := strings.LastIndexByte(h, ':'); j >= 0 && !strings.Contains(h[j:], "]") {
		h = h[:j]
	}
	return h
}

// allowed reports whether a is a file directly in one of the domlogs
// directories.
func (p Paths) allowed(a string) bool {
	if !path.IsAbs(a) || path.Clean(a) != a {
		return false
	}
	for _, dir := range p.DomLogs {
		if path.Dir(a) == path.Clean(dir) {
			return true
		}
	}
	return false
}

// Find returns the log with id from list.
func Find(list []Log, id string) (Log, bool) {
	for _, l := range list {
		if l.ID == id {
			return l, true
		}
	}
	return Log{}, false
}
