// SPDX-License-Identifier: GPL-3.0-or-later

// Package cpnginx reads the settings of Cpnginx and turns them into the
// plugin's settings (I-8, I-9, I-10, U-12).
//
// Only data files are read, never Cpnginx's program code or templates
// (SPEC section 16). The formats are the ones observed on a test server
// and described in docs/discovery/cpnginx-settings.md:
//
//	/etc/cpnginx/data/settings.json      server defaults
//	/etc/cpnginx/data/firewall.json      server firewall defaults
//	/etc/cpnginx/data/deny.json          blocked addresses
//	/etc/cpnginx/data/fpm.json           PHP versions (only the names)
//	/etc/cpnginx/data/fpmini.json        server php.ini values
//	/etc/cpnginx/data/templates.json     template groups
//	/etc/cpnginx/domains/<domain>.json   admin part of a domain
//	/etc/cpnginx/domains/<user>.fpm.json php.ini values of a user
//	/home/<user>/.cpnginx/<domain>.json  client part of a domain
//	/usr/local/nginx/conf/vhost.d/<domain>.{rewrite,include}      HTTP
//	/usr/local/nginx/conf/vhost.ssl.d/<domain>.{rewrite,include}  HTTPS
//
// The client part is owned by the cPanel user, who can change it outside
// Cpnginx at any time, also while it is read. So (N-6): a client file is
// parsed only for a domain of the account whose home it is in; files are
// opened without following a final symbolic link and without blocking,
// and checked on the open handle; their number and size are bounded; a
// bad client file affects only its own domain.
package cpnginx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/fornex/fngx/internal/model"
)

// Paths inside the file system given to Read, without a leading slash, so
// that a copy of a server unpacked in a directory reads the same way.
const (
	dataDir     = "etc/cpnginx/data"
	domainsDir  = "etc/cpnginx/domains"
	customDir   = "etc/cpnginx/templates/custom"
	clientGlob  = "home*/*/.cpnginx/*.json"
	vhostHTTP   = "usr/local/nginx/conf/vhost.d"
	vhostHTTPS  = "usr/local/nginx/conf/vhost.ssl.d"
	maxDataFile = 1 << 20
	maxRules    = 256 << 10
	// maxFiles bounds the files of one kind (client files, admin files,
	// rules, custom templates): ten times the largest server the plugin is
	// meant for (N-1).
	maxFiles = 100000
)

// Value is one setting: Cpnginx wraps every value in a one-element JSON
// array of a string, a number or null.
type Value struct {
	S    string
	Null bool
}

// Values are the settings of one file.
type Values map[string]Value

// get returns the value of key and whether it is present and not null.
func (v Values) get(key string) (string, bool) {
	x, ok := v[key]
	if !ok || x.Null {
		return "", false
	}
	return x.S, true
}

// ClientFile is the client part of one domain's settings.
type ClientFile struct {
	// User is the account whose home the file is in.
	User   string
	Path   string
	Values Values
}

// Rules are the admin's per-domain files, by kind: "http.rewrite",
// "http.include", "https.rewrite", "https.include".
type Rules map[string]string

// Data is everything read from a server.
type Data struct {
	Settings Values
	Firewall Values
	// Deny holds the raw entries of deny.json.
	Deny []json.RawMessage
	// PHPVersions are the keys of fpm.json in file order: Cpnginx's form
	// offers them in this order.
	PHPVersions []string
	// ServerINI holds the server php.ini values of fpmini.json, by
	// directive.
	ServerINI map[string]string
	// UserINI holds the php.ini values of each user, from
	// /etc/cpnginx/domains/<user>.fpm.json, by user and directive. Cpnginx
	// writes this file from its "User Custom PHP-FPM INI" page.
	UserINI map[string]map[string]string
	// UserINIProblems holds, by user, why a user's php.ini file could not
	// be read. Such a file only concerns that user, so it does not stop
	// the migration as Problems do.
	UserINIProblems map[string]string
	// Templates maps a template name of templates.json to its group:
	// "vhost", "apps" or "custom".
	Templates map[string]string
	// Admin, Client and Rules are keyed by domain name.
	Admin  map[string]Values
	Client map[string]ClientFile
	Rules  map[string]Rules
	// DomainProblems are client files of a domain that were not used.
	DomainProblems map[string][]string
	// Problems are server files that could not be read; they are
	// reported, the rest is still used.
	Problems []string
	// ServiceNames maps the cPanel service name of an addon domain (the
	// subdomain behind it) to the addon domain. Read does not fill it: the
	// caller sets it from cPanel's data, so that settings Cpnginx keeps for
	// a service name are reported as such.
	ServiceNames map[string]model.Domain
	// Skipped counts client files not used for any domain: names that are
	// not domain names, or domains not owned by that home's account.
	Skipped int
	// Files holds the bytes of every file read, by path, for the backup.
	Files map[string][]byte
}

// noFollowFS opens a file without following a final symbolic link and
// without blocking on a FIFO.
type noFollowFS interface {
	openNoFollow(name string) (fs.File, error)
}

// Host is the file system of a server (or of a copy of one) under a root
// directory. Paths cannot leave the root.
type Host struct {
	fs.FS
	root *os.Root
}

// OpenHost opens dir as a Host.
func OpenHost(dir string) (*Host, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Host{FS: r.FS(), root: r}, nil
}

// Close releases the root.
func (h *Host) Close() error { return h.root.Close() }

// openNoFollow opens name as long as it is not a symbolic link. os.Root
// itself follows links that stay inside the root, also with O_NOFOLLOW, so
// the open file is compared with what the name is without following it:
// a link, or a name swapped for another file between the two calls, is
// refused.
func (h *Host) openNoFollow(name string) (fs.File, error) {
	f, err := h.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	li, lerr := h.root.Lstat(name)
	fi, ferr := f.Stat()
	if lerr != nil || ferr != nil || li.Mode()&fs.ModeSymlink != 0 || !os.SameFile(li, fi) {
		_ = f.Close()
		return nil, fmt.Errorf("%s: a symbolic link or replaced while opened", name)
	}
	return f, nil
}

// Installed reports whether fsys looks like a server with Cpnginx data.
func Installed(fsys fs.FS) bool {
	_, err := fs.Stat(fsys, dataDir+"/settings.json")
	return err == nil
}

// Owners maps a domain name to the account that owns it in cPanel.
type Owners map[string]string

// Read reads the Cpnginx data from fsys, the root of a server's file
// system or a copy of it. owners decides which client files are used.
func Read(fsys fs.FS, owners Owners) (*Data, error) {
	d := &Data{
		Admin: map[string]Values{}, Client: map[string]ClientFile{}, Rules: map[string]Rules{},
		Templates: map[string]string{}, DomainProblems: map[string][]string{}, Files: map[string][]byte{},
		UserINI: map[string]map[string]string{}, UserINIProblems: map[string]string{},
	}
	raw, err := d.read(fsys, dataDir+"/settings.json", maxDataFile)
	if err != nil {
		return nil, err // without the server defaults nothing can be mapped
	}
	if d.Settings, err = parseValues(raw); err != nil {
		return nil, fmt.Errorf("%s: %w", dataDir+"/settings.json", err)
	}
	if raw, ok := d.optional(fsys, dataDir+"/firewall.json"); ok {
		if d.Firewall, err = parseValues(raw); err != nil {
			d.problem("%s: %v", dataDir+"/firewall.json", err)
		}
	}
	if raw, ok := d.optional(fsys, dataDir+"/deny.json"); ok {
		if err := json.Unmarshal(raw, &d.Deny); err != nil {
			d.problem("%s: %v", dataDir+"/deny.json", err)
		}
	}
	if raw, ok := d.optional(fsys, dataDir+"/fpm.json"); ok {
		if d.PHPVersions, err = objectKeys(raw); err != nil {
			d.problem("%s: %v", dataDir+"/fpm.json", err)
		}
	}
	if raw, ok := d.optional(fsys, dataDir+"/fpmini.json"); ok {
		if v, err := parseValues(raw); err != nil {
			d.problem("%s: %v", dataDir+"/fpmini.json", err)
		} else {
			d.ServerINI = iniValues(v)
		}
	}
	if raw, ok := d.optional(fsys, dataDir+"/templates.json"); ok {
		var m map[string][]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			d.problem("%s: %v", dataDir+"/templates.json", err)
		}
		for name, fields := range m {
			var group string
			if len(fields) > 2 && json.Unmarshal(fields[2], &group) == nil {
				d.Templates[name] = group
			}
		}
	}
	for _, name := range d.list(fsys, customDir+"/*") {
		_, _ = d.optional(fsys, name) // for the backup only; never interpreted
	}

	for _, p := range d.list(fsys, domainsDir+"/*.json") {
		if user, ok := iniUser(path.Base(p)); ok {
			d.readUserINI(fsys, p, user)
			continue
		}
		dom, ok := domainName(strings.TrimSuffix(path.Base(p), ".json"))
		if !ok {
			continue
		}
		raw, ok := d.optional(fsys, p)
		if !ok {
			continue
		}
		v, err := parseValues(raw)
		if err != nil {
			d.problem("%s: %v", p, err)
			continue
		}
		d.Admin[dom] = v
	}
	d.readClients(fsys, owners)
	for _, dir := range []struct{ dir, scheme string }{{vhostHTTP, "http"}, {vhostHTTPS, "https"}} {
		for _, kind := range []string{"rewrite", "include"} {
			for _, p := range d.list(fsys, dir.dir+"/*."+kind) {
				dom, ok := domainName(strings.TrimSuffix(path.Base(p), "."+kind))
				if !ok {
					continue
				}
				raw, err := d.read(fsys, p, maxRules)
				if err != nil {
					d.problem("%v", err)
					continue
				}
				if d.Rules[dom] == nil {
					d.Rules[dom] = Rules{}
				}
				d.Rules[dom][dir.scheme+"."+kind] = string(raw)
			}
		}
	}
	return d, nil
}

// readClients reads the client files of the domains each home's account
// owns. Everything else is counted and left alone.
func (d *Data) readClients(fsys fs.FS, owners Owners) {
	for _, p := range d.list(fsys, clientGlob) {
		parts := strings.Split(p, "/") // home*/<user>/.cpnginx/<domain>.json
		user := parts[1]
		dom, ok := domainName(strings.TrimSuffix(parts[3], ".json"))
		if !ok || owners[dom] != user {
			if ok && owners[dom] != "" {
				d.domainProblem(dom, "a Cpnginx file of this domain is in the home of another account (%s); ignored", user)
			} else {
				d.Skipped++
			}
			continue
		}
		dir := path.Dir(p)
		if fi, err := fs.Lstat(fsys, dir); err != nil || !fi.IsDir() {
			d.domainProblem(dom, "%s is not a plain directory; its Cpnginx file is ignored", dir)
			continue
		}
		raw, err := d.read(fsys, p, maxDataFile)
		if err != nil {
			d.domainProblem(dom, "its Cpnginx file was not read: %v", err)
			continue
		}
		v, err := parseValues(raw)
		if err != nil {
			d.domainProblem(dom, "its Cpnginx file is malformed; ignored")
			continue
		}
		if prev, ok := d.Client[dom]; ok {
			d.domainProblem(dom, "two Cpnginx files of this domain (%s and %s); the second is used", prev.Path, "/"+p)
		}
		d.Client[dom] = ClientFile{User: user, Path: "/" + p, Values: v}
	}
}

// iniUser returns the user of a file name "<user>.fpm.json" in the
// domains directory. A cPanel account name has no dot, so such a name
// cannot be a domain's file "<domain>.json" of a domain under "fpm".
func iniUser(base string) (string, bool) {
	name, ok := strings.CutSuffix(base, ".fpm.json")
	if !ok {
		return "", false
	}
	if _, err := model.ParseUser(name); err != nil {
		return "", false
	}
	return name, true
}

// readUserINI reads the php.ini values of user from p.
func (d *Data) readUserINI(fsys fs.FS, p, user string) {
	raw, ok := d.optional(fsys, p)
	if !ok {
		return
	}
	v, err := parseValues(raw)
	if err != nil {
		d.UserINIProblems[user] = err.Error()
		return
	}
	d.UserINI[user] = iniValues(v)
}

// iniValues returns the non-null values of v.
func iniValues(v Values) map[string]string {
	out := map[string]string{}
	for k := range v {
		if s, ok := v.get(k); ok {
			out[k] = s
		}
	}
	return out
}

// domainName returns a file name part as a domain name if it is one.
func domainName(s string) (string, bool) {
	dom, err := model.ParseDomain(s)
	if err != nil || string(dom) != s {
		return "", false
	}
	return s, true
}

func (d *Data) problem(format string, a ...any) {
	d.Problems = append(d.Problems, fmt.Sprintf(format, a...))
}

func (d *Data) domainProblem(dom, format string, a ...any) {
	d.DomainProblems[dom] = append(d.DomainProblems[dom], fmt.Sprintf(format, a...))
}

// list returns the paths matching pattern, at most maxFiles of them.
func (d *Data) list(fsys fs.FS, pattern string) []string {
	m, err := fs.Glob(fsys, pattern)
	if err != nil {
		d.problem("%s: %v", pattern, err)
		return nil
	}
	if len(m) > maxFiles {
		d.problem("%s: %d files, only the first %d are read", pattern, len(m), maxFiles)
		m = m[:maxFiles]
	}
	return m
}

// optional reads a file that may be missing; other errors are reported.
func (d *Data) optional(fsys fs.FS, name string) ([]byte, bool) {
	raw, err := d.read(fsys, name, maxDataFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		d.problem("%v", err)
		return nil, false
	}
	return raw, true
}

// read reads a regular file of at most limit bytes and keeps its bytes for
// the backup.
func (d *Data) read(fsys fs.FS, name string, limit int64) ([]byte, error) {
	raw, err := readFile(fsys, name, limit)
	if err == nil {
		d.Files[name] = raw
	}
	return raw, err
}

// readFile opens name without following a final symbolic link when fsys
// allows it, then checks on the open handle that it is a regular file of
// at most limit bytes.
func readFile(fsys fs.FS, name string, limit int64) ([]byte, error) {
	var f fs.File
	var err error
	if nf, ok := fsys.(noFollowFS); ok {
		f, err = nf.openNoFollow(name)
	} else {
		// fstest.MapFS and other plain file systems: check the name first.
		var fi fs.FileInfo
		if fi, err = fs.Lstat(fsys, name); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: a symbolic link", name)
		}
		if err == nil {
			f, err = fsys.Open(name)
		}
	}
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s: a symbolic link", name)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, limit)
	}
	return data, nil
}

// objectKeys returns the keys of a JSON object in file order.
func objectKeys(raw []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	var keys []string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := t.(string)
		if !ok {
			return nil, errors.New("bad key")
		}
		keys = append(keys, k)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

func parseValues(raw []byte) (Values, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out := Values{}
	for k, rv := range m {
		var arr []json.RawMessage
		if err := json.Unmarshal(rv, &arr); err != nil || len(arr) != 1 {
			return nil, fmt.Errorf("key %q: want a one-element array", short(k))
		}
		v, err := parseScalar(arr[0])
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", short(k), err)
		}
		out[k] = v
	}
	return out, nil
}

func parseScalar(raw json.RawMessage) (Value, error) {
	raw = bytes.TrimSpace(raw)
	switch {
	case string(raw) == "null":
		return Value{Null: true}, nil
	case len(raw) > 0 && raw[0] == '"':
		var s string
		err := json.Unmarshal(raw, &s)
		return Value{S: s}, err
	default:
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return Value{}, errors.New("unsupported value")
		}
		if _, err := strconv.ParseFloat(n.String(), 64); err != nil {
			return Value{}, err
		}
		return Value{S: n.String()}, nil
	}
}
