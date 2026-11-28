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
//	/etc/cpnginx/domains/<domain>.json   admin part of a domain
//	/home/<user>/.cpnginx/<domain>.json  client part of a domain
//	/usr/local/nginx/conf/vhost.d/<domain>.{rewrite,include}      HTTP
//	/usr/local/nginx/conf/vhost.ssl.d/<domain>.{rewrite,include}  HTTPS
//
// The client part is owned by the cPanel user, who can edit it outside
// Cpnginx: its values are untrusted (N-6) and a file is only used for a
// domain of the account whose home it is in.
package cpnginx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Paths inside the file system given to Read, without a leading slash, so
// that a copy of a server unpacked in a directory reads the same way.
const (
	dataDir      = "etc/cpnginx/data"
	domainsDir   = "etc/cpnginx/domains"
	clientGlob   = "home*/*/.cpnginx/*.json"
	vhostHTTP    = "usr/local/nginx/conf/vhost.d"
	vhostHTTPS   = "usr/local/nginx/conf/vhost.ssl.d"
	maxDataFile  = 1 << 20
	maxRulesFile = 256 << 10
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
	// PHPVersions are the keys of fpm.json, sorted.
	PHPVersions []string
	// Templates maps a template name of templates.json to its group:
	// "vhost", "apps" or "custom".
	Templates map[string]string
	// Admin and Client are keyed by the domain name from the file name.
	Admin  map[string]Values
	Client map[string][]ClientFile
	Rules  map[string]Rules
	// Problems are files that could not be read; they are reported, the
	// rest is still used.
	Problems []string
}

// Installed reports whether fsys looks like a server with Cpnginx data.
func Installed(fsys fs.FS) bool {
	_, err := fs.Stat(fsys, dataDir+"/settings.json")
	return err == nil
}

// Read reads the Cpnginx data from fsys, the root of a server's file
// system or a copy of it.
func Read(fsys fs.FS) (*Data, error) {
	d := &Data{Admin: map[string]Values{}, Client: map[string][]ClientFile{}, Rules: map[string]Rules{}}
	var err error
	if d.Settings, err = readValues(fsys, dataDir+"/settings.json"); err != nil {
		return nil, err // without the server defaults nothing can be mapped
	}
	if d.Firewall, err = readValues(fsys, dataDir+"/firewall.json"); err != nil {
		d.problem("%v", err)
	}
	if raw, err := readFile(fsys, dataDir+"/deny.json", maxDataFile); err == nil {
		if err := json.Unmarshal(raw, &d.Deny); err != nil {
			d.problem("%s: %v", dataDir+"/deny.json", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		d.problem("%v", err)
	}
	if raw, err := readFile(fsys, dataDir+"/fpm.json", maxDataFile); err == nil {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			d.problem("%s: %v", dataDir+"/fpm.json", err)
		}
		for k := range m {
			d.PHPVersions = append(d.PHPVersions, k)
		}
		slices.Sort(d.PHPVersions)
	} else if !errors.Is(err, fs.ErrNotExist) {
		d.problem("%v", err)
	}

	d.Templates = map[string]string{}
	if raw, err := readFile(fsys, dataDir+"/templates.json", maxDataFile); err == nil {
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
	} else if !errors.Is(err, fs.ErrNotExist) {
		d.problem("%v", err)
	}

	admin, _ := fs.Glob(fsys, domainsDir+"/*.json")
	for _, p := range admin {
		v, err := readValues(fsys, p)
		if err != nil {
			d.problem("%v", err)
			continue
		}
		d.Admin[strings.TrimSuffix(path.Base(p), ".json")] = v
	}
	client, _ := fs.Glob(fsys, clientGlob)
	for _, p := range client {
		if fi, err := fs.Lstat(fsys, path.Dir(p)); err != nil || !fi.IsDir() {
			d.problem("%s: the .cpnginx directory is not a plain directory", path.Dir(p))
			continue
		}
		v, err := readValues(fsys, p)
		if err != nil {
			d.problem("%v", err)
			continue
		}
		parts := strings.Split(p, "/") // home*/<user>/.cpnginx/<domain>.json
		dom := strings.TrimSuffix(parts[3], ".json")
		d.Client[dom] = append(d.Client[dom], ClientFile{User: parts[1], Path: "/" + p, Values: v})
	}
	for _, dir := range []struct{ dir, scheme string }{{vhostHTTP, "http"}, {vhostHTTPS, "https"}} {
		for _, kind := range []string{"rewrite", "include"} {
			files, _ := fs.Glob(fsys, dir.dir+"/*."+kind)
			for _, p := range files {
				data, err := readFile(fsys, p, maxRulesFile)
				if err != nil {
					d.problem("%v", err)
					continue
				}
				dom := strings.TrimSuffix(path.Base(p), "."+kind)
				if d.Rules[dom] == nil {
					d.Rules[dom] = Rules{}
				}
				d.Rules[dom][dir.scheme+"."+kind] = string(data)
			}
		}
	}
	return d, nil
}

func (d *Data) problem(format string, a ...any) {
	d.Problems = append(d.Problems, fmt.Sprintf(format, a...))
}

// readFile reads a regular file of at most limit bytes. Symbolic links are
// refused: the client part lives in a directory its user controls.
func readFile(fsys fs.FS, name string, limit int64) ([]byte, error) {
	fi, err := fs.Lstat(fsys, name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, limit)
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", name, limit)
	}
	return data, nil
}

// readValues reads a file of {"KEY": [value]} pairs.
func readValues(fsys fs.FS, name string) (Values, error) {
	raw, err := readFile(fsys, name, maxDataFile)
	if err != nil {
		return nil, err
	}
	return parseValues(raw)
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
			return nil, fmt.Errorf("key %q: want a one-element array", k)
		}
		v, err := parseScalar(arr[0])
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k, err)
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
			return Value{}, fmt.Errorf("unsupported value %s", raw)
		}
		if _, err := strconv.ParseFloat(n.String(), 64); err != nil {
			return Value{}, err
		}
		return Value{S: n.String()}, nil
	}
}
