// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"text/template" // nosemgrep: go.lang.security.audit.xss.import-text-template.import-text-template

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Shared templates (decision 95, docs/templates.md "Default server,
// hostname and http-level files"): the admin's texts that become files
// shared by all domains. A broken one must not stop the changes of the domains,
// blocking above all (U-14, U-16), so it is reported instead of failing
// the generator, and the caller chooses what replaces it
// (Server.KeepShared).

const (
	// DefaultTemplate is the template of the default servers and
	// defaultFile the common file made from it.
	DefaultTemplate = "default.conf.tmpl"
	defaultFile     = "default.conf"
	// HostnameTemplate is the template of the server's own name.
	HostnameTemplate = hostnameTemplate
	// InsertsDir holds the admin's http-level files <name>.conf, in the
	// custom directory and in the generated set.
	InsertsDir = "http"
)

// TemplateError is a shared template of the admin's that cannot be used.
type TemplateError struct {
	// Name is the template's name in the custom directory.
	Name string
	Err  error
}

// ownTemplate is an admin's replacement of a built-in shared template;
// tpl is nil when err is set.
type ownTemplate struct {
	tpl *template.Template
	err error
}

// insert is an http-level file of the admin's.
type insert struct {
	text []byte
	err  error
}

// SharedPath returns the generated file of the shared template name.
func SharedPath(name string) string { return strings.TrimSuffix(name, ".tmpl") }

// SharedTemplates lists the admin's shared templates, sorted.
func (r *Renderer) SharedTemplates() []string {
	out := make([]string, 0, len(r.own)+len(r.inserts))
	for n := range r.own {
		out = append(out, n)
	}
	for n := range r.inserts {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// SharedError returns why the admin's shared template name could not be
// read or parsed, or nil.
func (r *Renderer) SharedError(name string) error {
	if o, ok := r.own[name]; ok {
		return o.err
	}
	return r.inserts[name].err
}

// readInserts reads the admin's http-level files.
func readInserts(fsys fs.FS) (map[string]insert, error) {
	out := map[string]insert{}
	entries, err := fs.ReadDir(fsys, InsertsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("render: http-level files: %w", err)
	}
	for _, e := range entries {
		base, ok := strings.CutSuffix(e.Name(), AppExt)
		if e.IsDir() || !ok {
			continue
		}
		name := path.Join(InsertsDir, e.Name())
		if n, err := model.ParseTemplateName(base); err != nil || n == model.TemplateNone {
			out[name] = insert{err: fmt.Errorf("the name must be <name>%s with lowercase letters, digits, '-' and '_'", AppExt)}
			continue
		}
		data, err := fs.ReadFile(fsys, name)
		if err == nil {
			err = checkAdminText(name, string(data))
		}
		if err != nil {
			out[name] = insert{err: err}
			continue
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		out[name] = insert{text: data}
	}
	return out, nil
}

// sharedFiles returns the default servers, the server's own name and the
// admin's http-level files. A broken template of the admin's is replaced
// by the built-in one, a broken insert left out; both are in broken.
func (r *Renderer) sharedFiles(s *Server) (files []apply.File, broken []TemplateError, err error) {
	dd := buildDefaults(s)
	data, terr, err := r.shared(s, DefaultTemplate, r.defaults, dd, func(b []byte) error { return checkDefaultServers(b, dd) })
	if err != nil {
		return nil, nil, err
	}
	files = append(files, apply.File{Path: defaultFile, Data: data})
	broken = append(broken, terr...)
	if hd := buildHostname(s); hd != nil {
		data, terr, err := r.shared(s, HostnameTemplate, r.hostname, hd, func(b []byte) error {
			return checkFirewallIncluded(b, &VhostData{Servers: hd.Servers})
		})
		if err != nil {
			return nil, nil, err
		}
		files = append(files, apply.File{Path: hostnameFile, Data: data})
		broken = append(broken, terr...)
	}
	names := make([]string, 0, len(r.inserts))
	for n := range r.inserts {
		names = append(names, n)
	}
	// A removed file that the rest of the configuration still needs.
	for n := range s.KeepShared {
		if _, ok := r.inserts[n]; !ok && strings.HasPrefix(n, InsertsDir+"/") {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		in := r.inserts[n]
		keep, kept := s.KeepShared[n]
		switch {
		case kept && keep != nil:
			files = append(files, apply.File{Path: n, Data: keep})
		case kept:
		case in.err != nil:
			broken = append(broken, TemplateError{n, in.err})
		default:
			files = append(files, apply.File{Path: n, Data: in.text})
		}
	}
	return files, broken, nil
}

// shared renders one template: the admin's when there is one that works,
// else the built-in one. check tests the text of the admin's.
func (r *Renderer) shared(s *Server, name string, builtin *template.Template, data any, check func([]byte) error) ([]byte, []TemplateError, error) {
	var broken []TemplateError
	if own, ok := r.own[name]; ok {
		if keep, kept := s.KeepShared[name]; kept {
			// The addresses may have changed since keep was live.
			if keep != nil && check(keep) == nil {
				return keep, nil, nil
			}
		} else {
			var buf bytes.Buffer
			err := own.err
			if err == nil {
				err = own.tpl.Execute(&buf, data)
			}
			if err == nil {
				err = check(buf.Bytes())
			}
			if err == nil {
				return buf.Bytes(), nil, nil
			}
			broken = []TemplateError{{name, err}}
		}
	}
	var buf bytes.Buffer
	if err := builtin.Execute(&buf, data); err != nil {
		return nil, nil, fmt.Errorf("render: %s: %w", name, err)
	}
	return buf.Bytes(), broken, nil
}

// DefaultsData is the root of the default servers' template.
type DefaultsData struct {
	Product Arg
	// Servers lists one default server per listening address, HTTP
	// before HTTPS.
	Servers []DefaultData
	// Cert is the certificate of the server's own name, for the "tls"
	// helper, so that the admin's template can answer HTTPS requests for
	// unknown names; nil when cPanel has none.
	Cert *ServerData
}

func buildDefaults(s *Server) *DefaultsData {
	d := &DefaultsData{Product: mustArg("product", product.Name), Servers: defaultServers(s)}
	if s.Hostname != nil && s.Hostname.TLS != nil {
		c := tlsServer(s, nil, s.Hostname.TLS)
		d.Cert = &c
	}
	return d
}

// checkDefaultServers checks the admin's default servers. Without
// "default_server" on an address nginx would answer unknown names there
// with the first domain's site, and nginx -t does not report it. Every
// block needs the common firewall file, except one that only refuses TLS
// handshakes and so never sees a request.
func checkDefaultServers(text []byte, d *DefaultsData) error {
	stmts, servers, err := scanConf(string(text))
	if err != nil {
		return err
	}
	type listener struct {
		addr string
		quic bool
	}
	found := map[listener]bool{}
	blocks := make([]struct{ firewall, reject, plain bool }, servers)
	for _, st := range stmts {
		if st.block < 0 || st.depth != 1 || len(st.words) < 2 {
			continue
		}
		b := &blocks[st.block]
		switch st.words[0] {
		case "listen":
			quic := slices.Contains(st.words[2:], "quic")
			b.plain = b.plain || !quic && !slices.Contains(st.words[2:], "ssl")
			if slices.Contains(st.words[2:], "default_server") {
				found[listener{st.words[1], quic}] = true
			}
		case "include":
			b.firewall = b.firewall || st.words[1] == fwServerFile
		case "ssl_reject_handshake":
			b.reject = st.words[1] == "on"
		}
	}
	for i, b := range blocks {
		if !b.firewall && (!b.reject || b.plain) {
			return fmt.Errorf("server block %d does not include the firewall file %s at server level", i+1, fwServerFile)
		}
	}
	for _, srv := range d.Servers {
		if !found[listener{srv.Listen.String(), false}] {
			return fmt.Errorf("no server block has \"listen %s ... default_server\" (use the addresses of .Servers, docs/templates.md)", srv.Listen)
		}
		if srv.QUIC != nil && !found[listener{srv.QUIC.String(), true}] {
			return fmt.Errorf("no server block has \"listen %s quic ... default_server\" (use the addresses of .Servers, docs/templates.md)", srv.QUIC)
		}
	}
	return nil
}
