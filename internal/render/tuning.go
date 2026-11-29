// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Body limits and the tuning of requests to Apache (U-2). The server's
// values go into the http block of the main file; a domain whose value
// differs gets its own at server level, in domains/<d>/site.conf. The
// directives are valid in both contexts and are inherited by the locations
// that do not set them
// (https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size,
// https://nginx.org/en/docs/http/ngx_http_proxy_module.html).

// Directive is one simple directive: a name and its parameters.
type Directive struct {
	Name Arg
	Args []Arg
}

func (d Directive) key() string {
	s := d.Name.String()
	for _, a := range d.Args {
		s += " " + a.String()
	}
	return s
}

// tuningDirectives returns the directives of resolved tuning values in a
// fixed order. A value left at the nginx default has no directive.
func tuningDirectives(e model.TuningEffective) []Directive {
	var out []Directive
	add := func(name string, args ...string) {
		d := Directive{Name: mustArg("directive", name)}
		for _, a := range args {
			d.Args = append(d.Args, mustArg(name, a))
		}
		out = append(out, d)
	}
	size := func(name string, s model.Size) {
		if s != "" {
			add(name, string(s))
		}
	}
	secs := func(name string, n int) {
		if n > 0 {
			add(name, strconv.Itoa(n)+"s")
		}
	}
	size("client_max_body_size", e.MaxBodySize.Value)
	size("client_body_buffer_size", e.BodyBufferSize.Value)
	if e.ProxyBuffering.Value {
		add("proxy_buffering", "on")
	} else {
		add("proxy_buffering", "off")
	}
	secs("proxy_connect_timeout", e.ProxyConnTimeout.Value)
	secs("proxy_send_timeout", e.ProxySendTimeout.Value)
	secs("proxy_read_timeout", e.ProxyReadTimeout.Value)
	size("proxy_buffer_size", e.ProxyBufferSize.Value)
	if b := e.ProxyBuffers.Value; b != "" {
		n, sz, err := b.Parse()
		if err == nil {
			add("proxy_buffers", strconv.Itoa(n), string(sz))
		}
	}
	size("proxy_busy_buffers_size", e.ProxyBusyBuffers.Value)
	size("proxy_temp_file_write_size", e.ProxyTempFileSize.Value)
	if v := e.ProxyHTTPVersion.Value; v != "" {
		add("proxy_http_version", string(v))
	}
	return out
}

// TuningDomainData is the root of domains/<d>/tuning-<scheme>.conf.
type TuningDomainData struct {
	Product    Arg
	Domain     Arg
	Scheme     Arg
	Directives []Directive
}

func tuningPath(d model.Domain, scheme string) string {
	return domainDir(d) + "/tuning-" + scheme + ".conf"
}

// buildTuningDomain writes the tuning file of one server block, if the
// block needs one, and returns its include path or nil. adminTexts are the
// admin's rules of that block.
func buildTuningDomain(s *Server, d *Domain, scheme string, adminTexts ...string) (*includeFile, *Arg, error) {
	dirs := domainTuning(s, d, adminTexts...)
	if len(dirs) == 0 {
		return nil, nil, nil
	}
	text, err := execSite("tuning.conf.tmpl", &TuningDomainData{
		Product: mustArg("product", product.Name), Domain: mustArg("server name", string(d.Name)),
		Scheme: mustArg("scheme", scheme), Directives: dirs,
	})
	if err != nil {
		return nil, nil, err
	}
	p := tuningPath(d.Name, scheme)
	return &includeFile{p, text}, argPtr(mustArg("include", p)), nil
}

// domainTuning returns the directives of d that differ from the server's.
// The zero TuningEffective means "as the server", so a caller that sets no
// tuning gets none. A directive the server sets and the domain leaves at the nginx default
// cannot be expressed at server level and keeps the server's value; the
// domain inherits the server layer, so this only happens when the caller
// passes inconsistent inputs.
func domainTuning(s *Server, d *Domain, adminTexts ...string) []Directive {
	if d.Settings.Tuning == (model.TuningEffective{}) {
		return nil
	}
	srv := map[string]string{}
	for _, dir := range tuningDirectives(s.Tuning) {
		srv[dir.Name.String()] = dir.key()
	}
	admin := adminServerDirectives(adminTexts...)
	var out []Directive
	for _, dir := range tuningDirectives(d.Settings.Tuning) {
		if srv[dir.Name.String()] != dir.key() && !admin[dir.Name.String()] {
			out = append(out, dir)
		}
	}
	return out
}

// adminServerDirectives returns the names of the directives the admin's
// rules (T-6) of one server block set at server level. A tuning directive
// the admin sets there is left out of the block's tuning file: both are at
// server level, and nginx refuses a directive set twice in one block. The
// admin's value then applies in that block, as it did before the setting
// existed (Cpnginx's admin includes often set client_max_body_size, for
// example). Text that does not parse is left to nginx -t.
func adminServerDirectives(texts ...string) map[string]bool {
	out := map[string]bool{}
	for _, text := range texts {
		stmts, _, err := scanConf(text)
		if err != nil {
			continue
		}
		for _, st := range stmts {
			if st.depth == 0 && len(st.words) > 0 {
				out[st.words[0]] = true
			}
		}
	}
	return out
}

// checkTuning checks resolved tuning values (N-6).
func checkTuning(what string, e model.TuningEffective) error {
	if err := e.Validate(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// legacyCiphers is ssl_ciphers with OpenSSL's security level lowered to 0,
// which OpenSSL 3 needs for TLS 1.0 and 1.1 (SSL_CTX_set_security_level(3):
// they are refused at level 1 and above). The cipher list is nginx's
// default, "HIGH:!aNULL:!MD5"
// (https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ciphers).
const legacyCiphers = "HIGH:!aNULL:!MD5:@SECLEVEL=0"

// hasLegacyTLS reports whether the protocols include TLS 1.0 or 1.1.
func hasLegacyTLS(protocols []string) bool {
	return slices.ContainsFunc(protocols, func(p string) bool { return model.TLSProtocol(p).Legacy() })
}
