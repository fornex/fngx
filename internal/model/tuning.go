// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Request body limits and the tuning of requests to Apache (U-2, parity row
// 9), and the SSL protocols of the server (M-1, row 30). docs/templates.md
// describes the nginx directives.
//
// The body sizes and the proxy values are domain settings ([TuningSettings])
// with admin access: Cpnginx keeps them in the admin's file of the domain
// (docs/discovery/cpnginx-settings.md). The server value is written once at
// the http level of the main file; a domain whose value differs gets its
// own at server level. The SSL protocols apply to the whole server
// ([ServerTLS]): nginx picks them by the default server of an address, not
// by the requested name.

// Tuning fields. Each equals the JSON key in settings files.
const (
	FieldMaxBodySize       Field = "max_body_size"              // client_max_body_size
	FieldBodyBufferSize    Field = "body_buffer_size"           // client_body_buffer_size
	FieldProxyBuffering    Field = "proxy_buffering"            // U-2
	FieldProxyConnTimeout  Field = "proxy_connect_timeout"      // U-2
	FieldProxySendTimeout  Field = "proxy_send_timeout"         // U-2
	FieldProxyReadTimeout  Field = "proxy_read_timeout"         // U-2
	FieldProxyBufferSize   Field = "proxy_buffer_size"          // U-2
	FieldProxyBuffers      Field = "proxy_buffers"              // U-2
	FieldProxyBusyBuffers  Field = "proxy_busy_buffers_size"    // U-2
	FieldProxyTempFileSize Field = "proxy_temp_file_write_size" // U-2
	FieldProxyHTTPVersion  Field = "proxy_http_version"         // U-2
)

func tuningFields() []Field {
	return []Field{
		FieldMaxBodySize, FieldBodyBufferSize, FieldProxyBuffering, FieldProxyConnTimeout,
		FieldProxySendTimeout, FieldProxyReadTimeout, FieldProxyBufferSize, FieldProxyBuffers,
		FieldProxyBusyBuffers, FieldProxyTempFileSize, FieldProxyHTTPVersion,
	}
}

// tuningAccess: every tuning field is the admin's (ok is false for other
// fields).
func tuningAccess(f Field) (a Access, ok bool) {
	if slices.Contains(tuningFields(), f) {
		return AccessAdmin, true
	}
	return "", false
}

// Limits of tuning values.
const (
	// maxSizeBytes is the largest size accepted: 1 TiB.
	maxSizeBytes = int64(1) << 40
	// MaxProxyTimeout is the largest proxy timeout, in seconds (one day).
	MaxProxyTimeout = 86400
	maxProxyBuffers = 1024
)

// Size is an nginx size: digits with an optional k, m or g suffix, lower
// case ("512k", "2000m", "0"), as in https://nginx.org/en/docs/syntax.html.
type Size string

// Bytes returns the size in bytes.
func (s Size) Bytes() (int64, error) {
	str := string(s)
	if str == "" || len(str) > 14 {
		return 0, invalid("size", str, `must be digits with an optional k, m or g, for example "512k"`)
	}
	mult := int64(1)
	switch str[len(str)-1] {
	case 'k':
		mult, str = 1<<10, str[:len(str)-1]
	case 'm':
		mult, str = 1<<20, str[:len(str)-1]
	case 'g':
		mult, str = 1<<30, str[:len(str)-1]
	}
	n, err := strconv.ParseInt(str, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != str || n > maxSizeBytes/mult {
		return 0, invalid("size", string(s), `must be digits with an optional k, m or g, at most 1 TiB, for example "512k"`)
	}
	return n * mult, nil
}

// Validate checks the syntax and the range.
func (s Size) Validate() error {
	_, err := s.Bytes()
	return err
}

// positive checks that s is a valid size above zero.
func (s Size) positive(what string) error {
	n, err := s.Bytes()
	if err != nil {
		return err
	}
	if n == 0 {
		return invalid(what, string(s), "must be above zero")
	}
	return nil
}

// Buffers is the proxy_buffers value: a count and a size, "32 64k"
// (https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffers).
type Buffers string

// Parse returns the count and the size of one buffer.
func (b Buffers) Parse() (int, Size, error) {
	n, sz, ok := strings.Cut(string(b), " ")
	count, err := strconv.Atoi(n)
	if !ok || err != nil || strconv.Itoa(count) != n || count < 2 || count > maxProxyBuffers {
		return 0, "", invalid("proxy buffers", string(b), fmt.Sprintf(`must be "<count> <size>" with a count of 2 to %d, for example "32 64k"`, maxProxyBuffers))
	}
	if err := Size(sz).positive("proxy buffers"); err != nil {
		return 0, "", err
	}
	return count, Size(sz), nil
}

// Validate checks the syntax and the range.
func (b Buffers) Validate() error {
	_, _, err := b.Parse()
	return err
}

// HTTPVersion is the proxy_http_version value.
type HTTPVersion string

// HTTP versions towards Apache.
const (
	HTTP10 HTTPVersion = "1.0"
	HTTP11 HTTPVersion = "1.1"
)

// Validate reports whether v is a known version.
func (v HTTPVersion) Validate() error {
	if v == HTTP10 || v == HTTP11 {
		return nil
	}
	return invalid("proxy http version", string(v), "must be 1.0 or 1.1")
}

// TuningSettings is the tuning part of one settings layer. Like the rest of
// [Settings], a nil field is inherited. A value that is not set on any
// layer and has no built-in value leaves the nginx default.
type TuningSettings struct {
	// MaxBodySize is the largest request body ("0": no limit); larger
	// requests get 413.
	MaxBodySize *Size `json:"max_body_size,omitempty"`
	// BodyBufferSize is the part of a request body kept in memory; the rest
	// goes to a temporary file.
	BodyBufferSize *Size `json:"body_buffer_size,omitempty"`
	// Requests to Apache (proxy and hybrid mode). Timeouts in seconds.
	ProxyBuffering    *bool        `json:"proxy_buffering,omitempty"`
	ProxyConnTimeout  *int         `json:"proxy_connect_timeout,omitempty"`
	ProxySendTimeout  *int         `json:"proxy_send_timeout,omitempty"`
	ProxyReadTimeout  *int         `json:"proxy_read_timeout,omitempty"`
	ProxyBufferSize   *Size        `json:"proxy_buffer_size,omitempty"`
	ProxyBuffers      *Buffers     `json:"proxy_buffers,omitempty"`
	ProxyBusyBuffers  *Size        `json:"proxy_busy_buffers_size,omitempty"`
	ProxyTempFileSize *Size        `json:"proxy_temp_file_write_size,omitempty"`
	ProxyHTTPVersion  *HTTPVersion `json:"proxy_http_version,omitempty"`
}

func (s TuningSettings) validate() error {
	var errs []error
	if s.MaxBodySize != nil {
		errs = append(errs, s.MaxBodySize.Validate())
	}
	if s.BodyBufferSize != nil {
		errs = append(errs, s.BodyBufferSize.positive(string(FieldBodyBufferSize)))
	}
	errs = append(errs,
		checkInt(FieldProxyConnTimeout, s.ProxyConnTimeout, 1, MaxProxyTimeout),
		checkInt(FieldProxySendTimeout, s.ProxySendTimeout, 1, MaxProxyTimeout),
		checkInt(FieldProxyReadTimeout, s.ProxyReadTimeout, 1, MaxProxyTimeout),
	)
	for _, v := range []struct {
		f Field
		s *Size
	}{{FieldProxyBufferSize, s.ProxyBufferSize}, {FieldProxyBusyBuffers, s.ProxyBusyBuffers}, {FieldProxyTempFileSize, s.ProxyTempFileSize}} {
		if v.s != nil {
			errs = append(errs, v.s.positive(string(v.f)))
		}
	}
	if s.ProxyBuffers != nil {
		errs = append(errs, s.ProxyBuffers.Validate())
	}
	if s.ProxyHTTPVersion != nil {
		errs = append(errs, s.ProxyHTTPVersion.Validate())
	}
	return errors.Join(errs...)
}

func (s TuningSettings) diff(o TuningSettings) []Field {
	var out []Field
	add := func(f Field, same bool) {
		if !same {
			out = append(out, f)
		}
	}
	add(FieldMaxBodySize, eqPtr(s.MaxBodySize, o.MaxBodySize))
	add(FieldBodyBufferSize, eqPtr(s.BodyBufferSize, o.BodyBufferSize))
	add(FieldProxyBuffering, eqPtr(s.ProxyBuffering, o.ProxyBuffering))
	add(FieldProxyConnTimeout, eqPtr(s.ProxyConnTimeout, o.ProxyConnTimeout))
	add(FieldProxySendTimeout, eqPtr(s.ProxySendTimeout, o.ProxySendTimeout))
	add(FieldProxyReadTimeout, eqPtr(s.ProxyReadTimeout, o.ProxyReadTimeout))
	add(FieldProxyBufferSize, eqPtr(s.ProxyBufferSize, o.ProxyBufferSize))
	add(FieldProxyBuffers, eqPtr(s.ProxyBuffers, o.ProxyBuffers))
	add(FieldProxyBusyBuffers, eqPtr(s.ProxyBusyBuffers, o.ProxyBusyBuffers))
	add(FieldProxyTempFileSize, eqPtr(s.ProxyTempFileSize, o.ProxyTempFileSize))
	add(FieldProxyHTTPVersion, eqPtr(s.ProxyHTTPVersion, o.ProxyHTTPVersion))
	return out
}

// Built-in tuning values for a server without Cpnginx (customer,
// 29.11.2026): a body size of 2000m and proxy timeouts of 300 seconds, as
// in Cpnginx; the buffers keep the nginx defaults. HTTP/1.1 towards Apache
// keeps WebSocket working (https://nginx.org/en/docs/http/websocket.html).
const (
	BuiltinMaxBodySize      Size        = "2000m"
	BuiltinProxyBuffering               = true // the nginx default
	BuiltinProxyTimeout                 = 300
	BuiltinProxyHTTPVersion HTTPVersion = HTTP11
)

// TuningEffective is the resolved tuning of a domain. An empty size or
// buffers value means the nginx default. It comes from Resolve: in the zero
// value ProxyBuffering is false, which the generator reads as "inherit
// the server's" for a domain (render.domainTuning).
type TuningEffective struct {
	MaxBodySize       Resolved[Size]
	BodyBufferSize    Resolved[Size]
	ProxyBuffering    Resolved[bool]
	ProxyConnTimeout  Resolved[int]
	ProxySendTimeout  Resolved[int]
	ProxyReadTimeout  Resolved[int]
	ProxyBufferSize   Resolved[Size]
	ProxyBuffers      Resolved[Buffers]
	ProxyBusyBuffers  Resolved[Size]
	ProxyTempFileSize Resolved[Size]
	ProxyHTTPVersion  Resolved[HTTPVersion]
}

func resolveTuning(srv Server, u, d TuningSettings) TuningEffective {
	s := srv.Defaults.TuningSettings
	a := srv.AccessFor
	return TuningEffective{
		MaxBodySize:       pick(a(FieldMaxBodySize), BuiltinMaxBodySize, s.MaxBodySize, u.MaxBodySize, d.MaxBodySize),
		BodyBufferSize:    pick(a(FieldBodyBufferSize), "", s.BodyBufferSize, u.BodyBufferSize, d.BodyBufferSize),
		ProxyBuffering:    pick(a(FieldProxyBuffering), BuiltinProxyBuffering, s.ProxyBuffering, u.ProxyBuffering, d.ProxyBuffering),
		ProxyConnTimeout:  pick(a(FieldProxyConnTimeout), BuiltinProxyTimeout, s.ProxyConnTimeout, u.ProxyConnTimeout, d.ProxyConnTimeout),
		ProxySendTimeout:  pick(a(FieldProxySendTimeout), BuiltinProxyTimeout, s.ProxySendTimeout, u.ProxySendTimeout, d.ProxySendTimeout),
		ProxyReadTimeout:  pick(a(FieldProxyReadTimeout), BuiltinProxyTimeout, s.ProxyReadTimeout, u.ProxyReadTimeout, d.ProxyReadTimeout),
		ProxyBufferSize:   pick(a(FieldProxyBufferSize), "", s.ProxyBufferSize, u.ProxyBufferSize, d.ProxyBufferSize),
		ProxyBuffers:      pick(a(FieldProxyBuffers), "", s.ProxyBuffers, u.ProxyBuffers, d.ProxyBuffers),
		ProxyBusyBuffers:  pick(a(FieldProxyBusyBuffers), "", s.ProxyBusyBuffers, u.ProxyBusyBuffers, d.ProxyBusyBuffers),
		ProxyTempFileSize: pick(a(FieldProxyTempFileSize), "", s.ProxyTempFileSize, u.ProxyTempFileSize, d.ProxyTempFileSize),
		ProxyHTTPVersion:  pick(a(FieldProxyHTTPVersion), BuiltinProxyHTTPVersion, s.ProxyHTTPVersion, u.ProxyHTTPVersion, d.ProxyHTTPVersion),
	}
}

// Validate checks resolved values, for consumers that receive an Effective
// from elsewhere, and the relations between the buffer sizes that nginx
// enforces when it reads the configuration (checkBuffers). The zero
// TuningEffective is accepted.
func (e TuningEffective) Validate() error {
	var t TuningSettings
	str := func(s Size) *Size {
		if s == "" {
			return nil
		}
		return &s
	}
	t.MaxBodySize, t.BodyBufferSize = str(e.MaxBodySize.Value), str(e.BodyBufferSize.Value)
	t.ProxyBufferSize, t.ProxyBusyBuffers, t.ProxyTempFileSize = str(e.ProxyBufferSize.Value), str(e.ProxyBusyBuffers.Value), str(e.ProxyTempFileSize.Value)
	if e.ProxyBuffers.Value != "" {
		t.ProxyBuffers = &e.ProxyBuffers.Value
	}
	if e.ProxyHTTPVersion.Value != "" {
		t.ProxyHTTPVersion = &e.ProxyHTTPVersion.Value
	}
	for _, v := range []struct {
		dst **int
		n   int
	}{{&t.ProxyConnTimeout, e.ProxyConnTimeout.Value}, {&t.ProxySendTimeout, e.ProxySendTimeout.Value}, {&t.ProxyReadTimeout, e.ProxyReadTimeout.Value}} {
		if v.n != 0 {
			n := v.n
			*v.dst = &n
		}
	}
	if err := t.validate(); err != nil {
		return err
	}
	return checkBuffers(t)
}

// Defaults nginx uses for the proxy buffers when they are not set
// (https://nginx.org/en/docs/http/ngx_http_proxy_module.html): one memory
// page for proxy_buffer_size and 8 pages for proxy_buffers. A page is 4k
// on x86_64, the only architecture cPanel supports; on systems with larger
// pages the defaults, and so the outcome of the checks, differ.
const (
	nginxPage        = int64(4 << 10)
	nginxBufferCount = 8
	// maxProxyBufferBytes bounds one proxy buffer and maxProxyBuffersTotal
	// all of them: nginx allocates the buffers for every request. The
	// first also keeps a buffer below proxy_max_temp_file_size (1024m).
	maxProxyBufferBytes  = int64(16 << 20)
	maxProxyBuffersTotal = int64(256 << 20)
)

// checkBuffers checks the relations nginx enforces between the buffer
// sizes when it reads the configuration (ngx_http_proxy_module, the merge
// of the proxy settings), with nginx's defaults for the values that are
// not set: busy and temp-file-write size default to twice the larger of
// proxy_buffer_size and one buffer.
func checkBuffers(t TuningSettings) error {
	bytes := func(s *Size, def int64) int64 {
		if s == nil {
			return def
		}
		n, _ := s.Bytes()
		return n
	}
	show := func(s *Size, n int64) string {
		if s != nil {
			return string(*s)
		}
		return strconv.FormatInt(n, 10) + " bytes"
	}
	count, one := nginxBufferCount, nginxPage
	if t.ProxyBuffers != nil {
		c, sz, _ := t.ProxyBuffers.Parse()
		count, one = c, bytes(&sz, 0)
	}
	bufSize := bytes(t.ProxyBufferSize, nginxPage)
	largest := max(bufSize, one)
	busy := bytes(t.ProxyBusyBuffers, 2*largest)
	temp := bytes(t.ProxyTempFileSize, 2*largest)
	var errs []error
	if bufSize > maxProxyBufferBytes {
		errs = append(errs, invalid(string(FieldProxyBufferSize), show(t.ProxyBufferSize, bufSize), "may be at most 16m"))
	}
	if t.ProxyBuffers != nil && (one > maxProxyBufferBytes || int64(count)*one > maxProxyBuffersTotal) {
		errs = append(errs, invalid(string(FieldProxyBuffers), string(*t.ProxyBuffers), "a buffer may be at most 16m, all of them at most 256m"))
	}
	// What nginx checks; the messages name the setting that was set, or the
	// value nginx derives when it was not.
	name := func(f Field, set bool) string {
		if set {
			return string(f)
		}
		return string(f) + " (nginx default: twice the larger of proxy_buffer_size and one of proxy_buffers)"
	}
	if busy < largest {
		errs = append(errs, invalid(name(FieldProxyBusyBuffers, t.ProxyBusyBuffers != nil), show(t.ProxyBusyBuffers, busy), "must be at least proxy_buffer_size and one of proxy_buffers"))
	}
	if busy > int64(count-1)*one {
		errs = append(errs, invalid(name(FieldProxyBusyBuffers, t.ProxyBusyBuffers != nil), show(t.ProxyBusyBuffers, busy),
			fmt.Sprintf("must be at most the size of proxy_buffers minus one buffer (%d bytes with proxy_buffers %d x %d)", int64(count-1)*one, count, one)))
	}
	if temp < largest {
		errs = append(errs, invalid(name(FieldProxyTempFileSize, t.ProxyTempFileSize != nil), show(t.ProxyTempFileSize, temp), "must be at least proxy_buffer_size and one of proxy_buffers"))
	}
	return errors.Join(errs...)
}

// TLSProtocol is an ssl_protocols value
// (https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols).
type TLSProtocol string

// TLS protocols.
const (
	TLSv1  TLSProtocol = "TLSv1"
	TLSv11 TLSProtocol = "TLSv1.1"
	TLSv12 TLSProtocol = "TLSv1.2"
	TLSv13 TLSProtocol = "TLSv1.3"
)

// Validate reports whether p is a known protocol.
func (p TLSProtocol) Validate() error {
	switch p {
	case TLSv1, TLSv11, TLSv12, TLSv13:
		return nil
	}
	return invalid("ssl protocol", string(p), "must be TLSv1, TLSv1.1, TLSv1.2 or TLSv1.3")
}

// Legacy reports whether p is TLS 1.0 or 1.1, which OpenSSL 3 allows only
// at security level 0.
func (p TLSProtocol) Legacy() bool { return p == TLSv1 || p == TLSv11 }

// ServerTLS holds the TLS settings of the whole server (M-1).
type ServerTLS struct {
	// Protocols is the ssl_protocols list; nil is the built-in TLSv1.2 and
	// TLSv1.3. With TLSv1 or TLSv1.1 the generator also lowers OpenSSL's
	// security level for the whole server (customer, 29.11.2026).
	Protocols *[]TLSProtocol `json:"protocols,omitempty"`
}

// BuiltinTLSProtocols returns the built-in protocol list.
func BuiltinTLSProtocols() []TLSProtocol { return []TLSProtocol{TLSv12, TLSv13} }

// Validate checks every value that is set.
func (t ServerTLS) Validate() error {
	if t.Protocols == nil {
		return nil
	}
	if len(*t.Protocols) == 0 {
		return fmt.Errorf("%w: tls protocols: empty", ErrInvalid)
	}
	return checkList("tls protocols", *t.Protocols, 4)
}

// ProtocolList returns the protocols with the built-in list filled in.
func (t ServerTLS) ProtocolList() []TLSProtocol {
	if t.Protocols == nil {
		return BuiltinTLSProtocols()
	}
	return slices.Clone(*t.Protocols)
}
