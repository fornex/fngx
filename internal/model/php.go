// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// PHP-FPM settings of domains in nginx mode (section 6 of the
// requirements). docs/php-fpm.md describes them and the pool file they
// produce.
//
// php.ini values are set on the three layers (PHP-3). There are two lists:
//
//   - "php_admin_ini" is the admin's: any directive, written to the pool as
//     php_admin_value, which the site cannot change with ini_set.
//   - "php_ini" is open to the client, but only for the directives the
//     server allows ([ServerPHP.ClientINI], decision 37 of the
//     requirements). It is written as php_value.
//
// Unlike the other settings, the lists are merged per directive: a
// directive set on the domain overrides the same directive set for the
// user or the server, and the directives set only above are kept. A
// directive the admin sets is not taken from the client list.
//
// The pool parameters (PHP-5) are ordinary settings with an access level
// each; they are the admin's by default.

// PHP fields. Each equals the JSON key in settings files.
const (
	FieldPHPINI          Field = "php_ini"             // PHP-3, client list
	FieldPHPAdminINI     Field = "php_admin_ini"       // PHP-3, admin list
	FieldFPMMaxChildren  Field = "fpm_max_children"    // PHP-5: pm.max_children
	FieldFPMMaxRequests  Field = "fpm_max_requests"    // PHP-5: pm.max_requests
	FieldFPMIdleTimeout  Field = "fpm_idle_timeout"    // PHP-5: pm.process_idle_timeout, seconds
	FieldFPMReqTimeout   Field = "fpm_request_timeout" // PHP-5: request_terminate_timeout, seconds
	FieldFCGIReadTimeout Field = "fcgi_read_timeout"   // PHP-5: nginx fastcgi_read_timeout, seconds
)

func phpFields() []Field {
	return []Field{
		FieldPHPINI, FieldPHPAdminINI, FieldFPMMaxChildren, FieldFPMMaxRequests,
		FieldFPMIdleTimeout, FieldFPMReqTimeout, FieldFCGIReadTimeout,
	}
}

// phpAccess is the built-in access level of the PHP fields: the client
// list is the client's, the rest the admin's. ok is false for other
// fields.
func phpAccess(f Field) (a Access, ok bool) {
	switch f {
	case FieldPHPINI:
		return AccessClient, true
	case FieldPHPAdminINI, FieldFPMMaxChildren, FieldFPMMaxRequests,
		FieldFPMIdleTimeout, FieldFPMReqTimeout, FieldFCGIReadTimeout:
		return AccessAdmin, true
	}
	return "", false
}

// Limits of PHP values.
const (
	MaxINIEntries      = 200
	maxININameLen      = 128
	MaxINIValueLen     = 1024
	MaxFPMChildren     = 1000
	MaxFPMRequests     = 1000000
	MaxFPMTimeout      = 86400
	maxClientININames  = 200
	minFCGIReadTimeout = 1
)

// ININame is the name of a php.ini directive ("memory_limit",
// "session.save_path", "SMTP"). It is checked for its characters only;
// whether PHP knows the directive is up to PHP.
type ININame string

// Validate accepts 1 to 128 characters of A-Z, a-z, 0-9, '_' and '.',
// starting with a letter.
func (n ININame) Validate() error {
	s := string(n)
	if s == "" || len(s) > maxININameLen {
		return invalid("php.ini directive", s, fmt.Sprintf("must be 1 to %d characters", maxININameLen))
	}
	if !isLetter(s[0]) {
		return invalid("php.ini directive", s, "must start with a letter")
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; !isLetter(c) && !isDigit(c) && c != '_' && c != '.' {
			return invalid("php.ini directive", s, "only A-Z, a-z, 0-9, '_' and '.' allowed")
		}
	}
	return nil
}

func isLetter(c byte) bool { return isLower(c) || c >= 'A' && c <= 'Z' }

// INIEntry is one php.ini directive and its value, written "name=value"
// ("memory_limit=256M"). The value may be empty. It is written to the
// pool file unquoted, as in php.ini, so that expressions such as
// "E_ALL & ~E_NOTICE" keep working (an empty value is written as "").
// The value may therefore hold printable ASCII except the characters that
// the ini parser treats specially outside an expression: quotes, '\',
// '$' ("${...}" is a variable), ';' (a comment), '=', braces and brackets
// (https://www.php.net/manual/en/function.parse-ini-file.php).
type INIEntry string

// Split returns the directive name and the value.
func (e INIEntry) Split() (ININame, string) {
	n, v, _ := strings.Cut(string(e), "=")
	return ININame(n), v
}

// Validate checks the name and the value.
func (e INIEntry) Validate() error {
	s := string(e)
	if !strings.Contains(s, "=") {
		return invalid("php.ini entry", s, `must be "name=value"`)
	}
	n, v := e.Split()
	if err := n.Validate(); err != nil {
		return err
	}
	if len(v) > MaxINIValueLen {
		return invalid("php.ini value of "+string(n), v, fmt.Sprintf("longer than %d characters", MaxINIValueLen))
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x20 || c > 0x7e || strings.IndexByte(iniForbidden, c) >= 0 {
			return invalid("php.ini value of "+string(n), v, "only printable ASCII without "+iniForbidden+" allowed")
		}
	}
	return nil
}

// iniForbidden are the characters an INIEntry value may not hold.
const iniForbidden = `"'\$;={}[]`

// checkINIList validates a list and refuses the same directive twice.
func checkINIList(f Field, list []INIEntry) error {
	if len(list) > MaxINIEntries {
		return fmt.Errorf("%w: %s: more than %d entries", ErrInvalid, f, MaxINIEntries)
	}
	seen := make(map[ININame]bool, len(list))
	var errs []error
	for _, e := range list {
		if err := e.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		n, _ := e.Split()
		if seen[n] {
			errs = append(errs, fmt.Errorf("%w: %s: directive %s set twice", ErrInvalid, f, quote(string(n))))
		}
		seen[n] = true
	}
	return errors.Join(errs...)
}

// PHPSettings is the PHP part of one settings layer. A nil field is
// inherited; for the two lists, see the package comment above.
type PHPSettings struct {
	INI      *[]INIEntry `json:"php_ini,omitempty"`
	AdminINI *[]INIEntry `json:"php_admin_ini,omitempty"`
	// MaxChildren is the largest number of PHP processes of the domain.
	MaxChildren *int `json:"fpm_max_children,omitempty"`
	// MaxRequests restarts a process after this many requests; 0 never.
	MaxRequests *int `json:"fpm_max_requests,omitempty"`
	// IdleTimeout stops a process idle for this many seconds.
	IdleTimeout *int `json:"fpm_idle_timeout,omitempty"`
	// RequestTimeout kills a request running longer, in seconds; 0 never.
	RequestTimeout *int `json:"fpm_request_timeout,omitempty"`
	// FCGIReadTimeout is how long nginx waits for PHP-FPM to answer, in
	// seconds.
	FCGIReadTimeout *int `json:"fcgi_read_timeout,omitempty"`
}

func (s PHPSettings) validate() error {
	errs := []error{
		checkInt(FieldFPMMaxChildren, s.MaxChildren, 1, MaxFPMChildren),
		checkInt(FieldFPMMaxRequests, s.MaxRequests, 0, MaxFPMRequests),
		checkInt(FieldFPMIdleTimeout, s.IdleTimeout, 1, MaxFPMTimeout),
		checkInt(FieldFPMReqTimeout, s.RequestTimeout, 0, MaxFPMTimeout),
		checkInt(FieldFCGIReadTimeout, s.FCGIReadTimeout, minFCGIReadTimeout, MaxFPMTimeout),
	}
	if s.INI != nil {
		errs = append(errs, checkINIList(FieldPHPINI, *s.INI))
	}
	if s.AdminINI != nil {
		errs = append(errs, checkINIList(FieldPHPAdminINI, *s.AdminINI))
	}
	return errors.Join(errs...)
}

func (s PHPSettings) diff(o PHPSettings) []Field {
	var out []Field
	add := func(f Field, same bool) {
		if !same {
			out = append(out, f)
		}
	}
	add(FieldPHPINI, eqList(s.INI, o.INI))
	add(FieldPHPAdminINI, eqList(s.AdminINI, o.AdminINI))
	add(FieldFPMMaxChildren, eqPtr(s.MaxChildren, o.MaxChildren))
	add(FieldFPMMaxRequests, eqPtr(s.MaxRequests, o.MaxRequests))
	add(FieldFPMIdleTimeout, eqPtr(s.IdleTimeout, o.IdleTimeout))
	add(FieldFPMReqTimeout, eqPtr(s.RequestTimeout, o.RequestTimeout))
	add(FieldFCGIReadTimeout, eqPtr(s.FCGIReadTimeout, o.FCGIReadTimeout))
	return out
}

// Built-in pool values. MaxChildren, MaxRequests and IdleTimeout are the
// defaults cPanel documents for its own pools ("Configuration Values of
// PHP-FPM",
// https://docs.cpanel.net/knowledge-base/php-fpm/configuration-values-of-php-fpm/:
// pm_max_children 5, pm_max_requests 20, pm_process_idle_timeout 10).
// RequestTimeout 0 is the PHP-FPM default (no limit); cPanel does not set
// it. FCGIReadTimeout 60 is the nginx default of fastcgi_read_timeout
// (https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_read_timeout).
const (
	BuiltinFPMMaxChildren  = 5
	BuiltinFPMMaxRequests  = 20
	BuiltinFPMIdleTimeout  = 10
	BuiltinFPMReqTimeout   = 0
	BuiltinFCGIReadTimeout = 60
)

// PHPEffective is the resolved PHP settings of a domain.
type PHPEffective struct {
	// AdminINI and INI are the merged lists, sorted by directive name.
	// INI holds only directives the server lets the client set that the
	// admin list does not set.
	AdminINI        []INIEntry
	INI             []INIEntry
	MaxChildren     Resolved[int]
	MaxRequests     Resolved[int]
	IdleTimeout     Resolved[int]
	RequestTimeout  Resolved[int]
	FCGIReadTimeout Resolved[int]
}

// mergeINI merges the lists of the layers the access level lets through,
// later layers overriding earlier ones per directive. keep, when not nil,
// filters the entries of the user and domain layers.
func mergeINI(a Access, srv, usr, dom *[]INIEntry, keep func(ININame) bool) map[ININame]string {
	out := map[ININame]string{}
	add := func(l *[]INIEntry, filter bool) {
		if l == nil {
			return
		}
		for _, e := range *l {
			n, v := e.Split()
			if filter && keep != nil && !keep(n) {
				continue
			}
			out[n] = v
		}
	}
	add(srv, false)
	if a == AccessAdmin || a == AccessClient {
		add(usr, true)
		add(dom, true)
	}
	return out
}

func sortedINI(m map[ININame]string) []INIEntry {
	out := make([]INIEntry, 0, len(m))
	for n, v := range m {
		out = append(out, INIEntry(string(n)+"="+v))
	}
	slices.Sort(out)
	return out
}

func resolvePHP(srv Server, u, d PHPSettings) PHPEffective {
	s := srv.Defaults.PHPSettings
	a := srv.AccessFor
	admin := mergeINI(a(FieldPHPAdminINI), s.AdminINI, u.AdminINI, d.AdminINI, nil)
	allowed := srv.PHP.ClientININames()
	client := mergeINI(a(FieldPHPINI), s.INI, u.INI, d.INI, func(n ININame) bool { return allowed[n] })
	for n := range admin {
		delete(client, n)
	}
	return PHPEffective{
		AdminINI:        sortedINI(admin),
		INI:             sortedINI(client),
		MaxChildren:     pick(a(FieldFPMMaxChildren), BuiltinFPMMaxChildren, s.MaxChildren, u.MaxChildren, d.MaxChildren),
		MaxRequests:     pick(a(FieldFPMMaxRequests), BuiltinFPMMaxRequests, s.MaxRequests, u.MaxRequests, d.MaxRequests),
		IdleTimeout:     pick(a(FieldFPMIdleTimeout), BuiltinFPMIdleTimeout, s.IdleTimeout, u.IdleTimeout, d.IdleTimeout),
		RequestTimeout:  pick(a(FieldFPMReqTimeout), BuiltinFPMReqTimeout, s.RequestTimeout, u.RequestTimeout, d.RequestTimeout),
		FCGIReadTimeout: pick(a(FieldFCGIReadTimeout), BuiltinFCGIReadTimeout, s.FCGIReadTimeout, u.FCGIReadTimeout, d.FCGIReadTimeout),
	}
}

// Validate checks resolved values, for consumers that receive an
// Effective from elsewhere (the pool generator checks again).
func (e PHPEffective) Validate() error {
	return PHPSettings{
		INI: &e.INI, AdminINI: &e.AdminINI,
		MaxChildren: &e.MaxChildren.Value, MaxRequests: &e.MaxRequests.Value,
		IdleTimeout: &e.IdleTimeout.Value, RequestTimeout: &e.RequestTimeout.Value,
		FCGIReadTimeout: &e.FCGIReadTimeout.Value,
	}.validate()
}

// clientMayChangePHP refuses client entries for directives the server
// does not let the client set (PHP-3, decision 37). An entry the layer
// already holds unchanged may stay: the admin wrote it, or took the
// directive off the client's list later, and the client's change of
// another directive keeps it.
func clientMayChangePHP(srv Server, f Field, before, after Settings) bool {
	if f != FieldPHPINI || after.INI == nil {
		return true
	}
	allowed := srv.PHP.ClientININames()
	for _, e := range *after.INI {
		if n, _ := e.Split(); !allowed[n] && (before.INI == nil || !slices.Contains(*before.INI, e)) {
			return false
		}
	}
	return true
}

// ServerPHP holds the PHP settings that exist only on the server.
type ServerPHP struct {
	// ClientINI lists the php.ini directives the client may set in
	// "php_ini" (decision 37); nil is the built-in list, an empty list
	// is none.
	ClientINI *[]ININame `json:"client_ini,omitempty"`
}

// checkPHPAccess keeps the admin list the admin's (PHP-3, decision 37): its
// entries are not filtered, so client access would let a client set any
// php_admin_value.
func checkPHPAccess(s Server) error {
	if s.Access[FieldPHPAdminINI] == AccessClient {
		return invalid("access", string(FieldPHPAdminINI), "the admin php.ini list cannot be given to clients; put the directive on php.client_ini instead")
	}
	return nil
}

// Validate checks every value that is set.
func (p ServerPHP) Validate() error {
	if p.ClientINI != nil {
		return checkList("client_ini", *p.ClientINI, maxClientININames)
	}
	return nil
}

// BuiltinClientINI returns the built-in list of php.ini directives the
// client may set (developer's proposal; decision 37 leaves the list to the
// admin). They change how the client's own scripts run and are all
// changeable per directory in PHP (PHP_INI_PERDIR or PHP_INI_ALL in
// https://www.php.net/manual/en/ini.list.php); none of them reaches beyond
// the client's own site.
func BuiltinClientINI() []ININame {
	return []ININame{
		"date.timezone", "default_charset", "display_errors", "error_reporting",
		"max_execution_time", "max_input_time", "max_input_vars", "memory_limit",
		"output_buffering", "post_max_size", "session.gc_maxlifetime",
		"short_open_tag", "upload_max_filesize", "zlib.output_compression",
	}
}

// ClientININames returns the effective client list as a set.
func (p ServerPHP) ClientININames() map[ININame]bool {
	list := BuiltinClientINI()
	if p.ClientINI != nil {
		list = *p.ClientINI
	}
	out := make(map[ININame]bool, len(list))
	for _, n := range list {
		out[n] = true
	}
	return out
}
