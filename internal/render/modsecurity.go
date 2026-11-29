// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"fmt"
	"regexp"
	"strings"
	"text/template"

	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// ModSecurity 3 with the OWASP CRS (S-1 to S-4). Its configuration lives in
// files of its own:
//
//	modsecurity/http.conf          http level, common: the base settings,
//	                               the CRS setup, the CRS rules and the
//	                               rules removed for every domain
//	domains/<d>/modsecurity.conf   server level, per domain: "modsecurity
//	                               on", the engine mode and the domain's
//	                               removed rules
//
// The main file loads the module and includes modsecurity/http.conf only
// while the server allows ModSecurity and a rule set is installed
// (Server.ModSec); otherwise nothing of ModSecurity is generated (S-3) and
// domains that switched it on render without it. The CRS files themselves
// are outside the generated set (internal/modsec). docs/modsecurity.md
// describes the settings; the templates are built-in only.

// modsecTemplates are the built-in ModSecurity templates.
var modsecTemplates = template.Must(template.New("modsecurity").Funcs(funcs()).Option("missingkey=error").
	ParseFS(builtinFS, builtinDir+"/modsecurity/*.tmpl"))

// modsecHTTPFile is the common http-level ModSecurity file.
const modsecHTTPFile = "modsecurity/http.conf"

func modsecDomainPath(d model.Domain) string { return domainDir(d) + "/modsecurity.conf" }

// ModSecModuleName is the file name of the connector module that
// build/nginx installs into nginx's modules directory.
const ModSecModuleName = "ngx_http_modsecurity_module.so"

// ModSecInput says where the parts of ModSecurity are on the server. The
// pipeline sets it only when all of them exist.
type ModSecInput struct {
	// Module is the absolute path of the connector module (load_module).
	Module string
	// CRS is the absolute directory of the active OWASP CRS release
	// (internal/modsec); its rules/*.conf are included. It must be the
	// versioned directory, so that a new release changes the text.
	CRS string
	// CRSVersion is the release, "X.Y.Z".
	CRSVersion string
	// AuditLog is the absolute path of the audit log (decision 44). Its
	// directory must exist: nginx -t fails otherwise.
	AuditLog string
}

// maxModSecPath bounds the paths printed into the rules string.
const maxModSecPath = 512

var crsVersionRe = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)

func (m *ModSecInput) validate() error {
	if m == nil {
		return nil
	}
	if !crsVersionRe.MatchString(m.CRSVersion) {
		return fmt.Errorf("modsecurity: CRS version %q: want X.Y.Z", m.CRSVersion)
	}
	for _, p := range []struct{ what, p string }{{"module", m.Module}, {"CRS", m.CRS}, {"audit log", m.AuditLog}} {
		if err := checkPath("modsecurity "+p.what, p.p); err != nil {
			return err
		}
		// Keeps the rules string below nginx's parameter limit.
		if len(p.p) > maxModSecPath {
			return fmt.Errorf("modsecurity %s %q: longer than %d bytes", p.what, p.p, maxModSecPath)
		}
	}
	return nil
}

// modsecActive reports whether the server generates ModSecurity at all.
func modsecActive(s *Server) bool { return s.ModSec != nil && s.ModSecurity.Allowed() }

// modsecOn reports whether domain d gets ModSecurity.
func modsecOn(s *Server, d *Domain) bool { return modsecActive(s) && d.Settings.ModSecurity.On.Value }

// ModSecRuleIDs are the IDs of the generator's own rules in
// modsecurity/http.conf, from the range 1 to 99,999 that the CRS leaves
// for local rules (https://coreruleset.org/docs/5-development/5-4-rule_ids/
// is the CRS's ID policy; assumption: the admin uses no other rules with
// these IDs).
type ModSecRuleIDs struct {
	XML, JSON, BodyError, Multipart int
}

// ModSecHTTPData is the root of modsecurity/http.conf; Rules is the
// ModSecurity text from ModSecRulesData. Removed are the rules removed for
// every domain, in groups of at most removedPerDirective.
type ModSecHTTPData struct {
	Product Arg
	Rules   string
	Removed [][]Arg
}

// ModSecRulesData is the root of the ModSecurity text inside
// modsecurity/http.conf.
type ModSecRulesData struct {
	IDs           ModSecRuleIDs
	AuditLog      *Arg // nil: no audit log
	CRSVersion    Arg
	SetupVersion  Arg // tx.crs_setup_version
	CRSRules      Arg // <CRS>/rules/*.conf
	ParanoiaLevel int
	// InboundThreshold and OutboundThreshold are the anomaly score
	// thresholds.
	InboundThreshold, OutboundThreshold int
}

// ModSecDomainData is the root of domains/<d>/modsecurity.conf.
type ModSecDomainData struct {
	Product Arg
	Domain  Arg
	Engine  Arg // On or DetectionOnly
	// Removed are the domain's removed rules, in groups of at most
	// removedPerDirective.
	Removed [][]Arg
}

// removedPerDirective bounds the rule IDs of one "modsecurity_rules"
// string: at most 20 bytes each (a range of two 9-digit IDs and a space),
// so a group stays far below nginx's limit of 4096 bytes for one parameter
// (NGX_CONF_BUFFER in src/core/ngx_conf_file.c).
const removedPerDirective = 50

// maxModSecString is the longest "modsecurity_rules" string the generator
// writes, with room left below nginx's 4096 bytes.
const maxModSecString = 3900

// ruleGroups returns ids as arguments in groups of removedPerDirective.
func ruleGroups(ids []model.RuleID) [][]Arg {
	var out [][]Arg
	for i := 0; i < len(ids); i += removedPerDirective {
		end := min(i+removedPerDirective, len(ids))
		g := make([]Arg, 0, end-i)
		for _, id := range ids[i:end] {
			g = append(g, mustArg("rule id", string(id)))
		}
		out = append(out, g)
	}
	return out
}

func execModSec(name string, data any) (string, error) {
	var b strings.Builder
	if err := modsecTemplates.ExecuteTemplate(&b, name, data); err != nil {
		return "", fmt.Errorf("render: modsecurity %s: %w", name, err)
	}
	return b.String(), nil
}

// modsecRules returns the ModSecurity text of modsecurity/http.conf.
func modsecRules(s *Server) (string, error) {
	v := s.ModSecurity.Values()
	m := s.ModSec
	data := ModSecRulesData{
		IDs:          ModSecRuleIDs{XML: 10001, JSON: 10002, BodyError: 10003, Multipart: 10004},
		CRSVersion:   mustArg("CRS version", m.CRSVersion),
		SetupVersion: mustArg("CRS setup version", strings.ReplaceAll(m.CRSVersion, ".", "")),
		// The CRS directory passed checkPath; "*" is a glob for Include.
		CRSRules:          rawArg(m.CRS + "/rules/*.conf"),
		ParanoiaLevel:     v.ParanoiaLevel,
		InboundThreshold:  v.InboundThreshold,
		OutboundThreshold: v.OutboundThreshold,
	}
	if v.AuditLog {
		data.AuditLog = argPtr(mustArg("audit log", m.AuditLog))
	}
	text, err := execModSec("rules.tmpl", data)
	if err != nil {
		return "", err
	}
	// The text goes into one single-quoted nginx string. nginx ends it at
	// the next unescaped quote and treats '\' as an escape there, so
	// neither may occur (N-6). The template and the checked values never
	// produce them; this keeps a later edit from breaking that silently.
	if strings.ContainsAny(text, `'\`) {
		return "", fmt.Errorf("render: modsecurity rules contain a quote or a backslash")
	}
	if len(text) > maxModSecString {
		return "", fmt.Errorf("render: modsecurity rules are %d bytes, longer than %d (shorter paths are needed)", len(text), maxModSecString)
	}
	return text, nil
}

// buildModSecHTTP returns the common file modsecurity/http.conf, or nil
// when ModSecurity is not generated.
func buildModSecHTTP(s *Server) ([]byte, error) {
	if !modsecActive(s) {
		return nil, nil
	}
	rules, err := modsecRules(s)
	if err != nil {
		return nil, err
	}
	text, err := execModSec("http.conf.tmpl", ModSecHTTPData{
		Product: mustArg("product", product.Name), Rules: rules,
		Removed: ruleGroups(model.ModSecRemoved(s.ModSecurity.Values().RemovedRules, nil)),
	})
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

// buildModSecDomain returns the ModSecurity file of a domain and its
// include path, or nothing when the domain does not get ModSecurity.
func buildModSecDomain(s *Server, d *Domain) ([]includeFile, *Arg, error) {
	if !modsecOn(s, d) {
		return nil, nil, nil
	}
	m := d.Settings.ModSecurity
	engine := "On"
	if m.Engine.Value == model.ModSecDetectionOnly {
		engine = "DetectionOnly"
	}
	text, err := execModSec("domain.conf.tmpl", ModSecDomainData{
		Product: mustArg("product", product.Name),
		Domain:  mustArg("domain", string(d.Name)),
		Engine:  mustArg("engine", engine),
		Removed: ruleGroups(model.ModSecRemoved(nil, m.RemovedRules.Value)),
	})
	if err != nil {
		return nil, nil, err
	}
	p := modsecDomainPath(d.Name)
	return []includeFile{{p, text}}, argPtr(mustArg("include", p)), nil
}

// checkModSecIncluded refuses a vhost whose template left out the
// ModSecurity include of a domain that has ModSecurity on: a custom
// template (T-3) written before ModSecurity would otherwise leave the
// domain unprotected without a word. Every top-level server block must
// include the file at server level (the "modsecurity" helper).
func checkModSecIncluded(out []byte, v *VhostData) error {
	if len(v.Servers) == 0 || v.Servers[0].ModSecurity == nil {
		return nil
	}
	inc := v.Servers[0].ModSecurity.String()
	stmts, servers, err := scanConf(string(out))
	if err != nil {
		return fmt.Errorf("cannot check the ModSecurity include: %w", err)
	}
	for b := range servers {
		found := false
		for _, st := range stmts {
			if st.block == b && st.depth == 1 && len(st.words) == 2 && st.words[0] == "include" && st.words[1] == inc {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("server block %d does not include the ModSecurity file %s at server level (use the \"modsecurity\" helper, docs/templates.md)", b+1, inc)
		}
	}
	return nil
}

// ModSecCheckConfig returns a minimal nginx configuration that loads the
// module and the rules of s, for checking a rule set with "nginx -t"
// before it is activated (S-1): a release that libmodsecurity cannot load
// is never switched on. prefix is an absolute directory for the PID file;
// the configuration listens on nothing.
func ModSecCheckConfig(s *Server, prefix string) ([]byte, error) {
	if s.ModSec == nil {
		return nil, fmt.Errorf("render: modsecurity: no input")
	}
	if err := s.ModSec.validate(); err != nil {
		return nil, fmt.Errorf("render: %w", err)
	}
	if err := checkPath("prefix", prefix); err != nil {
		return nil, fmt.Errorf("render: %w", err)
	}
	if err := s.ModSecurity.Validate(); err != nil {
		return nil, fmt.Errorf("render: %w", err)
	}
	rules, err := modsecRules(s)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "load_module %s;\npid %s/nginx.pid;\nerror_log stderr;\nevents {}\nhttp {\n    modsecurity on;\n    modsecurity_rules '\n%s';\n",
		mustArg("module", s.ModSec.Module), mustArg("prefix", prefix), rules)
	for _, g := range ruleGroups(model.ModSecRemoved(s.ModSecurity.Values().RemovedRules, nil)) {
		b.WriteString("    modsecurity_rules 'SecRuleRemoveById")
		for _, id := range g {
			b.WriteString(" " + id.String())
		}
		b.WriteString("';\n")
	}
	b.WriteString("}\n")
	return []byte(b.String()), nil
}
