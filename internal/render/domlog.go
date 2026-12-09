// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"fmt"
	"path"
	"strings"

	"github.com/fornex/fngx/internal/apply"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// Access logs of cPanel (N-8, docs/domlogs.md).
//
// Apache writes each domain's access log and bytes log through cPanel's
// splitlogs; it does not see the requests nginx answers itself: every
// request in nginx mode, static files in hybrid mode, cache hits, "return"
// and other answers of nginx's own. For those, nginx sends one line per
// request to the datagram socket of "fngx domlog", which hands them to
// splitlogs processes of its own. A request that reached Apache is left
// to Apache's log, so no request is counted twice:
//
//   - the http-level access_log sends a line only when the server block
//     names a log (the "domlog" helper sets the variable) and either the
//     domain is in nginx mode or the request went to no upstream
//     ($upstream_addr is empty: it was answered by nginx or from the
//     cache);
//   - a server block without the variable (default servers, the server's
//     hostname, service subdomains, a blocked domain) sends nothing.
//
// The variable has a default from a map, so a request that ends before
// the rewrite phase (a malformed request) sees an empty value without an
// "uninitialized variable" warning; "set" in a server block overrides it
// (checked with nginx 1.30 on the test server).

// DomLog says where the requests nginx answers itself go (N-8).
type DomLog struct {
	// Socket is the datagram socket of "fngx domlog".
	Socket string
	// Dir is the directory of cPanel's access logs, the --dir of the
	// splitlogs processes. A domain's log is used only when cPanel's data
	// puts it there.
	Dir string
}

// domLogPrefix starts the names of the variables, the log format and the
// syslog tag in the generated set.
const domLogPrefix = product.Name + "_domlog"

// DomLogTag is the syslog tag of nginx's lines for the access logs.
const DomLogTag = domLogPrefix

// bytesLogSuffix is the suffix of the bytes log in cPanel's data
// (customlog of the virtual host, observed with cPanel 134) and of
// Apache's splitlogs --suffix in httpd.conf.
const bytesLogSuffix = "-bytes_log"

// DomLogMainData is the http-level part of the access logs of cPanel
// (N-8): the variables, the log format and the access_log line. Prefix
// starts every name: the variable ${Prefix} holds the log name of the
// server block, ${Prefix}_all is "1" in nginx mode; the format and the
// syslog tag are Prefix itself.
type DomLogMainData struct {
	Prefix Arg
	// Socket is the "server" of the syslog access log.
	Socket Arg
}

// DomLogData is the server-level part (N-8). Use the "domlog" helper
// first in the server block: it sets ${Prefix} to Name and, when All,
// ${Prefix}_all to 1 (nginx mode: every request is logged).
type DomLogData struct {
	Prefix Arg
	// Name is the domain's log name: its access log is Dir/Name (and
	// Name-ssl_log over HTTPS), its bytes log Dir/Name-bytes_log.
	Name Arg
	All  bool
}

func checkDomLog(d *DomLog) error {
	if d == nil {
		return nil
	}
	if err := checkPath("domlog socket", d.Socket); err != nil {
		return err
	}
	return checkPath("domlog directory", d.Dir)
}

func buildDomLogMain(s *Server) *DomLogMainData {
	if s.DomLog == nil {
		return nil
	}
	return &DomLogMainData{
		Prefix: mustArg("domlog prefix", domLogPrefix),
		Socket: mustArg("domlog socket", s.DomLog.Socket),
	}
}

// domLogName returns the log name of d: the name of its access log in
// cPanel's data, when the server logs requests and that log and the bytes
// log are where splitlogs writes them (Dir/<name>, Dir/<name>-bytes_log).
// It returns "" and a reason otherwise; the reason is empty when the
// server does not log or the domain is blocked.
func domLogName(s *Server, d *Domain) (string, string) {
	if s.DomLog == nil || d.Settings.State.Blocked {
		return "", ""
	}
	if d.AccessLog == "" {
		return "", "cPanel's data names no access log for it"
	}
	name := path.Base(d.AccessLog)
	if path.Dir(d.AccessLog) != s.DomLog.Dir || d.BytesLog != d.AccessLog+bytesLogSuffix {
		return "", fmt.Sprintf("its access log %q and bytes log %q are not %s/<name> and %s/<name>%s",
			d.AccessLog, d.BytesLog, s.DomLog.Dir, s.DomLog.Dir, bytesLogSuffix)
	}
	if _, err := model.ParseDomain(name); err != nil || strings.ToLower(name) != name {
		return "", fmt.Sprintf("its access log name %q is not a domain name", name)
	}
	return name, ""
}

func buildDomLog(s *Server, d *Domain) *DomLogData {
	name, _ := domLogName(s, d)
	if name == "" {
		return nil
	}
	return &DomLogData{
		Prefix: mustArg("domlog prefix", domLogPrefix),
		Name:   mustArg("domlog name", name),
		All:    d.Settings.Mode.Value == model.ModeNginx,
	}
}

// domLogWarning returns a warning when the server logs requests but d's
// requests do not reach its access log: cPanel's data does not fit, or
// the mode template does not set the log name with the "domlog" helper
// before any other rewrite directive of a server block of the domain's
// own (not of its cPanel service subdomains). vhost is the rendered vhost
// file.
func domLogWarning(s *Server, d *Domain, vhost []byte) string {
	name, why := domLogName(s, d)
	if why != "" {
		return fmt.Sprintf("domain %q: nginx does not write the requests it answers itself into cPanel's access log: %s", d.Name, why)
	}
	if name == "" {
		return ""
	}
	stmts, servers, err := scanConf(string(vhost))
	if err != nil {
		return fmt.Sprintf("domain %q: cannot check the access log variable: %v", d.Name, err)
	}
	service := map[string]bool{}
	for _, n := range d.ServiceSubdomains {
		service[string(n)] = true
	}
	for b := range servers {
		if service[serverName(stmts, b)] {
			// cPanel's service subdomains go to Apache, which logs them.
			continue
		}
		if !setsDomLogFirst(stmts, b, name) {
			return fmt.Sprintf("domain %q: server block %d of the %s template does not set $%s first (use the \"domlog\" helper, docs/templates.md): nginx does not write the requests it answers itself into cPanel's access log",
				d.Name, b+1, d.Settings.Mode.Value, domLogPrefix)
		}
	}
	return ""
}

// serverName returns the first name of server_name in server block
// number block, or "".
func serverName(stmts []confStmt, block int) string {
	for _, st := range stmts {
		if st.block == block && st.depth == 1 && len(st.words) > 1 && st.words[0] == "server_name" {
			return st.words[1]
		}
	}
	return ""
}

// vhostData returns the vhost file of the unit of domain d.
func vhostData(u apply.Unit, d model.Domain) []byte {
	for _, f := range u.Files {
		if f.Path == vhostPath(d) {
			return f.Data
		}
	}
	return nil
}

// earlyDirectives may answer a request in the server's rewrite phase, or
// include a file that does ("return" in an "if" block of the firewall).
// The rewrite module runs the server level's directives in order, so the
// "set" of the log name must come before all of them.
var earlyDirectives = map[string]bool{"set": true, "return": true, "rewrite": true, "break": true, "include": true}

// setsDomLogFirst reports whether server block number block sets the log
// variable to name at server level before any directive of
// earlyDirectives at server level, including those in its "if" blocks
// (which share the server level's owner in scanConf).
func setsDomLogFirst(stmts []confStmt, block int, name string) bool {
	owner, found := 0, false
	for _, st := range stmts {
		if st.block == block && st.depth == 1 {
			owner, found = st.owner, true
			break
		}
	}
	if !found {
		return false
	}
	for _, st := range stmts {
		if st.block != block || st.owner != owner || len(st.words) == 0 {
			continue
		}
		w := st.words
		if st.depth == 1 && w[0] == "set" && len(w) == 3 && w[1] == "$"+domLogPrefix && w[2] == name {
			return true
		}
		if earlyDirectives[w[0]] {
			return false
		}
	}
	return false
}
