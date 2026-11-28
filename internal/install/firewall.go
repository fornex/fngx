// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bufio"
	"bytes"
	"context"
	"strconv"
	"strings"
)

// Decision 30 (U-17): Apache's internal ports must not be reachable from
// outside, or a request can bypass nginx, including a blocked domain's
// "return 444". The server's firewall closes them; the installer only
// checks and warns. It never changes firewall rules.

// unitActive reports whether "systemctl is-active" prints "active".
func unitActive(ctx context.Context, sys System, unit string) bool {
	out, _ := sys.Run(ctx, "systemctl", "is-active", "--", unit) // non-zero exit when inactive
	return strings.TrimSpace(string(out)) == "active"
}

// parseCSFConf reads KEY = "value" lines of csf.conf.
func parseCSFConf(data []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		m[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return m
}

// csfListHas reports whether a CSF port list ("20,21,80,49152:65534")
// contains port.
func csfListHas(list string, port uint16) bool {
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		lo, hi, isRange := strings.Cut(item, ":")
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(hi, 10, 16); err != nil {
				continue
			}
		}
		if uint64(port) >= a && uint64(port) <= b {
			return true
		}
	}
	return false
}

// openRules finds rules in "iptables -S" output that accept the ports from
// any source in the chains that decide on incoming traffic under CSF
// (INPUT and CSF's ALLOWIN): a rule without matches (the test server has
// "-A ALLOWIN -j ACCEPT", HANDOFF U-17), a rule for a whole interface
// other than lo, or a TCP rule whose --dport/--dports covers a port. Rules
// limited to a source address (-s) are left out: they open the port to
// that source only. Other chains and matches are not followed.
func openRules(data []byte, ports []uint16) []string {
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "-A" || (f[1] != "INPUT" && f[1] != "ALLOWIN") || f[len(f)-2] != "-j" || f[len(f)-1] != "ACCEPT" {
			continue
		}
		opts := map[string]string{}
		negated := false
		for i := 2; i < len(f)-2; i++ {
			if f[i] == "!" {
				negated = true
				continue
			}
			if strings.HasPrefix(f[i], "-") && i+1 < len(f)-2 && !strings.HasPrefix(f[i+1], "-") {
				opts[f[i]] = f[i+1]
				if negated {
					opts[f[i]] = "!" + f[i+1]
				}
				negated = false
				i++
				continue
			}
			opts[f[i]] = ""
			negated = false
		}
		if _, ok := opts["-s"]; ok {
			continue
		}
		dport, hasDport := opts["--dport"]
		dports, hasDports := opts["--dports"]
		if !hasDport && !hasDports {
			// Reported when nothing but the protocol (TCP or any) or an
			// interface other than lo restricts it.
			all := true
			for k, v := range opts {
				switch k {
				case "-i":
					all = all && v != "lo"
				case "-p":
					all = all && (v == "tcp" || v == "all")
				case "-m":
				default:
					all = false
				}
			}
			if all {
				out = append(out, strings.TrimSpace(line))
			}
			continue
		}
		list := strings.ReplaceAll(dport+","+dports, ",,", ",")
		for _, port := range ports {
			if csfListHas(list, port) {
				out = append(out, strings.TrimSpace(line))
				break
			}
		}
	}
	return out
}

// checkFirewall checks that the given Apache ports are closed from outside.
func checkFirewall(ctx context.Context, sys System, p Paths, ports ...uint16) Findings {
	var f Findings
	const fix = "close Apache's ports in the server firewall (decision 30); the installer does not change firewall rules"
	if exists(sys, p.CSFConf) && unitActive(ctx, sys, "csf.service") {
		data, err := sys.ReadFile(p.CSFConf)
		if err != nil {
			f.add(LevelWarning, "firewall", fix, "cannot read %s: %v", p.CSFConf, err)
			return f
		}
		conf := parseCSFConf(data)
		if conf["TESTING"] == "1" {
			f.add(LevelWarning, "firewall", "set TESTING = \"0\" in csf.conf once the rules are checked", "CSF runs in testing mode (TESTING = \"1\")")
		}
		open := false
		for _, port := range ports {
			for _, key := range []string{"TCP_IN", "TCP6_IN"} {
				if key == "TCP6_IN" && conf["IPV6"] != "1" {
					continue
				}
				if csfListHas(conf[key], port) {
					open = true
					f.add(LevelWarning, "firewall", "remove "+strconv.Itoa(int(port))+" from "+key+" in "+p.CSFConf+" and run csf -r",
						"Apache port %d is open in CSF %s", port, key)
				}
			}
		}
		for _, cmd := range []string{"iptables", "ip6tables"} {
			if cmd == "ip6tables" && conf["IPV6"] != "1" {
				continue
			}
			out, err := sys.Run(ctx, cmd, "-S")
			if err != nil {
				f.add(LevelWarning, "firewall", "", "cannot list %s rules: %v", cmd, err)
				continue
			}
			for _, r := range openRules(out, ports) {
				open = true
				f.add(LevelWarning, "firewall", "remove the rule or limit it to other ports",
					"%s rule %q accepts connections to Apache's ports from anywhere, whatever CSF's TCP_IN says", cmd, r)
			}
		}
		if !open {
			f.add(LevelInfo, "firewall", "", "CSF is active and does not open Apache's ports %s", portList(ports))
		}
		return f
	}
	if unitActive(ctx, sys, "firewalld.service") {
		open := false
		for _, port := range ports {
			out, _ := sys.Run(ctx, "firewall-cmd", "--query-port="+strconv.Itoa(int(port))+"/tcp") // exit 1 means "no"
			if strings.TrimSpace(string(out)) == "yes" {
				open = true
				f.add(LevelWarning, "firewall", fix, "Apache port %d is open in firewalld", port)
			}
		}
		if !open {
			f.add(LevelInfo, "firewall", "", "firewalld is active and has no open port rule for %s (services and rich rules were not checked)", portList(ports))
		}
		return f
	}
	if out, err := sys.Run(ctx, "ufw", "status"); err == nil && strings.Contains(string(out), "Status: active") {
		open := false
		reported := map[uint16]bool{}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.Contains(line, "ALLOW") {
				continue
			}
			spec := strings.TrimSuffix(fields[0], "/tcp")
			if strings.Contains(spec, "/") {
				continue // another protocol
			}
			for _, port := range ports {
				if csfListHas(spec, port) && !reported[port] {
					reported[port] = true // IPv6 lines repeat the IPv4 ones
					open = true
					f.add(LevelWarning, "firewall", fix, "Apache port %d is open in ufw (%s)", port, strings.TrimSpace(line))
				}
			}
		}
		if !open {
			f.add(LevelInfo, "firewall", "", "ufw is active and does not open Apache's ports %s", portList(ports))
		}
		return f
	}
	f.add(LevelWarning, "firewall", fix, "no active firewall found (CSF, firewalld, ufw): Apache's ports %s are probably reachable from outside", portList(ports))
	return f
}

func portList(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ", ")
}
