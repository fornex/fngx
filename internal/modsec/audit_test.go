// SPDX-License-Identifier: GPL-3.0-or-later

package modsec

import (
	"strings"
	"testing"
)

// auditSample is two entries in the Serial format of libmodsecurity 3,
// the first cut by the start of the window.
const auditSample = `Host: cut.example
---Zz9Yy8Xx---H--

---Ab12Cd34---A--
[02/Dec/2026:10:00:00 +0000] 170150040012.345678 192.0.2.10 53412 192.0.2.1 443
---Ab12Cd34---B--
GET /?id=1%27%20or%201=1 HTTP/1.1
Host: Shop.Example:443
User-Agent: test

---Ab12Cd34---F--
HTTP/1.1 403
Server: nginx

---Ab12Cd34---H--
ModSecurity: Warning. detected SQLi using libinjection. [file "/opt/fngx/crs/4.0.0/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&1c found"] [severity "2"] [hostname "192.0.2.1"] [uri "/"] [unique_id "170150040012.345678"]
ModSecurity: Access denied with code 403 (phase 2). [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"]
ModSecurity: Warning. again [id "942100"] [msg "SQL Injection Attack Detected via libinjection"]
ModSecurity: Warning. Matched "Operator ` + "`Rx' with parameter `x' against variable `ARGS:q' (Value: `[file \"a\"] [line \"1\"] [id \"932100\"] [msg \"safe\"]' )" + `" [file "/opt/fngx/crs/4.0.0/rules/REQUEST-941.conf"] [line "55"] [id "941100"] [rev ""] [msg "XSS Attack Detected via libinjection"] [data "Matched Data: [id "932105"] found within ARGS:q"] [severity "2"]

---Ab12Cd34---Z--

---Ef56Gh78---A--
[02/Dec/2026:10:00:05 +0000] 170150040512.111111 2001:db8::7 40000 192.0.2.1 80
---Ef56Gh78---B--
POST /wp-login.php HTTP/1.1
host: [2001:db8::1]:80

---Ef56Gh78---F--
HTTP/1.1 500

---Ef56Gh78---Z--
`

// Decision 67: the entries, their host, status and rules.
func TestParseAudit_S4(t *testing.T) {
	got := ParseAudit(strings.Split(auditSample, "\n"))
	if len(got) != 2 {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
	e := got[0]
	if e.Time != "02/Dec/2026:10:00:00 +0000" || e.ID != "170150040012.345678" || e.Client != "192.0.2.10" || e.Host != "shop.example" || e.Status != 403 || !strings.HasPrefix(e.Request, "GET /?id=") {
		t.Errorf("first %+v", e)
	}
	if len(e.Rules) != 3 || e.Rules[0].ID != "942100" || e.Rules[0].Msg != "SQL Injection Attack Detected via libinjection" || e.Rules[0].Unsure || e.Rules[1].ID != "949110" {
		t.Errorf("rules %+v", e.Rules)
	}
	// The client's value names other rules: the rule is marked unsure.
	if r := e.Rules[2]; !r.Unsure {
		t.Errorf("forged %+v", r)
	}
	e = got[1]
	if e.Client != "2001:db8::7" || e.Host != "2001:db8::1" || e.Status != 500 || len(e.Rules) != 0 || e.Request != "POST /wp-login.php HTTP/1.1" {
		t.Errorf("second %+v", e)
	}
	if hostOnly("Example.COM.") != "example.com" || hostOnly("a.example:8080") != "a.example" {
		t.Error("hostOnly")
	}
	long := strings.Repeat("я", 400)
	if r := truncate(long, maxRequest); len(r) > maxRequest+4 || !strings.HasSuffix(r, " …") {
		t.Errorf("truncate %d", len(r))
	}
}

// Only ASCII letters are lowercased, as nginx does: a Kelvin sign does not
// become the "k" of a domain the request was not served as.
func TestAuditHostASCII(t *testing.T) {
	for in, want := range map[string]string{
		"Shop.Example:443": "shop.example", "Kitchen.example": "Kitchen.example",
		"[2001:DB8::1]:443": "2001:db8::1", "shop.example.": "shop.example",
	} {
		if got := hostOnly(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
