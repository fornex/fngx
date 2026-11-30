// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strconv"
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// M-2, decision 45: when the hostname is also a name of a domain, the
// report says so; the hostname block is common and comes first.
func TestHostnameClashWarns(t *testing.T) {
	e := goldenEnv()
	s := e.baseServer()
	s.Hostname = &Hostname{Name: "host.example.com"}
	d := e.domain("example.com", model.ModeProxy)
	d.ServiceSubdomains = []model.Domain{"host.example.com"}
	res, err := newRenderer(t).All(&s, []Domain{d})
	if err != nil || len(res.Failed) > 0 {
		t.Fatal(err, res.Failed)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "hostname") {
		t.Errorf("warnings: %q", res.Warnings)
	}
	// Without Apache there is no hostname block, and so no clash.
	s.Apache = nil
	d.Settings.Mode.Value = model.ModeNginx
	if res, err := newRenderer(t).All(&s, []Domain{d}); err != nil || len(res.Warnings) != 0 {
		t.Errorf("without Apache: %v %q", err, res.Warnings)
	}
}

// U-16, M-2: a blocked main domain with many parked domains blocks the
// service names of all of them (eight labels each).
func TestBlockedManyServiceNames(t *testing.T) {
	e := goldenEnv()
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	d.Settings.State.Blocked = true
	labels := []string{"cpanel", "webmail", "webdisk", "cpcalendars", "cpcontacts", "autodiscover", "autoconfig", "whm"}
	for i := range 20 {
		zone := "parked" + strconv.Itoa(i) + ".example"
		d.Aliases = append(d.Aliases, model.Domain(zone))
		for _, l := range labels {
			d.ServiceNames = append(d.ServiceNames, model.Domain(l+"."+zone))
		}
	}
	u, err := newRenderer(t).Domain(&s, &d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(u.Files[0].Data), "whm.parked19.example") {
		t.Error("service name of the last parked domain not blocked")
	}
	// Service subdomains must not be names of the domain.
	d.Settings.State.Blocked = false
	d.ServiceNames = nil
	d.ServiceSubdomains = []model.Domain{"parked0.example"}
	if err := d.Validate(&s); err == nil {
		t.Error("service subdomain equal to an alias accepted")
	}
}
