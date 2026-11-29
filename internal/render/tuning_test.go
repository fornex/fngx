// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/fornex/fngx/internal/model"
)

// U-2, T-6: a tuning directive the admin's rules set at server level is not
// repeated in the domain's site.conf (nginx refuses a duplicate); the
// admin's value applies.
func TestTuningAdminDirectiveWins(t *testing.T) {
	r := newRenderer(t)
	e := goldenEnv()
	s := e.baseServer()
	d := e.domain("example.com", model.ModeProxy)
	d.TLS = e.tls("example.com")
	d.Settings.Tuning = tuningEffective(model.Server{}, model.TuningSettings{
		MaxBodySize: ptr(model.Size("10m")), ProxyReadTimeout: ptr(60),
	})
	// Only the HTTPS rules set it: the HTTP block keeps the domain's value.
	d.Admin.HTTPSInclude = "client_max_body_size 100m;\nlocation = /x { proxy_read_timeout 5s; return 204; }\n"
	files := unitFiles(t, r, &s, &d)
	if https := files[tuningPath(d.Name, "https")]; strings.Contains(https, "client_max_body_size") || !strings.Contains(https, "proxy_read_timeout 60s;") {
		t.Errorf("tuning-https.conf:\n%s", https)
	}
	if http := files[tuningPath(d.Name, "http")]; !strings.Contains(http, "client_max_body_size 10m;") || !strings.Contains(http, "proxy_read_timeout 60s;") {
		t.Errorf("tuning-http.conf:\n%s", http)
	}
	// Admin text that does not parse does not hide anything.
	d.Admin.HTTPSInclude = "client_max_body_size 100m; {"
	if https := unitFiles(t, r, &s, &d)[tuningPath(d.Name, "https")]; !strings.Contains(https, "client_max_body_size 10m;") {
		t.Errorf("unparsable admin text:\n%s", https)
	}
}

// The main file lowers the security level only with TLS 1.0 or 1.1 (M-1).
func TestLegacyCiphers(t *testing.T) {
	if hasLegacyTLS([]string{"TLSv1.2", "TLSv1.3"}) || !hasLegacyTLS([]string{"TLSv1.1", "TLSv1.2"}) || !hasLegacyTLS([]string{"TLSv1"}) {
		t.Error("hasLegacyTLS")
	}
}
