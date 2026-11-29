// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fornex/fngx/internal/model"
)

// TestTuningLive starts a real nginx and checks the body limit and proxy
// tuning (U-2) and the SSL protocols (M-1, customer 29.11.2026): the
// server's body limit and a smaller one of a domain (413 above it), a
// domain's own proxy_read_timeout (504 while the server's 300 seconds
// wait), and a TLS 1.0 handshake, which needs OpenSSL's security level 0
// and is refused with the built-in protocols.
func TestTuningLive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux") // like the other live tests
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/slow" {
			time.Sleep(2 * time.Second)
		}
		n, _ := io.Copy(io.Discard, req.Body)
		_, _ = fmt.Fprintf(w, "apache %s got %d bytes", req.Host, n) //nolint:gosec // plain-text test echo
	})

	start := func(protocols []string, domains func(te *testEnv, s *Server) []Domain) *testEnv {
		t.Helper()
		te := newTestEnv(t)
		serve(t, te.apache.String(), nil, handler)
		s := te.baseServer()
		s.SSLProtocols = protocols
		s.HTTP3 = false // the Go client has no HTTP/3; QUIC is covered elsewhere
		ds := domains(te, &s)
		for i := range ds {
			te.prepare(t, &ds[i])
		}
		res, err := newRenderer(t).All(&s, ds)
		if err != nil || len(res.Failed) > 0 {
			t.Fatal(err, res.Failed)
		}
		if _, err := te.eng.Apply(context.Background(), res.Change); err != nil {
			t.Fatalf("apply: %v", err)
		}
		startNginx(t, te)
		return te
	}

	srv := model.Server{Defaults: model.Settings{TuningSettings: model.TuningSettings{MaxBodySize: ptr(model.Size("64k"))}}}
	te := start([]string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}, func(te *testEnv, s *Server) []Domain {
		s.Tuning = tuningEffective(srv, model.TuningSettings{})
		plain := te.domain("plain.example", model.ModeProxy)
		plain.TLS = te.tls("plain.example")
		plain.Settings.Tuning = tuningEffective(srv, model.TuningSettings{})
		small := te.domain("small.example", model.ModeProxy)
		small.Settings.Tuning = tuningEffective(srv, model.TuningSettings{MaxBodySize: ptr(model.Size("8k")), ProxyReadTimeout: ptr(1)})
		return []Domain{plain, small}
	})
	c := httpClient("127.0.0.1")
	post := func(host string, size, want int) {
		t.Helper()
		url := fmt.Sprintf("http://%s:%d/upload", host, te.httpPort)
		resp, err := c.Post(url, "application/octet-stream", strings.NewReader(strings.Repeat("x", size)))
		if err != nil {
			t.Fatalf("POST %s: %v", url, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("POST %d bytes to %s: %d, want %d", size, host, resp.StatusCode, want)
		}
	}
	post("plain.example", 32<<10, 200)
	post("plain.example", 100<<10, 413)
	post("small.example", 4<<10, 200)
	post("small.example", 32<<10, 413)
	expect(t, c, fmt.Sprintf("http://small.example:%d/slow", te.httpPort), 504, "")
	expect(t, c, fmt.Sprintf("http://plain.example:%d/slow", te.httpPort), 200, "apache plain.example got 0 bytes")

	handshake := func(port int, version uint16) error {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
			ServerName: "plain.example", MinVersion: version, MaxVersion: version,
			InsecureSkipVerify: true, //nolint:gosec // self-signed test certificate
		})
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	if err := handshake(te.httpsPort, tls.VersionTLS10); err != nil {
		t.Errorf("TLS 1.0 with TLSv1 in the protocols: %v", err)
	}
	if err := handshake(te.httpsPort, tls.VersionTLS11); err != nil {
		t.Errorf("TLS 1.1 with TLSv1.1 in the protocols: %v", err)
	}

	// The built-in protocols refuse TLS 1.0 and accept TLS 1.2.
	te2 := start(DefaultServer().SSLProtocols, func(te *testEnv, _ *Server) []Domain {
		d := te.domain("plain.example", model.ModeProxy)
		d.TLS = te.tls("plain.example")
		return []Domain{d}
	})
	if err := handshake(te2.httpsPort, tls.VersionTLS10); err == nil {
		t.Error("TLS 1.0 accepted with the built-in protocols")
	}
	if err := handshake(te2.httpsPort, tls.VersionTLS12); err != nil {
		t.Errorf("TLS 1.2 with the built-in protocols: %v", err)
	}
}
