// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// nginxBinary finds nginx like the integration tests of internal/render:
// skipped when there is none unless NGINX_TEST_REQUIRED is set (CI sets
// it); NGINX_TEST_BINARY overrides the binary.
func nginxBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("NGINX_TEST_BINARY"); p != "" {
		return p
	}
	if p, err := exec.LookPath("nginx"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx", "/opt/homebrew/bin/nginx"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if os.Getenv("NGINX_TEST_REQUIRED") != "" {
		t.Fatal("nginx binary not found and NGINX_TEST_REQUIRED is set")
	}
	t.Skip("nginx binary not found")
	return ""
}

// The "combined" file of cPanel holds the private key first, then the
// certificate chain (observed on the test server). The reader hands the
// same file to nginx as certificate and key; nginx documents that the key
// may be in the certificate file
// (https://nginx.org/en/docs/http/configuring_https_servers.html). This
// checks that nginx loads such a file with the key first (A-1, M-2).
func TestCombinedFileLoadsInNginx(t *testing.T) {
	bin := nginxBinary(t)
	dir := t.TempDir()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	combined := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	cert := filepath.Join(dir, "combined")
	if err := os.WriteFile(cert, combined, 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "nginx.conf")
	text := "pid " + filepath.Join(dir, "nginx.pid") + ";\nerror_log stderr;\nevents {}\nhttp {\n" +
		"  access_log off;\n" +
		"  client_body_temp_path " + dir + "/body;\n  proxy_temp_path " + dir + "/proxy;\n" +
		"  fastcgi_temp_path " + dir + "/fastcgi;\n  uwsgi_temp_path " + dir + "/uwsgi;\n  scgi_temp_path " + dir + "/scgi;\n" +
		"  server {\n    listen 127.0.0.1:18443 ssl;\n    server_name example.com;\n" +
		"    ssl_certificate " + cert + ";\n    ssl_certificate_key " + cert + ";\n  }\n}\n"
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-t", "-e", "stderr", "-p", dir, "-c", conf).CombinedOutput() //nolint:gosec // test binary from the environment
	if err != nil {
		t.Fatalf("nginx -t: %v\n%s", err, out)
	}
}
