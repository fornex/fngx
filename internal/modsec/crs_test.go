// SPDX-License-Identifier: GPL-3.0-or-later

package modsec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name string
	typ  byte
	body string
	link string
}

func tarball(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o644, Linkname: e.link}
		if e.typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if e.typ == tar.TypeDir {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func release(t *testing.T, v string, extra ...entry) []byte {
	top := "coreruleset-" + v + "/"
	es := []entry{
		{name: top, typ: tar.TypeDir},
		{name: top + "LICENSE", typ: tar.TypeReg, body: "Apache-2.0"},
		{name: top + "crs-setup.conf.example", typ: tar.TypeReg, body: "# setup"},
		{name: top + "rules/", typ: tar.TypeDir},
		{name: top + "rules/REQUEST-901-INITIALIZATION.conf", typ: tar.TypeReg, body: "# 901"},
		{name: top + "rules/REQUEST-949-BLOCKING-EVALUATION.conf", typ: tar.TypeReg, body: "# 949"},
	}
	return tarball(t, append(es, extra...))
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// testKey creates a signing key in a temporary gpg home and returns a
// function that signs data, the public key and its fingerprint. It skips
// the test without gpg.
func testKey(t *testing.T) (sign func([]byte) []byte, pub []byte, fpr string) {
	t.Helper()
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not found")
	}
	home, err := os.MkdirTemp("/tmp", "crs-test-") // short: agent socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run() //nolint:gosec // test
		_ = os.RemoveAll(home)
	})
	run := func(stdin []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(gpg, append([]string{"--batch", "--no-tty", "--homedir", home, "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...) //nolint:gosec // test
		cmd.Stdin = bytes.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("gpg %v: %v\n%s", args, err, stderr.String())
		}
		return out
	}
	run(nil, "--quick-gen-key", "Test Signer <test@example.invalid>", "ed25519", "sign", "never")
	for _, line := range strings.Split(string(run(nil, "--with-colons", "--list-keys")), "\n") {
		if strings.HasPrefix(line, "fpr:") && fpr == "" {
			fpr = strings.Split(line, ":")[9]
		}
	}
	pub = run(nil, "--armor", "--export")
	sign = func(b []byte) []byte { return run(b, "--armor", "--detach-sign") }
	return sign, pub, fpr
}

func TestFetchVerifyActivate_S1(t *testing.T) {
	sign, pub, fpr := testKey(t)
	const v = "9.8.7" // not pinned: the signature is required
	good := release(t, v)
	files := map[string][]byte{
		"/v" + v + "/coreruleset-" + v + "-minimal.tar.gz":     good,
		"/v" + v + "/coreruleset-" + v + "-minimal.tar.gz.asc": sign(good),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	st := Store{Root: filepath.Join(t.TempDir(), "crs")}
	f := &Fetcher{Store: st, BaseURL: srv.URL, Key: pub, Fingerprint: fpr}
	ctx := context.Background()

	if _, err := st.Active(); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Active before install: %v", err)
	}
	res, err := f.Fetch(ctx, Source{Version: v, SHA256: sha(good)})
	if err != nil {
		t.Fatal(err)
	}
	if !res.New || !res.SignatureChecked || res.Dir != filepath.Join(st.Root, v) {
		t.Fatalf("result %+v", res)
	}
	if b, err := os.ReadFile(filepath.Join(res.Dir, "rules", "REQUEST-901-INITIALIZATION.conf")); err != nil || string(b) != "# 901" {
		t.Fatalf("unpacked rule file: %q %v", b, err)
	}
	if again, err := f.Fetch(ctx, Source{Version: v}); err != nil || again.New {
		t.Fatalf("second fetch: %+v %v", again, err)
	}
	if err := st.Activate(v); err != nil {
		t.Fatal(err)
	}
	if in, err := st.Active(); err != nil || in.Version != v {
		t.Fatalf("Active: %+v %v", in, err)
	}

	// A second release, then rollback through the previous link.
	const v2 = "9.8.8"
	r2 := release(t, v2)
	files["/v"+v2+"/coreruleset-"+v2+"-minimal.tar.gz"] = r2
	files["/v"+v2+"/coreruleset-"+v2+"-minimal.tar.gz.asc"] = sign(r2)
	if _, err := f.Fetch(ctx, Source{Version: v2}); err != nil {
		t.Fatal(err)
	}
	if err := st.Activate(v2); err != nil {
		t.Fatal(err)
	}
	if prev, err := st.Previous(); err != nil || prev.Version != v {
		t.Fatalf("Previous: %+v %v", prev, err)
	}
	if err := st.Remove(v2); err == nil {
		t.Fatal("the active release was removed")
	}
	list, err := st.List()
	if err != nil || len(list) != 2 || list[0].Version != v || list[1].Version != v2 {
		t.Fatalf("List: %+v %v", list, err)
	}
	if err := st.Activate(v); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(v2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Previous(); err == nil {
		t.Fatal("previous link names a removed release")
	}
	if err := st.Deactivate(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Active(); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Active after Deactivate: %v", err)
	}

	// Wrong checksum, wrong signature, missing signature.
	const v3 = "9.8.9"
	r3 := release(t, v3)
	files["/v"+v3+"/coreruleset-"+v3+"-minimal.tar.gz"] = r3
	files["/v"+v3+"/coreruleset-"+v3+"-minimal.tar.gz.asc"] = sign(good)
	if _, err := f.Fetch(ctx, Source{Version: v3, SHA256: sha(good)}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("checksum mismatch: %v", err)
	}
	if _, err := f.Fetch(ctx, Source{Version: v3}); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("bad signature: %v", err)
	}
	other := &Fetcher{Store: st, BaseURL: srv.URL} // the real CRS key
	files["/v"+v3+"/coreruleset-"+v3+"-minimal.tar.gz.asc"] = sign(r3)
	if _, err := other.Fetch(ctx, Source{Version: v3}); err == nil {
		t.Fatal("a signature by another key was accepted")
	}
	if _, err := os.Lstat(filepath.Join(st.Root, v3)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused release was left installed")
	}
	if _, err := f.Fetch(ctx, Source{Version: "9.9.9"}); err == nil {
		t.Fatal("missing download accepted")
	}

	// Local files instead of a download.
	dir := t.TempDir()
	arch, asc := filepath.Join(dir, "a.tar.gz"), filepath.Join(dir, "a.tar.gz.asc")
	if err := os.WriteFile(arch, r3, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asc, sign(r3), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Fetch(ctx, Source{Version: v3, Archive: arch}); err == nil {
		t.Fatal("archive without signature accepted")
	}
	if res, err := f.Fetch(ctx, Source{Version: v3, Archive: arch, Signature: asc}); err != nil || !res.SignatureChecked {
		t.Fatalf("local files: %+v %v", res, err)
	}
}

func TestPinnedWithoutGPG(t *testing.T) {
	v := Pinned[0].Version
	st := Store{Root: t.TempDir()}
	f := &Fetcher{Store: st, GPG: filepath.Join(t.TempDir(), "no-gpg")}
	dir := t.TempDir()
	arch, asc := filepath.Join(dir, "a.tar.gz"), filepath.Join(dir, "a.asc")
	if err := os.WriteFile(arch, release(t, v), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asc, []byte("sig"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The fake archive does not match the pin.
	if _, err := f.Fetch(context.Background(), Source{Version: v, Archive: arch, Signature: asc}); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("pinned version with another archive: %v", err)
	}
}

func TestUnpackRefusesUnsafeEntries(t *testing.T) {
	top := "coreruleset-1.2.3/"
	for name, bad := range map[string]entry{
		"parent":    {name: top + "../evil", typ: tar.TypeReg, body: "x"},
		"absolute":  {name: "/etc/evil", typ: tar.TypeReg, body: "x"},
		"other top": {name: "elsewhere/evil", typ: tar.TypeReg, body: "x"},
		"symlink":   {name: top + "rules/link", typ: tar.TypeSymlink, link: "/etc/passwd"},
		"hardlink":  {name: top + "rules/hard", typ: tar.TypeLink, link: top + "LICENSE"},
		"dot":       {name: top + "rules/./x", typ: tar.TypeReg, body: "x"},
		"device":    {name: top + "dev", typ: tar.TypeChar},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := unpack(release(t, "1.2.3", bad), "coreruleset-1.2.3", dir); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	dir := t.TempDir()
	if err := unpack(release(t, "1.2.3"), "coreruleset-1.2.3", dir); err != nil {
		t.Fatal(err)
	}
	if err := Check(dir); err != nil {
		t.Fatal(err)
	}
}

func TestVersionsAndSignedBy(t *testing.T) {
	for _, ok := range []string{"4.25.2", "4.31.0", "10.0.0"} {
		if err := CheckVersion(ok); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"", "4.25", "v4.25.2", "4.25.2/../x", "04.1.1", "4.1.1-rc1", "4.1.1\n"} {
		if CheckVersion(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if SetupVersion("4.25.2") != "4252" || SetupVersion("4.31.0") != "4310" {
		t.Error("SetupVersion")
	}
	if PinnedSHA256(DefaultVersion) == "" || CheckVersion(LatestPinned()) != nil {
		t.Error("DefaultVersion is not pinned")
	}
	if compareVersions("4.9.0", "4.25.2") >= 0 || compareVersions("4.31.0", "4.25.2") <= 0 {
		t.Error("compareVersions")
	}
	fpr := KeyFingerprint
	ok := "[GNUPG:] GOODSIG 38EEACA1AB8A6E72 OWASP\n[GNUPG:] VALIDSIG " + fpr + " 2026-11-23 1795469072 0 4 0 1 10 00 " + fpr + "\n"
	if !signedBy([]byte(ok), fpr) {
		t.Error("good status refused")
	}
	if signedBy([]byte(ok+"[GNUPG:] BADSIG x\n"), fpr) || signedBy([]byte("[GNUPG:] GOODSIG x\n"), fpr) ||
		signedBy([]byte(strings.ReplaceAll(ok, " 00 "+fpr, " 00 AAAA")), fpr) {
		t.Error("bad status accepted")
	}
	if !bytes.Contains(signingKey, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Error("embedded key missing")
	}
}

// TestFetchPinnedLive downloads the pinned releases from GitHub and checks
// them against the pins and the real signing key. It needs the network and
// runs only with FNGX_CRS_LIVE set (CI sets it in the ModSecurity job).
func TestFetchPinnedLive(t *testing.T) {
	if os.Getenv("FNGX_CRS_LIVE") == "" {
		t.Skip("FNGX_CRS_LIVE not set")
	}
	for _, r := range Pinned {
		t.Run(r.Version, func(t *testing.T) {
			f := &Fetcher{Store: Store{Root: t.TempDir()}}
			res, err := f.Fetch(context.Background(), Source{Version: r.Version})
			if err != nil {
				t.Fatal(err)
			}
			if !res.SignatureChecked {
				t.Fatal("signature not checked (gpg missing?)")
			}
		})
	}
}
