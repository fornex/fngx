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
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Limits of a release archive. The minimal 4.31.0 archive is 0.3 MB with
// 69 entries and 2.6 MB unpacked.
const (
	maxArchive  = 16 << 20
	maxUnpacked = 64 << 20
	maxEntries  = 5000
	maxSig      = 64 << 10
)

// Fetcher downloads and verifies releases into a Store.
type Fetcher struct {
	Store Store
	// BaseURL defaults to DefaultBaseURL.
	BaseURL string
	// Client defaults to a client with a five-minute timeout.
	Client *http.Client
	// GPG is the gpg program; empty looks up "gpg" in PATH.
	GPG string
	// Key and Fingerprint replace the CRS signing key and its primary
	// key fingerprint (tests); empty means the embedded key and
	// KeyFingerprint.
	Key         []byte
	Fingerprint string
	// Warn receives warnings, such as a signature that could not be
	// checked; nil drops them.
	Warn func(string)
}

// Source says where a release comes from.
type Source struct {
	// Version is the release, "X.Y.Z".
	Version string
	// Archive and Signature, when set, are local files used instead of
	// downloading: the minimal tar.gz archive and its ".asc" signature.
	Archive, Signature string
	// SHA256, when set, must match the archive. A pinned version is
	// always checked against its pin as well.
	SHA256 string
}

// Result describes a fetched release.
type Result struct {
	Installed
	// New is false when the version was already installed and nothing
	// was downloaded.
	New bool `json:"new"`
	// SignatureChecked is true when the PGP signature was verified.
	SignatureChecked bool `json:"signature_checked"`
}

func (f *Fetcher) warn(s string) {
	if f.Warn != nil {
		f.Warn(s)
	}
}

// Fetch installs release src.Version into the store, unless it is already
// there, without activating it. The archive must match the pinned
// checksum of a pinned version (and src.SHA256 when set) and carry a valid
// signature by the CRS signing key. The signature is required for a
// version that is not pinned; for a pinned one, a missing gpg program only
// gives a warning, since the pin alone identifies the archive.
func (f *Fetcher) Fetch(ctx context.Context, src Source) (*Result, error) {
	v := src.Version
	if err := CheckVersion(v); err != nil {
		return nil, err
	}
	want := strings.ToLower(src.SHA256)
	if want != "" {
		if b, err := hex.DecodeString(want); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("crs: -sha256 %q: want 64 hexadecimal digits", src.SHA256)
		}
	}
	pin := PinnedSHA256(v)
	if (src.Archive == "") != (src.Signature == "") {
		return nil, errors.New("crs: a local archive needs its signature file, and the other way round")
	}
	res := &Result{Installed: Installed{Version: v, Dir: f.Store.dir(v)}}
	if _, err := os.Lstat(res.Dir); err == nil {
		if err := Check(res.Dir); err != nil {
			return nil, fmt.Errorf("%w; remove it and install again", err)
		}
		return res, nil
	}

	var archive, sig []byte
	var err error
	if src.Archive != "" {
		if archive, err = readLimited(src.Archive, maxArchive); err == nil {
			sig, err = readLimited(src.Signature, maxSig)
		}
	} else {
		base := strings.TrimSuffix(f.BaseURL, "/")
		if base == "" {
			base = DefaultBaseURL
		}
		u := fmt.Sprintf("%s/v%s/coreruleset-%s-minimal.tar.gz", base, v, v)
		if archive, err = f.get(ctx, u, maxArchive); err == nil {
			sig, err = f.get(ctx, u+".asc", maxSig)
		}
	}
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(archive)
	got := hex.EncodeToString(sum[:])
	if pin != "" && got != pin {
		return nil, fmt.Errorf("crs: %s archive has SHA-256 %s, pinned %s", v, got, pin)
	}
	if want != "" && got != want {
		return nil, fmt.Errorf("crs: %s archive has SHA-256 %s, expected %s", v, got, want)
	}
	switch err := f.verify(ctx, archive, sig); {
	case err == nil:
		res.SignatureChecked = true
	case errors.Is(err, errNoGPG) && pin != "":
		f.warn(fmt.Sprintf("%v; the archive matches the pinned SHA-256 %s", err, pin))
	default:
		return nil, err
	}

	if err := os.MkdirAll(f.Store.Root, 0o755); err != nil { //nolint:gosec // rule files are read by nginx workers
		return nil, fmt.Errorf("crs: %w", err)
	}
	tmp, err := os.MkdirTemp(f.Store.Root, ".unpack-")
	if err != nil {
		return nil, fmt.Errorf("crs: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := os.Chmod(tmp, 0o755); err != nil { //nolint:gosec // see above
		return nil, fmt.Errorf("crs: %w", err)
	}
	if err := unpack(archive, "coreruleset-"+v, tmp); err != nil {
		return nil, fmt.Errorf("crs: %s archive: %w", v, err)
	}
	if err := Check(tmp); err != nil {
		return nil, fmt.Errorf("crs: %s archive is not a CRS release: %w", v, err)
	}
	if err := os.Rename(tmp, res.Dir); err != nil {
		return nil, fmt.Errorf("crs: %w", err)
	}
	res.New = true
	return res, syncDir(f.Store.Root)
}

func readLimited(p string, limit int64) ([]byte, error) {
	fh, err := os.Open(p) //nolint:gosec // path given by the admin
	if err != nil {
		return nil, fmt.Errorf("crs: %w", err)
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, limit+1))
	if err != nil {
		return nil, fmt.Errorf("crs: %s: %w", p, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("crs: %s: larger than %d bytes", p, limit)
	}
	return b, nil
}

func (f *Fetcher) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	c := f.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("crs: %w", err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crs: download: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crs: download %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("crs: download %s: %w", url, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("crs: download %s: larger than %d bytes", url, limit)
	}
	return b, nil
}

var errNoGPG = errors.New("crs: gpg not found, the PGP signature was not checked")

// verify checks sig, a detached signature of data, with gpg in a temporary
// keyring that holds only the CRS signing key, and requires the signature's
// primary key to be KeyFingerprint (like build/nginx/build.sh does for
// nginx and ModSecurity).
func (f *Fetcher) verify(ctx context.Context, data, sig []byte) error {
	gpg := f.GPG
	if gpg == "" {
		p, err := exec.LookPath("gpg")
		if err != nil {
			return errNoGPG
		}
		gpg = p
	}
	// A short path: gpg-agent's socket path has a length limit.
	home, err := os.MkdirTemp("/tmp", "crs-gpg-")
	if err != nil {
		return fmt.Errorf("crs: %w", err)
	}
	defer func() {
		// gpg 2.4 may start keyboxd or gpg-agent for the home directory;
		// they would keep running after it is gone.
		if gc, err := exec.LookPath(filepath.Join(filepath.Dir(gpg), "gpgconf")); err == nil {
			kctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = exec.CommandContext(kctx, gc, "--homedir", home, "--kill", "all").Run() //nolint:gosec // fixed arguments
			cancel()
		}
		_ = os.RemoveAll(home)
	}()
	key, fpr := trimKey(), KeyFingerprint
	if f.Key != nil {
		key, fpr = f.Key, f.Fingerprint
	}
	files := map[string][]byte{"key.asc": key, "data": data, "data.asc": sig}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(home, name), b, 0o600); err != nil {
			return fmt.Errorf("crs: %w", err)
		}
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, gpg, append([]string{"--batch", "--no-tty", "--homedir", home}, args...)...) //nolint:gosec // fixed arguments
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return out, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	}
	if _, err := run("--import", filepath.Join(home, "key.asc")); err != nil {
		return fmt.Errorf("crs: gpg --import: %w", err)
	}
	out, err := run("--status-fd", "1", "--verify", filepath.Join(home, "data.asc"), filepath.Join(home, "data"))
	if err != nil {
		return fmt.Errorf("crs: the PGP signature does not verify: %w", err)
	}
	if !signedBy(out, fpr) {
		return fmt.Errorf("crs: the PGP signature is not made by the CRS signing key %s", fpr)
	}
	return nil
}

// signedBy reports whether gpg's status output has a good, valid signature
// whose primary key fingerprint is fpr: the last field of VALIDSIG
// (https://github.com/gpg/gnupg/blob/master/doc/DETAILS, "VALIDSIG").
func signedBy(status []byte, fpr string) bool {
	good, valid := false, false
	for _, line := range strings.Split(string(status), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "[GNUPG:]" {
			continue
		}
		switch f[1] {
		case "GOODSIG":
			good = true
		case "VALIDSIG":
			valid = len(f) >= 12 && strings.EqualFold(f[len(f)-1], fpr)
		case "BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG":
			return false
		}
	}
	return good && valid
}

// unpack extracts a gzip-compressed tar archive whose entries all sit
// under top/ into dir, without top. Only directories and regular files are
// accepted; links, devices and names that would leave dir are refused.
func unpack(archive []byte, top, dir string) error {
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	tr := tar.NewReader(zr)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if n >= maxEntries {
			return fmt.Errorf("more than %d entries", maxEntries)
		}
		name := strings.TrimSuffix(h.Name, "/")
		rel, ok := strings.CutPrefix(name, top+"/")
		if name == top && h.Typeflag == tar.TypeDir {
			continue
		}
		if !ok || rel == "" || path.Clean(rel) != rel || strings.HasPrefix(rel, "../") || rel == ".." || strings.ContainsRune(rel, 0) || strings.Contains(rel, `\`) {
			return fmt.Errorf("entry %q is outside %s/", h.Name, top)
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o755); err != nil { //nolint:gosec // read by nginx workers
				return err
			}
		case tar.TypeReg:
			if h.Size < 0 || total+h.Size > maxUnpacked {
				return fmt.Errorf("unpacks to more than %d bytes", maxUnpacked)
			}
			total += h.Size
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // see above
				return err
			}
			if err := writeEntry(dst, tr, h.Size); err != nil {
				return err
			}
		default:
			return fmt.Errorf("entry %q: type %q not allowed", h.Name, h.Typeflag)
		}
	}
}

func writeEntry(dst string, r io.Reader, size int64) error {
	fh, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // read by nginx workers
	if err != nil {
		return err
	}
	if _, err := io.CopyN(fh, r, size); err != nil {
		_ = fh.Close()
		return err
	}
	return fh.Close()
}
