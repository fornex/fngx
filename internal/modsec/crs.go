// SPDX-License-Identifier: GPL-3.0-or-later

// Package modsec installs, updates and removes the OWASP Core Rule Set
// (CRS) that ModSecurity 3 runs (S-1). The rules are downloaded from the
// CRS project's GitHub releases at install time and never stored in this
// repository; each download is checked against a SHA-256 pinned here and
// the release's PGP signature. docs/modsecurity.md describes the layout and
// the commands.
//
// Layout under Root (default /opt/<product>/crs):
//
//	<version>/        one directory per installed release: rules/,
//	                  crs-setup.conf.example, LICENSE, ...
//	current           symbolic link to the active version
//	previous          symbolic link to the version active before it
//
// The generator prints the versioned directory, never the link, so that
// switching versions changes the configuration text and nginx reloads.
package modsec

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/product"
)

// Release is a CRS release with its pinned checksum.
type Release struct {
	Version string
	// SHA256 is the checksum of coreruleset-<version>-minimal.tar.gz as
	// GitHub reports it for the release asset; the release's PGP
	// signature was checked against KeyFingerprint when it was pinned.
	SHA256 string
}

// Pinned lists the releases this program knows, oldest first. Pinned on
// 29 November 2026 from https://github.com/coreruleset/coreruleset/releases;
// docs/modsecurity.md, "Updating the pinned releases", has the procedure.
var Pinned = []Release{
	// 4.25.x is the long-term support line
	// (https://coreruleset.org/20260321/announcing-crs-v4-25-lts/).
	{Version: "4.25.2", SHA256: "a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e"},
	{Version: "4.31.0", SHA256: "70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5"},
}

// DefaultVersion is the release "install" and "update" choose without a
// version: the latest release of the long-term support line (developer's
// proposal: fewer rule changes between updates on shared hosting).
const DefaultVersion = "4.25.2"

// KeyFingerprint is the primary key of the CRS release signing key, "OWASP
// CRS <security@coreruleset.org>", as published on
// https://coreruleset.org/docs/1-getting-started/1-1-crs-installation/
// ("Verifying Releases"). crs-key.asc is that key, fetched from
// https://coreruleset.org/security.asc on 29 November 2026.
const KeyFingerprint = "36006F0E0BA167832158821138EEACA1AB8A6E72"

//go:embed crs-key.asc
var signingKey []byte

// DefaultRoot is where the releases are installed.
var DefaultRoot = "/opt/" + product.Name + "/crs"

// DefaultAuditLog is the ModSecurity audit log (decision 44), and
// DefaultLogrotate rotates it.
var (
	DefaultAuditLog  = "/var/log/" + product.Name + "/modsecurity/audit.log"
	DefaultLogrotate = "/etc/logrotate.d/" + product.Name + "-modsecurity"
)

// DefaultBaseURL is where releases are downloaded from:
// <base>/v<version>/coreruleset-<version>-minimal.tar.gz and ".asc".
const DefaultBaseURL = "https://github.com/coreruleset/coreruleset/releases/download"

// Names of the links under Root.
const (
	currentLink  = "current"
	previousLink = "previous"
)

var versionRe = regexp.MustCompile(`^[1-9][0-9]{0,2}\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)

// CheckVersion accepts a release version "X.Y.Z" (N-6: it becomes part of
// paths and URLs).
func CheckVersion(v string) error {
	if !versionRe.MatchString(v) {
		return fmt.Errorf("crs: version %q: want X.Y.Z, for example %s", v, DefaultVersion)
	}
	return nil
}

// PinnedSHA256 returns the pinned checksum of version v, or "".
func PinnedSHA256(v string) string {
	for _, r := range Pinned {
		if r.Version == v {
			return r.SHA256
		}
	}
	return ""
}

// LatestPinned returns the newest pinned release.
func LatestPinned() string { return Pinned[len(Pinned)-1].Version }

// SetupVersion is the value of tx.crs_setup_version for version v: the
// digits of the version, as in the release's crs-setup.conf.example
// ("4.25.2" gives 4252). CRS rule 901001 refuses every request while it is
// unset.
func SetupVersion(v string) string { return strings.ReplaceAll(v, ".", "") }

// Installed is an installed release.
type Installed struct {
	Version string `json:"version"`
	// Dir is the absolute directory of the release.
	Dir string `json:"dir"`
}

// Files every usable release has; the generator includes rules/*.conf.
var requiredFiles = []string{
	"rules/REQUEST-901-INITIALIZATION.conf",
	"rules/REQUEST-949-BLOCKING-EVALUATION.conf",
}

// ErrNotInstalled is returned when no release is active.
var ErrNotInstalled = errors.New("crs: no rule set is installed")

// Store manages the releases under Root.
type Store struct {
	Root string
}

func (s Store) dir(v string) string { return filepath.Join(s.Root, v) }

// Check reports whether dir holds a usable release.
func Check(dir string) error {
	for _, f := range requiredFiles {
		fi, err := os.Lstat(filepath.Join(dir, f))
		if err != nil {
			return fmt.Errorf("crs: %s: %w", dir, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("crs: %s: %s is not a regular file", dir, f)
		}
	}
	return nil
}

func (s Store) link(name string) (Installed, error) {
	target, err := os.Readlink(filepath.Join(s.Root, name))
	if errors.Is(err, os.ErrNotExist) {
		return Installed{}, ErrNotInstalled
	}
	if err != nil {
		return Installed{}, fmt.Errorf("crs: %w", err)
	}
	// The links are relative and name a version directory directly.
	if CheckVersion(target) != nil {
		return Installed{}, fmt.Errorf("crs: link %s points to %q, not to a version", name, target)
	}
	return Installed{Version: target, Dir: s.dir(target)}, nil
}

// Active returns the active release, checked with Check. It returns
// ErrNotInstalled when there is none.
func (s Store) Active() (Installed, error) {
	in, err := s.link(currentLink)
	if err != nil {
		return in, err
	}
	if err := Check(in.Dir); err != nil {
		return Installed{}, err
	}
	return in, nil
}

// Previous returns the release that was active before the active one.
func (s Store) Previous() (Installed, error) {
	in, err := s.link(previousLink)
	if errors.Is(err, ErrNotInstalled) {
		return in, errors.New("crs: no previous rule set")
	}
	return in, err
}

// List returns the installed releases, sorted by version.
func (s Store) List() ([]Installed, error) {
	entries, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("crs: %w", err)
	}
	var out []Installed
	for _, e := range entries {
		if e.IsDir() && CheckVersion(e.Name()) == nil {
			out = append(out, Installed{Version: e.Name(), Dir: s.dir(e.Name())})
		}
	}
	slices.SortFunc(out, func(a, b Installed) int { return CompareVersions(a.Version, b.Version) })
	return out, nil
}

// CompareVersions compares two release versions "X.Y.Z" like
// strings.Compare.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range pa {
		if c := len(pa[i]) - len(pb[i]); c != 0 {
			return c
		}
		if c := strings.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return 0
}

// Activate makes version v the active release and remembers the release
// it replaces as the previous one. Each link is replaced atomically.
func (s Store) Activate(v string) error {
	if err := CheckVersion(v); err != nil {
		return err
	}
	if err := Check(s.dir(v)); err != nil {
		return err
	}
	cur, err := s.link(currentLink)
	switch {
	case errors.Is(err, ErrNotInstalled):
	case err != nil:
		return err
	case cur.Version == v:
		return nil
	default:
		if err := s.setLink(previousLink, cur.Version); err != nil {
			return err
		}
	}
	return s.setLink(currentLink, v)
}

// Links are the targets of the current and previous links, "" for a
// link that does not exist. Restore puts back exactly what Links
// returned, so that an undo leaves both links as they were.
type Links struct{ Current, Previous string }

// Links returns the targets of both links.
func (s Store) Links() (Links, error) {
	var l Links
	for _, x := range []struct {
		name string
		dst  *string
	}{{currentLink, &l.Current}, {previousLink, &l.Previous}} {
		t, err := os.Readlink(filepath.Join(s.Root, x.name))
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return l, fmt.Errorf("crs: %w", err)
		default:
			*x.dst = t
		}
	}
	return l, nil
}

// Restore sets both links to l.
func (s Store) Restore(l Links) error {
	for _, x := range []struct{ name, target string }{{currentLink, l.Current}, {previousLink, l.Previous}} {
		if x.target == "" {
			if err := os.Remove(filepath.Join(s.Root, x.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("crs: %w", err)
			}
			continue
		}
		if err := CheckVersion(x.target); err != nil {
			return err
		}
		if err := s.setLink(x.name, x.target); err != nil {
			return err
		}
	}
	return syncDir(s.Root)
}

// Deactivate removes the current link: no release is active afterwards.
func (s Store) Deactivate() error {
	cur, err := s.link(currentLink)
	if errors.Is(err, ErrNotInstalled) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := s.setLink(previousLink, cur.Version); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.Root, currentLink)); err != nil {
		return fmt.Errorf("crs: %w", err)
	}
	return syncDir(s.Root)
}

func (s Store) setLink(name, v string) error {
	tmp := filepath.Join(s.Root, "."+name+".tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(v, tmp); err != nil {
		return fmt.Errorf("crs: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(s.Root, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("crs: %w", err)
	}
	return syncDir(s.Root)
}

// Remove deletes an installed release that is not active. The previous
// link is dropped when it names the release.
func (s Store) Remove(v string) error {
	if err := CheckVersion(v); err != nil {
		return err
	}
	if cur, err := s.link(currentLink); err == nil && cur.Version == v {
		return fmt.Errorf("crs: %s is the active rule set; activate another one or remove all", v)
	}
	if prev, err := s.link(previousLink); err == nil && prev.Version == v {
		if err := os.Remove(filepath.Join(s.Root, previousLink)); err != nil {
			return fmt.Errorf("crs: %w", err)
		}
	}
	d := s.dir(v)
	if _, err := os.Lstat(d); err != nil {
		return fmt.Errorf("crs: %s is not installed", v)
	}
	if err := os.RemoveAll(d); err != nil {
		return fmt.Errorf("crs: %w", err)
	}
	return syncDir(s.Root)
}

func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // directory of the store
	if err != nil {
		return fmt.Errorf("crs: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return fmt.Errorf("crs: %w", err)
	}
	return nil
}

// trimKey returns the embedded signing key.
func trimKey() []byte { return bytes.TrimSpace(signingKey) }
