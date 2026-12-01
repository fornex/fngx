// SPDX-License-Identifier: GPL-3.0-or-later

package whm

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// RequiredACL is the WHM privilege the pages need (customer decision W2):
// "all", root-level privileges. root has every privilege.
const RequiredACL = "all"

// DefaultResellers is cPanel's list of WHM users other than root and
// their privileges, one "user:acl,acl,..." line each; the plugin guide
// reads it the same way in its PHP example (docs/whm.md).
const DefaultResellers = "/var/cpanel/resellers"

// ACL checks the privileges of a WHM user.
type ACL struct {
	// Resellers is the file of WHM users and their privileges.
	Resellers string
}

// Allowed reports whether user may use the pages: root, or a WHM user
// with RequiredACL. A missing file means only root exists.
func (a ACL) Allowed(user string) (bool, error) {
	if user == "" {
		return false, nil
	}
	if user == "root" {
		return true, nil
	}
	data, err := os.ReadFile(a.Resellers)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		name, acls, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(name) != user {
			continue
		}
		return slices.Contains(strings.Split(strings.TrimSpace(acls), ","), RequiredACL), nil
	}
	return false, sc.Err()
}

// secretSize is the size of the key of the form tokens.
const secretSize = 32

// LoadSecret reads the key of the form tokens from path, creating it with
// random bytes on first use. The file is readable by root only.
func LoadSecret(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // fixed path of the plugin
	if err == nil && len(data) == secretSize {
		return data, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, secretSize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Link fails when another request created the key first; both then
	// use the one on disk.
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	data, err = os.ReadFile(path) //nolint:gosec // fixed path of the plugin
	if err != nil {
		return nil, err
	}
	if len(data) != secretSize {
		return nil, fmt.Errorf("%s: %d bytes, want %d", path, len(data), secretSize)
	}
	return data, nil
}

// csrfToken is the form token of a WHM session: an HMAC of the user and of
// cPanel's session token, so it is bound to one login and unknown to
// other sites. cPanel's session token in the URL is the first protection
// (docs/whm.md); this one does not depend on cPanel's referrer settings,
// which are off on the test server.
func csrfToken(secret []byte, user, session string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(user))
	m.Write([]byte{0})
	m.Write([]byte(session))
	return hex.EncodeToString(m.Sum(nil))
}

// errCSRF is the reason a changing request is refused.
var errCSRF = errors.New("the form is out of date or did not come from this page; reload the page and try again")

// checkPost checks a request that changes something: POST, the form
// token, and, when the browser sends one, an Origin of this host.
func (h *Handler) checkPost(r *http.Request, id identity) error {
	if r.Method != http.MethodPost {
		return fmt.Errorf("%w: method %s", errCSRF, r.Method)
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		// Host names only: a proxy in front of WHM may change the port.
		if err != nil || !strings.EqualFold(u.Hostname(), host) {
			return fmt.Errorf("%w: origin %q", errCSRF, o)
		}
	}
	want := csrfToken(h.Secret, id.User, id.Session)
	got := r.PostForm.Get("csrf")
	if !hmac.Equal([]byte(got), []byte(want)) {
		return errCSRF
	}
	return nil
}
