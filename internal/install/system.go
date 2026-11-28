// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fornex/fngx/internal/apply"
)

// System is every side effect the installer has: commands and files. Paths
// are absolute paths on the server.
type System interface {
	// Run executes a command without a shell and returns its standard
	// output. A non-zero exit is an error that includes standard error.
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	ReadFile(path string) ([]byte, error)
	// WriteFile replaces path atomically: a temporary file in the same
	// directory, then a rename. Missing parent directories are created.
	WriteFile(path string, data []byte, perm fs.FileMode) error
	// Lstat does not follow a final symlink.
	Lstat(path string) (fs.FileInfo, error)
	MkdirAll(path string, perm fs.FileMode) error
	Rename(from, to string) error
	// Remove removes a file or an empty directory; a missing path is not
	// an error.
	Remove(path string) error
	// RemoveAll removes a tree; a missing path is not an error.
	RemoveAll(path string) error
	// Glob is filepath.Glob on the server.
	Glob(pattern string) ([]string, error)
	// DirFS gives read access to a directory tree, for backups.
	DirFS(path string) fs.FS
	// Lock takes an exclusive lock on path, waiting until ctx ends.
	Lock(ctx context.Context, path string) (unlock func() error, err error)
}

// Host is the System of the running server. Root, when set, is prepended
// to every file path; tests use it to run against a directory of fixtures.
type Host struct {
	Root string
	// Env, when set, replaces the environment of commands.
	Env []string
}

func (h Host) path(p string) string {
	if h.Root == "" {
		return p
	}
	return filepath.Join(h.Root, p)
}

// Run implements System.
func (h Host) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed command names; arguments are never passed to a shell (N-6)
	if h.Env != nil {
		cmd.Env = h.Env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("%s: %w", name, err)
	}
	return stdout.Bytes(), nil
}

// ReadFile implements System.
func (h Host) ReadFile(p string) ([]byte, error) {
	return os.ReadFile(h.path(p))
}

// WriteFile implements System.
func (h Host) WriteFile(p string, data []byte, perm fs.FileMode) error {
	full := h.path(p)
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // system directories such as /etc/systemd/system are world-readable
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(full)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, full); err != nil {
		return err
	}
	tmp = ""
	if d, err := os.Open(dir); err == nil { //nolint:gosec // parent of a path written above
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Lstat implements System.
func (h Host) Lstat(p string) (fs.FileInfo, error) { return os.Lstat(h.path(p)) }

// MkdirAll implements System.
func (h Host) MkdirAll(p string, perm fs.FileMode) error { return os.MkdirAll(h.path(p), perm) }

// Rename implements System.
func (h Host) Rename(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(h.path(to)), 0o700); err != nil {
		return err
	}
	return os.Rename(h.path(from), h.path(to))
}

// Remove implements System.
func (h Host) Remove(p string) error {
	err := os.Remove(h.path(p))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// RemoveAll implements System.
func (h Host) RemoveAll(p string) error { return os.RemoveAll(h.path(p)) }

// Glob implements System.
func (h Host) Glob(pattern string) ([]string, error) {
	m, err := filepath.Glob(h.path(pattern))
	if err != nil || h.Root == "" {
		return m, err
	}
	for i := range m {
		rel, err := filepath.Rel(h.Root, m[i])
		if err != nil {
			return nil, err
		}
		m[i] = "/" + rel
	}
	return m, nil
}

// DirFS implements System.
func (h Host) DirFS(p string) fs.FS { return os.DirFS(h.path(p)) }

// Lock implements System.
func (h Host) Lock(ctx context.Context, p string) (func() error, error) {
	if err := os.MkdirAll(filepath.Dir(h.path(p)), 0o700); err != nil {
		return nil, err
	}
	return apply.Lock(ctx, h.path(p))
}

// exists reports whether path exists (without following a final symlink).
// Errors other than "does not exist" count as existing, so a check never
// passes because a path could not be read.
func exists(sys System, path string) bool {
	_, err := sys.Lstat(path)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// isNotExist reports whether err means a missing file.
func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}
