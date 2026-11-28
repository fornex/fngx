// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"go.yaml.in/yaml/v3"
)

// maxFileSize bounds every cPanel file this package reads. The largest
// expected one is /etc/userdomains with one short line per domain; a
// server with 10 000 domains (N-1) stays far below this.
const maxFileSize = 16 << 20

// readFile reads a regular file under the source root. The file itself
// must not be a symbolic link (cPanel writes these files in place, and a
// link there is not cPanel's), a FIFO, device or directory: Lstat checks
// that before the file is opened, so a FIFO cannot block the reader, and
// os.SameFile after opening makes sure the file opened is the one
// checked. A file larger than maxFileSize is refused. os.Root keeps relative paths inside
// Config.Root; on a server Config.Root is "/", so what keeps a path
// inside the cPanel directories is that every name used in one is
// checked first (model.ParseUser, model.ParseDomain).
func (s *Source) readFile(name string) ([]byte, error) {
	st, err := s.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("/%s: not a regular file", name)
	}
	// O_NONBLOCK in case the entry was swapped for a FIFO after Lstat.
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fst, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(st, fst) {
		return nil, fmt.Errorf("/%s: changed while being opened", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("/%s: larger than %d bytes", name, maxFileSize)
	}
	return data, nil
}

// isRegular reports whether name exists as a regular file under the root.
// A missing file is (false, nil); an entry that exists but is not a
// regular file (a symbolic link, directory or FIFO) is an error, so that
// it cannot silently count as missing.
func (s *Source) isRegular(name string) (bool, error) {
	st, err := s.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("/%s: not a regular file", name)
	}
	return true, nil
}

// readYAML decodes a cPanel YAML file into v. Fields v does not name are
// ignored: cPanel writes many keys this package does not need, and the
// format is not published, so new keys must not break the reader.
func (s *Source) readYAML(name string, v any) error {
	data, err := s.readFile(name)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// parseKeyValue reads "KEY=value" lines, as in /var/cpanel/users/<user>
// and /var/cpanel/cpanel.config. Empty lines, lines starting with '#' and
// lines without '=' are skipped: only a few keys are used, and an
// unexpected line elsewhere in these files must not stop every rebuild
// (or every block of a domain). The last value of a repeated key wins.
func parseKeyValue(data []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxFileSize)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out, sc.Err()
}

// parseColonList reads "name: value" lines, as in /etc/userdomains. Empty
// lines are skipped; a line without ": " is an error.
func parseColonList(data []byte, each func(name, value string) error) error {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), maxFileSize)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			return fmt.Errorf("line %d: no ': '", n)
		}
		if err := each(k, v); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return sc.Err()
}
