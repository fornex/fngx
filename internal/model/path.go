// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// maxPathLen bounds a file path that goes into nginx configuration.
const maxPathLen = 4096

// CheckPath accepts a clean absolute path made of characters that have no
// meaning in nginx configuration and in file name globbing (N-6). The
// generator prints such a path bare, so it reads the same to a human as to
// nginx.
func CheckPath(p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if len(p) > maxPathLen {
		return fmt.Errorf("path longer than %d bytes", maxPathLen)
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%s: must be a clean absolute path", quote(p))
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("/._-+@,=~", c) >= 0
		if !ok {
			return fmt.Errorf("%s: character %s not allowed", quote(p), byteName(c))
		}
	}
	return nil
}
