// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"strings"
	"testing"
)

// TestCheckPath: only clean absolute paths of characters that need no
// quoting in nginx configuration pass (N-6).
func TestCheckPath(t *testing.T) {
	for _, p := range []string{"/", "/usr/local/share/fngx/blocked.html", "/a/b-c_d.e+f@g,h=i~j"} {
		if err := CheckPath(p); err != nil {
			t.Errorf("CheckPath(%q): %v", p, err)
		}
	}
	for _, p := range []string{
		"", "blocked.html", "/a/../b", "/a/", "/a//b", "/a b", "/a;b", "/a$b", "/a{b}", "/a'b", "/a*b", "/a\nb", "/путь",
		"/" + strings.Repeat("a", maxPathLen),
	} {
		if err := CheckPath(p); err == nil {
			t.Errorf("CheckPath(%q) accepted", p)
		}
	}
}
