// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"fmt"
	"os"
	"testing"
)

// TestMain keeps the tests away from the installer state of the machine
// they run on (/var/lib/fngx): commands that render read it for the
// templates directory and for whether the plugin is enabled.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fngx-cli-state-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	installStateDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
