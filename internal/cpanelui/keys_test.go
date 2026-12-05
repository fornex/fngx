// SPDX-License-Identifier: GPL-3.0-or-later

package cpanelui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// U-13: every literal text key of the pages exists in English and Russian;
// a missing one would show the key itself to the client.
func TestTextKeys(t *testing.T) {
	// A key ending in "." is a prefix; the full keys come from data. Keys
	// of p.Opt may be missing on purpose.
	use := regexp.MustCompile(`\.T "([a-z0-9_.]*[a-z0-9_])"|\.T\("([a-z0-9_.]*[a-z0-9_])"`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := filepath.Glob("templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, f := range append(files, tmpl...) {
		data, err := os.ReadFile(f) //nolint:gosec // the package's own files
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range use.FindAllStringSubmatch(string(data), -1) {
			keys[m[1]+m[2]] = f
		}
	}
	if len(keys) < 20 {
		t.Fatalf("only %d keys found", len(keys))
	}
	for _, lang := range []string{"en", "ru"} {
		data, err := os.ReadFile(filepath.Join("..", "i18n", "locales", lang+".json")) //nolint:gosec // the repository's own files
		if err != nil {
			t.Fatal(err)
		}
		var cat map[string]string
		if err := json.Unmarshal(data, &cat); err != nil {
			t.Fatal(err)
		}
		for k, f := range keys {
			if _, ok := cat[k]; !ok {
				t.Errorf("%s: %s missing (%s)", lang, k, f)
			}
		}
	}
}
