// SPDX-License-Identifier: GPL-3.0-or-later

// Package i18n translates the texts of the interfaces (U-13). English is
// built into the program and is the reference: every key exists in it.
// Other languages are JSON files that map keys to texts; the ones bundled
// with the program are embedded, and the admin can add or override a
// language with a file of the same form in a directory of the server
// (docs/whm.md).
//
// A text may contain the verbs of package fmt (%s, %d); a translation must
// use the same verbs in the same order.
package i18n

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

//go:embed locales/*.json
var bundled embed.FS

// Default is the language every key exists in.
const Default = "en"

// MaxFileSize limits a language file.
const MaxFileSize = 1 << 20

var tagRe = regexp.MustCompile(`^[a-z]{2,3}(_[a-z0-9]{2,8})?$`)

// Normalize turns a language tag as cPanel or a browser writes it ("ru",
// "pt-BR", "es_419") into the form of a file name: lower case with '_'.
// An invalid tag gives "".
func Normalize(tag string) string {
	t := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tag), "-", "_"))
	if !tagRe.MatchString(t) {
		return ""
	}
	return t
}

// Catalog is the texts of one language with English behind it.
type Catalog struct {
	lang     string
	msgs     map[string]string
	fallback map[string]string
}

// Lang is the language of the catalog: the requested one, its base
// language, or Default when no file was found.
func (c *Catalog) Lang() string { return c.lang }

// T returns the text of key with args formatted into it. A key missing
// in the language comes from English; a key missing there too is
// returned as it is, so a forgotten text shows up instead of vanishing.
func (c *Catalog) T(key string, args ...any) string {
	s, ok := c.msgs[key]
	if !ok {
		if s, ok = c.fallback[key]; !ok {
			s = key
		}
	}
	if len(args) == 0 {
		return s
	}
	return fmt.Sprintf(s, args...)
}

// Has reports whether key has a text in the language or in English.
func (c *Catalog) Has(key string) bool {
	if _, ok := c.msgs[key]; ok {
		return true
	}
	_, ok := c.fallback[key]
	return ok
}

// Load returns the catalog of lang. The admin's file in dir, if any,
// overrides texts of the bundled file of that language. A file that
// cannot be read or parsed is skipped and reported in warnings, so a
// broken translation never breaks the interface. dir may be empty.
func Load(lang, dir string) (c *Catalog, warnings []error) {
	en, err := parse(mustRead(Default))
	if err != nil {
		panic(fmt.Sprintf("i18n: built-in %s.json: %v", Default, err)) // covered by tests
	}
	c = &Catalog{lang: Default, msgs: en, fallback: en}
	lang = Normalize(lang)
	if lang == "" || lang == Default {
		return c, nil
	}
	for _, l := range candidates(lang) {
		msgs, found, warn := loadLang(l, dir)
		warnings = append(warnings, warn...)
		if found {
			c.lang, c.msgs = l, msgs
			return c, warnings
		}
	}
	return c, warnings
}

// candidates are lang and, for "pt_br", its base language "pt".
func candidates(lang string) []string {
	if base, _, ok := strings.Cut(lang, "_"); ok {
		return []string{lang, base}
	}
	return []string{lang}
}

func loadLang(lang, dir string) (map[string]string, bool, []error) {
	var warnings []error
	msgs := map[string]string{}
	found := false
	if data, err := bundled.ReadFile("locales/" + lang + ".json"); err == nil {
		m, err := parse(data)
		if err != nil {
			warnings = append(warnings, fmt.Errorf("built-in %s.json: %w", lang, err))
		} else {
			msgs, found = m, true
		}
	}
	if dir != "" {
		m, err := readFile(filepath.Join(dir, lang+".json"))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			warnings = append(warnings, err)
		default:
			for k, v := range m {
				msgs[k] = v
			}
			found = true
		}
	}
	return msgs, found, warnings
}

func readFile(p string) (map[string]string, error) {
	f, err := os.Open(p) //nolint:gosec // the admin's locale directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", p, MaxFileSize)
	}
	m, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return m, nil
}

func mustRead(lang string) []byte {
	data, err := bundled.ReadFile("locales/" + lang + ".json")
	if err != nil {
		panic(fmt.Sprintf("i18n: built-in %s.json: %v", lang, err))
	}
	return data
}

// parse reads a language file: one JSON object of strings. A key that
// starts with "_" is a comment for translators and is dropped.
func parse(data []byte) (map[string]string, error) {
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	for k := range m {
		if strings.HasPrefix(k, "_") {
			delete(m, k)
		}
	}
	return m, nil
}

// Languages lists the languages available: the bundled ones and those
// with a file in dir.
func Languages(dir string) []string {
	set := map[string]bool{}
	if entries, err := fs.ReadDir(bundled, "locales"); err == nil {
		for _, e := range entries {
			set[strings.TrimSuffix(e.Name(), ".json")] = true
		}
	}
	if dir != "" {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if l, ok := strings.CutSuffix(e.Name(), ".json"); ok && Normalize(l) == l {
					set[l] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// Keys returns the keys of the built-in English texts, sorted.
func Keys() []string {
	en, _ := parse(mustRead(Default))
	out := make([]string, 0, len(en))
	for k := range en {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Bundled returns the parsed bundled file of lang, for tests of the
// translations.
func Bundled(lang string) (map[string]string, error) {
	data, err := bundled.ReadFile("locales/" + lang + ".json")
	if err != nil {
		return nil, err
	}
	return parse(data)
}
