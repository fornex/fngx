// SPDX-License-Identifier: GPL-3.0-or-later

package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"ru": "ru", "RU": "ru", "pt-BR": "pt_br", "es_419": "es_419", " en ": "en",
		"": "", "../ru": "", "ru/../../x": "", "i_cpanel_snowmen": "", "e": "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

var verbRe = regexp.MustCompile(`%[-+# 0]*[0-9]*(\.[0-9]+)?[a-zA-Z%]`)

// U-13: every bundled translation has only keys English has, and the same
// fmt verbs in the same order.
func TestBundledTranslations(t *testing.T) {
	en, err := Bundled(Default)
	if err != nil {
		t.Fatal(err)
	}
	if len(en) < 50 {
		t.Fatalf("en has %d keys", len(en))
	}
	langs := Languages("")
	if !slices.Contains(langs, "ru") {
		t.Errorf("bundled languages %v lack ru (customer decision W4)", langs)
	}
	for _, l := range langs {
		if l == Default {
			continue
		}
		m, err := Bundled(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		for k, v := range m {
			ev, ok := en[k]
			if !ok {
				t.Errorf("%s: key %q not in English", l, k)
				continue
			}
			if a, b := verbRe.FindAllString(ev, -1), verbRe.FindAllString(v, -1); !slices.Equal(a, b) {
				t.Errorf("%s: %q has verbs %v, English %v", l, k, b, a)
			}
		}
		// The bundled Russian translation is complete.
		if l == "ru" {
			for k := range en {
				if _, ok := m[k]; !ok {
					t.Errorf("ru lacks %q", k)
				}
			}
		}
	}
}

func TestLoad(t *testing.T) {
	c, warns := Load("ru_RU", "")
	if c.Lang() != "ru" || len(warns) > 0 {
		t.Fatalf("Load(ru_RU) = %s, %v", c.Lang(), warns)
	}
	if got := c.T("nav.domains"); got != "Домены" {
		t.Errorf("ru nav.domains = %q", got)
	}
	if got := c.T("domains.count", 3); got != "Доменов: 3" {
		t.Errorf("formatted = %q", got)
	}
	if got := c.T("no.such.key"); got != "no.such.key" {
		t.Errorf("missing key = %q", got)
	}
	if c, _ := Load("xx", ""); c.Lang() != Default || c.T("nav.domains") != "Domains" {
		t.Errorf("unknown language: %s", c.Lang())
	}
	if c, _ := Load("", ""); c.Lang() != Default {
		t.Errorf("empty language: %s", c.Lang())
	}

	// The admin adds a language and overrides a text.
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("de.json", `{"nav.domains": "Domains (de)", "_note": "x"}`)
	write("ru.json", `{"nav.domains": "Сайты"}`)
	write("fr.json", `{"nav.domains": 1}`)
	c, warns = Load("de", dir)
	if c.Lang() != "de" || c.T("nav.domains") != "Domains (de)" || c.T("nav.server") != "Server settings" || len(warns) > 0 {
		t.Errorf("de: %s %q %q %v", c.Lang(), c.T("nav.domains"), c.T("nav.server"), warns)
	}
	if c.Has("_note") {
		t.Error("comment key kept")
	}
	c, _ = Load("ru", dir)
	if c.T("nav.domains") != "Сайты" || c.T("nav.server") != "Настройки сервера" {
		t.Errorf("ru override: %q %q", c.T("nav.domains"), c.T("nav.server"))
	}
	// A broken file is skipped with a warning.
	c, warns = Load("fr", dir)
	if c.Lang() != Default || len(warns) != 1 {
		t.Errorf("broken fr: %s %v", c.Lang(), warns)
	}
	if got := Languages(dir); !slices.Equal(got, []string{"de", "en", "fr", "ru"}) {
		t.Errorf("Languages = %v", got)
	}
}

func TestKeys(t *testing.T) {
	keys := Keys()
	if !slices.IsSorted(keys) || !slices.Contains(keys, "nav.server") || slices.Contains(keys, "_comment") {
		t.Errorf("Keys = %d keys", len(keys))
	}
}
