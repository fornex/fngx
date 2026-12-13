// SPDX-License-Identifier: GPL-3.0-or-later

package cpapi

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestReason(t *testing.T) {
	licence, err := os.ReadFile("testdata/expired-licence.json")
	if err != nil {
		t.Fatal(err)
	}
	long := `{"statusmsg":"` + strings.Repeat("é", 150) + `"}`
	for _, c := range []struct {
		name, in, want string
	}{
		{"metadata reason", `{"metadata":{"result":0,"reason":"Access denied"}}`, "Access denied"},
		{"metadata reason wins", `{"metadata":{"result":0,"reason":"Access denied"},"statusmsg":"other"}`, "Access denied"},
		// Observed with an expired licence on cPanel 134.
		{"expired licence", string(licence), "Cannot Read License File"},
		{"empty metadata reason", `{"metadata":{"result":0,"reason":"  "},"statusmsg":"Busy"}`, "Busy"},
		{"no text", `{"metadata":{"result":0}}`, `no reason given; output: "{\"metadata\":{\"result\":0}}"`},
		{"empty output", " \n", "no reason given; no output"},
		{"not JSON", "Cannot connect\n", `no reason given; output: "Cannot connect"`},
		{"long statusmsg", long, strings.Repeat("é", 100) + "..."},
		{"long output", strings.Repeat("x", 300), `no reason given; output: "` + strings.Repeat("x", 200) + `..."`},
	} {
		if got := Reason([]byte(c.in)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDecodeError(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", "unexpected end of JSON input; no output"},
		{"<html>Not Found</html>", `invalid character '<' looking for beginning of value; output: "<html>Not Found</html>"`},
	} {
		var v any
		err := json.Unmarshal([]byte(c.in), &v)
		got := DecodeError([]byte(c.in), err)
		if got.Error() != c.want || !errors.Is(got, err) {
			t.Errorf("%q: %v, want %s", c.in, got, c.want)
		}
	}
}
