// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func fullPHP() PHPSettings {
	return PHPSettings{
		INI: ptr([]INIEntry{"memory_limit=256M"}), AdminINI: ptr([]INIEntry{"disable_functions=exec"}),
		MaxChildren: ptr(10), MaxRequests: ptr(500), IdleTimeout: ptr(30), RequestTimeout: ptr(300),
		FCGIReadTimeout: ptr(300),
	}
}

func TestINIEntryValidate_N6(t *testing.T) { // PHP-3, N-6
	good := []string{
		"memory_limit=256M", "display_errors=", "session.save_path=/tmp", "SMTP=localhost",
		"disable_functions=exec,passthru,shell_exec,system", "error_reporting=E_ALL & ~E_NOTICE",
		"date.timezone=Europe/Moscow", "x=" + strings.Repeat("a", MaxINIValueLen),
	}
	for _, s := range good {
		if err := INIEntry(s).Validate(); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	bad := []string{
		"", "memory_limit", "=1", "1abc=1", "_x=1", "memory limit=1", "a-b=1",
		"x=\"quoted\"", `x=a\b`, "x=${HOME}", "x=a;b", "x=a=b", "x=O'Reilly", "x=[a]", "x={a}", "x=a\nb", "x=a\x00", "x=é",
		"x=" + strings.Repeat("a", MaxINIValueLen+1), strings.Repeat("a", 129) + "=1",
		// A newline in the name would start a new pool directive.
		"x\nlisten=1",
	}
	for _, s := range bad {
		if err := INIEntry(s).Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: got %v, want ErrInvalid", s, err)
		}
	}
	if n, v := INIEntry("a.b=c=d").Split(); n != "a.b" || v != "c=d" {
		t.Errorf("Split: %q %q", n, v)
	}
}

func TestPHPSettingsValidate(t *testing.T) { // PHP-3, PHP-5
	if err := fullPHP().validate(); err != nil {
		t.Fatal(err)
	}
	bad := []PHPSettings{
		{INI: ptr([]INIEntry{"memory_limit=1", "memory_limit=2"})},
		{AdminINI: ptr([]INIEntry{"bad"})},
		{MaxChildren: ptr(0)},
		{MaxChildren: ptr(MaxFPMChildren + 1)},
		{MaxRequests: ptr(-1)},
		{IdleTimeout: ptr(0)},
		{RequestTimeout: ptr(MaxFPMTimeout + 1)},
		{FCGIReadTimeout: ptr(0)},
	}
	for i, s := range bad {
		if err := s.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%d: got %v, want ErrInvalid", i, err)
		}
	}
	long := make([]INIEntry, MaxINIEntries+1)
	for i := range long {
		long[i] = INIEntry("a" + strings.Repeat("b", i%100) + string(rune('a'+i/100)) + "=1")
	}
	if err := (PHPSettings{AdminINI: &long}).validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("long list: %v", err)
	}
}

func TestResolvePHP_PHP3(t *testing.T) { // PHP-3, PHP-5, decision 37
	srv := Server{Defaults: Settings{PHPSettings: PHPSettings{
		AdminINI: ptr([]INIEntry{"disable_functions=exec", "allow_url_fopen=off"}),
		INI:      ptr([]INIEntry{"memory_limit=128M"}),
	}}}
	user := Settings{PHPSettings: PHPSettings{
		AdminINI:    ptr([]INIEntry{"allow_url_fopen=on"}),
		INI:         ptr([]INIEntry{"memory_limit=256M", "upload_max_filesize=64M"}),
		MaxChildren: ptr(8),
	}}
	domain := Settings{PHPSettings: PHPSettings{
		INI: ptr([]INIEntry{
			"memory_limit=512M",
			"open_basedir=/",          // not on the client list: dropped
			"disable_functions=",      // not on the client list either
			"post_max_size=64M",       // allowed
			"upload_max_filesize=32M", // overrides the user value
		}),
		FCGIReadTimeout: ptr(120),
	}}
	got := Resolve(srv, user, domain).PHP
	want := PHPEffective{
		AdminINI:        []INIEntry{"allow_url_fopen=on", "disable_functions=exec"},
		INI:             []INIEntry{"memory_limit=512M", "post_max_size=64M", "upload_max_filesize=32M"},
		MaxChildren:     Resolved[int]{8, LayerUser},
		MaxRequests:     Resolved[int]{BuiltinFPMMaxRequests, LayerBuiltin},
		IdleTimeout:     Resolved[int]{BuiltinFPMIdleTimeout, LayerBuiltin},
		RequestTimeout:  Resolved[int]{BuiltinFPMReqTimeout, LayerBuiltin},
		FCGIReadTimeout: Resolved[int]{120, LayerDomain},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}

	t.Run("admin directive wins over the client list", func(t *testing.T) {
		s := srv
		s.PHP.ClientINI = ptr([]ININame{"memory_limit", "disable_functions"})
		d := Settings{PHPSettings: PHPSettings{INI: ptr([]INIEntry{"disable_functions=", "memory_limit=1G"})}}
		got := Resolve(s, Settings{}, d).PHP
		if !reflect.DeepEqual(got.INI, []INIEntry{"memory_limit=1G"}) {
			t.Fatalf("INI %v", got.INI)
		}
	})
	t.Run("server layer is the admin's and not filtered", func(t *testing.T) {
		s := Server{Defaults: Settings{PHPSettings: PHPSettings{INI: ptr([]INIEntry{"open_basedir=/home"})}}}
		got := Resolve(s, Settings{}, Settings{}).PHP
		if !reflect.DeepEqual(got.INI, []INIEntry{"open_basedir=/home"}) {
			t.Fatalf("INI %v", got.INI)
		}
	})
	t.Run("locked lists use the server only", func(t *testing.T) {
		s := srv
		s.Access = map[Field]Access{FieldPHPINI: AccessLocked, FieldPHPAdminINI: AccessLocked}
		got := Resolve(s, user, domain).PHP
		if !reflect.DeepEqual(got.AdminINI, []INIEntry{"allow_url_fopen=off", "disable_functions=exec"}) ||
			!reflect.DeepEqual(got.INI, []INIEntry{"memory_limit=128M"}) {
			t.Fatalf("got %+v", got)
		}
	})
	t.Run("empty client list", func(t *testing.T) {
		s := Server{PHP: ServerPHP{ClientINI: ptr([]ININame{})}}
		got := Resolve(s, Settings{}, domain).PHP
		if len(got.INI) != 0 {
			t.Fatalf("INI %v", got.INI)
		}
	})
}

func TestCheckClientChange_PHP3(t *testing.T) { // PHP-3, decision 37, A-7
	srv := Server{}
	ok := Settings{PHPSettings: PHPSettings{INI: ptr([]INIEntry{"memory_limit=256M"})}}
	if err := CheckClientChange(srv, Settings{}, ok); err != nil {
		t.Fatalf("allowed directive: %v", err)
	}
	for name, after := range map[string]Settings{
		"directive not on the list": {PHPSettings: PHPSettings{INI: ptr([]INIEntry{"open_basedir=/"})}},
		"admin list":                {PHPSettings: PHPSettings{AdminINI: ptr([]INIEntry{"memory_limit=1G"})}},
		"pool parameter":            {PHPSettings: PHPSettings{MaxChildren: ptr(100)}},
	} {
		if err := CheckClientChange(srv, Settings{}, after); !errors.Is(err, ErrNotPermitted) {
			t.Errorf("%s: got %v, want ErrNotPermitted", name, err)
		}
	}
	// Removing the list is always allowed.
	if err := CheckClientChange(srv, ok, Settings{}); err != nil {
		t.Errorf("remove: %v", err)
	}
}

func TestAdminListStaysAdmin_PHP3(t *testing.T) { // PHP-3, decision 37
	srv := Server{Access: map[Field]Access{FieldPHPAdminINI: AccessClient}}
	if err := srv.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("client access to php_admin_ini: %v", err)
	}
	for _, a := range []Access{AccessAdmin, AccessLocked} {
		if err := (Server{Access: map[Field]Access{FieldPHPAdminINI: a}}).Validate(); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

func TestServerPHPValidate(t *testing.T) {
	if err := (ServerPHP{ClientINI: ptr([]ININame{"memory_limit", "memory_limit"})}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate: %v", err)
	}
	if err := (ServerPHP{ClientINI: ptr([]ININame{"bad name"})}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad name: %v", err)
	}
	for _, n := range BuiltinClientINI() {
		if err := n.Validate(); err != nil {
			t.Error(err)
		}
	}
}

func TestPHPSettingsRoundTrip(t *testing.T) { // A-3
	s := Settings{PHPSettings: fullPHP()}
	data, err := MarshalSettings(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSettings(data)
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	if !reflect.DeepEqual(got, s) {
		t.Fatalf("got %+v", got)
	}
	srv := Server{PHP: ServerPHP{ClientINI: ptr([]ININame{"memory_limit"})}}
	sdata, err := MarshalServer(srv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseServer(sdata); err != nil {
		t.Fatalf("%v\n%s", err, sdata)
	}
}
