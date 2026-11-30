// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"
)

func TestResolveSite_U5(t *testing.T) { // U-5, U-8, A-3
	e := Resolve(Server{}, Settings{}, Settings{}).Site
	want := SiteEffective{
		Autoindex:     Resolved[bool]{false, LayerBuiltin},
		Hotlink:       Resolved[bool]{false, LayerBuiltin},
		HTTPSRedirect: Resolved[bool]{false, LayerBuiltin},
		WWWRedirect:   Resolved[WWWRedirect]{WWWNone, LayerBuiltin},
		MP4:           Resolved[bool]{true, LayerBuiltin},
		FLV:           Resolved[bool]{false, LayerBuiltin},
		Userdir:       Resolved[bool]{false, LayerBuiltin},
	}
	if e != want {
		t.Errorf("built-in: got %+v, want %+v", e, want)
	}

	toWWW, toBare := WWWToWWW, WWWToBare
	srv := Server{Defaults: Settings{SiteSettings: SiteSettings{Hotlink: ptr(true), WWWRedirect: &toWWW}}}
	user := Settings{SiteSettings: SiteSettings{Autoindex: ptr(true)}}
	dom := Settings{SiteSettings: SiteSettings{WWWRedirect: &toBare, MP4: ptr(false)}}
	e = Resolve(srv, user, dom).Site
	if e.Hotlink != (Resolved[bool]{true, LayerServer}) || e.Autoindex != (Resolved[bool]{true, LayerUser}) ||
		e.WWWRedirect != (Resolved[WWWRedirect]{WWWToBare, LayerDomain}) || e.MP4 != (Resolved[bool]{false, LayerDomain}) {
		t.Errorf("layers: %+v", e)
	}

	// U-1: a locked field ignores the lower layers.
	srv.Access = map[Field]Access{FieldWWWRedirect: AccessLocked}
	if got := Resolve(srv, user, dom).Site.WWWRedirect; got != (Resolved[WWWRedirect]{WWWToWWW, LayerServer}) {
		t.Errorf("locked: %+v", got)
	}
}

func TestSiteAccess_U8(t *testing.T) { // U-8: the client changes the site features of own domains
	for _, f := range siteFields() {
		want := AccessClient
		if f == FieldUserdir {
			want = AccessAdmin // in Cpnginx's admin file
		}
		if a := (Server{}).AccessFor(f); a != want {
			t.Errorf("%s: access %s, want %s", f, a, want)
		}
	}
	if a := (Server{}).AccessFor(FieldFwXSSHeader); a != AccessClient {
		t.Errorf("fw_xss_header: access %s, want client", a)
	}
	toWWW := WWWToWWW
	after := Settings{SiteSettings: SiteSettings{Hotlink: ptr(true), WWWRedirect: &toWWW}}
	if err := CheckClientChange(Server{}, Settings{}, after); err != nil {
		t.Errorf("client change refused: %v", err)
	}
	srv := Server{Access: map[Field]Access{FieldHotlink: AccessAdmin}}
	if err := CheckClientChange(srv, Settings{}, after); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("admin-only field changed by the client: %v", err)
	}
}

func TestSiteValidate_N6(t *testing.T) { // N-6
	bad := WWWRedirect("to-www")
	if err := (Settings{SiteSettings: SiteSettings{WWWRedirect: &bad}}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad www redirect accepted: %v", err)
	}
	for _, e := range []Extension{"", "JPG", "j.pg", "jp g", "abcdefghijklmnopq", "$x"} {
		list := []Extension{e}
		if err := (ServerSite{HotlinkExtensions: &list}).Validate(); err == nil {
			t.Errorf("extension %q accepted", e)
		}
	}
	dup := []Extension{"png", "png"}
	if err := (ServerSite{HotlinkExtensions: &dup}).Validate(); err == nil {
		t.Error("duplicate extension accepted")
	}
	ok := []Extension{"png", "mp4", "woff2"}
	if err := (Server{Site: ServerSite{HotlinkExtensions: &ok}}).Validate(); err != nil {
		t.Errorf("valid list refused: %v", err)
	}
	if err := (SiteEffective{}).Validate(); err != nil {
		t.Errorf("zero effective refused: %v", err)
	}
}

func TestServerSiteValues(t *testing.T) {
	if v := (ServerSite{}).Values(); !slices.Equal(v.HotlinkExtensions, BuiltinHotlinkExtensions()) {
		t.Errorf("built-in list: %v", v.HotlinkExtensions)
	}
	for _, e := range BuiltinHotlinkExtensions() {
		if err := e.Validate(); err != nil {
			t.Error(err)
		}
	}
	empty := []Extension{}
	if v := (ServerSite{HotlinkExtensions: &empty}).Values(); len(v.HotlinkExtensions) != 0 {
		t.Errorf("empty list: %v", v.HotlinkExtensions)
	}
}

func TestSiteJSON(t *testing.T) { // keys in settings files
	toBare := WWWToBare
	s := Settings{SiteSettings: SiteSettings{Autoindex: ptr(true), WWWRedirect: &toBare},
		FirewallSettings: FirewallSettings{XSSHeader: ptr(true)}}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"fw_xss_header":true,"autoindex":true,"www_redirect":"to_bare"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if d := (Settings{}).Diff(s); !slices.Equal(d, []Field{FieldFwXSSHeader, FieldAutoindex, FieldWWWRedirect}) {
		t.Errorf("diff %v", d)
	}
}

func fullSite() SiteSettings {
	w := WWWToWWW
	return SiteSettings{Autoindex: ptr(true), Hotlink: ptr(true), HTTPSRedirect: ptr(true), WWWRedirect: &w, MP4: ptr(true), FLV: ptr(true), Userdir: ptr(true)}
}

// M-7, row 11: the static list is a server setting; nil is the built-in
// list, an empty list is kept empty, and the values are checked.
func TestServerStaticExtensions_M7(t *testing.T) {
	if v := (ServerSite{}).Values(); !slices.Equal(v.StaticExtensions, BuiltinStaticExtensions()) {
		t.Errorf("built-in list: %v", v.StaticExtensions)
	}
	for _, e := range BuiltinStaticExtensions() {
		if err := e.Validate(); err != nil {
			t.Error(err)
		}
	}
	own := []Extension{"css", "js"}
	s := ServerSite{StaticExtensions: &own}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	v := s.Values()
	if !slices.Equal(v.StaticExtensions, own) {
		t.Errorf("own list: %v", v.StaticExtensions)
	}
	v.StaticExtensions[0] = "x"
	if own[0] != "css" {
		t.Error("Values shares the stored list")
	}
	empty := []Extension{}
	if v := (ServerSite{StaticExtensions: &empty}).Values(); v.StaticExtensions == nil || len(v.StaticExtensions) != 0 {
		t.Errorf("empty list: %#v", v.StaticExtensions)
	}
	for _, bad := range [][]Extension{{"CSS"}, {".css"}, {"c*s"}, {""}, {"css", "css"}, {"abcdefghijklmnopq"}} {
		if err := (ServerSite{StaticExtensions: &bad}).Validate(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	long := make([]Extension, MaxStaticExtensions+1)
	for i := range long {
		long[i] = Extension("e" + strconv.Itoa(i))
	}
	if err := (ServerSite{StaticExtensions: &long}).Validate(); err == nil {
		t.Error("too long a list accepted")
	}
	b, err := json.Marshal(Server{Site: s})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"site":{"static_extensions":["css","js"]}}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
