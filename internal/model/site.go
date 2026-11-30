// SPDX-License-Identifier: GPL-3.0-or-later

package model

import (
	"errors"
	"fmt"
	"slices"
)

// Site features of a domain (U-5, U-8): directory listing, hotlink
// protection, the HTTP to HTTPS and www redirects, and MP4 and FLV
// pseudo-streaming; rows 2, 7, 8 and 39 of the parity list in section 17 of
// the requirements. docs/templates.md describes the nginx directives that
// implement them.
//
// All of them are domain settings ([SiteSettings], with an access level
// each). The list of file extensions hotlink protection guards applies to
// every domain and is a server setting ([ServerSite]).

// Site fields. Each equals the JSON key in settings files.
const (
	FieldAutoindex     Field = "autoindex"      // U-5, U-8, row 2
	FieldHotlink       Field = "hotlink"        // U-5, U-8, row 7
	FieldHTTPSRedirect Field = "https_redirect" // U-8, row 39
	FieldWWWRedirect   Field = "www_redirect"   // U-8, row 39
	FieldMP4           Field = "mp4"            // U-5, row 8
	FieldFLV           Field = "flv"            // U-5, row 8
	FieldUserdir       Field = "userdir"        // U-5, row 5
)

func siteFields() []Field {
	return []Field{FieldAutoindex, FieldHotlink, FieldHTTPSRedirect, FieldWWWRedirect, FieldMP4, FieldFLV, FieldUserdir}
}

// siteAccess: the site fields are open to the client (the built-in access
// of builtinAccess), as Cpnginx keeps them in the client's own settings
// file and offers them in cPanel (docs/discovery/cpnginx-settings.md);
// userdir is the admin's, as it is in Cpnginx's admin file. ok is false
// for other fields.
func siteAccess(f Field) (a Access, ok bool) {
	if f == FieldUserdir {
		return AccessAdmin, true
	}
	return "", false
}

// WWWRedirect says whether the www and bare names of a domain redirect to
// each other (U-8).
type WWWRedirect string

// WWW redirects.
const (
	// WWWNone: both names answer.
	WWWNone WWWRedirect = "none"
	// WWWToBare: www.<name> redirects to <name>.
	WWWToBare WWWRedirect = "to_bare"
	// WWWToWWW: <name> redirects to www.<name>.
	WWWToWWW WWWRedirect = "to_www"
)

// Validate reports whether w is a known value.
func (w WWWRedirect) Validate() error {
	switch w {
	case WWWNone, WWWToBare, WWWToWWW:
		return nil
	}
	return invalid("www redirect", string(w), "must be none, to_bare or to_www")
}

// Extension is a file name extension without the dot: 1 to 16 lower-case
// ASCII letters and digits, which are literal inside a regular expression.
type Extension string

const maxExtensionLen = 16

// Validate checks the character set and the length.
func (e Extension) Validate() error {
	if e == "" || len(e) > maxExtensionLen {
		return invalid("extension", string(e), fmt.Sprintf("must be 1 to %d characters", maxExtensionLen))
	}
	for i := 0; i < len(e); i++ {
		if c := e[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return invalid("extension", string(e), "only a-z and 0-9 allowed")
		}
	}
	return nil
}

// maxHotlinkExtensions bounds the server's hotlink list,
// MaxStaticExtensions its static list.
const (
	maxHotlinkExtensions = 200
	MaxStaticExtensions  = 200
)

// SiteSettings is the site part of one settings layer. Like the rest of
// [Settings], a nil field is inherited.
type SiteSettings struct {
	// Autoindex lists a directory that has no index file (nginx mode; in
	// proxy and hybrid mode Apache answers for directories).
	Autoindex *bool `json:"autoindex,omitempty"`
	// Hotlink refuses requests for files with the server's hotlink
	// extensions whose Referer names another site.
	Hotlink *bool `json:"hotlink,omitempty"`
	// HTTPSRedirect redirects HTTP requests to HTTPS when the domain has a
	// certificate.
	HTTPSRedirect *bool `json:"https_redirect,omitempty"`
	// WWWRedirect redirects between the www and bare names.
	WWWRedirect *WWWRedirect `json:"www_redirect,omitempty"`
	// MP4 and FLV turn on pseudo-streaming of .mp4 and .flv files that
	// nginx serves (hybrid and nginx mode).
	MP4 *bool `json:"mp4,omitempty"`
	FLV *bool `json:"flv,omitempty"`
	// Userdir serves /~<owner>/ from the owner's public_html in nginx mode
	// (in proxy and hybrid mode Apache's mod_userdir decides); only the
	// domain owner's own directory (customer, 29.11.2026).
	Userdir *bool `json:"userdir,omitempty"`
}

func (s SiteSettings) validate() error {
	if s.WWWRedirect != nil {
		return s.WWWRedirect.Validate()
	}
	return nil
}

func (s SiteSettings) diff(o SiteSettings) []Field {
	var out []Field
	add := func(f Field, same bool) {
		if !same {
			out = append(out, f)
		}
	}
	add(FieldAutoindex, eqPtr(s.Autoindex, o.Autoindex))
	add(FieldHotlink, eqPtr(s.Hotlink, o.Hotlink))
	add(FieldHTTPSRedirect, eqPtr(s.HTTPSRedirect, o.HTTPSRedirect))
	add(FieldWWWRedirect, eqPtr(s.WWWRedirect, o.WWWRedirect))
	add(FieldMP4, eqPtr(s.MP4, o.MP4))
	add(FieldFLV, eqPtr(s.FLV, o.FLV))
	add(FieldUserdir, eqPtr(s.Userdir, o.Userdir))
	return out
}

// Built-in site values for a server without Cpnginx (customer, 29.11.2026:
// "cautious" defaults): everything off except MP4 pseudo-streaming. A
// migration from Cpnginx sets the server's values from Cpnginx's.
const (
	BuiltinAutoindex     = false
	BuiltinHotlink       = false
	BuiltinHTTPSRedirect = false
	BuiltinWWWRedirect   = WWWNone
	BuiltinMP4           = true
	BuiltinFLV           = false
	BuiltinUserdir       = false
)

// SiteEffective is the resolved site features of a domain.
type SiteEffective struct {
	Autoindex     Resolved[bool]
	Hotlink       Resolved[bool]
	HTTPSRedirect Resolved[bool]
	WWWRedirect   Resolved[WWWRedirect]
	MP4           Resolved[bool]
	FLV           Resolved[bool]
	Userdir       Resolved[bool]
}

func resolveSite(srv Server, u, d SiteSettings) SiteEffective {
	s := srv.Defaults.SiteSettings
	a := srv.AccessFor
	return SiteEffective{
		Autoindex:     pick(a(FieldAutoindex), BuiltinAutoindex, s.Autoindex, u.Autoindex, d.Autoindex),
		Hotlink:       pick(a(FieldHotlink), BuiltinHotlink, s.Hotlink, u.Hotlink, d.Hotlink),
		HTTPSRedirect: pick(a(FieldHTTPSRedirect), BuiltinHTTPSRedirect, s.HTTPSRedirect, u.HTTPSRedirect, d.HTTPSRedirect),
		WWWRedirect:   pick(a(FieldWWWRedirect), BuiltinWWWRedirect, s.WWWRedirect, u.WWWRedirect, d.WWWRedirect),
		MP4:           pick(a(FieldMP4), BuiltinMP4, s.MP4, u.MP4, d.MP4),
		FLV:           pick(a(FieldFLV), BuiltinFLV, s.FLV, u.FLV, d.FLV),
		Userdir:       pick(a(FieldUserdir), BuiltinUserdir, s.Userdir, u.Userdir, d.Userdir),
	}
}

// Validate checks resolved values, for consumers that receive an
// Effective from elsewhere. The zero WWWRedirect is accepted as "none".
func (e SiteEffective) Validate() error {
	if e.WWWRedirect.Value == "" {
		return nil
	}
	return e.WWWRedirect.Value.Validate()
}

// ServerSite holds the site settings that exist only on the server.
type ServerSite struct {
	// HotlinkExtensions are the file extensions hotlink protection guards;
	// nil is the built-in list, an empty list guards nothing.
	HotlinkExtensions *[]Extension `json:"hotlink_extensions,omitempty"`
	// StaticExtensions are the file extensions nginx serves itself in
	// hybrid mode (M-7, row 11 of the parity list) and the files that get
	// the browser expiry of static_expires (C-6); nil is the built-in
	// list, an empty list leaves every request of a hybrid domain to
	// Apache.
	StaticExtensions *[]Extension `json:"static_extensions,omitempty"`
}

// Validate checks every value that is set.
func (s ServerSite) Validate() error {
	var errs []error
	if s.HotlinkExtensions != nil {
		errs = append(errs, checkList("hotlink_extensions", *s.HotlinkExtensions, maxHotlinkExtensions))
	}
	if s.StaticExtensions != nil {
		errs = append(errs, checkList("static_extensions", *s.StaticExtensions, MaxStaticExtensions))
	}
	return errors.Join(errs...)
}

// BuiltinHotlinkExtensions returns the built-in hotlink list: images and
// media files (customer, 29.11.2026).
func BuiltinHotlinkExtensions() []Extension {
	return []Extension{"avif", "bmp", "flv", "gif", "ico", "jpeg", "jpg", "mp3", "mp4", "ogg", "png", "svg", "webm", "webp"}
}

// BuiltinStaticExtensions returns the built-in static list (M-7): common
// images, fonts, styles, scripts, documents, archives and media. It is a
// proposal of the developer; Cpnginx's own list is not documented, and a
// migration from Cpnginx carries the server's list over.
func BuiltinStaticExtensions() []Extension {
	return []Extension{
		"7z", "avif", "bmp", "css", "csv", "doc", "docx", "eot", "flv", "gif",
		"gz", "ico", "jpeg", "jpg", "js", "json", "map", "mp3", "mp4", "ogg",
		"otf", "pdf", "png", "ppt", "pptx", "rar", "svg", "svgz", "tar", "tgz",
		"tif", "tiff", "ttf", "txt", "wav", "webm", "webp", "woff", "woff2",
		"xls", "xlsx", "xml", "zip",
	}
}

// SiteValues is a ServerSite with built-in values filled in.
type SiteValues struct {
	HotlinkExtensions []Extension
	StaticExtensions  []Extension
}

// Values returns the settings with built-in values filled in.
func (s ServerSite) Values() SiteValues {
	v := SiteValues{HotlinkExtensions: BuiltinHotlinkExtensions(), StaticExtensions: BuiltinStaticExtensions()}
	if s.HotlinkExtensions != nil {
		v.HotlinkExtensions = slices.Clone(*s.HotlinkExtensions)
	}
	if s.StaticExtensions != nil {
		v.StaticExtensions = slices.Clone(*s.StaticExtensions)
	}
	return v
}
