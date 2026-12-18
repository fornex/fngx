// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/model"
)

// Kind is how a value is entered in a form.
type Kind string

// Kinds.
const (
	// KindBool: on, off, or not set (inherited).
	KindBool Kind = "bool"
	// KindInt: a whole number.
	KindInt Kind = "int"
	// KindText: one line of text, checked by the model.
	KindText Kind = "text"
	// KindEnum: one of Options.
	KindEnum Kind = "enum"
	// KindList: one value per line.
	KindList Kind = "list"
	// KindSet: any subset of Options.
	KindSet Kind = "set"
)

// Form values of KindBool.
const (
	On  = "on"
	Off = "off"
)

// Field is one value a page edits.
type Field struct {
	// Key is the JSON key of the value. A per-domain setting has the key
	// of model.Field ("mode"); it is a default on the server page, where
	// it also has an access level, and a domain value on the domain page.
	// A value that exists only on the server has the object and the key
	// in the server file ("cache.proxy").
	Key  string
	Kind Kind
	// Options are the values of KindEnum and KindSet.
	Options []string
	// PHPVersions: the options are the PHP versions set up for nginx
	// mode, which only the caller knows (PHP-2).
	PHPVersions bool
	// AppTemplates: the options are the application templates the
	// renderer has, which only the caller knows (T-4).
	AppTemplates bool
	// eff returns the effective value of a per-domain setting.
	eff func(model.Effective) (any, model.Layer)
}

// Setting returns the model field of a per-domain setting; ok is false for
// a server-only value.
func (f Field) Setting() (model.Field, bool) {
	if strings.Contains(f.Key, ".") {
		return "", false
	}
	return model.Field(f.Key), true
}

// Effective returns the effective value of a per-domain setting and the
// layer it comes from.
func (f Field) Effective(e model.Effective) (value any, from model.Layer, ok bool) {
	if f.eff == nil {
		return nil, 0, false
	}
	v, l := f.eff(e)
	return v, l, true
}

// Group is a titled list of fields; ID names it in translations.
type Group struct {
	ID     string
	Fields []Field
}

func res[T any](r model.Resolved[T]) (any, model.Layer) { return r.Value, r.From }

func boolField(key string, eff func(model.Effective) (any, model.Layer)) Field {
	return Field{Key: key, Kind: KindBool, eff: eff}
}

func intField(key string, eff func(model.Effective) (any, model.Layer)) Field {
	return Field{Key: key, Kind: KindInt, eff: eff}
}

func textField(key string, eff func(model.Effective) (any, model.Layer)) Field {
	return Field{Key: key, Kind: KindText, eff: eff}
}

func enumField[T ~string](key string, eff func(model.Effective) (any, model.Layer), opts ...T) Field {
	f := Field{Key: key, Kind: KindEnum, eff: eff}
	for _, o := range opts {
		f.Options = append(f.Options, string(o))
	}
	return f
}

func serverField(key string, k Kind, opts ...string) Field {
	return Field{Key: key, Kind: k, Options: opts}
}

// The per-domain settings, by group. Each list is in the order a page
// shows it.
var (
	generalFields = []Field{
		enumField(string(model.FieldMode), func(e model.Effective) (any, model.Layer) { return res(e.Mode) }, model.ModeProxy, model.ModeHybrid, model.ModeNginx),
		{Key: string(model.FieldPHPVersion), Kind: KindEnum, PHPVersions: true, eff: func(e model.Effective) (any, model.Layer) { return res(e.PHPVersion) }},
	}
	templateField = textField(string(model.FieldAppTemplate), func(e model.Effective) (any, model.Layer) { return res(e.AppTemplate) })
	// appTemplateField is templateField as a choice of the application
	// templates the server offers (T-2, T-4), for the domain pages of WHM
	// and cPanel; the server page keeps a text field.
	appTemplateField = func() Field {
		f := templateField
		f.Kind, f.AppTemplates = KindEnum, true
		return f
	}()
	cacheFields = []Field{
		boolField(string(model.FieldCache), func(e model.Effective) (any, model.Layer) { return res(e.Cache) }),
		textField(string(model.FieldCacheValid), func(e model.Effective) (any, model.Layer) { return res(e.CacheTuning.Valid) }),
		intField(string(model.FieldCacheMinUses), func(e model.Effective) (any, model.Layer) { return res(e.CacheTuning.MinUses) }),
		boolField(string(model.FieldCacheLock), func(e model.Effective) (any, model.Layer) { return res(e.CacheTuning.Lock) }),
		boolField(string(model.FieldCacheRevalidate), func(e model.Effective) (any, model.Layer) { return res(e.CacheTuning.Revalidate) }),
		boolField(string(model.FieldCacheUseStale), func(e model.Effective) (any, model.Layer) { return res(e.CacheTuning.UseStale) }),
		textField(string(model.FieldStaticExpires), func(e model.Effective) (any, model.Layer) { return res(e.CacheTuning.StaticExpires) }),
	}
	siteFields = []Field{
		boolField(string(model.FieldAutoindex), func(e model.Effective) (any, model.Layer) { return res(e.Site.Autoindex) }),
		boolField(string(model.FieldHotlink), func(e model.Effective) (any, model.Layer) { return res(e.Site.Hotlink) }),
		boolField(string(model.FieldHTTPSRedirect), func(e model.Effective) (any, model.Layer) { return res(e.Site.HTTPSRedirect) }),
		enumField(string(model.FieldWWWRedirect), func(e model.Effective) (any, model.Layer) { return res(e.Site.WWWRedirect) }, model.WWWNone, model.WWWToBare, model.WWWToWWW),
		boolField(string(model.FieldMP4), func(e model.Effective) (any, model.Layer) { return res(e.Site.MP4) }),
		boolField(string(model.FieldFLV), func(e model.Effective) (any, model.Layer) { return res(e.Site.FLV) }),
		boolField(string(model.FieldUserdir), func(e model.Effective) (any, model.Layer) { return res(e.Site.Userdir) }),
	}
	phpFields = []Field{
		intField(string(model.FieldFPMMaxChildren), func(e model.Effective) (any, model.Layer) { return res(e.PHP.MaxChildren) }),
		intField(string(model.FieldFPMMaxRequests), func(e model.Effective) (any, model.Layer) { return res(e.PHP.MaxRequests) }),
		intField(string(model.FieldFPMIdleTimeout), func(e model.Effective) (any, model.Layer) { return res(e.PHP.IdleTimeout) }),
		intField(string(model.FieldFPMReqTimeout), func(e model.Effective) (any, model.Layer) { return res(e.PHP.RequestTimeout) }),
		intField(string(model.FieldFCGIReadTimeout), func(e model.Effective) (any, model.Layer) { return res(e.PHP.FCGIReadTimeout) }),
	}
	// The firewall's per-domain switches (S-5, U-3). fw_deny has a page
	// of its own (decision 65), like the server's list.
	fwLimitFields = []Field{
		boolField(string(model.FieldFwReqIP), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.ReqIP) }),
		intField(string(model.FieldFwReqIPBurst), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.ReqIPBurst) }),
		boolField(string(model.FieldFwReqHost), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.ReqHost) }),
		intField(string(model.FieldFwReqHostBurst), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.ReqHostBurst) }),
		intField(string(model.FieldFwConnIP), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.ConnIP) }),
		intField(string(model.FieldFwConnHost), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.ConnHost) }),
		intField(string(model.FieldFwRate), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.Rate) }),
		intField(string(model.FieldFwMaxRanges), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.MaxRanges) }),
	}
	modsecFields = []Field{
		boolField(string(model.FieldModSecurity), func(e model.Effective) (any, model.Layer) { return res(e.ModSecurity.On) }),
		enumField(string(model.FieldModSecEngine), func(e model.Effective) (any, model.Layer) { return res(e.ModSecurity.Engine) }, model.ModSecOn, model.ModSecDetectionOnly),
		{Key: string(model.FieldModSecRemoveRule), Kind: KindList, eff: func(e model.Effective) (any, model.Layer) { return res(e.ModSecurity.RemovedRules) }},
	}
	fwFilterFields = []Field{
		{Key: string(model.FieldFwMethods), Kind: KindList, eff: func(e model.Effective) (any, model.Layer) { return res(e.Firewall.Methods) }},
		boolField(string(model.FieldFwBadUA), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.BadUA) }),
		boolField(string(model.FieldFwScanners), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.Scanners) }),
		boolField(string(model.FieldFwXSS), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.XSS) }),
		boolField(string(model.FieldFwSQLi), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.SQLi) }),
		boolField(string(model.FieldFwFileInj), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.FileInj) }),
		boolField(string(model.FieldFwRefererSpam), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.RefererSpam) }),
		enumField(string(model.FieldFwFrameOptions), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.FrameOptions) }, model.FrameOff, model.FrameSameOrigin, model.FrameDeny),
		boolField(string(model.FieldFwXSSHeader), func(e model.Effective) (any, model.Layer) { return res(e.Firewall.XSSHeader) }),
	}
	tuningFields = []Field{
		textField(string(model.FieldMaxBodySize), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.MaxBodySize) }),
		textField(string(model.FieldBodyBufferSize), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.BodyBufferSize) }),
		boolField(string(model.FieldProxyBuffering), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyBuffering) }),
		intField(string(model.FieldProxyConnTimeout), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyConnTimeout) }),
		intField(string(model.FieldProxySendTimeout), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxySendTimeout) }),
		intField(string(model.FieldProxyReadTimeout), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyReadTimeout) }),
		textField(string(model.FieldProxyBufferSize), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyBufferSize) }),
		textField(string(model.FieldProxyBuffers), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyBuffers) }),
		textField(string(model.FieldProxyBusyBuffers), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyBusyBuffers) }),
		textField(string(model.FieldProxyTempFileSize), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyTempFileSize) }),
		enumField(string(model.FieldProxyHTTPVersion), func(e model.Effective) (any, model.Layer) { return res(e.Tuning.ProxyHTTPVersion) }, model.HTTP10, model.HTTP11),
	}
)

// ServerPage returns the groups of the server settings page (U-1): the
// defaults of the per-domain settings with their access levels, and the
// values that exist only on the server. The firewall (U-3), ModSecurity,
// the php.ini lists (U-9) and the domain states (U-14) have pages of
// their own.
func ServerPage() []Group {
	return []Group{
		{ID: "general", Fields: append(slices.Clone(generalFields), templateField)},
		{ID: "cache", Fields: append([]Field{
			serverField("cache.proxy", KindBool),
			serverField("cache.fastcgi", KindBool),
		}, append(slices.Clone(cacheFields),
			serverField("cache.zone_mb", KindInt),
			serverField("cache.max_size_mb", KindInt),
			serverField("cache.inactive", KindText),
			serverField("cache.session_cookies", KindList),
		)...)},
		{ID: "site", Fields: append(slices.Clone(siteFields),
			serverField("site.static_extensions", KindList),
			serverField("site.hotlink_extensions", KindList),
		)},
		{ID: "php", Fields: slices.Clone(phpFields)},
		{ID: "tuning", Fields: append(slices.Clone(tuningFields),
			serverField("tls.protocols", KindSet, string(model.TLSv1), string(model.TLSv11), string(model.TLSv12), string(model.TLSv13)),
		)},
		// The clients' own rules (T-7, customer decision 72).
		{ID: "client_rules", Fields: []Field{
			serverField("client_rules.enabled", KindBool),
			serverField("client_rules.max_bytes", KindInt),
			serverField("client_rules.max_directives", KindInt),
			serverField("client_rules.max_depth", KindInt),
			serverField("client_rules.max_regexes", KindInt),
			serverField("client_rules.extra_directives", KindList),
		}},
	}
}

// FirewallPage returns the groups of the server's firewall page (U-3):
// the defaults of the per-domain switches with their access levels, and
// the values nginx takes only once for the server. The blocked addresses
// have a page of their own.
func FirewallPage() []Group {
	return []Group{
		{ID: "fw_limits", Fields: append(slices.Clone(fwLimitFields),
			serverField("firewall.req_ip_rate", KindText),
			serverField("firewall.req_host_rate", KindText),
			serverField("firewall.zone_size_mb", KindInt),
		)},
		{ID: "fw_timeouts", Fields: []Field{
			serverField("firewall.client_header_timeout", KindInt),
			serverField("firewall.client_body_timeout", KindInt),
			serverField("firewall.send_timeout", KindInt),
			serverField("firewall.keepalive_timeout", KindInt),
			serverField("firewall.keepalive_requests", KindInt),
		}},
		{ID: "fw_filters", Fields: append(slices.Clone(fwFilterFields),
			serverField("firewall.bad_user_agents", KindList),
			serverField("firewall.good_user_agents", KindList),
			serverField("firewall.scanners", KindList),
			serverField("firewall.xss", KindList),
			serverField("firewall.sqli", KindList),
			serverField("firewall.file_injection", KindList),
			serverField("firewall.referer_spam", KindList),
		)},
	}
}

// ModSecPage returns the groups of the server's ModSecurity page (S-2,
// S-4, customer decisions 41 to 43): the switch that allows it on the
// server, the defaults of the per-domain settings with their access
// levels, the rules removed for every domain and the rule set's values.
// The rule set and the audit log are on the same page, outside the form.
func ModSecPage() []Group {
	return []Group{
		{ID: "modsec", Fields: append([]Field{serverField("modsecurity.enabled", KindBool)}, slices.Clone(modsecFields)...)},
		{ID: "modsec_rules", Fields: []Field{
			serverField("modsecurity.disabled_rules", KindList),
			serverField("modsecurity.paranoia_level", KindInt),
			serverField("modsecurity.inbound_threshold", KindInt),
			serverField("modsecurity.outbound_threshold", KindInt),
			serverField("modsecurity.audit_log", KindBool),
		}},
	}
}

// ErrBadValue is wrapped by Encode for a form value of the wrong shape.
var ErrBadValue = errors.New("bad value")

// Encode turns the form values of f into the JSON value of the settings
// file. nil means "not set": the key is removed and the value inherited.
// It checks only the shape; the model checks the value.
func (f Field) Encode(values []string) (json.RawMessage, error) {
	one := ""
	if len(values) > 0 {
		one = strings.TrimSpace(values[0])
	}
	switch f.Kind {
	case KindBool:
		switch one {
		case "":
			return nil, nil
		case On:
			return json.RawMessage("true"), nil
		case Off:
			return json.RawMessage("false"), nil
		}
		return nil, fmt.Errorf("%w: want %s or %s", ErrBadValue, On, Off)
	case KindInt:
		if one == "" {
			return nil, nil
		}
		n, err := strconv.Atoi(one)
		if err != nil {
			return nil, fmt.Errorf("%w: not a whole number", ErrBadValue)
		}
		return json.Marshal(n)
	case KindText, KindEnum:
		if one == "" {
			return nil, nil
		}
		if f.Kind == KindEnum && !f.PHPVersions && !f.AppTemplates && !slices.Contains(f.Options, one) {
			return nil, fmt.Errorf("%w: not one of %s", ErrBadValue, strings.Join(f.Options, ", "))
		}
		return json.Marshal(one)
	case KindList:
		list := []string{}
		for _, v := range values {
			for line := range strings.SplitSeq(v, "\n") {
				if s := strings.TrimSpace(line); s != "" {
					list = append(list, s)
				}
			}
		}
		// An empty list is a value of its own ("none"); EncodeForm decides
		// whether the field is set at all.
		return json.Marshal(list)
	case KindSet:
		var set []string
		for _, o := range f.Options {
			if slices.Contains(values, o) {
				set = append(set, o)
			}
		}
		for _, v := range values {
			// The form sends an empty value too, so that a set with
			// nothing chosen is still in the form.
			if v != "" && !slices.Contains(f.Options, v) {
				return nil, fmt.Errorf("%w: not one of %s", ErrBadValue, strings.Join(f.Options, ", "))
			}
		}
		if len(set) == 0 {
			return nil, nil
		}
		return json.Marshal(set)
	}
	return nil, fmt.Errorf("%w: unknown kind %q", ErrBadValue, f.Kind)
}

// CustomKey is the form key of the checkbox that says a list is set here;
// without it the list is inherited, so an empty list ("none") and an
// inherited one differ.
func CustomKey(key string) string { return key + ".custom" }

// EncodeForm encodes the field from a form. present is false when the
// form does not have the field, which is then left as it is.
func (f Field) EncodeForm(form url.Values) (raw json.RawMessage, present bool, err error) {
	vs, ok := form[f.Key]
	if !ok {
		return nil, false, nil
	}
	if f.Kind == KindList && form.Get(CustomKey(f.Key)) != On {
		return nil, true, nil
	}
	raw, err = f.Encode(vs)
	return raw, true, err
}

// Decode turns a JSON value of the settings file into form values; nil
// gives none.
func (f Field) Decode(raw json.RawMessage) []string {
	if raw == nil {
		return nil
	}
	switch f.Kind {
	case KindBool:
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return nil
		}
		if b {
			return []string{On}
		}
		return []string{Off}
	case KindList, KindSet:
		var list []string
		if json.Unmarshal(raw, &list) != nil {
			return nil
		}
		return list
	}
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil
	}
	return []string{fmt.Sprint(v)}
}

// Format turns an effective value into display text; the empty string
// stands for an empty value.
func Format(v any) string {
	switch t := v.(type) {
	case bool:
		if t {
			return On
		}
		return Off
	case nil:
		return ""
	}
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice {
		parts := make([]string, rv.Len())
		for i := range parts {
			parts[i] = fmt.Sprint(rv.Index(i).Interface())
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v)
}
