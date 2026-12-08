// SPDX-License-Identifier: GPL-3.0-or-later

package ops

import "github.com/fornex/fngx/internal/model"

// ServerBuiltin returns the value a server-only field takes while the
// server file does not set it: the built-in value the model fills in. ok
// is false for a per-domain setting and for a field whose unset value is
// not one of ours (nginx's own default, such as the timeouts, or nothing,
// such as the admin's extra directives).
func ServerBuiltin(key string) (value any, ok bool) {
	var srv model.Server
	cache, fw, site, ms, cr := srv.Cache.Values(), srv.Firewall.Values(), srv.Site.Values(), srv.ModSecurity.Values(), srv.ClientRules.Config()
	switch key {
	case "cache.proxy":
		return cache.Proxy, true
	case "cache.fastcgi":
		return cache.FastCGI, true
	case "cache.zone_mb":
		return cache.ZoneMB, true
	case "cache.max_size_mb":
		return cache.MaxSizeMB, true
	case "cache.inactive":
		return cache.Inactive, true
	case "cache.session_cookies":
		return cache.SessionCookies, true
	case "site.static_extensions":
		return site.StaticExtensions, true
	case "site.hotlink_extensions":
		return site.HotlinkExtensions, true
	case "tls.protocols":
		return model.BuiltinTLSProtocols(), true
	case "client_rules.enabled":
		return srv.ClientRules.Allowed(), true
	case "client_rules.max_bytes":
		return cr.MaxBytes, true
	case "client_rules.max_directives":
		return cr.MaxDirectives, true
	case "client_rules.max_depth":
		return cr.MaxDepth, true
	case "client_rules.max_regexes":
		return cr.MaxRegexes, true
	case "firewall.req_ip_rate":
		return fw.ReqIPRate, true
	case "firewall.req_host_rate":
		return fw.ReqHostRate, true
	case "firewall.zone_size_mb":
		return fw.ZoneSizeMB, true
	case "firewall.scanners":
		return fw.Scanners, true
	case "firewall.xss":
		return fw.XSS, true
	case "firewall.sqli":
		return fw.SQLi, true
	case "firewall.file_injection":
		return fw.FileInj, true
	case "modsecurity.enabled":
		return ms.Enabled, true
	case "modsecurity.paranoia_level":
		return ms.ParanoiaLevel, true
	case "modsecurity.inbound_threshold":
		return ms.InboundThreshold, true
	case "modsecurity.outbound_threshold":
		return ms.OutboundThreshold, true
	case "modsecurity.audit_log":
		return ms.AuditLog, true
	}
	return nil, false
}
