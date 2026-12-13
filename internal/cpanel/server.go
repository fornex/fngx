// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fornex/fngx/internal/cpapi"
	"github.com/fornex/fngx/internal/pipeline"
	"github.com/fornex/fngx/internal/render"
)

// whmapiTimeout bounds one whmapi1 call.
const whmapiTimeout = time.Minute

// Default Apache addresses when cpanel.config has no key: the defaults
// of Tweak Settings "Apache non-SSL IP/port" and "Apache SSL port"
// (docs/discovery/cpanel.md, section 6).
const (
	defaultApacheHTTP  = "0.0.0.0:80"
	defaultApacheHTTPS = "0.0.0.0:443"
)

// Server implements pipeline.Source.
//
// Addresses stays empty, so nginx listens on every address: the shared
// addresses of the server are all of its addresses that are not
// dedicated, and listening on all of them also covers an address added
// later and the loopback address. Dedicated are the addresses
// "whmapi1 listips" marks dedicated.
//
// IPv6 is set when Apache listens on IPv6 (apacheIPv6), so nginx takes
// over the address families Apache served the sites on (M-1).
//
// Apache is the main address of the server with the ports of the Tweak
// Settings keys apache_port and apache_ssl_port, unless a key names a
// specific address. cPanel binds its Apache virtual hosts to an
// address ("<VirtualHost 192.0.2.10:80>", observed in httpd.conf), so
// nginx must connect to that address and not to the loopback one, where
// the virtual hosts of the accounts would not match.
//
// Local and Cloudflare decide what nginx passes to Apache in
// X-Forwarded-For (M-6): see local and cloudflare.
func (s *Source) Server(ctx context.Context) (pipeline.ServerData, error) {
	var sd pipeline.ServerData
	ded, _, err := s.dedicatedAddrs(ctx)
	if err != nil {
		return sd, err
	}
	sd.Dedicated = slices.Clone(ded)
	a, err := s.apache()
	if err != nil {
		return sd, err
	}
	sd.Apache = a
	if sd.IPv6, err = s.apacheIPv6(); err != nil {
		return sd, err
	}
	if a.Listen, err = s.apacheListen(); err != nil {
		return sd, err
	}
	s.dedMu.Lock()
	sd.Local = local(s.addrs, a)
	s.dedMu.Unlock()
	if sd.Cloudflare, err = s.cloudflare(); err != nil {
		return sd, err
	}
	sd.Hostname, sd.Warnings = s.hostname()
	if sd.Hostname != nil {
		s.mu.Lock()
		s.host = sd.Hostname.Name
		s.mu.Unlock()
	}
	return sd, nil
}

// apacheIPv6 reports whether Apache listens on an IPv6 address. cPanel
// writes the "Listen" lines of httpd.conf from the Tweak Settings: on the
// test server (CloudLinux 9, cPanel 134, no global IPv6 address) they are
// "Listen 0.0.0.0:80" and "Listen [::]:80", and the same pair for 443, and
// "ss -ltn" shows Apache on both 0.0.0.0 and [::]. A Listen with an IPv6
// address ("[...]:port") means IPv6. A bare port listens on every address
// (https://httpd.apache.org/docs/2.4/bind.html), which includes IPv6 when
// the kernel has it: then the answer is whether /proc/net/if_inet6 lists
// an address. Only httpd.conf is read, not the files it includes.
func (s *Source) apacheIPv6() (bool, error) {
	data, err := s.readFile(httpdConf)
	if err != nil {
		return false, fmt.Errorf("cpanel: Apache's addresses: %w", err)
	}
	ipv6, bare, found := listenFamilies(data)
	if !found {
		return false, fmt.Errorf("cpanel: /%s: no Listen directive", httpdConf)
	}
	if ipv6 || !bare {
		return ipv6, nil
	}
	return s.kernelIPv6(), nil
}

// listenFamilies reads the Listen directives of an Apache configuration
// (https://httpd.apache.org/docs/2.4/mod/mpm_common.html#listen):
// "Listen [IP-address:]portnumber [protocol]". ipv6 is set by a bracketed
// IPv6 address, bare by a Listen without an address. Quotes around the
// argument are removed. Conditional sections (<IfModule>, <IfDefine>) are
// not evaluated: cPanel puts the Listen lines for HTTPS inside
// <IfModule ssl_module>, which is loaded on the test server.
func listenFamilies(conf []byte) (ipv6, bare, found bool) {
	for line := range bytes.Lines(conf) {
		f := strings.Fields(string(line))
		if len(f) < 2 || !strings.EqualFold(f[0], "Listen") {
			continue
		}
		found = true
		arg := strings.Trim(f[1], `"'`)
		switch {
		case strings.HasPrefix(arg, "["):
			ipv6 = true
		case !strings.Contains(arg, ":"):
			bare = true
		}
	}
	return ipv6, bare, found
}

// apacheListen returns the addresses Apache listens on, from the Listen
// directives of httpd.conf (render.Apache.Listen), or nil when one of
// them cannot be read as an address: then render takes Apache to listen
// everywhere, as before Listen was read. cPanel writes them from Tweak
// Settings "apache_port" and "apache_ssl_port": with "0.0.0.0:9080" on
// the test server "Listen 0.0.0.0:9080" and "Listen [::]:9080"; with
// "<main address>:9080" "Listen <main address>:9080", "Listen
// 127.0.0.1:9080" and "Listen [::]:9080" (observed, cPanel 134). Its
// comment in httpd.conf says that with Apache reserved addresses every
// other address gets a Listen line instead.
func (s *Source) apacheListen() ([]netip.AddrPort, error) {
	data, err := s.readFile(httpdConf)
	if err != nil {
		return nil, fmt.Errorf("cpanel: Apache's addresses: %w", err)
	}
	return listenAddrs(data), nil
}

// listenAddrs reads the Listen directives like listenFamilies. A bare
// port stands for every IPv4 and IPv6 address. It returns nil when there
// is none or one is not "[address:]port".
func listenAddrs(conf []byte) []netip.AddrPort {
	var out []netip.AddrPort
	for line := range bytes.Lines(conf) {
		f := strings.Fields(string(line))
		if len(f) < 2 || !strings.EqualFold(f[0], "Listen") {
			continue
		}
		arg := strings.Trim(f[1], `"'`)
		if p, err := strconv.ParseUint(arg, 10, 16); err == nil && p > 0 {
			out = append(out, netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(p)), netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(p)))
			continue
		}
		ap, err := netip.ParseAddrPort(arg)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
			return nil
		}
		out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	return out
}

// kernelIPv6 reports whether the kernel has an IPv6 address (any scope,
// loopback included). The file lists one address per line and does not
// exist when IPv6 is off in the kernel.
func (s *Source) kernelIPv6() bool {
	data, err := s.readFile(ifInet6)
	return err == nil && len(bytes.TrimSpace(data)) > 0
}

// cpanelConfig reads cpanel.config once per Source.
func (s *Source) cpanelConfig() (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config != nil {
		return s.config, nil
	}
	data, err := s.readFile(cpanelConfig)
	if err != nil {
		return nil, fmt.Errorf("cpanel: Tweak Settings: %w", err)
	}
	kv, err := parseKeyValue(data)
	if err != nil {
		return nil, fmt.Errorf("cpanel: /%s: %w", cpanelConfig, err)
	}
	s.config = kv
	return kv, nil
}

// apache reads the Apache ports from cpanel.config.
func (s *Source) apache() (*render.Apache, error) {
	kv, err := s.cpanelConfig()
	if err != nil {
		return nil, err
	}
	var main netip.Addr
	mainAddr := func() (netip.Addr, error) {
		if main.IsValid() {
			return main, nil
		}
		m, err := s.mainIP()
		main = m
		return m, err
	}
	httpAP, err := apacheAddr(kv, "apache_port", defaultApacheHTTP, mainAddr)
	if err != nil {
		return nil, err
	}
	httpsAP, err := apacheAddr(kv, "apache_ssl_port", defaultApacheHTTPS, mainAddr)
	if err != nil {
		return nil, err
	}
	return &render.Apache{HTTP: httpAP, HTTPS: httpsAP}, nil
}

// apacheAddr parses one Apache key: "address:port" (observed
// "0.0.0.0:80") or a bare port. An unspecified address (0.0.0.0, ::) is
// replaced by the main address of the server.
func apacheAddr(kv map[string]string, key, def string, mainAddr func() (netip.Addr, error)) (netip.AddrPort, error) {
	v := strings.TrimSpace(kv[key])
	if v == "" {
		v = def
	}
	var addr netip.Addr
	var port uint64
	if p, err := strconv.ParseUint(v, 10, 16); err == nil {
		port = p
	} else {
		ap, err := netip.ParseAddrPort(v)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("cpanel: %s=%q: want address:port or a port", key, v)
		}
		addr, port = ap.Addr(), uint64(ap.Port())
	}
	if port == 0 {
		return netip.AddrPort{}, fmt.Errorf("cpanel: %s=%q: port 0", key, v)
	}
	if !addr.IsValid() || addr.IsUnspecified() {
		m, err := mainAddr()
		if err != nil {
			return netip.AddrPort{}, err
		}
		addr = m
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

// mainIP reads /var/cpanel/mainip: the main IPv4 address of the server
// on one line (observed).
func (s *Source) mainIP() (netip.Addr, error) {
	data, err := s.readFile(mainIPFile)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cpanel: main address: %w", err)
	}
	a, err := netip.ParseAddr(string(bytes.TrimSpace(data)))
	if err != nil || a.IsUnspecified() || a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("cpanel: /%s: %q is not a usable address", mainIPFile, bytes.TrimSpace(data))
	}
	return a.Unmap(), nil
}

// listIPs is the part of the "whmapi1 --output=json listips" reply this
// package uses. Fields are documented in the WHM API 1 reference
// (docs/discovery/cpanel.md, section 1).
type listIPs struct {
	Data struct {
		IP []struct {
			IP        string `json:"ip"`
			Dedicated int    `json:"dedicated"`
		} `json:"ip"`
	} `json:"data"`
	Metadata struct {
		Result int `json:"result"`
	} `json:"metadata"`
}

// dedicatedAddrs returns the dedicated addresses of the server and all
// of its addresses, calling whmapi1 once per Source.
func (s *Source) dedicatedAddrs(ctx context.Context) (ded, all []netip.Addr, err error) {
	s.dedMu.Lock()
	defer s.dedMu.Unlock()
	if s.dedLoaded {
		return s.dedicated, s.addrs, nil
	}
	// A hung whmapi1 (for example during a cPanel update) must not hold
	// the operation, and its lock, forever.
	ctx, cancel := context.WithTimeout(ctx, whmapiTimeout)
	defer cancel()
	out, err := s.cfg.Run(ctx, s.cfg.WHMAPI, "--output=json", "listips")
	if err != nil {
		return nil, nil, fmt.Errorf("cpanel: listips: %w", err)
	}
	ded, all, err = parseListIPs(out)
	if err != nil {
		return nil, nil, fmt.Errorf("cpanel: listips: %w", err)
	}
	s.dedicated, s.addrs, s.dedLoaded = ded, all, true
	return ded, all, nil
}

// parseListIPs returns the dedicated addresses and all addresses of the
// reply, each sorted and without duplicates.
func parseListIPs(out []byte) (ded, all []netip.Addr, err error) {
	var r listIPs
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, nil, cpapi.DecodeError(out, err)
	}
	if r.Metadata.Result != 1 {
		return nil, nil, fmt.Errorf("failed: %s", cpapi.Reason(out))
	}
	for _, ip := range r.Data.IP {
		a, err := netip.ParseAddr(ip.IP)
		if err != nil {
			return nil, nil, fmt.Errorf("address %q: %w", ip.IP, err)
		}
		a = a.Unmap()
		if ip.Dedicated == 1 {
			if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
				return nil, nil, fmt.Errorf("address %s cannot be dedicated", a)
			}
			ded = append(ded, a)
		}
		if !a.IsUnspecified() && !a.IsMulticast() {
			all = append(all, a)
		}
	}
	for _, l := range []*[]netip.Addr{&ded, &all} {
		slices.SortFunc(*l, func(a, b netip.Addr) int { return a.Compare(b) })
		*l = slices.Compact(*l)
	}
	return ded, all, nil
}

// loopback are the loopback networks: every address in them is this
// server's own (RFC 1122 section 3.2.1.3, RFC 4291 section 2.5.3).
var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// local returns the networks of this server (render.Server.Local): the
// loopback networks, every address "whmapi1 listips" lists and Apache's
// addresses. An address of the server missing from listips (one cPanel
// does not manage) is not trusted by Apache either, so a request from it
// cannot pass a visitor address: Apache stops at it.
func local(all []netip.Addr, a *render.Apache) []netip.Prefix {
	out := slices.Clone(loopback)
	add := func(x netip.Addr) {
		x = x.Unmap()
		out = append(out, netip.PrefixFrom(x, x.BitLen()))
	}
	for _, x := range all {
		add(x)
	}
	if a != nil {
		for _, ap := range []netip.AddrPort{a.HTTP, a.HTTPS} {
			if ap.IsValid() {
				add(ap.Addr())
			}
		}
	}
	return out
}

// cloudflare reads the Cloudflare ranges cPanel trusts for Apache: the
// RemoteIPTrustedProxy lines of includes/cloudflare.conf, which cPanel
// generates from Cloudflare's list (observed on the test server: a
// comment with the source URL, then "RemoteIPTrustedProxy 173.245.48.0/20"
// and so on inside <IfModule remoteip_module>). cPanel does not write the
// file when /var/cpanel/no_apache_cloudflare exists (docs/install.md);
// then there are none. mod_remoteip also accepts host names and partial
// addresses there; such entries are left out rather than failing every
// rebuild, and a request from them keeps the plain X-Forwarded-For.
func (s *Source) cloudflare() ([]netip.Prefix, error) {
	data, err := s.readFile(cloudflareConf)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cpanel: Cloudflare ranges: %w", err)
	}
	var out []netip.Prefix
	for line := range bytes.Lines(data) {
		f := strings.Fields(string(line))
		if len(f) < 2 || !strings.EqualFold(f[0], "RemoteIPTrustedProxy") {
			continue
		}
		for _, v := range f[1:] {
			if p, ok := parseRange(v); ok {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// parseRange parses an address or an address range as written in a
// mod_remoteip directive, IPv4-mapped IPv6 forms as IPv4.
func parseRange(v string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, false
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}
