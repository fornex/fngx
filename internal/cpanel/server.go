// SPDX-License-Identifier: GPL-3.0-or-later

package cpanel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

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
// Apache is the main address of the server with the ports of the Tweak
// Settings keys apache_port and apache_ssl_port, unless a key names a
// specific address. cPanel binds its Apache virtual hosts to an
// address ("<VirtualHost 192.0.2.10:80>", observed in httpd.conf), so
// nginx must connect to that address and not to the loopback one, where
// the virtual hosts of the accounts would not match.
func (s *Source) Server(ctx context.Context) (pipeline.ServerData, error) {
	var sd pipeline.ServerData
	ded, err := s.dedicatedAddrs(ctx)
	if err != nil {
		return sd, err
	}
	sd.Dedicated = slices.Clone(ded)
	a, err := s.apache()
	if err != nil {
		return sd, err
	}
	sd.Apache = a
	return sd, nil
}

// apache reads the Apache ports from cpanel.config.
func (s *Source) apache() (*render.Apache, error) {
	data, err := s.readFile(cpanelConfig)
	if err != nil {
		return nil, fmt.Errorf("cpanel: Apache ports: %w", err)
	}
	kv, err := parseKeyValue(data)
	if err != nil {
		return nil, fmt.Errorf("cpanel: /%s: %w", cpanelConfig, err)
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
		Result int    `json:"result"`
		Reason string `json:"reason"`
	} `json:"metadata"`
}

// dedicatedAddrs returns the dedicated addresses of the server, calling
// whmapi1 once per Source.
func (s *Source) dedicatedAddrs(ctx context.Context) ([]netip.Addr, error) {
	if s.dedLoaded {
		return s.dedicated, nil
	}
	// A hung whmapi1 (for example during a cPanel update) must not hold
	// the operation, and its lock, forever.
	ctx, cancel := context.WithTimeout(ctx, whmapiTimeout)
	defer cancel()
	out, err := s.cfg.Run(ctx, s.cfg.WHMAPI, "--output=json", "listips")
	if err != nil {
		return nil, fmt.Errorf("cpanel: listips: %w", err)
	}
	ded, err := parseListIPs(out)
	if err != nil {
		return nil, fmt.Errorf("cpanel: listips: %w", err)
	}
	s.dedicated, s.dedLoaded = ded, true
	return ded, nil
}

func parseListIPs(out []byte) ([]netip.Addr, error) {
	var r listIPs
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, err
	}
	if r.Metadata.Result != 1 {
		return nil, fmt.Errorf("failed: %s", r.Metadata.Reason)
	}
	var ded []netip.Addr
	for _, ip := range r.Data.IP {
		if ip.Dedicated != 1 {
			continue
		}
		a, err := netip.ParseAddr(ip.IP)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", ip.IP, err)
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			return nil, fmt.Errorf("address %s cannot be dedicated", a)
		}
		if !slices.Contains(ded, a) {
			ded = append(ded, a)
		}
	}
	slices.SortFunc(ded, func(a, b netip.Addr) int { return a.Compare(b) })
	return ded, nil
}
