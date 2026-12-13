// SPDX-License-Identifier: GPL-3.0-or-later

package install

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/fornex/fngx/internal/cpapi"
)

// whmapi calls a WHM API 1 function with --output=json and decodes "data"
// into out. Arguments are key=value strings passed as separate arguments,
// never through a shell (N-6).
func whmapi(ctx context.Context, sys System, p Paths, out any, fn string, args ...string) error {
	argv := append([]string{"--output=json", fn}, args...)
	raw, err := sys.Run(ctx, p.WHMAPI, argv...)
	if err != nil {
		return fmt.Errorf("whmapi1 %s: %w", fn, err)
	}
	var resp struct {
		Metadata struct {
			Result int `json:"result"`
		} `json:"metadata"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("whmapi1 %s: %w", fn, cpapi.DecodeError(raw, err))
	}
	if resp.Metadata.Result != 1 {
		return fmt.Errorf("whmapi1 %s failed: %s", fn, cpapi.Reason(raw))
	}
	if out == nil || len(resp.Data) == 0 || string(resp.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(resp.Data, out); err != nil {
		return fmt.Errorf("whmapi1 %s: %w", fn, err)
	}
	return nil
}

// Tweak Settings keys of Apache's listening address (docs/discovery/cpanel.md,
// section 6): "Apache non-SSL IP/port" and "Apache SSL port", stored in
// /var/cpanel/cpanel.config, defaults 0.0.0.0:80 and 0.0.0.0:443.
const (
	keyApachePort    = "apache_port"
	keyApacheSSLPort = "apache_ssl_port"
)

// ApachePorts are the two Tweak Settings values, for example
// "0.0.0.0:80" and "0.0.0.0:443".
type ApachePorts struct {
	HTTP  string `json:"http"`
	HTTPS string `json:"https"`
}

func getTweak(ctx context.Context, sys System, p Paths, key string) (string, error) {
	var out struct {
		Tweak struct {
			Key   string  `json:"key"`
			Value *string `json:"value"`
		} `json:"tweaksetting"`
	}
	if err := whmapi(ctx, sys, p, &out, "get_tweaksetting", "key="+key); err != nil {
		return "", err
	}
	if out.Tweak.Value == nil {
		return "", fmt.Errorf("whmapi1 get_tweaksetting %s: no value", key)
	}
	return *out.Tweak.Value, nil
}

func getApachePorts(ctx context.Context, sys System, p Paths) (ApachePorts, error) {
	h, err := getTweak(ctx, sys, p, keyApachePort)
	if err != nil {
		return ApachePorts{}, err
	}
	s, err := getTweak(ctx, sys, p, keyApacheSSLPort)
	if err != nil {
		return ApachePorts{}, err
	}
	return ApachePorts{HTTP: h, HTTPS: s}, nil
}

// setApachePorts stores both values with the documented WHM API 1 function
// set_tweaksetting. It does not rebuild or restart Apache.
func setApachePorts(ctx context.Context, sys System, p Paths, v ApachePorts) error {
	for _, kv := range [][2]string{{keyApachePort, v.HTTP}, {keyApacheSSLPort, v.HTTPS}} {
		if _, _, err := splitPort(kv[1]); err != nil {
			return err
		}
		if err := whmapi(ctx, sys, p, nil, "set_tweaksetting", "key="+kv[0], "value="+kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// splitPort splits a Tweak Settings value: "IP:port" or a bare port. The
// IP part is returned as given ("" for a bare port).
func splitPort(v string) (host string, port uint16, err error) {
	ps := v
	if i := strings.LastIndexByte(v, ':'); i >= 0 {
		host, ps = v[:i], v[i+1:]
		h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		if _, aerr := netip.ParseAddr(h); aerr != nil {
			return "", 0, fmt.Errorf("apache address %q: %w", v, aerr)
		}
	}
	n, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("apache address %q: bad port", v)
	}
	return host, uint16(n), nil
}

// withPort keeps the address part of a Tweak Settings value and replaces
// the port, so Apache keeps listening on the addresses cPanel chose
// (decision 30).
func withPort(v string, port uint16) (string, error) {
	host, _, err := splitPort(v)
	if err != nil {
		return "", err
	}
	if host == "" {
		return strconv.Itoa(int(port)), nil
	}
	return host + ":" + strconv.Itoa(int(port)), nil
}

func (a ApachePorts) ports() (http, https uint16, err error) {
	if _, http, err = splitPort(a.HTTP); err != nil {
		return 0, 0, err
	}
	if _, https, err = splitPort(a.HTTPS); err != nil {
		return 0, 0, err
	}
	return http, https, nil
}
