// SPDX-License-Identifier: GPL-3.0-or-later

package phpfpm

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/fornex/fngx/internal/cpapi"
	"github.com/fornex/fngx/internal/model"
)

// DefaultWHMAPI is cPanel's WHM API 1 command; /usr/sbin/whmapi1 links to
// it on the test server.
const DefaultWHMAPI = "/usr/local/cpanel/bin/whmapi1"

// WHMVersions reads the PHP version of every virtual host from WHM API 1
// php_get_vhost_versions
// (https://api.docs.cpanel.net/openapi/whm/operation/php_get_vhost_versions/):
// one call returns every virtual host with its "vhost" and the "version"
// MultiPHP assigns, inherited versions resolved (observed on the test
// server: "version":"ea-php83" with "phpversion_source":{"system_default":1}).
type WHMVersions struct {
	Run    Runner
	WHMAPI string
}

// VhostVersions implements VersionSource.
func (w WHMVersions) VhostVersions(ctx context.Context) (map[model.Domain]model.PHPVersion, error) {
	cmd := w.WHMAPI
	if cmd == "" {
		cmd = DefaultWHMAPI
	}
	raw, err := w.Run.Run(ctx, cmd, "--output=json", "php_get_vhost_versions")
	if err != nil {
		return nil, fmt.Errorf("whmapi1 php_get_vhost_versions: %w", err)
	}
	return parseVhostVersions(raw)
}

func parseVhostVersions(raw []byte) (map[model.Domain]model.PHPVersion, error) {
	var resp struct {
		Metadata struct {
			Result int `json:"result"`
		} `json:"metadata"`
		Data struct {
			Versions []struct {
				Vhost   string `json:"vhost"`
				Version string `json:"version"`
			} `json:"versions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("whmapi1 php_get_vhost_versions: %w", cpapi.DecodeError(raw, err))
	}
	if resp.Metadata.Result != 1 {
		return nil, fmt.Errorf("whmapi1 php_get_vhost_versions failed: %s", cpapi.Reason(raw))
	}
	out := make(map[model.Domain]model.PHPVersion, len(resp.Data.Versions))
	for _, e := range resp.Data.Versions {
		d, err := model.ParseDomain(e.Vhost)
		if err != nil {
			continue
		}
		v, err := model.ParsePHPVersion(e.Version)
		if err != nil {
			continue
		}
		out[d] = v
	}
	return out, nil
}
