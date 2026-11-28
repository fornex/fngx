// SPDX-License-Identifier: GPL-3.0-or-later

package phpfpm

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/model"
)

// Version is a PHP build whose php-fpm binary the plugin can run (PHP-2):
// an EasyApache 4 package "ea-phpNN" or a CloudLinux alt-php package
// "alt-phpNN". The names are the ones cPanel's MultiPHP uses: WHM API 1
// php_get_installed_versions lists "alt-php83" next to "ea-php83" once
// alt-php83 is installed (observed on the test server, docs/php-fpm.md).
type Version struct {
	name  model.PHPVersion
	alt   bool
	digit string // "83"
}

// ParseVersion accepts "ea-phpNN" and "alt-phpNN" with two or three
// digits.
func ParseVersion(s model.PHPVersion) (Version, error) {
	str := string(s)
	var v Version
	switch {
	case strings.HasPrefix(str, "ea-php"):
		v.digit = str[len("ea-php"):]
	case strings.HasPrefix(str, "alt-php"):
		v.alt, v.digit = true, str[len("alt-php"):]
	default:
		return Version{}, fmt.Errorf("PHP version %q: want ea-phpNN or alt-phpNN", str)
	}
	if len(v.digit) < 2 || len(v.digit) > 3 {
		return Version{}, fmt.Errorf("PHP version %q: want two or three digits", str)
	}
	for i := 0; i < len(v.digit); i++ {
		if v.digit[i] < '0' || v.digit[i] > '9' {
			return Version{}, fmt.Errorf("PHP version %q: want two or three digits", str)
		}
	}
	v.name = s
	return v, nil
}

func (v Version) String() string { return string(v.name) }

// Name returns the version as the settings store it.
func (v Version) Name() model.PHPVersion { return v.name }

// Binary returns the path of the php-fpm binary of the package. Both were
// observed on the test server (CloudLinux 9, docs/php-fpm.md):
// /opt/cpanel/ea-php83/root/usr/sbin/php-fpm (EasyApache 4, also in
// cPanel's "PHP-FPM Code and FileSystem Layout for EasyApache 4") and
// /opt/alt/php83/usr/sbin/php-fpm (rpm -ql alt-php83-php-fpm).
func (v Version) Binary() string {
	if v.alt {
		return "/opt/alt/php" + v.digit + "/usr/sbin/php-fpm"
	}
	return "/opt/cpanel/ea-php" + v.digit + "/root/usr/sbin/php-fpm"
}

// installedGlobs find the php-fpm binaries of installed packages.
var installedGlobs = []string{
	"/opt/cpanel/ea-php*/root/usr/sbin/php-fpm",
	"/opt/alt/php*/usr/sbin/php-fpm",
}

// installed lists the versions whose php-fpm binary exists under root
// ("" is the real file system).
func installed(root string) ([]Version, error) {
	var out []Version
	for _, g := range installedGlobs {
		matches, err := filepath.Glob(filepath.Join(root, g))
		if err != nil {
			return nil, err
		}
		for _, m := range matches {
			rel := strings.TrimPrefix(m, root)
			var name string
			if dir, ok := strings.CutPrefix(rel, "/opt/cpanel/"); ok {
				name, _, _ = strings.Cut(dir, "/")
			} else if dir, ok := strings.CutPrefix(rel, "/opt/alt/"); ok {
				d, _, _ := strings.Cut(dir, "/")
				name = "alt-" + d
			}
			if v, err := ParseVersion(model.PHPVersion(name)); err == nil && v.Binary() == rel {
				out = append(out, v)
			}
		}
	}
	slices.SortFunc(out, func(a, b Version) int { return strings.Compare(a.String(), b.String()) })
	return out, nil
}
