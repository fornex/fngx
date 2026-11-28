// SPDX-License-Identifier: GPL-3.0-or-later

// Package phpfpm runs the PHP-FPM pools of domains in nginx mode (section 6
// of the requirements, decisions 31-33).
//
// The plugin keeps its own pools and does not touch cPanel's: cPanel
// regenerates the pool files under /opt/cpanel/ea-phpNN/root/etc/php-fpm.d
// from its YAML files and removes pool files that have none, and it offers
// no hook or template for pools (docs/discovery/cpanel.md, section 9). So
// each PHP version that is set up ("fngx php add", PHP-2) gets a php-fpm
// master of its own, started by the systemd template unit
// fngx-php-fpm@<version>.service from the package's php-fpm binary, with
// the plugin's php-fpm.conf and one pool per domain (PHP-4, PHP-6):
//
//	/etc/fngx/php-fpm/<version>/php-fpm.conf
//	/etc/fngx/php-fpm/<version>/php-fpm -> the package's binary
//	/etc/fngx/php-fpm/<version>/pool.d/<domain>.conf
//	/run/fngx-php-fpm/<version>/<domain>.sock
//
// The Manager implements pipeline.Extras (the socket of each domain) and
// pipeline.Services (writing, testing and removing pools around the nginx
// change). docs/php-fpm.md describes the behaviour for administrators.
package phpfpm
