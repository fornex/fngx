// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package domlog

import (
	"errors"
	"net"
)

// WithCredentials needs SO_PASSCRED, which only Linux has.
func WithCredentials(*net.UnixConn) (PacketReader, error) {
	return nil, errors.New("domlog: sender credentials need Linux")
}
