// SPDX-License-Identifier: GPL-3.0-or-later

package domlog

import (
	"errors"
	"net"
	"syscall"
	"time"
)

// credConn reads datagrams with the credentials of their senders: with
// SO_PASSCRED the kernel attaches the sender's user ID to every datagram
// of a Unix socket (unix(7)), so a process of an account that can reach
// the socket cannot pass for nginx.
type credConn struct {
	conn *net.UnixConn
	oob  []byte
}

// WithCredentials turns on SO_PASSCRED for conn and returns it as a
// PacketReader that reports each sender's user ID.
func WithCredentials(conn *net.UnixConn) (PacketReader, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
	}); err != nil {
		return nil, err
	}
	if serr != nil {
		return nil, serr
	}
	return &credConn{conn: conn, oob: make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))}, nil
}

// errNoCredentials is a datagram without credentials; it is refused.
var errNoCredentials = errors.New("no credentials")

func (c *credConn) ReadFrom(b []byte) (int, uint32, error) {
	n, oobn, _, _, err := c.conn.ReadMsgUnix(b, c.oob)
	if err != nil {
		return 0, 0, err
	}
	uid, err := uidOf(c.oob[:oobn])
	if err != nil {
		// Reported as a user no one allows.
		return n, ^uint32(0), nil
	}
	return n, uid, nil
}

func uidOf(oob []byte) (uint32, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, err
	}
	for i := range msgs {
		if cred, err := syscall.ParseUnixCredentials(&msgs[i]); err == nil {
			return cred.Uid, nil
		}
	}
	return 0, errNoCredentials
}

func (c *credConn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }
