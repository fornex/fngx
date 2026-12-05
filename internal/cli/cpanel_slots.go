// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/fornex/fngx/internal/model"
)

// Places for concurrent requests of the cPanel pages. Every request of a
// client runs a process as root; without a bound a client could start as
// many as cPanel lets it call the UAPI function.
const (
	cpanelSlotsServer  = 8
	cpanelSlotsAccount = 2
)

// cpanelSlots takes places in directory dir with flock(2): one of the
// server's and one of the account's. A place is free when no process holds
// the lock of its file; locks end with the process, so nothing is left
// behind by a process that dies.
type cpanelSlots struct {
	dir string
}

// acquire takes a place for the account u without waiting.
func (s cpanelSlots) acquire(u model.User) (func(), bool) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, false
	}
	server, ok := s.take("server", cpanelSlotsServer)
	if !ok {
		return nil, false
	}
	// u is a valid account name (model.User.Validate), safe in a file name.
	account, ok := s.take("user-"+string(u), cpanelSlotsAccount)
	if !ok {
		_ = server.Close()
		return nil, false
	}
	return func() {
		_ = account.Close()
		_ = server.Close()
	}, true
}

// take locks the first free of n files prefix.0 to prefix.n-1.
func (s cpanelSlots) take(prefix string, n int) (*os.File, bool) {
	for i := range n {
		name := filepath.Join(s.dir, fmt.Sprintf("%s.%d", prefix, i))
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600) //nolint:gosec // path from the state directory and a valid account name
		if err != nil {
			return nil, false
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return f, true
		}
		_ = f.Close()
	}
	return nil, false
}
