// SPDX-License-Identifier: GPL-3.0-or-later

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/fornex/fngx/internal/install"
	"github.com/fornex/fngx/internal/model"
	"github.com/fornex/fngx/internal/product"
)

// sshDomainOptions come before the command that "domain ssh" runs. They
// are empty, so every path is the default and the client cannot choose
// one; tests point the paths at a temporary directory.
var sshDomainOptions []string

var errSSHRefused = errors.New(`refused: this key may run only "fngx domain block|limit on|off DOMAIN" and "fngx domain state DOMAIN", with -json as the only option`)

// runDomainSSH is "fngx domain ssh", the forced command of an SSH key that
// may run only the billing commands (decision 93, docs/domain-ssh.md).
// sshd runs it whatever the client sent and passes that in
// SSH_ORIGINAL_COMMAND.
func runDomainSSH(args []string, stdout, stderr io.Writer) int {
	refuse := func(err error) int {
		fmt.Fprintf(stderr, "%s domain ssh: %v\n", product.Name, err)
		return ExitUsage
	}
	// Arguments would come from authorized_keys; the command line there
	// is fixed, so that no option can widen what the key may do.
	if len(args) > 0 {
		return refuse(errors.New("takes no arguments; it runs the command in SSH_ORIGINAL_COMMAND (docs/domain-ssh.md)"))
	}
	cmd, err := sshDomainArgs(os.Getenv("SSH_ORIGINAL_COMMAND"))
	if err != nil {
		return refuse(err)
	}
	return runDomain(append(slices.Clone(sshDomainOptions), cmd...), stdout, stderr)
}

// sshDomainArgs checks the command line an SSH client sent and returns the
// arguments of "domain" that run it. It allows what the billing system
// sends with an unrestricted key (decision 27): "fngx domain block|limit
// on|off DOMAIN" and "fngx domain state DOMAIN", the program also as its
// installed path, with "-json" anywhere after "domain". The line is split
// at white space and no shell reads it: quotes and other shell syntax are
// part of a word and refused with it. The arguments returned are built
// from the checked words and always end with -json.
func sshDomainArgs(line string) ([]string, error) {
	words := strings.Fields(line)
	if len(words) < 2 || (words[0] != product.Name && words[0] != install.DefaultPaths().Program) || words[1] != "domain" {
		return nil, errSSHRefused
	}
	pos := slices.DeleteFunc(words[2:], func(w string) bool { return w == "-json" })
	switch {
	case len(pos) == 3 && (pos[0] == "block" || pos[0] == "limit") && (pos[1] == "on" || pos[1] == "off"):
	case len(pos) == 2 && pos[0] == "state":
	default:
		return nil, errSSHRefused
	}
	// A domain name never starts with "-", so no option gets through in
	// its place.
	d, err := model.ParseDomain(pos[len(pos)-1])
	if err != nil {
		return nil, err
	}
	return append(pos[:len(pos)-1], string(d), "-json"), nil
}
