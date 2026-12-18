# SSH key of the billing system

The billing system blocks and limits domains by running `fngx domain` over
SSH as root ([domain-state.md](domain-state.md)). Give it an SSH key of its
own that can run only `fngx domain block`, `fngx domain limit` and
`fngx domain state` (decision 93). With this key, the billing system cannot
open a shell, run another command, copy files or forward ports.

## How it works

The key's line in root's `authorized_keys` has a forced command: the
`command` option, described in `man sshd`, section AUTHORIZED_KEYS FILE
FORMAT. Whatever the client asks for, sshd runs
`/usr/local/sbin/fngx domain ssh` and passes the client's command in the
environment variable `SSH_ORIGINAL_COMMAND`. `fngx domain ssh` splits that
command into words at white space (spaces, tabs, line breaks and the other
Unicode spaces), without a shell, and runs it only when it is one of these:

```
fngx domain block on|off DOMAIN -json
fngx domain limit on|off DOMAIN -json
fngx domain state DOMAIN -json
```

- The first word may also be `/usr/local/sbin/fngx`.
- `-json` may stand anywhere after `domain` or be left out. The answer is
  JSON in both cases.
- No other option is accepted. The paths (`-settings`, `-root`, `-log` and
  the others) are always the defaults.
- Quotes are not removed: `'example.com'` is refused. A domain name needs
  no quotes.

The answer and the exit codes are those of `fngx domain`
([JSON output](domain-state.md#json-output),
[exit codes](domain-state.md#exit-codes)). Any other command gets exit code
2 and the reason on standard error, without JSON. This includes a login
without a command. Nothing is run or changed:

```
fngx domain ssh: refused: this key may run only "fngx domain block|limit on|off DOMAIN" and "fngx domain state DOMAIN", with -json as the only option
```

## What you need

- fngx in `/usr/local/sbin/fngx`, where the installer puts it
  ([install.md](install.md)).
- fngx installed with the default paths (`/etc/fngx/settings`,
  `/etc/fngx/nginx` and the others, [cli.md](cli.md#common-options)).
  `fngx domain ssh` always uses them. On a server installed with other
  `-settings` or `-root` directories, the key does not reach that
  installation: `state` answers exit code 3, unknown domain, and `block`
  and `limit` do not change its domains.
- OpenSSH 7.2 or later on the server, for the `restrict` option. Check as
  root with `rpm -q openssh-server` (AlmaLinux, CloudLinux) or
  `dpkg -s openssh-server | grep '^Version'` (Ubuntu). `ssh -V` shows the
  version of the client, not of the server.
- sshd accepts keys for root. Check as root:

  ```sh
  sshd -T | grep -i '^permitrootlogin'
  ```

  `yes`, `without-password` (also written `prohibit-password`) and
  `forced-commands-only` work. With `no`, root cannot log in at all.
  `forced-commands-only` accepts for root only keys that have a forced
  command (`man sshd_config`, PermitRootLogin).
- sshd does not allow root tunnel devices (`ssh -w`). `restrict` does not
  close them: in OpenSSH up to 9.9 only `PermitTunnel` does, and `man sshd`
  does not name them among the restrictions of `restrict`. Check as root,
  with the address of the billing system in place of 198.51.100.5:

  ```sh
  sshd -T -C user=root,host=198.51.100.5,addr=198.51.100.5 | grep -i '^permittunnel'
  ```

  `-C` applies the `Match` blocks of sshd's settings for a login as root
  from the billing system (`man sshd`, `-C`). `host` is the name of the
  billing system as sshd sees it. With `UseDNS no`, the default, sshd uses
  the address there; with `UseDNS yes` (`sshd -T | grep -i '^usedns'`),
  give `host` the name that the address of the billing system resolves to.

  It must show `permittunnel no`, the default (`man sshd_config`,
  PermitTunnel). With another value, find where it is set:

  ```sh
  grep -rn -i '^\s*permittunnel' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/
  ```

  sshd uses the first value it reads, and an `Include` line reads the files
  of `/etc/ssh/sshd_config.d/` at its place. Change that value to `no`. If
  the server needs tunnel devices for other users, add instead these lines
  at the end of `/etc/ssh/sshd_config`:

  ```
  Match User root
      PermitTunnel no
  ```

  Then reload sshd with `systemctl reload sshd` (`systemctl reload ssh` on
  Ubuntu) and run the check again.
- sshd passes to the command only the client's environment variables that
  `AcceptEnv` names. Check as root, with the address of the billing system
  in place of 198.51.100.5:

  ```sh
  sshd -T -C user=root,host=198.51.100.5,addr=198.51.100.5 | grep -i '^acceptenv'
  ```

  It must show only locale variables (`LANG`, `LANGUAGE`, names that begin
  with `LC_`), `XMODIFIERS`, `COLORTERM` and `NO_COLOR`, or nothing.
  AlmaLinux and CloudLinux set the locale variables and `XMODIFIERS` by
  default. sshd runs the forced command through root's shell, and bash
  reads some variables at start: with `BASH_ENV` or `*` in `AcceptEnv`,
  the client can run any command as root. Remove other names from
  `AcceptEnv` in `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/`,
  also inside `Match` blocks, then reload sshd as above.

## Setup

1. On the billing system, as the user the billing system runs as, in the
   folder where it keeps its keys (for example `~/.ssh` of that user),
   create a key pair for this use only:

   ```sh
   ssh-keygen -t ed25519 -N '' -C fngx-billing -f fngx-billing
   ```

   `-N ''` creates the key without a passphrase: the billing system calls
   the server with no person to type one. Whoever has the file
   `fngx-billing` can use the key, so this private key stays on the billing
   system, readable only by the user the billing system runs as.
   ssh-keygen creates it with mode 600. The public key is in
   `fngx-billing.pub`. The commands below run in that folder; elsewhere,
   give `-i` the full path of the key.

2. On the server, as root, add one line to `/root/.ssh/authorized_keys`:
   the options, a space, then the contents of `fngx-billing.pub`:

   ```
   restrict,command="/usr/local/sbin/fngx domain ssh" ssh-ed25519 AAAA... fngx-billing
   ```

   If the billing system connects from fixed addresses, also limit where
   the key is accepted from:

   ```
   restrict,from="198.51.100.5",command="/usr/local/sbin/fngx domain ssh" ssh-ed25519 AAAA... fngx-billing
   ```

   | Option | Effect |
   | --- | --- |
   | `restrict` | No port, agent or X11 forwarding, no terminal, no `~/.ssh/rc`. Restrictions that later OpenSSH versions add are included. |
   | `command="..."` | sshd runs this command instead of the one the client sends. This also applies to a login without a command, `scp` and `sftp`. |
   | `from="..."` | Optional. The key is accepted only from these addresses; a network is written as `198.51.100.0/24`. |

   The options are separated by commas, without spaces (`man sshd`,
   AUTHORIZED_KEYS FILE FORMAT). sshd reads the file at every login, so no
   restart is needed.

   Write the command exactly as above. A line such as
   `command="/usr/local/sbin/fngx $SSH_ORIGINAL_COMMAND"` lets the client
   run anything: sshd runs the command through root's shell, and the shell
   would run the client's text.

3. The billing system calls the commands as with any key, for example:

   ```sh
   ssh -i fngx-billing root@192.0.2.10 fngx domain block on example.com -json
   ```

   Call without `-t`. The key has no terminal, and with `-t` the call fails
   with `PTY allocation request failed on channel 0`.

## Check

From the billing system, the allowed command answers with JSON:

```sh
ssh -i fngx-billing root@192.0.2.10 fngx domain state example.com -json
```

```json
{
  "ok": true,
  "domain": "example.com",
  "blocked": false,
  "request_limited": false,
  "changed": false
}
```

Then check that the key can do nothing else. Each of these commands must
fail as shown. `echo $?` after the command shows its exit code.

| Command | Result |
| --- | --- |
| `ssh -i fngx-billing root@192.0.2.10` | `PTY allocation request failed on channel 0`, then the refusal, exit code 2. No shell opens. |
| `ssh -i fngx-billing root@192.0.2.10 id` | The refusal, exit code 2. |
| `ssh -i fngx-billing root@192.0.2.10 fngx rebuild all` | The refusal, exit code 2. |
| `ssh -i fngx-billing root@192.0.2.10 fngx domain state example.com -settings /tmp/x` | The refusal, exit code 2. |
| `ssh -i fngx-billing -W 127.0.0.1:22 root@192.0.2.10` | `channel 0: open failed: administratively prohibited: open failed`, exit code 255. Port forwarding is refused. |
| `sftp -i fngx-billing root@192.0.2.10` | `Connection closed`, exit code 255. |
| `scp -i fngx-billing root@192.0.2.10:/etc/passwd /tmp/` | `scp: Connection closed`, or the refusal with `scp -O`. Nothing is copied. |

These results were seen on the test server (CloudLinux 9.9, sshd
OpenSSH 9.9p1 as `sshd -V` shows it) during development.

sshd records each login with the key in `/var/log/secure` (AlmaLinux,
CloudLinux) or `/var/log/auth.log` (Ubuntu):

```
Accepted publickey for root from 198.51.100.5 port 33334 ssh2: ED25519 SHA256:...
```

`ssh-keygen -lf fngx-billing.pub` prints the same `SHA256:` fingerprint, so
the logins of this key can be told apart from other keys of root. sshd does
not record the command. The changes of domain states are written to the
fngx journal, as for any call ([domain-state.md](domain-state.md#exit-codes)).

## Remove the old key

If the billing system logged in as root with another key before, that key
can still do everything as root, and the new key protects nothing. When the
checks above pass, remove the old key as root:

1. Find its fingerprint. The logins of the billing system show it. With
   the address of the billing system in place of 198.51.100.5:

   ```sh
   grep 'Accepted publickey for root from 198.51.100.5 ' /var/log/secure
   ```

   On Ubuntu the file is `/var/log/auth.log`. After the checks above, the
   log also has the logins of the new key. The old key is the one whose
   fingerprint differs from that of the new key, which
   `ssh-keygen -lf fngx-billing.pub` prints on the billing system. The
   administrator of the billing system can also print the old fingerprint
   with `ssh-keygen -lf` on the old public key.
2. List the fingerprints of root's keys, one line per key, in the order of
   the file:

   ```sh
   ssh-keygen -lf /root/.ssh/authorized_keys
   ```

   ```
   256 SHA256:... fngx-billing (ED25519)
   256 SHA256:... old-billing (ED25519)
   ```

3. Delete the line of the old key in a text editor. Keep the line with
   `command="/usr/local/sbin/fngx domain ssh"` and the keys of the
   administrators.
4. From the billing system, the old key now gets
   `Permission denied (publickey,...)`, and the check of the new key still
   passes.

## If something fails

| Sign | Cause | Action |
| --- | --- | --- |
| `Permission denied (publickey,...)` | sshd does not accept the key: an error in the line, `PermitRootLogin no`, or an address that is not in `from`. | Check the line and `sshd -T \| grep -i '^permitrootlogin'`. The reason is in `/var/log/secure` (`/var/log/auth.log` on Ubuntu). |
| `fngx domain ssh: refused: ...`, exit code 2 | The command is not one of the three, or it has another option. | Send the command in the form shown in "How it works". |
| `fngx domain ssh: invalid value: domain ...`, exit code 2 | The domain name is not valid. | Send a valid domain name without quotes; an international name in punycode (`xn--`). |
| `PTY allocation request failed on channel 0`, exit code 255 | The client asked for a terminal (`ssh -t`). | Call without `-t`. |
| `state` answers exit code 3 and `has no settings file` for a domain that is on the server | fngx was installed with other `-settings` or `-root` directories; the key always uses the default ones. | Use the key only on a server installed with the default paths. |
| Every call, allowed or not, gets an answer that does not come from fngx | `ForceCommand` in sshd's settings overrides `command=` of the key (`man sshd`, `command`). | `sshd -T -C user=root,host=198.51.100.5,addr=198.51.100.5 \| grep -i '^forcecommand'` must show `forcecommand none`. Remove the `ForceCommand` that applies to root. |
| `/usr/local/sbin/fngx: No such file or directory` | fngx is not installed in that place. | Install fngx ([install.md](install.md)) or correct the path in `command=`. |

## Tests

- `internal/cli` `TestDomainSSHAllowed`: the commands as the billing system
  sends them, through `SSH_ORIGINAL_COMMAND`, with the JSON answer and the
  exit codes of `fngx domain`.
- `TestDomainSSHRefused`: other programs and commands, `scp` and `sftp`,
  wrong arguments, every option that changes a path, other spellings of
  `-json`, shell syntax, a missing command and arguments given to
  `fngx domain ssh` itself. Each gets exit code 2 without JSON, and no file
  is created or changed.
