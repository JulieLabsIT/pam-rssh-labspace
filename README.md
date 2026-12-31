# PAM-RSSH

[![Rust](https://github.com/z4yx/pam_rssh/actions/workflows/rust.yml/badge.svg)](https://github.com/z4yx/pam_rssh/actions/workflows/rust.yml)

This PAM module provides ssh-agent based authentication. The primary design goal is to avoid typing password when you `sudo` on remote servers. Instead, you can simply touch your hardware security key (e.g. Yubikey/Canokey) to fulfill user verification. The process is done by forwarding the remote authentication request to client-side ssh-agent as a signature request.

This project is developed in Rust language to minimize security flaws.

## Development Status

This LabSpace fork contains experimental security hardening. The upstream project has been used on production servers, but this fork requires independent review and deployment testing. The strict authorization policy in this branch is Linux-only.

Currently supported SSH public key types:
- RSA (with SHA256 digest)
- DSA
- ECDSA 256/384/521
- ECDSA-SK (FIDO2/U2F)
- ED25519
- ED25519-SK (FIDO2)
- ML-DSA-44 + ED25519 (`ssh-mldsa44-ed25519`, post-quantum, OpenSSH 10.6+; needs pam_rssh built against OpenSSL 3.5+)

## Build and Install

Prerequisites:

- OpenSSL (>=1.1.1) 
- libpam
- Rust (with Cargo)

Clone this repo with **a submodule**.

```
git clone --recurse-submodule https://github.com/z4yx/pam_rssh.git
cd pam_rssh
```

Then build it using Cargo.

```
cargo build --release
cp target/release/libpam_rssh.so <pam module path>
```

The `<pam module path>` is specific to certain Linux distributions.

| OS           | Destination                         |
| ------------ | ----------------------------------- |
| Arch Linux   | `/usr/lib/security/`                |
| Debian       | `/lib/x86_64-linux-gnu/security/`   |
| openSUSE     | `/lib/security/`                    |


## Build using Docker (for cross compilation)
Clone this repo with **a submodule**.

```
git clone --recurse-submodule https://github.com/z4yx/pam_rssh.git
cd pam_rssh
```

Then build it using Docker. It creates a x86_64 Linux binary (on any platform, tested on Apple Silicon macOS). The resulting library depends on Glibc version 2.34 or newer.

```
./build.sh
cp out/libpam_rssh.so <pam module path>
```


The `<pam module path>` is specific to certain Linux distributions.

| OS           | Destination                         |
| ------------ | ----------------------------------- |
| Arch Linux   | `/usr/lib/security/`                |
| Debian       | `/lib/x86_64-linux-gnu/security/`   |
| openSUSE     | `/lib/security/`                    |


## Build RPM package (Fedora / RHEL)

An RPM spec (`packaging/rpm/pam-rssh.spec`) and a helper script
(`packaging/rpm/build.sh`) are provided. The spec vendors all Cargo
dependencies so the build runs fully offline.

On a Fedora/RHEL host with `rpm-build` and the Rust toolchain installed:

```
sudo dnf install rpm-build cargo rustc openssl-devel pam-devel pkgconfig \
                 openssh-clients make gcc diffutils tar gzip
./packaging/rpm/build.sh
```

The resulting `.rpm` files are written to `./rpm-artifacts/`. The module is
installed to `/usr/lib64/security/libpam_rssh.so`. CI builds for Fedora
(42/43/44/45) are handled by `.github/workflows/rpm-release.yml`.

To build for another architecture label than the host default, set
`RPM_TARGET`, which is passed to `rpmbuild --target`. For example, on
AlmaLinux 10's x86-64-v2 variant this produces an `x86_64_v2` package:

```
RPM_TARGET=x86_64_v2 ./packaging/rpm/build.sh
```


## Config

First prepare a separate, administrator-controlled public-key file for each authorized user:

```sh
sudo install -d -o root -g root -m 0755 /etc/authorized_keys
sudo install -o root -g root -m 0644 julie.pub /etc/authorized_keys/julie.keys
```

Test the module with a dedicated PAM service before using it for sudo. Keep a
root recovery shell open when editing PAM. Place the rule before the existing
authentication rules, preserving the password fallback:

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys
```

Then edit sudoers with `visudo` command. Add the following line: (It makes `sudo` keep the environment variable, so this module can communicate with ssh-agent)
```
Defaults        env_keep += "SSH_AUTH_SOCK"
```


Start a ssh-agent on your client, then add your keys with `ssh-add`. 

Try to ssh to your server with forwarded agent (-A option), and make a `sudo` there. 


## Strict authorized key policy (LabSpace)

This is an intentional compatibility change from upstream and the previous
LabSpace builds. A PAM service must provide a single explicit `auth_key_file`.
The module no longer falls back to a user's home directory or allows
`authorized_keys_command` / `authorized_keys_command_user`. The latter need a
separate security review before being reintroduced. Missing or invalid sources
fail module authentication; a PAM `sufficient` rule can still allow a separately
configured password fallback.

- Use a dedicated file on a trusted local Linux filesystem, e.g.
  `/etc/authorized_keys/${user}.keys`. Do not reuse the SSH login key file.
- The file and every directory up to and including `/` must be owned by UID 0,
  with no group/other write bit. Files may be root:root 0644 (also usable by
  non-root pamtester) or 0600 (privileged PAM only); directories may be 0755
  or more restrictive provided the calling service can open and traverse them.
- No symbolic links in any component, no relative paths, empty components,
  `.` or `..`; final object must be a regular file with exactly one hard link.
  The implementation opens directories relative to checked descriptors using
  `openat` and `O_NOFOLLOW` and validates metadata on the opened objects,
  avoiding a pathname check followed by a separate reopen. The final file is
  opened nonblocking so a FIFO cannot wait for a writer.
- Configuration can use only the literal `${user}` placeholder in
  `auth_key_file`. Usernames in the placeholder are limited to ASCII
  letters, digits, dot, underscore, at sign and hyphen (not `.` or `..`).
  Other PAM variable expansion remains unchanged for other options.
- Limits: 4096 bytes per path, 64 components, 255 bytes per component,
  256 KiB per file (checked both before and during the read), UTF-8 only,
  32 KiB per line, and 1024 parsed entries.
- Install a new root-owned file from a trusted source instead of simply
  changing ownership of a previously user-writable inode. Prefer atomic
  replacement by the administrator. The reader checks size and timestamps
  again after reading to detect ordinary concurrent in-place edits.
- The strict implementation currently refuses authentication on non-Linux
  systems. Linux deployments must use trusted local filesystems with POSIX
  permissions; non-POSIX ACLs, unusual filesystems, root or kernel compromise
  and hostile mount namespaces are outside the guarantee.

The source is checked independently of the caller's SSH agent. This policy
addresses authorization-file trust and bounded loading, not every possible
PAM or SSH-agent threat. A forwarded agent remains a signing interface that
the remote machine can use while the connection is active.

The Linux CI runs unit tests and real `pamtester` integration tests in a
temporary, dedicated PAM service (no changes to sudo configuration). It
includes positive authentication with a software SSH agent and rejection
of unsafe permissions, non-root ownership, symlinks, hard links, special
files, invalid paths, and disabled sources. Hardware FIDO2 testing remains
a separate deployment test.

## Agent protocol limits (LabSpace)

The SSH agent is an untrusted protocol peer, even if its socket was supplied
by the calling user. The LabSpace decoder accepts only the response types
needed for authentication, validates each length before allocation, and
rejects malformed or trailing data. The pinned ssh-agent submodule is still
used for protocol types and outbound serialization; its generic decoder is
not used for incoming authentication data.

- Frame limit: 256 KiB; individual key and signature blobs: 16 KiB.
- Identity limit: 1024 per response; identity comment: 4 KiB.
- Connection and identity request: 5 seconds; signature request: 60 seconds
  (including the time to enter a PIN or touch the hardware token).
- These are wall-clock exchange deadlines, not per-packet idle timers.
  A cumulative 65-second agent I/O budget covers all exchanges, including
  connection establishment on Linux. It is not a deadline for all PAM work.
- At most three authorized, distinct identities are asked to sign.
- Failed exchanges close the stream, and signature requests are not replayed.
- Only absolute Unix-domain socket paths are accepted. TCP agents are disabled.
  The socket file must belong to PAM_USER and must not be a symlink.
  Linux SO_PEERCRED must report the same UID after connection and before any
  protocol message is sent. The preliminary pathname check is not race-free.

These limits are deliberately conservative. Unsupported key formats are
ignored in agent identity lists. Invalid responses fail authentication.
They reduce resource exhaustion risk; they do not prove the module is
free of all vulnerabilities.

## Optional Arguments

The following arguments are supported:

- `loglevel=<off|error|warn|info|debug|trace>` Select the level of messages logged to syslog. Defaults to `warn`.
- `debug` Equivalent to `loglevel=debug`. 
- `ssh_agent_addr=<absolute Unix socket path>` Explicit administrator-configured socket path (optionally `unix:` prefixed). If omitted, `SSH_AUTH_SOCK` must be an absolute Unix socket path. TCP is not supported.
- `fido2=<touch|verify>` Require all entries in the dedicated key file to be FIDO security keys, and reject `no-touch-required`. `verify` additionally requires the signed UV flag for every entry; `touch` preserves any stronger per-key UV requirement.
- `auth_key_file=<absolute path>` Required single root-controlled key file; only the literal `${user}` placeholder is supported. See [Strict authorized key policy](#strict-authorized-key-policy-labspace).
- `authorized_keys_command` and `authorized_keys_command_user` are disabled in this build.
- `cue` Enable device interaction prompt. When enabled, displays a message reminding the user to touch their device during authentication.
- `[cue_prompt=<message>]` Set custom prompt message for device interaction. Default: "Please touch the device". Use square brackets to include spaces in the message.
- `challenge=<random|pam_ssh_agent_auth>` What the ssh-agent is asked to sign. Defaults to `random`, 32 random bytes. `pam_ssh_agent_auth` sends the details of the request instead; see [Request Details for the Agent](#request-details-for-the-agent).

Arguments should be appended to the PAM rule. For example:

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys cue [cue_prompt=The prompt message here]
```

## Authorized Keys File Options

The dedicated key file (`auth_key_file`) uses
the OpenSSH `authorized_keys` format, so options may precede the key on the
same line, but is deliberately not the full sshd policy language. Only the two
exact options below are recognized, and only on FIDO keys. Unknown or repeated
options, malformed lines, duplicate public keys and empty policies invalidate
the entire file. Do not copy sshd-only restrictions into this dedicated PAM file.

- `no-touch-required` Accept a security-key signature whose FIDO user-presence
  bit is clear, i.e. a key created with `ssh-keygen -O no-touch-required` and
  signed without a touch. Applies to `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com` keys; the option is rejected on other key types.

  Without this option (the default, which matches OpenSSH's sshd) such a
  signature is rejected and an error mentioning the missing user presence is
  logged. This keeps the touch as the human-presence step of the authentication.

```
no-touch-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk= user@host
```

- `verify-required` Require the signed FIDO user-verification flag (UV, e.g.
  PIN or biometrics), independently of the presence flag (UP). A signature
  without UV is rejected even when it is cryptographically valid. This option
  is supported for both ED25519-SK and ECDSA-SK; non-FIDO keys carrying it are
  rejected rather than silently ignoring the policy. Without the option, the
  previous verification behavior is unchanged.

For example, prefix an existing FIDO public key line with `verify-required`.
Touch remains required unless `no-touch-required` is explicitly set. This
server-side policy does not itself configure or prompt for a PIN; enroll the
client key using `ssh-keygen -O verify-required` and use a compatible agent.

Only use `no-touch-required` for keys that were intentionally created without touch
protection. Once the option is set, pam_rssh logs at debug level that user
presence is not enforced for that key. The same key must not appear on more than one line. Keep the dedicated file
and its ancestors root-controlled (see the strict authorized key policy above).

For production evaluation, use a separate FIDO credential configured for user
verification, with `fido2=verify` and an isolated forwarded agent containing
only the intended credential. The signed UV flag is not an attestation of
hardware provenance. Agent forwarding exposes every available identity to
requests from the remote host. `IdentitiesOnly` does not filter forwarded agent
identities. Do not forward your everyday multi-key agent to a production VPS.
Retain a tested password fallback and console recovery. See the
[security review](docs/security-audit-v3.md) before deployment.

## Request Details for the Agent

By default the ssh-agent is asked to sign random bytes, so it can't tell what it is approving. With `challenge=pam_ssh_agent_auth`, it is asked to sign the details of the request instead, in the format used by [pam_ssh_agent_auth](https://github.com/jbeverly/pam_ssh_agent_auth):

- the user being authenticated (PAM_USER) and the user requesting it (PAM_RUSER, or the user running the program);
- the PAM service, such as `sudo`;
- the command line of the program, which for `sudo` is the command being run;
- the working directory, the hostname and the time;
- a random cookie, so that every request is different.

An agent which confirms each signature, such as one forwarded from a phone or another machine, can then show the user which command they are approving, and log it. Agents which already understand pam_ssh_agent_auth's requests understand these too, and any other agent signs them as usual.

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys challenge=pam_ssh_agent_auth
```

The command line is taken from the process's own arguments and the host name from `gethostname()`, so the request is filled in wherever the module builds, including macOS (which has no `/proc`). Requests longer than 64 KiB are refused rather than cut short. Unlike pam_ssh_agent_auth, empty arguments are kept, so the command the agent sees is the command being run.

## Use Variables in Arguments

Certain variables can be used in arguments. Outside `auth_key_file`, supported formats are `$var`, `${var}` and `${var:default value}`. The key path accepts only `${user}`; the resulting path must meet the strict policy. For example:

```
auth sufficient libpam_rssh.so auth_key_file=/data/${user}.keys
```

Variables are mapped to PAM items. Currently, the following variables are available:

- `service` - PAM_SERVICE. The service name (which identifies the PAM stack that will be used).
- `user` - PAM_USER. The username of the entity under whose identity service will be given.
- `tty` - PAM_TTY. The terminal name.
- `rhost` - PAM_RHOST. The requesting hostname.
- `ruser` - PAM_RUSER. The requesting entity.

For detailed descriptions of PAM items, read man page pam_get_item(3).
