#!/usr/bin/env bash
# Run only on a disposable Linux CI runner with sudo and pamtester.
# Creates a dedicated service; never changes the runner's sudo PAM policy.
set -euo pipefail

workdir=$(mktemp -d)
trusted=""
module_dir=""
service=""
cleanup() {
    ssh-agent -k >/dev/null 2>&1 || true
    if [[ -n "$service" ]]; then sudo rm -f -- "/etc/pam.d/$service"; fi
    if [[ -n "$trusted" ]]; then sudo rm -rf -- "$trusted"; fi
    if [[ -n "$module_dir" ]]; then sudo rm -rf -- "$module_dir"; fi
    rm -rf -- "$workdir"
}
trap cleanup EXIT
trusted=$(sudo mktemp -d /etc/labspace-authkeys-ci.XXXXXX)
module_dir=$(sudo mktemp -d /etc/labspace-module-ci.XXXXXX)
service="labspace-ci-authkeys-$$"
sudo chmod 0755 "$trusted" "$module_dir"
sudo install -o root -g root -m 0644 target/release/libpam_rssh.so "$module_dir/module.so"
sudo mkdir -m0755 "$trusted/policy"
username=$(id -un)
file="$trusted/policy/$username.keys"
eval "$(ssh-agent -a "$workdir/agent.sock")"
ssh-keygen -q -N "" -t ed25519 -f "$workdir/key"
ssh-add "$workdir/key"
reset_file() {
    sudo install -o root -g root -m 0644 "$workdir/key.pub" "$file"
}
set_rule() {
    printf 'auth required %s %s\n' "$module_dir/module.so" "$1" |
        sudo tee "/etc/pam.d/$service" >/dev/null
}
run_root() {
    sudo -n /usr/bin/timeout 15s /usr/bin/env SSH_AUTH_SOCK="$SSH_AUTH_SOCK" \
        /usr/bin/pamtester -v "$service" "$username" authenticate
}
reject() {
    echo "::group::Reject: $1"
    if run_root; then
        echo "Unexpected authentication success: $1" >&2
        exit 1
    else
        rc=$?
        if [[ "$rc" != 1 ]]; then
            echo "Unexpected exit status $rc: $1 (timeout/crash is not a pass)" >&2
            exit 1
        fi
    fi
    echo "::endgroup::"
}
normal_rule="auth_key_file=$trusted/policy/"'${user}.keys'
set_rule "$normal_rule"
reset_file
echo "::group::Accept: root-owned policy and key (unprivileged and root PAM)"
/usr/bin/timeout 15s /usr/bin/pamtester -v "$service" "$username" authenticate
run_root
echo "::endgroup::"

sudo chmod 0664 "$file"
reject "group-writable key"
sudo chmod 0666 "$file"
reject "world-writable key"
sudo chmod 0644 "$file"
sudo chown "$username" "$file"
reject "user-owned key"
sudo chown root:root "$file"

sudo chmod 0775 "$trusted/policy"
reject "group-writable parent"
sudo chmod 0777 "$trusted/policy"
reject "world-writable parent"
sudo chmod 0755 "$trusted/policy"
sudo chown "$username" "$trusted/policy"
reject "user-owned parent"
sudo chown root:root "$trusted/policy"
sudo chmod 0777 "$trusted"
reject "writable ancestor above immediate parent"
sudo chmod 0755 "$trusted"

sudo mv "$file" "$file.saved"
sudo ln -s "$file.saved" "$file"
reject "symlink at key file"
sudo rm -- "$file"
sudo mv "$file.saved" "$file"
sudo mv "$trusted/policy" "$trusted/actual"
sudo ln -s "$trusted/actual" "$trusted/policy"
reject "symlink at parent directory"
sudo rm -- "$trusted/policy"
sudo mv "$trusted/actual" "$trusted/policy"
sudo ln "$file" "$file.link"
reject "multiple hard links"
sudo rm -- "$file.link"

sudo mv "$file" "$file.saved"
sudo mkfifo -m0644 "$file"
reject "FIFO (must not block)"
sudo rm -- "$file"
sudo mkdir -m0755 "$file"
reject "directory instead of regular file"
sudo rmdir -- "$file"
sudo truncate -s 262145 "$file"
reject "oversized key file"
sudo rm -- "$file"
reject "missing key file"
sudo mv "$file.saved" "$file"

set_rule "auth_key_file=$trusted/policy/../policy/$username.keys"
reject "dot-dot path component"
set_rule "auth_key_file=relative.keys"
reject "relative path"
set_rule "auth_key_file=$trusted/policy/"'${ruser}.keys'
reject "unsupported path substitution"
set_rule "$normal_rule $normal_rule"
reject "duplicate source option"
set_rule ''
reject "no explicit key file"
printf '#!/bin/sh\ncat -- "%s"\n' "$file" | sudo tee "$module_dir/emit-key" >/dev/null
sudo chmod 0755 "$module_dir/emit-key"
set_rule "authorized_keys_command=$module_dir/emit-key authorized_keys_command_user=root"
reject "external command able to return the authorized key"
set_rule "$normal_rule authorized_keys_command=$module_dir/emit-key"
reject "external command even with a valid explicit file"
set_rule "$normal_rule"
{ printf 'expiry-time="20000101" '; cat "$workdir/key.pub"; } | sudo tee "$file" >/dev/null
reject "unsupported authorization option"
{ cat "$workdir/key.pub"; printf 'malformed key line\n'; } | sudo tee "$file" >/dev/null
reject "malformed policy after valid key"
cat "$workdir/key.pub" "$workdir/key.pub" | sudo tee "$file" >/dev/null
reject "duplicate public key"
reset_file
set_rule "$normal_rule fido2=touch"
reject "software key prohibited by FIDO touch policy"
set_rule "$normal_rule fido2=verify"
reject "software key prohibited by FIDO verify policy"
set_rule "$normal_rule fido2=unknown"
reject "unknown FIDO policy"
set_rule "$normal_rule fido2=touch fido2=verify"
reject "duplicate FIDO policy"
set_rule "$normal_rule ssh_agent_addr=127.0.0.1:1234"
reject "explicit TCP agent"
set_rule "$normal_rule"
sudo chown root:root "$SSH_AUTH_SOCK"
reject "foreign-owned agent socket"
sudo chown "$username" "$SSH_AUTH_SOCK"
echo "::group::Accept: valid policy after restoring fixtures"
run_root
echo "::endgroup::"
echo "Strict authorization file PAM integration tests passed."
