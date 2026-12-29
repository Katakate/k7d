#!/usr/bin/env bash
# Privilege separation — the VM broker's identity, the udev rule that carries
# /dev/vhost-vsock to it, and the ownership of the state it writes.
#
# Sourced, not executed: `packaging/install.sh` (release install) and
# `your node provisioning` (fresh build host) both need exactly
# this, and a second copy would be a second thing to forget. The grep test
# in crates/k7d/tests/test_hardening.rs asserts both callers use it.
#
# The VM broker's account, udev rule, and state-directory ownership.

# The account the VM broker runs as. System user, no shell, no login; its
# home is the state directory it owns. Group `kvm` is what makes /dev/kvm
# and (with the rule below) /dev/vhost-vsock openable without a capability.
k7d_create_account() {
    # CoreOS (RHCOS, SCOS) keeps `kvm` in /usr/lib/group behind
    # nss-altfiles; getent sees it, useradd/usermod only read /etc/group.
    if ! grep -q '^kvm:' /etc/group; then
        getent group kvm >>/etc/group
    fi
    getent group k7d >/dev/null || groupadd --system k7d
    getent passwd k7d >/dev/null || useradd --system --gid k7d --groups kvm \
        --home-dir /var/lib/k7d --no-create-home --shell /usr/sbin/nologin k7d
    # Idempotent, and the migration path for an account created by an
    # older install that predates the kvm membership.
    usermod -aG kvm k7d
}

# /dev/vhost-vsock is root:root 0600 on Ubuntu. Loud on failure: a rule
# that did not apply means the split daemon cannot boot a VM at all, and
# discovering that at the first create_vm instead of at install time is
# the difference between a packaging error and an outage.
k7d_install_udev_rule() {
    local rules_src="$1"
    install -m 0644 "$rules_src" /etc/udev/rules.d/60-k7d.rules
    echo vhost_vsock >/etc/modules-load.d/k7d.conf
    modprobe vhost_vsock
    udevadm control --reload
    udevadm trigger --name-match=vhost-vsock --settle
    local got
    got="$(stat -c '%G %a' /dev/vhost-vsock)"
    if [[ "$got" != "kvm 660" ]]; then
        echo "60-k7d.rules did not apply: /dev/vhost-vsock is '$got', want 'kvm 660'" >&2
        return 1
    fi
}

# State the VM broker writes as uid k7d. The Firecracker chroot base and
# the jailer's cgroup root stay root-owned 0700 — they are the node
# broker's, and §10.4's fuzz precondition asserts uid k7d cannot enter
# them. `disks/{trees,data}` live on the loop-mounted XFS, so this has to
# run after k7d-mount-disks; both callers do.
#
# Install and upgrade run this as root while the old daemon is still up:
# the checkpoint after it needs that daemon. uid k7d owns the parent of
# several of these directories, so it can put a link where root is about
# to chown. Nothing here therefore changes a path. k7d_in_dir enters the
# directory, checks where it landed, and the change is made to `.`.
#
# /var/lib/k7d/trees and /var/lib/k7d/fc are symlinks onto the loop-mounted
# XFS (your node provisioning, k7d::disks::ensure_reflink_*).
# Their parent is root's, so those are followed, and the ownership lands
# on the target.

# k7d_in_dir <absolute directory> <command...>: create the directory and
# run the command inside it. Refuses a link uid k7d could have planted.
k7d_in_dir() {
    local dir="$1" parent
    shift
    mkdir -p "$dir"
    parent="$(cd -P "$(dirname "$dir")" && pwd -P)"
    if [[ -L "$dir" && "$(stat -c %u "$parent")" == 0 ]]; then
        dir="$(readlink "$dir")"
        [[ "$dir" == /* ]] || {
            echo "k7d-account: $dir is not an absolute link target" >&2
            return 1
        }
        k7d_in_dir "$dir" "$@"
        return
    fi
    (
        cd -P "$dir" || exit 1
        if [[ "$(pwd -P)" != "${parent%/}/${dir##*/}" ]]; then
            echo "k7d-account: $dir is a symlink in a directory uid k7d can write; refusing to change its target" >&2
            exit 1
        fi
        "$@"
    )
}

# k7d_give_here <mode> [recursive]: hand `.` to uid k7d. `chown -R` does
# not follow links it finds. It is the migration for a node upgraded in
# place, whose tree and sandbox files are root-owned from before the
# split. Repeating it is a full walk of every tree's snapshot files on a
# node the suite reprovisions before each test binary, which the latency
# budgets would notice; the directory's own owner is the marker for
# whether it has already happened.
k7d_give_here() {
    if [[ "${2:-}" == recursive && "$(stat -c %U .)" != k7d ]]; then
        chown -R k7d:k7d .
    else
        chown k7d:k7d .
    fi
    chmod "$1" .
}

# `chmod` follows links, so the walk runs as uid k7d, which can only
# change what it already owns.
k7d_give_exports_here() {
    chown -R k7d:k7d .
    chmod 0750 .
    setpriv --reuid k7d --regid k7d --clear-groups \
        find . \( -type d -exec chmod 0750 {} + \) -o \( -type f -exec chmod 0640 {} + \)
}

# Snapshot export holds. The VM broker writes them as uid k7d, and the
# export caller reads them with group k7d. 0750 is that group grant:
# others cannot list the directory. Files inside are 0640 so the same
# group can copy the hold. An optional path is for the ownership test;
# install and upgrade use the default.
k7d_own_export_dir() {
    k7d_in_dir "${1:-/var/lib/k7d/exports}" k7d_give_exports_here
}

# Every directory here is also in VM_BROKER_STATE_DIRS
# (crates/k7d/src/broker/mod.rs), which the daemon repairs at start and
# refuses to start without. Add a new one to both. The optional root is
# for the ownership test; install and upgrade use the default.
k7d_own_state_dirs() {
    local root="${1:-}" dir
    for dir in /var/lib/k7d/trees /var/lib/k7d/sandboxes /var/lib/k7d/stage \
        /var/lib/k7d/upgrade /var/lib/k7d/replicate-staging \
        /var/lib/k7d/disks/trees /var/lib/k7d/disks/data /var/lib/k7d/disks/snapshots; do
        k7d_in_dir "$root$dir" k7d_give_here 0750 recursive
    done
    # After the loop: kubelet hostPath DirectoryOrCreate can leave this
    # root-owned 0755, and uid k7d then cannot create `.staging-snap-…`.
    # Re-running install is the upgrade repair.
    k7d_own_export_dir "$root/var/lib/k7d/exports"
    # snapshot_import adds images here as uid k7d. Non-recursive: the
    # shim writes its erofs images here as root, and they stay root's.
    k7d_in_dir "$root/var/lib/k7d/images" k7d_give_here 0750
    # The VM broker binds k7d.sock here and keeps it 0750. Tokens are
    # secrets: 0700. Non-recursive: the node broker's own files here
    # stay root's. /run is a tmpfs, so the daemon creates both again at
    # every boot.
    k7d_in_dir "$root/run/k7d" k7d_give_here 0750
    k7d_in_dir "$root/run/k7d/agent-tokens" k7d_give_here 0700
    # The XFS mount root is the VM broker's too — a fork's reflink dir is
    # a sibling of the image it clones, so it lands here (CHALLENGES
    # #250). Non-recursive on purpose: `base-images` is tens of GiB of
    # root-owned bits the VM broker only reads, and `fc` below must stay
    # root's. 0755, not 0750: a jailed Firecracker's lease uid is in no
    # group of ours and traverses this to reach its chroot.
    k7d_in_dir "$root/var/lib/k7d/disks" k7d_give_here 0755
    # The Firecracker jails and the jailer's cgroup root stay the node
    # broker's. §10.4's fuzz precondition asserts uid k7d cannot enter
    # either, so this line is load-bearing rather than tidy.
    k7d_in_dir "$root/var/lib/k7d/fc" k7d_keep_here
}

k7d_keep_here() {
    chown root:root .
    chmod 0700 .
}

# All three, in the only order that works.
k7d_provision_vm_broker_identity() {
    k7d_create_account
    k7d_install_udev_rule "$1"
    k7d_own_state_dirs
}
