#!/usr/bin/env bash
# Install k7d from a release tarball layout (run from the extracted dir).
# Version: 0.12.0
set -euo pipefail

VERSION="0.12.0"
PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="${PREFIX}/bin"
SHARE_DIR="${PREFIX}/share/k7d"
UNIT_PATH="/etc/systemd/system/k7d.service"
WITH_K3S=0
WITH_CRIO=0
FC_VER=""
FC_FROM=""

usage() {
  cat <<'EOF'
Usage: ./install.sh [--with-k3s] [--with-crio] [--prefix DIR]
       ./install.sh --firecracker VERSION
       ./install.sh --firecracker-from DIR

Installs k7d + containerd-shim-k7-v1 to $PREFIX/bin (default /usr/local),
plus the same binary as containerd-shim-k7-v2 (CRI-O 1.32-1.36 only exec
vm runtimes named containerd-shim-*-v2),
guest kernel/initramfs to $PREFIX/share/k7d, the pinned Firecracker
and jailer to /usr/local/bin (checksums from fc-pins.env), k7d-mount-disks
to /usr/local/libexec, and a systemd unit (from k7d.service.in) that sets
K7D_KERNEL / K7D_INITRD + RUST_LOG=info + LimitNOFILE=524288 plus the
capability bounding set and ProtectSystem=strict.

  --with-k3s   Also register RuntimeClass k7 and k7-fc in k3s/containerd
               (config-v3.toml.tmpl blocks; no BinaryName options).
               Fails if the pinned Firecracker or jailer is not installed.
  --with-crio  Also register k7 and k7-fc as CRI-O vm runtimes
               (/etc/crio/crio.conf.d/50-k7.conf) and restart crio.
               Fails if the pinned Firecracker or jailer is not installed.
  --prefix DIR Install prefix (default: /usr/local)
  --firecracker VERSION
               Install an older Firecracker from fc-known.env. The
               version must be listed there. The default symlink is
               not moved, and versions already installed stay.
  --firecracker-from DIR
               Same, from a local directory (air-gapped). The files'
               digests must match exactly one version in fc-known.env.

Behind a proxy or private registry

K7D_GUEST_DNS, K7D_GUEST_MIRROR, and K7D_GUEST_CA follow one contract
in the daemon and in guest/ubuntu/build-node-image.sh. Unset keeps
the default for that setting. A set value replaces that one. An empty
value fails. There is no second default.

  K7D_GUEST_DNS     Unset: 1.1.1.1 and 8.8.8.8. Set: comma- or
                    whitespace-separated IPs replace that pair.
                    Loopback, unspecified, and multicast are rejected.
  K7D_GUEST_MIRROR  Unset: direct apt sources and direct registry pulls.
                    Set: an http:// or https:// URL. The image build
                    replaces archive.ubuntu.com and security.ubuntu.com.
                    The daemon writes it as dockerd registry-mirrors.
  K7D_GUEST_CA      Unset: the payload file
                    etc/ssl/certs/ca-certificates.crt. Set: an absolute
                    path of a non-empty regular file that replaces the
                    bundle.

Set them on the k7d systemd unit. The daemon writes
/run/k7d/guest-net before the warm pool starts. The shim reads that
file. The metal host apt mirror in your node provisioning
is a separate setting.
EOF
}

# Print the non-comment lines of one runtime's tables, including a nested
# options table (runtimes.<name>.options) and stopping at the next
# unrelated table. A comment such as "Do NOT add BinaryName" above k7-fc
# is not a key of the k7 block.
k7d_runtime_block_keys() {
  local config="$1"
  local runtime="$2"
  awk -v runtime="$runtime" '
    function strip_comment(s,    i, q, c, out, dq) {
      q = 0
      out = ""
      dq = sprintf("%c", 34)
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == dq) q = !q
        if (c == "#" && q == 0) return out
        out = out c
      }
      return out
    }
    function is_table(s) {
      return s ~ /^[ \t]*\[/
    }
    function ours(s) {
      return s ~ ("runtimes\\." runtime "\\]") || s ~ ("runtimes\\." runtime "\\.")
    }
    BEGIN { inblock = 0 }
    {
      code = strip_comment($0)
      if (is_table(code)) {
        if (ours(code)) {
          inblock = 1
          next
        } else if (inblock) {
          exit
        }
      }
      if (inblock) print code
    }
  ' "$config"
}

# Fail when k7 or k7-fc sets a BinaryName key. Comments do not count.
# containerd copies that key into the shim cgroup path.
k7d_reject_binary_name_in_runtime_blocks() {
  local config="$1"
  local runtime keys
  for runtime in k7 k7-fc; do
    keys="$(k7d_runtime_block_keys "$config" "$runtime")" || {
      echo "ERROR: could not read ${runtime} runtime block in ${config}" >&2
      return 1
    }
    if grep -qE '^[[:space:]]*"?BinaryName"?[[:space:]]*=' <<<"$keys"; then
      echo "ERROR: ${runtime} runtime block must not set BinaryName (breaks shim cgroup path)" >&2
      return 1
    fi
  done
}

# Tests source this file for the --with-k3s template check.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-k3s) WITH_K3S=1; shift ;;
    --with-crio) WITH_CRIO=1; shift ;;
    --prefix) PREFIX="$2"; BIN_DIR="${PREFIX}/bin"; SHARE_DIR="${PREFIX}/share/k7d"; shift 2 ;;
    --firecracker)
      [[ $# -ge 2 ]] || { echo "install.sh: --firecracker needs a version" >&2; exit 1; }
      FC_VER="$2"; shift 2 ;;
    --firecracker-from)
      [[ $# -ge 2 ]] || { echo "install.sh: --firecracker-from needs a directory" >&2; exit 1; }
      FC_FROM="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "install.sh must run as root" >&2
  exit 1
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
if [[ -n "${FC_VER}" || -n "${FC_FROM}" ]]; then
  if [[ "${WITH_K3S}" -eq 1 || "${WITH_CRIO}" -eq 1 ]]; then
    echo "install.sh: --firecracker does not combine with --with-k3s or --with-crio" >&2
    exit 1
  fi
  if [[ -n "${FC_VER}" && -n "${FC_FROM}" ]]; then
    echo "install.sh: pass only one of --firecracker and --firecracker-from" >&2
    exit 1
  fi
  known="${HERE}/fc-known.env"
  if [[ ! -f "${known}" ]]; then
    known="${HERE}/../guest/fc/fc-known.env"
  fi
  [[ -f "${known}" ]] || { echo "install.sh: missing fc-known.env" >&2; exit 1; }
  if [[ -n "${FC_VER}" ]]; then
    exec bash "${HERE}/install-firecracker-release.sh" known-install "${known}" "${FC_VER}"
  fi
  exec bash "${HERE}/install-firecracker-release.sh" known-from "${known}" "${FC_FROM}"
fi
for f in k7d containerd-shim-k7-v1 k7d-snapshot-mover vmlinux initramfs.cpio.gz runc.amd64 docker/bin/dockerd \
         k7d-account.sh 60-k7d.rules fc-pins.env fc-known.env install-firecracker-release.sh; do
  if [[ ! -e "$HERE/$f" ]]; then
    echo "missing $HERE/$f — run from the extracted release tarball" >&2
    exit 1
  fi
done

command -v mkfs.xfs >/dev/null || {
  echo "mkfs.xfs is missing: install the package xfsprogs" >&2
  exit 1
}
command -v mkfs.erofs >/dev/null ||
  echo "WARNING: mkfs.erofs is missing: install the package erofs-utils, or microVM pods will not start" >&2

echo "==> installing binaries to $BIN_DIR"
install -d "$BIN_DIR"
install -m 755 "$HERE/k7d" "$BIN_DIR/k7d"
install -m 755 "$HERE/containerd-shim-k7-v1" "$BIN_DIR/containerd-shim-k7-v1"
# containerd resolves io.containerd.k7.v1 to the -v1 name; keep it.
install -m 755 "$HERE/containerd-shim-k7-v1" "$BIN_DIR/containerd-shim-k7-v2"

# Copies snapshot bundles to and from object storage. k7d never runs it.
install -m 755 "$HERE/k7d-snapshot-mover" "$BIN_DIR/k7d-snapshot-mover"

echo "==> installing guest assets to $SHARE_DIR"
install -d "$SHARE_DIR"
install -m 644 "$HERE/vmlinux" "$SHARE_DIR/vmlinux"
install -m 644 "$HERE/initramfs.cpio.gz" "$SHARE_DIR/initramfs.cpio.gz"

# Shim tools-image lookup includes /opt/k7d/runc.amd64. Always
# install there so a stock release works on nodes without a host runc;
# also mirror under $SHARE_DIR for the tarball layout's completeness.
echo "==> installing runc.amd64 to /opt/k7d and $SHARE_DIR"
install -d /opt/k7d
install -m 755 "$HERE/runc.amd64" /opt/k7d/runc.amd64
install -m 755 "$HERE/runc.amd64" "$SHARE_DIR/runc.amd64"

echo "==> installing docker payload to $SHARE_DIR/docker"
rm -rf "$SHARE_DIR/docker"
cp -a "$HERE/docker" "$SHARE_DIR/docker"
chmod -R a+rX "$SHARE_DIR/docker"

echo "==> installing pinned Firecracker and jailer"
bash "$HERE/install-firecracker-release.sh" install "$HERE"

KERNEL="$SHARE_DIR/vmlinux"
INITRD="$SHARE_DIR/initramfs.cpio.gz"

UNIT_IN="$HERE/k7d.service.in"
[[ -f "$UNIT_IN" ]] || {
  echo "missing $UNIT_IN — packaging/k7d.service.in is the unit body" >&2
  exit 1
}
MOUNT_SRC="$HERE/k7d-mount-disks.sh"
[[ -f "$MOUNT_SRC" ]] || MOUNT_SRC="$HERE/k7d-mount-disks"
[[ -f "$MOUNT_SRC" ]] || {
  echo "missing k7d-mount-disks next to install.sh" >&2
  exit 1
}
echo "==> installing /usr/local/libexec/k7d-mount-disks"
install -d /usr/local/libexec
install -m 755 "$MOUNT_SRC" /usr/local/libexec/k7d-mount-disks
# bash runs an empty file as a successful script. systemd does not:
# it exits 203/EXEC and the unit hits the start limit.
if [[ ! -s /usr/local/libexec/k7d-mount-disks ]]; then
  echo "k7d-mount-disks installed empty" >&2
  exit 1
fi

# ProtectSystem=strict bind-mounts every ReadWritePaths= entry when
# the unit starts. systemd fails with status=226/NAMESPACE if a path
# is missing — kubelet and k3s have not created theirs yet when this
# runs on a join node (k7 install HA, before k3s). Empty dirs are
# enough; kubelet reuses them (CHALLENGES #262).
echo "==> creating systemd ReadWritePaths that k3s/kubelet own later"
install -d -m 0755 /var/lib/kubelet/pods /var/lib/rancher/k3s

# Privilege separation — the VM broker's uid, the vhost-vsock udev rule and the
# ownership of the state it writes. Shared with
# your node provisioning so there is one copy of it.
ACCOUNT_SRC="$HERE/k7d-account.sh"
[[ -f "$ACCOUNT_SRC" ]] || {
  echo "missing $ACCOUNT_SRC — packaging/k7d-account.sh provisions uid k7d" >&2
  exit 1
}
echo "==> provisioning the VM broker's identity (uid k7d, group kvm, 60-k7d.rules)"
# shellcheck source=k7d-account.sh
source "$ACCOUNT_SRC"
# Account first so k7d-mount-disks can chown the XFS root to uid k7d
# instead of leaving it root-owned and warning. provision is still
# after the mount: k7d_own_state_dirs needs the XFS.
k7d_create_account
/usr/local/libexec/k7d-mount-disks
k7d_provision_vm_broker_identity "$HERE/60-k7d.rules"

# A restart of k7d ends every running VM. needrestart (Ubuntu, Debian) would
# restart it after any system update that touches a library it uses.
if [[ -d /etc/needrestart/conf.d ]]; then
  echo '$nrconf{override_rc}{qr(^k7d)} = 0;' >/etc/needrestart/conf.d/k7d.conf
fi

# Jailer chroot base must live on the reflink XFS with the writable
# disks (`link(2)` is EXDEV across mounts). ProtectSystem=strict also
# bind-mounts /usr, so even same-disk /usr/local/share/k7d →
# /var/lib/k7d/fc on ext4 fails hard-link with EXDEV (CHALLENGES #263).
# Staging then copies the guest pair once into the XFS ro-cache.
echo "==> pointing /var/lib/k7d/fc at the reflink XFS"
mkdir -p /var/lib/k7d/disks/fc
chown root:root /var/lib/k7d/disks/fc
chmod 0700 /var/lib/k7d/disks/fc
if [[ -L /var/lib/k7d/fc ]]; then
  ln -sfn /var/lib/k7d/disks/fc /var/lib/k7d/fc
elif [[ -d /var/lib/k7d/fc ]]; then
  if [[ -n "$(ls -A /var/lib/k7d/fc 2>/dev/null || true)" ]]; then
    stale="/var/lib/k7d/fc.ext4-$(date +%s)"
    mv /var/lib/k7d/fc "$stale"
  else
    rmdir /var/lib/k7d/fc
  fi
  ln -sfn /var/lib/k7d/disks/fc /var/lib/k7d/fc
else
  ln -sfn /var/lib/k7d/disks/fc /var/lib/k7d/fc
fi

# Snapshot trees go there too. The daemon runs as uid k7d and cannot make
# this link in the root-owned /var/lib/k7d itself. A directory with trees
# in it is left as it is.
echo "==> pointing /var/lib/k7d/trees at the reflink XFS"
if [[ ! -L /var/lib/k7d/trees ]]; then
  if [[ ! -e /var/lib/k7d/trees ]] || rmdir /var/lib/k7d/trees 2>/dev/null; then
    ln -s /var/lib/k7d/disks/trees /var/lib/k7d/trees
  else
    echo "WARNING: /var/lib/k7d/trees is not empty; its snapshots stay on the slower disk" >&2
  fi
fi

echo "==> writing $UNIT_PATH"
sed -e "s|@K7D_BIN@|${BIN_DIR}/k7d|g" \
    -e "s|@KERNEL@|${KERNEL}|g" \
    -e "s|@INITRD@|${INITRD}|g" \
    "$UNIT_IN" >"$UNIT_PATH"

# `install(1)` from a staging directory on SELinux (OKD / RHCOS) can
# leave bin_t unset, and CRI-O then cannot exec the shim. restorecon
# is a no-op where it is absent (a k3s Ubuntu node).
if command -v restorecon >/dev/null 2>&1; then
  echo "==> restorecon on installed files (SELinux)"
  restorecon -v \
    "$BIN_DIR/k7d" \
    "$BIN_DIR/containerd-shim-k7-v1" \
    "$BIN_DIR/containerd-shim-k7-v2" \
    "$BIN_DIR/k7d-snapshot-mover" \
    "$KERNEL" \
    "$INITRD" \
    /opt/k7d/runc.amd64 \
    "$SHARE_DIR/runc.amd64" \
    /usr/local/libexec/k7d-mount-disks
fi

systemctl daemon-reload
systemctl enable --now k7d
# The process that is running now executes SIGTERM. Its shutdown drops
# every VM. Snapshot while it is still up; the binary just installed
# forks those sandboxes back on start. A failed checkpoint must not
# reach the restart — that would drop the sandboxes and leave nothing
# to restore them from. No socket means nothing is running.
if [[ -S /run/k7d/k7d.sock ]]; then
  echo "==> checkpointing live sandboxes before restart"
  "$BIN_DIR/k7d" upgrade-checkpoint
fi
systemctl restart k7d

# Wait for control socket.
deadline=$((SECONDS + 15))
while [[ ! -S /run/k7d/k7d.sock ]]; do
  if (( SECONDS >= deadline )); then
    echo "k7d socket /run/k7d/k7d.sock did not appear — check: journalctl -u k7d" >&2
    exit 1
  fi
  sleep 0.2
done
echo "==> k7d ${VERSION} running (socket=/run/k7d/k7d.sock)"
echo "==> try: k7d doctor && k7d quickstart"

if [[ "$WITH_CRIO" -eq 1 ]]; then
  bash "$HERE/install-firecracker-release.sh" check --with-crio "$HERE"
  if ! command -v crio >/dev/null 2>&1; then
    echo "--with-crio: crio is not installed on this host" >&2
    exit 1
  fi
  mkdir -p /etc/k7d /etc/crio/crio.conf.d
  printf 'backend = "firecracker"\n' > /etc/k7d/shim-k7-fc.toml
  echo "==> writing /etc/crio/crio.conf.d/50-k7.conf (runtime_type vm)"
  # The -v2 name: CRI-O 1.32-1.36 reject vm runtimes not named
  # containerd-shim-*-v2 at config load. Same binary as -v1.
  cat >/etc/crio/crio.conf.d/50-k7.conf <<EOF
[crio.runtime.runtimes.k7]
runtime_path = "${BIN_DIR}/containerd-shim-k7-v2"
runtime_type = "vm"
runtime_root = "/run/k7"
privileged_without_host_devices = true

[crio.runtime.runtimes.k7-fc]
runtime_path = "${BIN_DIR}/containerd-shim-k7-v2"
runtime_type = "vm"
runtime_root = "/run/k7-fc"
runtime_config_path = "/etc/k7d/shim-k7-fc.toml"
privileged_without_host_devices = true
EOF
  systemctl restart crio
  echo "==> CRI-O runtimes k7 and k7-fc registered; apply RuntimeClass k7 (handler k7) and k7-fc (handler k7-fc)"
fi

if [[ "$WITH_K3S" -eq 1 ]]; then
  bash "$HERE/install-firecracker-release.sh" check --with-k3s "$HERE"
  CONFIG=/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.tmpl
  if [[ ! -f "$CONFIG" ]]; then
    echo "k3s containerd template missing at $CONFIG" >&2
    exit 1
  fi
  if ! grep -q 'runtimes.k7]' "$CONFIG"; then
    echo "==> registering k7 runtime in containerd template"
    cat >>"$CONFIG" <<'EOF'

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7]
  runtime_type = "io.containerd.k7.v1"
  pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]
  privileged_without_host_devices = true
  snapshotter = "overlayfs"
EOF
  fi
  mkdir -p /etc/k7d
  printf 'backend = "firecracker"\n' > /etc/k7d/shim-k7-fc.toml
  if ! grep -q 'runtimes.k7-fc]' "$CONFIG"; then
    echo "==> registering k7-fc runtime in containerd template (ConfigPath, no BinaryName)"
    cat >>"$CONFIG" <<'EOF'

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc]
  runtime_type = "io.containerd.k7.v1"
  pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]
  privileged_without_host_devices = true
  snapshotter = "overlayfs"
  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc.options]
    ConfigPath = "/etc/k7d/shim-k7-fc.toml"
EOF
  fi
  # Both blocks forward the k7d keys and k7's resume key; an older
  # install has only the k7d wildcard, or no list at all.
  python3 - "$CONFIG" <<'PY'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
line = 'pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]'
old = 'pod_annotations = ["k7d.katakate.org/*"]'
for table in ("k7", "k7-fc"):
    header = f"runtimes.{table}]"
    start = text.find(header)
    if start < 0:
        raise SystemExit(f"{p}: no {table} runtime block")
    after = re.search(r"^\s*\[", text[start + len(header):], re.M)
    end = start + len(header) + after.start() if after else len(text)
    block = text[start:end]
    have = [l for l in block.splitlines() if l.strip().startswith("pod_annotations")]
    if len(have) > 1:
        raise SystemExit(f"{p}: {table} runtime block has {len(have)} pod_annotations lines")
    if have and have[0].strip() == line:
        continue
    if have and have[0].strip() != old:
        raise SystemExit(f"{p}: {table} runtime block forwards {have[0].strip()!r}; k7d needs {line!r}, edit it by hand")
    if have:
        block = block.replace(have[0], "  " + line, 1)
    else:
        anchor = 'runtime_type = "io.containerd.k7.v1"\n'
        if anchor not in block:
            raise SystemExit(f"{p}: {table} runtime block has no k7 runtime_type line")
        block = block.replace(anchor, anchor + "  " + line + "\n", 1)
    print(f"==> {table} runtime block: {line}")
    text = text[:start] + block + text[end:]
p.write_text(text)
PY
  # Never add BinaryName — containerd resolves the shim from runtime_type.
  # Keys of each block only. grep -A20 from runtimes.k7] also sees the
  # comment "Do NOT add BinaryName" above k7-fc and refuses a correct
  # template on the second --with-k3s.
  k7d_reject_binary_name_in_runtime_blocks "$CONFIG"
  if systemctl is-active k3s >/dev/null 2>&1; then
    systemctl restart k3s
  elif systemctl is-active k3s-agent >/dev/null 2>&1; then
    systemctl restart k3s-agent
  else
    echo "k3s is not active; containerd template updated, restart k3s yourself" >&2
    exit 1
  fi
  sleep 5
  kubectl apply -f - <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: k7
handler: k7
EOF
  kubectl apply -f - <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: k7-fc
handler: k7-fc
overhead:
  podFixed:
    cpu: 50m
    memory: 32Mi
EOF
  kubectl get runtimeclass k7 k7-fc
  echo "==> k3s RuntimeClass k7 and k7-fc ready"
elif [[ "$WITH_CRIO" -eq 0 ]]; then
  cat <<EOF

k7d ${VERSION} installed. To register with k3s later, re-run:
  sudo ./install.sh --with-k3s

Or manually add to ${CONFIG:-/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.tmpl}:

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7]
  runtime_type = "io.containerd.k7.v1"
  pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]
  privileged_without_host_devices = true
  snapshotter = "overlayfs"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc]
  runtime_type = "io.containerd.k7.v1"
  pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]
  privileged_without_host_devices = true
  snapshotter = "overlayfs"
  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc.options]
    ConfigPath = "/etc/k7d/shim-k7-fc.toml"

Do NOT add BinaryName. Then: echo 'backend = "firecracker"' > /etc/k7d/shim-k7-fc.toml && systemctl restart k3s && kubectl apply RuntimeClass k7 and k7-fc.
EOF
fi
