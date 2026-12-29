#!/usr/bin/env bash
# Second `install.sh --with-k3s` on a template that already has both
# runtime blocks. The comment above k7-fc mentions BinaryName; that
# must not fail the check. A real BinaryName key still fails.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=install.sh
source "$ROOT/install.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/both.toml" <<'EOF'
# version = 3
{{ template "base" . }}

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7]
  runtime_type = "io.containerd.k7.v1"
  pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]
  privileged_without_host_devices = true
  snapshotter = "overlayfs"
  # Do NOT add BinaryName in this block.

# Do NOT add BinaryName
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc]
  runtime_type = "io.containerd.k7.v1"
  pod_annotations = ["k7d.katakate.org/*", "k7.katakate.org/resume"]
  privileged_without_host_devices = true
  snapshotter = "overlayfs"
  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc.options]
    ConfigPath = "/etc/k7d/shim-k7-fc.toml"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc.options]
  BinaryName = "/usr/bin/runc"
EOF

# The blocks are already present: this is the check a second
# --with-k3s runs, then the same check again.
k7d_reject_binary_name_in_runtime_blocks "$tmp/both.toml"
k7d_reject_binary_name_in_runtime_blocks "$tmp/both.toml"

cat >"$tmp/k7.toml" <<'EOF'
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7]
  runtime_type = "io.containerd.k7.v1"
  BinaryName = "/usr/local/bin/containerd-shim-k7-v1"
  snapshotter = "overlayfs"

[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc]
  runtime_type = "io.containerd.k7.v1"
  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc.options]
    ConfigPath = "/etc/k7d/shim-k7-fc.toml"
EOF

if out="$(k7d_reject_binary_name_in_runtime_blocks "$tmp/k7.toml" 2>&1)"; then
  echo "k7 BinaryName key was accepted" >&2
  exit 1
fi
[[ "$out" == "ERROR: k7 runtime block must not set BinaryName (breaks shim cgroup path)" ]]

cat >"$tmp/fc.toml" <<'EOF'
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7]
  runtime_type = "io.containerd.k7.v1"
  snapshotter = "overlayfs"

# Do NOT add BinaryName
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc]
  runtime_type = "io.containerd.k7.v1"
  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.k7-fc.options]
    ConfigPath = "/etc/k7d/shim-k7-fc.toml"
    BinaryName = "/usr/local/bin/containerd-shim-k7-v1"
EOF

if out="$(k7d_reject_binary_name_in_runtime_blocks "$tmp/fc.toml" 2>&1)"; then
  echo "k7-fc BinaryName key was accepted" >&2
  exit 1
fi
[[ "$out" == "ERROR: k7-fc runtime block must not set BinaryName (breaks shim cgroup path)" ]]

echo "ok: second --with-k3s accepts a BinaryName comment and still rejects the key"

# Ownership of the state directories. Needs root and creates the k7d
# account, so a run without root says that it skipped this part.
if [[ "$(id -u)" -ne 0 ]]; then
  echo "skipped: state directory ownership needs root"
  exit 0
fi
# shellcheck source=k7d-account.sh
source "$ROOT/k7d-account.sh"
k7d_create_account

want() {
  local got
  got="$(stat -c '%U %a' "$1")"
  [[ "$got" == "$2" ]] || { echo "$1 is '$got', want '$2'" >&2; exit 1; }
}
refused() {
  # A subshell with -e: `if` would switch it off inside the function.
  local rc=0
  bash -euo pipefail -c 'source "$1"; k7d_own_state_dirs "$2"' _ "$ROOT/k7d-account.sh" "$1" 2>"$tmp/err" || rc=$?
  [[ "$rc" -ne 0 ]] || { echo "$2 was accepted" >&2; exit 1; }
  grep -q 'refusing to change its target' "$tmp/err" || { cat "$tmp/err" >&2; exit 1; }
  want "$tmp/victim" "root 755"
  want "$tmp/victim/secret" "root 600"
}

chmod 0755 "$tmp"
node="$tmp/node"
lib="$node/var/lib/k7d"
mkdir -p "$lib/disks/trees" "$lib/exports/snap-a" "$tmp/victim"
echo x >"$tmp/victim/secret"
chmod 0600 "$tmp/victim/secret"
# As setup leaves it: root's link onto the XFS, and root-owned old files.
ln -s "$lib/disks/trees" "$lib/trees"
echo x >"$lib/disks/trees/old"
echo x >"$lib/exports/snap-a/memory.bin"
ln -s "$tmp/victim/secret" "$lib/exports/snap-a/link"
ln -s "$tmp/victim" "$lib/exports/dirlink"
for _ in 1 2; do
  k7d_own_state_dirs "$node"
  want "$lib/disks/trees" "k7d 750"
  want "$lib/disks/trees/old" "k7d 644"
  want "$lib/disks" "k7d 755"
  want "$lib/exports/snap-a" "k7d 750"
  want "$lib/exports/snap-a/memory.bin" "k7d 640"
  want "$node/run/k7d/agent-tokens" "k7d 700"
  want "$lib/fc" "root 700"
  want "$tmp/victim" "root 755"
  want "$tmp/victim/secret" "root 600"
done

rmdir "$lib/disks/data"
ln -s "$tmp/victim" "$lib/disks/data"
refused "$node" "a link at disks/data"
rm "$lib/disks/data"
rm -rf "$lib/disks/trees"
ln -s "$tmp/victim" "$lib/disks/trees"
refused "$node" "a link behind the trees link"

echo "ok: state directories are handed over without following a planted link"
