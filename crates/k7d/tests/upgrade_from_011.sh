#!/usr/bin/env bash
# 0.11.0 -> this tree, with live k7 and k7-fc sandboxes.
# Called by test_upgrade_from_011. The caller restores the workspace
# daemon if this exits early. Does not delete or recreate disks.img.
set -euo pipefail

NS=k7-upgrade-011
OLD_NAME=k7d-v0.11.0-x86_64-linux.tar.gz
OLD_TGZ="${K7D_UPGRADE_011_TGZ:-/var/cache/k7d/$OLD_NAME}"
OLD_SHA=1c7f38b3491f63645164c93f46c1ca8e487470ee5ab82958170d60941bc738a4
OLD_URL="https://github.com/Katakate/k7d/releases/download/v0.11.0/$OLD_NAME"
SUMS_URL="https://github.com/Katakate/k7d/releases/download/v0.11.0/SHA256SUMS"
GET_CMD="curl -fL --retry 3 -o $OLD_TGZ $OLD_URL"
DISKS=/var/lib/k7d/disks.img
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

: "${K7_SRC:?set K7_SRC to the workspace root}"
: "${K7_BIN:?set K7_BIN to the release k7d}"
: "${K7_SHIM:?set K7_SHIM to the release shim}"

fail() { echo "FAIL $*" >&2; exit 1; }

# The upgrade is a release requirement. A missing cache file is fetched
# from the public v0.11.0 assets and checked against that release's
# SHA256SUMS. A failed fetch names the file and the command to get it.
fetch_old_tarball() {
  local dir sums want got
  dir=$(dirname "$OLD_TGZ")
  mkdir -p "$dir" || fail "cannot write $OLD_TGZ; get it with: $GET_CMD"
  sums=$(mktemp)
  if ! curl -fsSL --retry 3 -o "$sums" "$SUMS_URL"; then
    rm -f "$sums"
    fail "missing $OLD_TGZ and could not read $SUMS_URL; get it with: $GET_CMD"
  fi
  want=$(awk -v name="$OLD_NAME" '$2 == name || $2 == "*" name { print $1; exit }' "$sums")
  rm -f "$sums"
  [[ -n "$want" ]] || fail "missing $OLD_TGZ and $SUMS_URL has no $OLD_NAME; get it with: $GET_CMD"
  [[ "$want" == "$OLD_SHA" ]] || fail "SHA256SUMS for $OLD_NAME is $want, expected $OLD_SHA"
  if ! curl -fL --retry 3 -o "$OLD_TGZ.part" "$OLD_URL"; then
    rm -f "$OLD_TGZ.part"
    fail "missing $OLD_TGZ and download failed; get it with: $GET_CMD"
  fi
  got=$(sha256sum "$OLD_TGZ.part" | awk '{ print $1 }')
  if [[ "$got" != "$want" ]]; then
    rm -f "$OLD_TGZ.part"
    fail "$OLD_TGZ sha256 $got does not match SHA256SUMS $want"
  fi
  mv "$OLD_TGZ.part" "$OLD_TGZ"
}

if [[ ! -f "$OLD_TGZ" ]]; then
  fetch_old_tarball
fi
echo "$OLD_SHA  $OLD_TGZ" | sha256sum -c - || fail "0.11.0 tarball sha256"
[[ -x "$K7_BIN" && -x "$K7_SHIM" ]] || fail "release binaries missing"
[[ -f "$DISKS" ]] || fail "no $DISKS"
bytes_before=$(stat -c%s "$DISKS")
uuid_before=$(xfs_admin -u "$DISKS" 2>/dev/null | awk '{print $NF}')
[[ -n "$uuid_before" ]] || fail "xfs uuid of $DISKS"

donor="${K7D_UPGRADE_DONOR_TGZ:-}"
if [[ -z "$donor" ]]; then
  for c in /var/cache/k7d/k7d-v0.12.0-rc2-x86_64-linux.tar.gz \
           /var/cache/k7d/k7d-v0.12.0-x86_64-linux.tar.gz; do
    [[ -f "$c" ]] && donor=$c && break
  done
fi
[[ -n "$donor" && -f "$donor" ]] || fail "no donor release tarball for the new install.sh layout"

cleanup() {
  kubectl delete namespace "$NS" --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

kexec() { timeout 20 kubectl -n "$NS" exec "$1" -- sh -c "$2"; }

install_old() {
  local stage inst
  stage=$(mktemp -d)
  tar -xzf "$OLD_TGZ" -C "$stage"
  inst=$(find "$stage" -name install.sh -type f -print -quit)
  [[ -n "$inst" ]] || fail "0.11.0 tarball has no install.sh"
  if grep -q 'rm -rf /var/lib/k7d' "$inst"; then
    fail "0.11.0 install.sh would remove /var/lib/k7d"
  fi
  systemctl reset-failed k7d || true
  (cd "$(dirname "$inst")" && bash ./install.sh) || fail "install 0.11.0"
  rm -rf "$stage"
}

install_new() {
  local stage inst root
  stage=$(mktemp -d)
  tar -xzf "$donor" -C "$stage"
  inst=$(find "$stage" -name install.sh -type f -print -quit)
  root=$(dirname "$inst")
  [[ -n "$root" && -f "$root/vmlinux" ]] || fail "donor tarball has no vmlinux"
  install -m 755 "$K7_BIN" "$root/k7d"
  install -m 755 "$K7_SHIM" "$root/containerd-shim-k7-v1"
  cp "$K7_SRC/packaging/install.sh" "$root/install.sh"
  cp "$K7_SRC/packaging/k7d.service.in" "$root/k7d.service.in"
  cp "$K7_SRC/packaging/k7d-account.sh" "$root/k7d-account.sh"
  cp "$K7_SRC/packaging/k7d-mount-disks.sh" "$root/k7d-mount-disks"
  chmod 755 "$root/install.sh"
  grep -q upgrade-checkpoint "$root/install.sh" || fail "install.sh has no checkpoint"
  if grep -q 'rm -rf /var/lib/k7d' "$root/install.sh"; then
    fail "install.sh would remove /var/lib/k7d"
  fi
  systemctl reset-failed k7d || true
  (cd "$root" && bash ./install.sh) || fail "install this tree"
  rm -rf "$stage"
  local ver
  ver=$(/usr/local/bin/k7d --version 2>&1 | head -1 || true)
  [[ "$ver" == *0.12.0* ]] || fail "k7d --version after upgrade: $ver"
  [[ ! -f /var/lib/k7d/upgrade/handoff.json ]] || fail "handoff file was not consumed"
}

pod_yaml() {
  local name=$1 class=$2
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $NS
spec:
  runtimeClassName: $class
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/hostname: $(hostname)
  containers:
  - name: c
    image: busybox:1.36
    imagePullPolicy: IfNotPresent
    command: ["sleep", "infinity"]
EOF
}

wait_ready() {
  local pod=$1 deadline=$((SECONDS + 180)) phase ready
  while (( SECONDS < deadline )); do
    phase=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    ready=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || true)
    [[ "$phase" == Running && "$ready" == true ]] && return 0
    sleep 2
  done
  kubectl -n "$NS" describe pod "$pod" || true
  return 1
}

echo "==> install 0.11.0"
install_old
ver011=$(/usr/local/bin/k7d --version 2>&1 | head -1 || true)
[[ "$ver011" == *0.11.0* ]] || fail "not running 0.11.0: $ver011"

kubectl delete namespace "$NS" --wait=true --timeout=60s >/dev/null 2>&1 || true
kubectl create namespace "$NS" >/dev/null
pod_yaml upgrade-k7 k7 | kubectl apply -f - >/dev/null
pod_yaml upgrade-k7-fc k7-fc | kubectl apply -f - >/dev/null
wait_ready upgrade-k7 || fail "upgrade-k7 not Ready"
wait_ready upgrade-k7-fc || fail "upgrade-k7-fc not Ready"
kexec upgrade-k7 'echo pre-upgrade-k7 > /tmp/k7-marker' || fail "pre marker k7"
kexec upgrade-k7-fc 'echo pre-upgrade-k7-fc > /tmp/k7-marker' || fail "pre marker k7-fc"

SID_K7=$(k3s crictl pods -q --name '^upgrade-k7$' | head -1 || true)
SID_FC=$(k3s crictl pods -q --name '^upgrade-k7-fc$' | head -1 || true)
[[ -n "$SID_K7" && -n "$SID_FC" && "$SID_K7" != "$SID_FC" ]] || fail "sandbox ids k7=$SID_K7 fc=$SID_FC"
export SID_K7 SID_FC

python3 - <<'PY' || fail "operator snapshots"
import json, os, socket, sys
def call(req, timeout=180):
    s = socket.socket(socket.AF_UNIX); s.settimeout(timeout)
    s.connect("/run/k7d/k7d.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    line = s.makefile().readline(); s.close()
    return json.loads(line) if line else {"status": "error", "message": "empty"}
out = {}
for name, sid in (("k7", os.environ["SID_K7"]), ("k7-fc", os.environ["SID_FC"])):
    r = call({"op": "sandbox_snapshot", "sandbox_id": sid, "name": "pre-upgrade", "labels": {}})
    print(name, r.get("status"), r.get("snapshot_id"), flush=True)
    if r.get("status") != "snapshot_taken":
        sys.exit(r.get("message", "snapshot failed"))
    out[name] = r["snapshot_id"]
open("/tmp/k7d-upgrade-011-snaps.json","w").write(json.dumps(out))
PY

for pod in upgrade-k7 upgrade-k7-fc; do
  ok=0
  for _ in $(seq 1 20); do
    kexec "$pod" "echo post-$pod > /tmp/k7-after" && ok=1 && break
    sleep 2
  done
  [[ $ok -eq 1 ]] || fail "post marker on $pod"
done

echo "==> install this tree"
install_new

for pod in upgrade-k7 upgrade-k7-fc; do
  marker=$(kexec "$pod" 'cat /tmp/k7-marker' 2>/dev/null || true)
  after=$(kexec "$pod" 'cat /tmp/k7-after' 2>/dev/null || true)
  restarts=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].restartCount}')
  phase=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.phase}')
  ready=$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].ready}')
  echo "survival $pod phase=$phase ready=$ready restarts=$restarts marker=$marker after=$after"
  [[ "$marker" == "pre-$pod" && "$after" == "post-$pod" && "$phase" == Running && "$ready" == true && "$restarts" == 0 ]] || fail "survival $pod"
done

python3 - <<'PY' || fail "lookup"
import json, os, socket, sys
def call(req):
    s = socket.socket(socket.AF_UNIX); s.settimeout(30)
    s.connect("/run/k7d/k7d.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    line = s.makefile().readline(); s.close()
    return json.loads(line)
for name, sid in (("k7", os.environ["SID_K7"]), ("k7-fc", os.environ["SID_FC"])):
    r = call({"op": "lookup_sandbox", "sandbox_id": sid})
    print(name, "lookup", r.get("status"), flush=True)
    if r.get("status") != "sandbox_found":
        sys.exit(1)
PY

python3 - <<'PY' || fail "rollback api"
import json, os, socket, sys
snaps = json.load(open("/tmp/k7d-upgrade-011-snaps.json"))
def call(req):
    s = socket.socket(socket.AF_UNIX); s.settimeout(180)
    s.connect("/run/k7d/k7d.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    line = s.makefile().readline(); s.close()
    return json.loads(line)
for name, sid_env in (("k7", "SID_K7"), ("k7-fc", "SID_FC")):
    r = call({"op": "sandbox_rollback", "sandbox_id": os.environ[sid_env], "snapshot_id": snaps[name]})
    print(name, "rollback", r.get("status"), r.get("message"), flush=True)
    if r.get("status") != "sandbox_rolled_back":
        sys.exit(1)
PY

roll_k7=FAIL
roll_fc=FAIL
for _ in $(seq 1 15); do
  mk7=$(kexec upgrade-k7 'cat /tmp/k7-marker; echo; cat /tmp/k7-after' 2>&1 || true)
  mfc=$(kexec upgrade-k7-fc 'cat /tmp/k7-marker; echo; cat /tmp/k7-after' 2>&1 || true)
  printf '%s\n' "$mk7" | grep -qx 'pre-upgrade-k7' && ! printf '%s\n' "$mk7" | grep -q 'post-upgrade-k7' && roll_k7=PASS
  printf '%s\n' "$mfc" | grep -qx 'pre-upgrade-k7-fc' && ! printf '%s\n' "$mfc" | grep -q 'post-upgrade-k7-fc' && roll_fc=PASS
  [[ $roll_k7 == PASS && $roll_fc == PASS ]] && break
  sleep 2
done
echo "rollback guest k7=$roll_k7 k7-fc=$roll_fc"
[[ $roll_k7 == PASS && $roll_fc == PASS ]] || fail "rollback guest"

python3 - <<'PY' || fail "fork"
import json, socket, sys
snaps = json.load(open("/tmp/k7d-upgrade-011-snaps.json"))
def call(req):
    s = socket.socket(socket.AF_UNIX); s.settimeout(180)
    s.connect("/run/k7d/k7d.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    line = s.makefile().readline(); s.close()
    return json.loads(line)
for name, snap in snaps.items():
    r = call({"op": "fork_vm", "snapshot_id": snap})
    print(name, "fork", r.get("status"), r.get("vm_id"), flush=True)
    if r.get("status") != "vm_forked":
        sys.exit(1)
    if r.get("vm_id"):
        call({"op": "stop_vm", "vm_id": r["vm_id"]})
PY

bytes_after=$(stat -c%s "$DISKS")
uuid_after=$(xfs_admin -u "$DISKS" 2>/dev/null | awk '{print $NF}')
[[ "$bytes_after" == "$bytes_before" ]] || fail "disks.img size $bytes_before -> $bytes_after"
[[ "$uuid_after" == "$uuid_before" ]] || fail "disks.img uuid $uuid_before -> $uuid_after"
echo "PASS upgrade 0.11.0 -> this tree  disks.img $bytes_before uuid $uuid_before  survival lookup rollback fork"
