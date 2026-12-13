#!/usr/bin/env bash
# Probe a reserved build node, then run one suite through utils/remote-run.sh.
#
# The GitHub-hosted runner is only the launcher. The suite runs on the
# node, which has /dev/kvm. This script retries the probe once. It does
# not retry a suite that already started, does not reset the machine, and
# does not release a workspace lock it does not hold.
#
#   check    fmt, deny, clippy, and tests. Budget misses are logged
#            (K7_LATENCY_BUDGET=log) and do not fail this command.
#   latency  crates/k7d/tests/test_latency.rs, strict. A miss fails
#            the command. The workflow marks that job continue-on-error.
#
# Requires K7_SSH_KEY and K7_NODE_IP (K7_NODE_USER defaults to root),
# the same contract as utils/ssh-setup.sh.
set -euo pipefail

usage() {
    echo "usage: .github/ci-node.sh check|latency" >&2
    exit 2
}

[[ $# -eq 1 ]] || usage
MODE="$1"

case "$MODE" in
    check)
        RUN_NAME=ci-check
        # shellcheck disable=SC2016
        REMOTE_CMD='K7_LATENCY_BUDGET=log make check'
        ;;
    latency)
        RUN_NAME=ci-latency
        # Drop a leaked log-mode variable so this job stays strict.
        REMOTE_CMD='env -u K7_LATENCY_BUDGET make test-latency'
        ;;
    *)
        usage
        ;;
esac

for cmd in ssh rsync python3 git make; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "runner is missing $cmd" >&2
        exit 1
    }
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

cleanup() {
    # Reached from the EXIT trap; shellcheck does not see that call.
    # shellcheck disable=SC2317
    [[ -n "${_SSH_TMPDIR:-}" ]] && rm -rf "$_SSH_TMPDIR"
}
trap cleanup EXIT

# shellcheck disable=SC1091
source utils/ssh-setup.sh

# Never kill an in-flight suite, and do not sit on a lock another run holds.
unset K7_REMOTE_RESTART
export K7_REMOTE_LOCK_WAIT=0

probe() {
    ssh "${SSH_OPTS[@]}" "$NODE" bash -s <<'EOF'
set -euo pipefail
if [[ ! -c /dev/kvm || ! -r /dev/kvm ]]; then
    echo "probe: /dev/kvm is missing or not readable" >&2
    exit 1
fi
mkdir -p /run/k7d-remote
if ! flock -n /run/k7d-remote/workspace.lock -c true; then
    holder="$(cat /run/k7d-remote/workspace.lock.holder 2>/dev/null || echo unknown)"
    echo "probe: workspace lock is held (${holder}). Not starting a suite and not releasing the lock." >&2
    exit 1
fi
shopt -s nullglob
for pidfile in /run/k7d-remote/*/pid; do
    run_dir="$(dirname "$pidfile")"
    [[ -f "$run_dir/status" ]] && continue
    pid="$(cat "$pidfile" 2>/dev/null || true)"
    if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
        echo "probe: a suite is already running under ${run_dir} (pid ${pid}). Not starting another." >&2
        exit 1
    fi
done
echo "probe: ssh ok, /dev/kvm present, workspace lock free"
EOF
}

if ! probe; then
    echo "==> setup failed (ssh, /dev/kvm, or workspace lock); retrying once" >&2
    sleep 15
    if ! probe; then
        echo "==> setup failed again; not starting the suite" >&2
        exit 1
    fi
fi

# Exit 75 is the workspace lock, taken before the suite starts
# (K7_REMOTE_LOCK_WAIT=0). Retry that once. Any other code is the suite
# itself, including a failed assertion, and is not retried.
set +e
bash utils/remote-run.sh "$RUN_NAME" "$REMOTE_CMD"
rc=$?
set -e
if [[ "$rc" -eq 75 ]]; then
    echo "==> workspace lock was taken before the suite started; retrying setup once" >&2
    sleep 15
    if ! probe; then
        echo "==> setup failed again; not starting the suite" >&2
        exit 1
    fi
    bash utils/remote-run.sh "$RUN_NAME" "$REMOTE_CMD"
    exit $?
fi
exit "$rc"
