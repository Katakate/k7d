//! Latency budgets enforced by integration tests.
//!
//! This is the **single source of truth** for every performance budget.
//! The table in [`LATENCY_BUDGETS.md`](../../../LATENCY_BUDGETS.md) mirrors
//! these values — update both together.
//!
//! Budgets are set at roughly 2× the typical observed value on the
//! bare-metal build host to allow for normal variance while catching regressions.

use std::time::Duration;

/// VM build: KVM fd creation + memfd + virtiofsd spawn + kernel load.
pub const VM_BUILD: Duration = Duration::from_millis(150);

/// VM boot to agent ready: vCPU start + kernel boot + init + vsock handshake.
pub const VM_BOOT_TO_AGENT: Duration = Duration::from_millis(250);

/// Agent ping round-trip (after warmup).
pub const AGENT_PING_RTT: Duration = Duration::from_millis(1);

/// Agent exec round-trip for a trivial command (after warmup).
pub const AGENT_EXEC_RTT: Duration = Duration::from_millis(2);

/// Five sequential agent exec round-trips (total, after warmup).
pub const EXEC_SEQUENTIAL_5X: Duration = Duration::from_millis(5);

/// Virtiofs host→guest file read via agent exec (after warmup).
pub const VIRTIOFS_READ: Duration = Duration::from_millis(2);

/// Virtiofs guest→host file write via agent exec (after warmup).
pub const VIRTIOFS_WRITE: Duration = Duration::from_millis(2);

/// Full snapshot of a 256 MB VM (pause + memory dump + CPU + devices + resume).
pub const SNAPSHOT_256MB: Duration = Duration::from_millis(500);

/// `CoW` restore from snapshot: mmap + KVM setup + vCPU restore + vsock.
/// Does NOT include agent reconnection time.
pub const RESTORE_COW: Duration = Duration::from_millis(10);

/// Agent reconnect after restore (vsock connect to new CID).
pub const RESTORE_AGENT_RECONNECT: Duration = Duration::from_millis(5000);

/// Fork a running VM (snapshot + reflink + restore). Includes pause/resume of source.
/// For a cold-booted source, this is dominated by memory dump (~200ms).
pub const FORK_COLD: Duration = Duration::from_millis(600);

/// Warm fork of a source that has been `prepare_fork_source`'d — uses KVM dirty
/// page tracking + memory-to-memory copy instead of a full memory dump.
///
/// This is a per-fork ceiling for a source with `<25%` dirty pages on 256 MB,
/// which is the typical RL exploration regime. See `fork_warm_budget()` for
/// a dirty-count-proportional budget used by the test suite.
pub const FORK_WARM: Duration = Duration::from_millis(50);

// The warm-fork budget model lives in `crate::tree_model` as raw `u64`
// nanoseconds (Group F target; `Duration` is avoided
// there because Aeneas models it opaquely — the `fork_warm_budget_*_rust`
// corollaries in `verif/Verif/Equiv/Transfer.lean` are proved against the
// Aeneas translation of `fork_warm_budget_ns`). This is the one place the
// `_NS` values are wrapped back into `Duration`; call sites keep using
// `crate::latency::FORK_WARM_BASE` etc. unchanged.
use crate::tree_model::{fork_warm_budget_ns, FORK_WARM_BASE_NS, FORK_WARM_PER_PAGE_NS};

/// Per-page memcpy budget (0.5 µs per 4 KiB page on DDR4 ~20 GB/s).
pub const FORK_WARM_PER_PAGE: Duration = Duration::from_nanos(FORK_WARM_PER_PAGE_NS);

/// Fixed overhead of the warm fork hot path (KVM fd + vCPU setup + vsock).
pub const FORK_WARM_BASE: Duration = Duration::from_nanos(FORK_WARM_BASE_NS);

/// Compute a per-dirty-page warm fork budget.
///
/// `Duration` wrapper over [`crate::tree_model::fork_warm_budget_ns`]
/// (`base + per_page * dirty_pages`, saturating at `u64::MAX` ns).
#[must_use]
pub fn fork_warm_budget(dirty_pages: u64) -> Duration {
    Duration::from_nanos(fork_warm_budget_ns(dirty_pages))
}

/// Fork agent reconnect (vsock connect to forked VM's new CID).
pub const FORK_AGENT_RECONNECT: Duration = Duration::from_millis(5000);

/// Warm fork of a 2-vCPU source ([`FORK_WARM`] + 25 ms).
///
/// The extra headroom covers the second vCPU's capture (LAPIC + MSRs +
/// XSAVE reads) and restore (create + full state ioctl sequence);
/// deliberately generous at first — tighten after measuring.
pub const FORK_WARM_2VCPU: Duration = Duration::from_millis(75);

/// `CoW` restore of a 2-vCPU snapshot ([`RESTORE_COW`] + 25 ms).
pub const RESTORE_2VCPU: Duration = Duration::from_millis(35);

/// Warm cluster fork of 3 VMs (headline number).
///
/// Budget covers the on-host portion only — bridge clone + per-VM
/// `add_tap_at` + per-VM warm fork. Excludes any k8s-API plumbing that
/// would happen above this layer.
///
/// The quiet-host target is ~25–40 ms; the ceiling is 150 ms to
/// absorb build-host scheduler/KVM-cache jitter (same class of variance that
/// pushed the cluster-tree budgets to 750 ms). Still fails loud on real
/// regressions (hundreds of ms).
pub const FORK_CLUSTER_WARM_3VM: Duration = Duration::from_millis(150);

/// 3-VM cluster fork via the cluster snapshot tree.
///
/// [`FORK_CLUSTER_WARM_3VM`] (50 ms — the bare primitive) plus
/// the tree's bookkeeping: `evict_for_incoming` + `save_metadata` +
/// `cluster.json` write + per-fork bitmap re-seed. §"Latency
/// expectations" projects ~75 ms; we set the ceiling at 750 ms to
/// match the run-after-other-tests variance we see for
/// [`FORK_CLUSTER_WARM_3VM`] on the loaded build host (the
/// `fork_cluster_warm` test alone runs in ~25 ms; under the full
/// integration suite it can swing up to ~500 ms when KVM sees a busy
/// L1 cache from prior tests). Tightening this back to ~75 ms is a
/// follow-up once `make remote-check` enforces a clean-bridge state
/// between tests.
pub const FORK_CLUSTER_TREE_3VM: Duration = Duration::from_millis(750);

/// Shared-pause batch of 50× 3-VM cluster-tree forks.
///
/// [`crate::fork::fork_cluster_warm_batch`] pauses the source once,
/// builds 50 bridges sequentially (host `ip`/`iptables`), then
/// materialises 150 member VMs concurrently. Bridge setup dominates;
/// the ceiling absorbs loaded-host jitter under `make remote-check`.
/// Enforced by `test_cluster_tree_fork_batch_50`.
pub const FORK_CLUSTER_TREE_BATCH_50: Duration = Duration::from_secs(20);

/// 8× 3-VM bare `fork_cluster_warm_batch` (no tree).
///
/// Must beat 8 × [`FORK_CLUSTER_WARM_3VM`] so the shared-pause path is
/// measurably better than N independent pauses under the same ceiling.
pub const FORK_CLUSTER_WARM_BATCH_8: Duration = Duration::from_secs(2);

/// Warm-fork a live 3-VM inner-k3s
/// cluster via `TreeAdoptCluster` + `TreeFork`.
///
/// Covers only the on-host `TreeFork` call (not adopt/prepare, not
/// kubectl plumbing). put the cluster pods on the
/// block path (airgap RO hostPath → cached erofs on virtio-blk, zero
/// virtiofs shares), so every member forks `CoW` (`MAP_PRIVATE` of
/// `base.mem` + dirty-page memcpy) instead of full-copying 3 ×
/// ~3.2 GiB memfds — the historical 15 s budget collapses to < 1 s.
/// Inner-k3s members are dirtier than the busybox payloads behind
/// [`FORK_CLUSTER_TREE_3VM`] (k3s + etcd churn between prepare and
/// fork), hence the extra headroom over that 750 ms ceiling.
/// Enforced by `test_inner_k3s_cluster_warm_fork_no_restart`.
pub const FORK_INNER_K3S_CLUSTER_3VM: Duration = Duration::from_millis(1_000);

/// Warm-fork the 3-VM inner-k3s cluster with Argo CD core + in-cluster
/// git + a synced Application. Dirtier than the shared
/// [`FORK_INNER_K3S_CLUSTER_3VM`] 1 s ceiling — do not widen that one.
/// Enforced by `test_inner_k3s_argocd_gitops_fork`.
pub const FORK_INNER_K3S_CLUSTER_3VM_ARGOCD: Duration = Duration::from_millis(2_000);

/// Warm-fork one 2 GB Ubuntu 24.04 bare-VM node — stock distro rootfs
/// on ext4/virtio-blk with systemd as PID 1, so both the memory `CoW`
/// and a `FICLONE` reflink of the root disk. A different
/// substrate from the busybox guest behind [`FORK_WARM`]: 2 GB instead
/// of 256 MB and a distro's worth of dirty pages between prepare and
/// fork. Measured ~118 ms; ceiling at 2×.
/// Enforced by `test_ubuntu_guest_warm_fork`.
pub const FORK_UBUNTU_NODE_1VM: Duration = Duration::from_millis(250);

/// 3 Ubuntu 24.04 nodes (2 GB / 2 vCPU each) boot systemd + k3s to
/// three `Ready` nodes on one bridge. Hang-detection
/// ceiling, not a 2× budget — same rationale as the single-node 120 s
/// boot-to-agent. Measured ~39–42 s exclusive (2026-08-19); userspace
/// (k3s + airgap import) dominates. Do not reuse boot ceilings from
/// `test_ubuntu_guest.rs`.
/// Enforced by `test_ubuntu_k3s_three_node_cluster_deliveries`.
pub const BOOT_UBUNTU_K3S_CLUSTER_3NODE: Duration = Duration::from_secs(600);

/// Warm-fork a live 3-node Ubuntu/k3s cluster (3 × 2048 MB) under the
/// load-churn fixture. Measured 488 ms exclusive (2026-08-19) — under
/// the sub-second target. Ceiling at 1 s (~2×), matching
/// [`FORK_INNER_K3S_CLUSTER_3VM`]. Missing the target is a recorded
/// finding, not a silent pass, and never an edit of
/// [`FORK_UBUNTU_NODE_1VM`] or any minimal-guest budget.
/// Enforced by `test_ubuntu_k3s_cluster_warm_fork_no_restart`.
pub const FORK_UBUNTU_K3S_CLUSTER_3VM: Duration = Duration::from_millis(1_000);

/// 3-VM cluster suspend via the cluster snapshot tree.
///
/// Per-member pause + dirty bitmap capture + `delta.pack` write +
/// state-json write, plus bridge teardown and `cluster.json` write.
/// Projects ~25 ms; ceiling at 250 ms for the same
/// run-after-other-tests headroom as the fork budget.
pub const SUSPEND_CLUSTER_TREE_3VM: Duration = Duration::from_millis(750);

/// 3-VM cluster resume via the cluster snapshot tree.
///
/// Bridge re-create + per-member `add_tap_at` + `mmap(MAP_PRIVATE)` of
/// each member's `base.mem` + per-member `apply_delta` + KVM rebuild
/// from `vm_state.json`. projects ~40 ms; ceiling at 750 ms.
pub const RESUME_CLUSTER_TREE_3VM: Duration = Duration::from_millis(750);

/// Lockstep guest-clock warp of a 3-VM cluster.
///
/// The daemon's `WarpClock` op end to end: pause all three members,
/// then per member one `KVM_GET_CLOCK` + `KVM_SET_CLOCK` and, per vCPU,
/// a `KVM_{GET,SET}_DEVICE_ATTR` pair for `KVM_VCPU_TSC_OFFSET`, an
/// `IA32_TSC_DEADLINE` read-back and a `KVM_KVMCLOCK_CTRL`, then resume
/// all three. No disk, no memory copy, no bridge work — a few dozen
/// ioctls under the same pause, which is why it can be lockstep at all.
/// The bound that matters is not throughput but the width of the pause
/// window: everything inside it is time the cluster is not running, and
/// the whole point of the op is that the guests cannot tell the jump
/// from a scheduling hiccup. Projects sub-millisecond of ioctls on top
/// of a 3-VM pause/resume; ceiling at 250 ms for suite-tail headroom.
/// Enforced by `test_warp_clock_moves_a_live_cluster_in_lockstep`.
pub const WARP_CLUSTER_3VM: Duration = Duration::from_millis(250);

/// In-place warp of one Firecracker VM, as the daemon reports it: the
/// `PATCH /vm` pause, the native warp's ioctls on fds taken from the
/// jailed VMM, and the `PATCH /vm` resume. The fds are taken before the
/// pause, so the node broker's `fc.vm_fd`/`fc.vcpu_fds` round trips are
/// outside it. Target ~1 ms, matching the native warp; the ceiling is
/// suite-tail headroom. A 3-VM lockstep gets three times this.
/// Enforced by `test_fc_warp.rs`.
pub const FC_WARP_CLOCK: Duration = Duration::from_millis(20);

/// Incremental keyframe for a 3-VM Ubuntu cluster child.
///
/// `prepare_fork_source` on a tree child whose ancestor already has a
/// keyframe on the same reflink filesystem: one pause of every member,
/// then in parallel per member the
/// dirty merge, an `FICLONE` of the ancestor's `memory.bin`, a `pwrite`
/// per run of dirty pages, `rename`, and the restore-swap. The clone is
/// metadata-only, so the cost is the divergence, not the 6 GiB of guest
/// RAM the root's full dump moves (7.327 s, measured).
///
/// Measured on the 3x2 GiB Ubuntu cluster at the same divergence levels
/// after 30 s of divergence: idle 0.73 s, k8s 0.85 s,
/// kafka 2.26 s — against 6.4 s for the root's full dump of the same
/// cluster. The ceiling is ~2x the worst level. Enforced by
/// `test_keyframe_cost_ubuntu_divergence_levels`.
pub const PREPARE_KEYFRAME_INCREMENTAL_CLUSTER_3VM: Duration = Duration::from_millis(4500);

/// Pool-compatible `create_vm` served from the
/// warm pool (mirrors the 100 ms cold-boot ceiling): pop an idle
/// agent-ready VM, registry insert, sandbox-record write, and one
/// JSON-lines Unix-socket round trip. No boot, no fork — those happen
/// off the request path in the pool's filler thread.
pub const POOL_ACQUIRE: Duration = Duration::from_millis(100);

/// Single-VM tree fork through the daemon
/// control plane: [`FORK_WARM`] plus tree bookkeeping (metadata save,
/// post-fork eviction check) plus one JSON-lines Unix-socket round
/// trip. Ceiling carries the same busy-node headroom as the cluster
/// tree budgets.
pub const DAEMON_TREE_FORK: Duration = Duration::from_millis(500);

/// VM shutdown (signal vCPU thread + join).
pub const VM_SHUTDOWN: Duration = Duration::from_millis(5);

/// Per-pod kubelet-volume setup time.
///
/// Bounds the host-side work [`crate::volumes::PodVolumes::prepare`]
/// does at sandbox `Create`: enumerate the kubelet pod dir, classify
/// each volume's plugin, create the per-pod scratch tree, and bind-
/// mount one entry per volume into it. This is per-pod, runs once,
/// and happens inline in the shim's Create path so it adds directly
/// to "time-to-pod-Ready" for any `runtimeClassName: k7` workload.
///
/// The design budget is **80 ms**; on the build host a
/// typical pod with 3-4 kubelet volumes (configmap + projected
/// kube-api-access + maybe a secret or emptyDir) finishes in
/// **~25-40 ms** dominated by the per-volume `mount --bind` fork+
/// execs. We set the ceiling at **250 ms** to absorb the same kind
/// of run-after-other-tests variance the cluster-tree budgets
/// allow for — the test exercises a pod with 6 volumes (one more
/// than typical) so the budget covers some real-world overhead.
///
/// Excludes virtiofsd spawn time (that's already in
/// [`VM_BUILD`]) and excludes the per-workload hostPath /
/// etc-files binds (those run at workload Create, not sandbox
/// Create — different code path, smaller scope).
pub const POD_VOLUMES_SETUP: Duration = Duration::from_millis(250);

/// Time from shim `Create` returning to "pod is reachable
/// on its CNI-assigned pod IP from another pod on the cluster."
///
/// Adds the in-pod-netns work over the existing
/// [`VM_BOOT_TO_AGENT`] cost: `move_link_to_netns`,
/// `create_bridge_in_netns` (with two `ip link set master` enslaves
/// and two `sysctl -w bridge-nf-call-*=0`), and `install_pod_nat`
/// (two `nsenter --net=PATH iptables -A` calls). Each shells out via
/// `nsenter`/`ip`, ~1 ms per `nsenter` fork; ceiling is 50 ms.
pub const POD_NETWORK_READY: Duration = Duration::from_millis(50);

/// How long the host waits for a freshly
/// spawned `virtiofsd` to create its vhost-user socket before failing
/// the VM build.
///
/// A multi-share pod spawns up to three `virtiofsd` children
/// sequentially (`k7fs`, `k7fs1`, `k7fs2`), so on a busy node — e.g.
/// the 7th-9th k7 pod in a back-to-back integration run — the old
/// hard-coded 5 s was too tight even when virtiofsd was perfectly
/// healthy, surfacing as "virtiofsd socket did not appear" and a pod
/// stuck in `ContainerCreating`. 15 s absorbs that variance; spawn is
/// not on any hot path, so the larger ceiling costs nothing in the
/// common (sub-second) case.
pub const VIRTIOFSD_SOCKET_APPEAR: Duration = Duration::from_secs(15);

/// Whether `elapsed` beat `budget` (`elapsed < budget`).
///
/// A miss prints `LATENCY BUDGET MISS` and returns `false`, so the
/// caller's `assert!` fails the test. `K7_LATENCY_BUDGET=log` prints the
/// same line and returns `true`: the miss stays in the log and does not
/// fail the process. Any other value, including unset, stays strict.
/// Functional checks do not belong here.
///
/// Private CI sets `log` on the required AMD and Intel suites and leaves
/// it unset for the non-blocking AMD latency job. `make check` with the
/// variable unset still fails on a miss.
#[must_use]
pub fn within_budget(elapsed: Duration, budget: Duration, what: &str) -> bool {
    budget_result(elapsed < budget, elapsed, budget, what)
}

/// Same as [`within_budget`] for callers that use `elapsed <= budget`.
#[must_use]
pub fn within_budget_inclusive(elapsed: Duration, budget: Duration, what: &str) -> bool {
    budget_result(elapsed <= budget, elapsed, budget, what)
}

fn budget_result(ok: bool, elapsed: Duration, budget: Duration, what: &str) -> bool {
    if ok {
        return true;
    }
    accept_budget(
        false,
        &format!("{what}: took {elapsed:?}, budget {budget:?}"),
    )
}

/// Apply the [`within_budget`] policy to a comparison the helper cannot
/// express (millisecond truncation, a ratio, a sample percentile).
///
/// `ok` is the caller's own check. A miss prints `LATENCY BUDGET MISS`
/// and returns `false` unless `K7_LATENCY_BUDGET=log`, which returns
/// `true` after the same line.
#[must_use]
pub fn accept_budget(ok: bool, what: &str) -> bool {
    if what.contains("FORK_UBUNTU_K3S_CLUSTER_3VM") {
        eprintln!("{}", cluster_fork_host_snapshot());
    }
    if ok {
        return true;
    }
    eprintln!("LATENCY BUDGET MISS: {what}");
    // Log mode keeps the caller in the passing branch. Strict fails the assert.
    latency_budget_log_only()
}

/// What is still running when the Ubuntu cluster-fork budget misses.
/// Read from `/proc` only. A pass returns before this is called.
fn cluster_fork_host_snapshot() -> String {
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_else(|e| format!("unread: {e}"));
    let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let avail = mem
        .lines()
        .find(|line| line.starts_with("MemAvailable:"))
        .unwrap_or("MemAvailable: unread");
    let mut busy = std::collections::BTreeMap::<String, usize>::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for ent in rd.flatten() {
            let name = ent.file_name();
            let name = name.to_string_lossy();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(comm) = std::fs::read_to_string(format!("/proc/{name}/comm")) else {
                continue;
            };
            let comm = comm.trim();
            let interesting = comm.starts_with("firecracker")
                || comm.starts_with("k7d")
                || comm.starts_with("cargo")
                || comm.starts_with("rustc")
                || comm.starts_with("qemu")
                || comm.starts_with("containerd");
            if interesting {
                *busy.entry(comm.to_string()).or_default() += 1;
            }
        }
    }
    format!(
        "host at cluster-fork miss: loadavg {} {avail} busy={busy:?}",
        load.trim()
    )
}

fn latency_budget_log_only() -> bool {
    std::env::var("K7_LATENCY_BUDGET").ok().as_deref() == Some("log")
}

#[cfg(test)]
mod budget_policy {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::{within_budget, within_budget_inclusive};

    static ENV: Mutex<()> = Mutex::new(());

    struct RestoreEnv(Option<String>);

    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            match &self.0 {
                Some(value) => std::env::set_var("K7_LATENCY_BUDGET", value),
                None => std::env::remove_var("K7_LATENCY_BUDGET"),
            }
        }
    }

    fn with_mode(mode: Option<&str>, body: impl FnOnce()) {
        let _guard = ENV.lock().expect("budget env lock");
        let prev = std::env::var("K7_LATENCY_BUDGET").ok();
        match mode {
            Some(value) => std::env::set_var("K7_LATENCY_BUDGET", value),
            None => std::env::remove_var("K7_LATENCY_BUDGET"),
        }
        let _restore = RestoreEnv(prev);
        body();
    }

    #[test]
    fn strict_miss_fails_and_a_hit_passes() {
        with_mode(None, || {
            assert!(!within_budget(
                Duration::from_millis(2),
                Duration::from_millis(1),
                "strict miss"
            ));
            assert!(within_budget(
                Duration::from_millis(1),
                Duration::from_millis(2),
                "strict hit"
            ));
            assert!(within_budget_inclusive(
                Duration::from_millis(1),
                Duration::from_millis(1),
                "inclusive hit"
            ));
            assert!(!within_budget(
                Duration::from_millis(1),
                Duration::from_millis(1),
                "exclusive miss"
            ));
        });
    }

    #[test]
    fn log_mode_keeps_a_miss() {
        with_mode(Some("log"), || {
            assert!(within_budget(
                Duration::from_millis(5),
                Duration::from_millis(1),
                "log miss"
            ));
        });
    }

    #[test]
    fn unknown_mode_stays_strict() {
        with_mode(Some("nope"), || {
            assert!(!within_budget(
                Duration::from_millis(5),
                Duration::from_millis(1),
                "unknown mode"
            ));
        });
    }
}
