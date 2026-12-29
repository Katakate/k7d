//! Named snapshots of a sandbox's VM, on both backends.
//!
//! - snapshot, write, rollback in place: the write is gone (memory and
//!   disk), and a native sandbox keeps its CID;
//! - snapshot, daemon killed and restarted, `fork_vm { snapshot_id }`
//!   boots the snapshot's state;
//! - snapshot, `StopVm` (the shim's pod delete), daemon restarted,
//!   `fork_vm { snapshot_id }` into a new sandbox: the keyframe is
//!   still there and guest memory matches;
//! - `sandbox_snapshot_delete` is refused while a fork maps it;
//! - duplicate names, budgets and virtio-fs are loud refusals;
//! - a `sandbox_pause`d pod stays Running with restartCount 0 and drops
//!   Ready for five minutes (exec liveness passes, exec readiness
//!   fails), then answers `kubectl exec` after `sandbox_resume`. An
//!   httpGet liveness probe is refused and the error names it.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use k7d::api::AgentClient;
use k7d::control::{Client, DataDiskConfig, NetConfig, Request, Response, ShareConfig, VmConfig};
use k7d::guest::{AgentEndpoint, Backend};
use k7d::sandbox_snapshot::SnapshotRecord;

const SCRATCH: &str = k7d::disks::SCRATCH_GUEST_MOUNT;

fn workspace_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join(relative)
}

/// A snapshot root on the reflink filesystem the disks live on, owned
/// by the test so it outlives a daemon restart.
struct SnapRoot(PathBuf);

impl SnapRoot {
    fn new(tag: &str) -> Self {
        let p = Path::new(k7d::disks::DISKS_DIR)
            .join(format!("test-snapshots-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        Self(p)
    }
}

impl Drop for SnapRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Kills the daemon (and with it every VM) on drop.
struct DaemonGuard {
    child: Child,
    socket_dir: PathBuf,
    sandbox_root: PathBuf,
    tree_root: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.socket_dir);
        let _ = std::fs::remove_dir_all(&self.sandbox_root);
        let _ = std::fs::remove_dir_all(&self.tree_root);
    }
}

impl DaemonGuard {
    fn socket(&self) -> PathBuf {
        self.socket_dir.join("k7d.sock")
    }
}

fn spawn_daemon(tag: &str, snaps: &SnapRoot, extra: &[(&str, &str)]) -> DaemonGuard {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let socket_dir = tmp.join(format!("k7d-snap-{tag}-{pid}"));
    let _ = std::fs::remove_dir_all(&socket_dir);
    std::fs::create_dir_all(&socket_dir).expect("socket dir");
    let kernel = workspace_path("guest/kernel/vmlinux");
    let initrd = workspace_path("guest/rootfs/initramfs.cpio.gz");
    assert!(
        kernel.exists() && initrd.exists(),
        "guest artifacts missing"
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_k7d"));
    cmd.arg("--socket")
        .arg(socket_dir.join("k7d.sock"))
        .env("RUST_LOG", "info")
        .env("K7D_KERNEL", &kernel)
        .env("K7D_INITRD", &initrd)
        .env(
            "K7D_SANDBOX_ROOT",
            tmp.join(format!("k7d-snap-sb-{tag}-{pid}")),
        )
        .env(
            "K7D_TREE_ROOT",
            tmp.join(format!("k7d-snap-tr-{tag}-{pid}")),
        )
        .env("K7D_SNAPSHOT_ROOT", &snaps.0);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let guard = DaemonGuard {
        child: cmd.spawn().expect("spawn k7d"),
        sandbox_root: tmp.join(format!("k7d-snap-sb-{tag}-{pid}")),
        tree_root: tmp.join(format!("k7d-snap-tr-{tag}-{pid}")),
        socket_dir,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !guard.socket().exists() {
        assert!(Instant::now() < deadline, "daemon socket never appeared");
        std::thread::sleep(Duration::from_millis(50));
    }
    guard
}

fn call(guard: &DaemonGuard, req: &Request) -> Response {
    let mut client = Client::connect(guard.socket().to_str().expect("utf8")).expect("connect");
    client.call(req).expect("control call")
}

fn refused(guard: &DaemonGuard, req: &Request) -> String {
    match call(guard, req) {
        Response::Error { message } => message,
        other => panic!("{req:?} must be refused, got {other:?}"),
    }
}

fn config(backend: Backend, sandbox: &str) -> VmConfig {
    VmConfig {
        memory_mb: 256,
        backend,
        sandbox_id: Some(sandbox.to_string()),
        pod_uid: Some(format!("uid-{sandbox}")),
        pod_namespace: Some("labs".into()),
        scratch_size_bytes: Some(64 << 20),
        ..VmConfig::default()
    }
}

fn create(guard: &DaemonGuard, config: VmConfig) -> (String, AgentEndpoint) {
    match call(guard, &Request::CreateVm { config }) {
        Response::VmCreated {
            vm_id,
            agent_endpoint: Some(ep),
            ..
        } => (vm_id, ep),
        other => panic!("create_vm: {other:?}"),
    }
}

fn sh(ep: &AgentEndpoint, script: &str) -> String {
    let mut agent = AgentClient::connect_endpoint(ep, Duration::from_secs(90))
        .unwrap_or_else(|e| panic!("connect agent {ep:?}: {e}"));
    let out = agent.exec(&["sh", "-c", script]).expect("agent exec");
    assert_eq!(out.exit_code, 0, "`{script}` failed: {}", out.stderr);
    out.stdout.trim().to_string()
}

fn snapshot(guard: &DaemonGuard, sandbox: &str, name: &str) -> (String, u64, u64, bool) {
    let labels = BTreeMap::from([("purpose".to_string(), "test".to_string())]);
    match call(
        guard,
        &Request::SandboxSnapshot {
            sandbox_id: Some(sandbox.to_string()),
            pod_uid: None,
            name: name.to_string(),
            labels,
            if_name_exists: None,
        },
    ) {
        Response::SnapshotTaken {
            snapshot_id,
            keyframe_uuid,
            content_digest,
            sessions_interrupted,
            bytes_mem,
            bytes_disk,
            created_at_unix,
            ..
        } => {
            assert_eq!(keyframe_uuid.len(), 36, "keyframe_uuid: {keyframe_uuid}");
            assert!(
                content_digest.starts_with(k7d::sandbox_snapshot::CONTENT_DIGEST_PREFIX)
                    && content_digest.len()
                        == k7d::sandbox_snapshot::CONTENT_DIGEST_PREFIX.len() + 64,
                "content_digest: {content_digest}"
            );
            assert!(created_at_unix > 0);
            (snapshot_id, bytes_mem, bytes_disk, sessions_interrupted)
        }
        other => panic!("sandbox_snapshot({sandbox}, {name}): {other:?}"),
    }
}

fn list(guard: &DaemonGuard, sandbox: Option<&str>) -> Vec<SnapshotRecord> {
    match call(
        guard,
        &Request::SandboxSnapshotList {
            sandbox_id: sandbox.map(str::to_string),
            pod_uid: None,
        },
    ) {
        Response::SnapshotList { snapshots } => snapshots,
        other => panic!("sandbox_snapshot_list: {other:?}"),
    }
}

fn stop(guard: &DaemonGuard, vm_id: &str) {
    let r = call(
        guard,
        &Request::StopVm {
            vm_id: vm_id.to_string(),
        },
    );
    assert!(matches!(r, Response::Ok), "stop_vm({vm_id}): {r:?}");
}

fn delete(guard: &DaemonGuard, snapshot_id: &str) -> Response {
    call(
        guard,
        &Request::SandboxSnapshotDelete {
            snapshot_id: snapshot_id.to_string(),
        },
    )
}

/// Snapshot, write to RAM and to the scratch disk, roll back: both
/// writes are gone and the pre-snapshot state is back.
fn write_then_rollback(backend: Backend, tag: &str) {
    if backend == Backend::Firecracker {
        common::ensure_firecracker_installed();
    }
    let snaps = SnapRoot::new(tag);
    let guard = spawn_daemon(tag, &snaps, &[]);
    let sandbox = format!("sb-{tag}-{}", std::process::id());
    let (vm_id, ep) = create(&guard, config(backend, &sandbox));
    sh(
        &ep,
        &format!("echo before > /tmp/m && echo before > {SCRATCH}/f && sync"),
    );

    let (snap_id, bytes_mem, bytes_disk, interrupted) = snapshot(&guard, &sandbox, "clean");
    assert!(bytes_mem > 0, "a snapshot holds guest memory");
    assert!(bytes_disk > 0, "the scratch disk clone must be counted");
    assert_eq!(
        interrupted,
        backend == Backend::Native,
        "native restore-swap drops live sessions; Firecracker keeps the process"
    );
    let dup = refused(
        &guard,
        &Request::SandboxSnapshot {
            sandbox_id: None,
            pod_uid: Some(format!("uid-{sandbox}")),
            name: "clean".to_string(),
            labels: BTreeMap::new(),
            if_name_exists: None,
        },
    );
    assert!(dup.contains("clean") && dup.contains(&snap_id), "{dup}");
    let same_labels = BTreeMap::from([("purpose".to_string(), "test".to_string())]);
    match call(
        &guard,
        &Request::SandboxSnapshot {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
            name: "clean".to_string(),
            labels: same_labels,
            if_name_exists: Some("return".into()),
        },
    ) {
        Response::SnapshotTaken {
            snapshot_id: id,
            sessions_interrupted: false,
            content_digest,
            ..
        } => {
            assert_eq!(
                id, snap_id,
                "a retry with the same name and labels returns the snapshot"
            );
            assert!(
                content_digest.starts_with(k7d::sandbox_snapshot::CONTENT_DIGEST_PREFIX),
                "{content_digest}"
            );
        }
        other => panic!("if_name_exists=return: {other:?}"),
    }
    let mismatch = refused(
        &guard,
        &Request::SandboxSnapshot {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
            name: "clean".to_string(),
            labels: BTreeMap::new(),
            if_name_exists: Some("return".into()),
        },
    );
    assert!(mismatch.contains("different labels"), "{mismatch}");

    let listed = list(&guard, Some(&sandbox));
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "clean");
    assert_eq!(
        listed[0].labels.get("purpose").map(String::as_str),
        Some("test")
    );
    assert_eq!(listed[0].backend, backend);
    assert_eq!(listed[0].pod_namespace.as_deref(), Some("labs"));
    assert!(listed[0]
        .content_digest
        .starts_with(k7d::sandbox_snapshot::CONTENT_DIGEST_PREFIX));

    // The live VM keeps running after the snapshot (and, on native, on
    // the endpoint it had).
    sh(
        &ep,
        &format!("echo after > /tmp/m && echo after > {SCRATCH}/f && echo x > {SCRATCH}/g && sync"),
    );
    let ep = match call(
        &guard,
        &Request::SandboxRollback {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
            snapshot_id: snap_id.clone(),
        },
    ) {
        Response::SandboxRolledBack {
            vm_id: rolled,
            agent_endpoint,
            ..
        } => {
            assert_eq!(rolled, vm_id, "rollback is in place: same VM id");
            if backend == Backend::Native {
                assert_eq!(agent_endpoint, ep, "a native rollback keeps the CID");
            }
            agent_endpoint
        }
        other => panic!("sandbox_rollback: {other:?}"),
    };
    assert_eq!(
        sh(&ep, "cat /tmp/m"),
        "before",
        "RAM write survived rollback"
    );
    assert_eq!(
        sh(&ep, &format!("cat {SCRATCH}/f")),
        "before",
        "disk write survived"
    );
    assert_eq!(
        sh(
            &ep,
            &format!("test -e {SCRATCH}/g && echo present || echo gone")
        ),
        "gone"
    );

    // The VM is still usable and still snapshottable after rollback.
    sh(&ep, "echo again > /tmp/m");
    let (second, _, _, _) = snapshot(&guard, &sandbox, "second");
    assert_eq!(list(&guard, Some(&sandbox)).len(), 2);
    stop(&guard, &vm_id);
    for id in [&snap_id, &second] {
        let r = delete(&guard, id);
        assert!(matches!(r, Response::SnapshotDeleted { .. }), "{r:?}");
    }
    assert!(list(&guard, None).is_empty());
}

#[test]
fn test_native_snapshot_write_rollback_write_is_gone() {
    write_then_rollback(Backend::Native, "rbn");
}

#[test]
fn test_fc_snapshot_write_rollback_write_is_gone() {
    write_then_rollback(Backend::Firecracker, "rbf");
}

/// A pod netns with an `eth0` address, the minimum CNI hands the daemon.
struct PodNetns {
    name: String,
    host_veth: String,
    path: PathBuf,
}

impl PodNetns {
    fn new(tag: &str) -> Self {
        let n = std::process::id() % 1_000_000;
        let name = format!("k7{tag}{n}");
        let host_veth = format!("k7v{n}");
        let peer = format!("k7e{n}");
        let _ = Command::new("ip").args(["netns", "del", &name]).output();
        let _ = Command::new("ip")
            .args(["link", "del", &host_veth])
            .output();
        let add = Command::new("ip")
            .args(["netns", "add", &name])
            .output()
            .expect("ip netns add");
        assert!(
            add.status.success(),
            "ip netns add {name}: {}",
            String::from_utf8_lossy(&add.stderr)
        );
        let path = ["/run/netns", "/var/run/netns"]
            .into_iter()
            .map(|root| PathBuf::from(root).join(&name))
            .find(|p| p.exists())
            .expect("ip netns add created no netns file");
        let veth = Command::new("ip")
            .args([
                "link", "add", &host_veth, "type", "veth", "peer", "name", &peer,
            ])
            .output()
            .expect("ip link add veth");
        assert!(
            veth.status.success(),
            "veth: {}",
            String::from_utf8_lossy(&veth.stderr)
        );
        for args in [
            vec!["link", "set", &peer, "netns", &name],
            vec![
                "netns", "exec", &name, "ip", "link", "set", &peer, "name", "eth0",
            ],
            vec!["netns", "exec", &name, "ip", "link", "set", "lo", "up"],
            vec![
                "netns",
                "exec",
                &name,
                "ip",
                "addr",
                "add",
                "10.42.0.50/24",
                "dev",
                "eth0",
            ],
            vec!["netns", "exec", &name, "ip", "link", "set", "eth0", "up"],
        ] {
            let out = Command::new("ip").args(&args).output().expect("ip");
            assert!(
                out.status.success(),
                "ip {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Self {
            name,
            host_veth,
            path,
        }
    }
}

impl Drop for PodNetns {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "del", &self.name])
            .output();
        let _ = Command::new("ip")
            .args(["link", "del", &self.host_veth])
            .output();
    }
}

fn pod_ifaces(netns: &Path) -> Vec<String> {
    let out = Command::new("nsenter")
        .args([
            &format!("--net={}", netns.display()),
            "ip",
            "-o",
            "link",
            "show",
        ])
        .output()
        .expect("ip link show");
    assert!(
        out.status.success(),
        "ip link show: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let rest = line.split_once(": ")?.1;
            Some(rest.split([':', '@']).next()?.trim().to_string())
        })
        .collect()
}

fn assert_one_tap(netns: &Path) {
    let ifaces = pod_ifaces(netns);
    assert!(
        ifaces.iter().any(|n| n == "k7-podbr0"),
        "pod bridge missing: {ifaces:?}"
    );
    assert!(
        ifaces.iter().all(|n| !n.starts_with("k7a")),
        "parked TAP left behind: {ifaces:?}"
    );
    let taps: Vec<_> = ifaces
        .iter()
        .filter(|n| !matches!(n.as_str(), "lo" | "eth0" | "k7-podbr0"))
        .collect();
    assert_eq!(taps.len(), 1, "expected one TAP, got {ifaces:?}");
}

fn vm_ids(guard: &DaemonGuard) -> Vec<String> {
    match call(guard, &Request::ListVms) {
        Response::VmList { vms } => vms.into_iter().map(|v| v.vm_id).collect(),
        other => panic!("list_vms: {other:?}"),
    }
}

/// Firecracker rollback of a VM whose TAP CNI has moved into a pod
/// netns. The old path deleted the persistent TAP in the host, where it
/// no longer was, then `ip link set <tap> netns <pod>` returned
/// `File exists` and the failure tore the sandbox down (issue 376).
#[test]
fn test_fc_rollback_in_pod_netns_keeps_the_sandbox() {
    common::ensure_firecracker_installed();
    let pod = PodNetns::new("rb");
    let snaps = SnapRoot::new("rbp");
    let guard = spawn_daemon("rbp", &snaps, &[]);
    let sandbox = format!("sb-rbp-{}", std::process::id());
    // `k7-br-<cluster>` must fit IFNAMSIZ (15 visible characters).
    let cluster = format!("p{}", std::process::id() % 9_999_999);
    let (vm_id, ep) = create(
        &guard,
        VmConfig {
            network: Some(NetConfig {
                cluster_id: cluster,
                vm_index: Some(0),
                pod_netns: Some(pod.path.to_string_lossy().into_owned()),
            }),
            ..config(Backend::Firecracker, &sandbox)
        },
    );
    assert_one_tap(&pod.path);
    sh(
        &ep,
        &format!("echo before > /tmp/m && echo before > {SCRATCH}/f && sync"),
    );
    let snap_id = snapshot(&guard, &sandbox, "clean").0;
    sh(
        &ep,
        &format!("echo after > /tmp/m && echo after > {SCRATCH}/f && sync"),
    );

    let rollback = |guard: &DaemonGuard| match call(
        guard,
        &Request::SandboxRollback {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
            snapshot_id: snap_id.clone(),
        },
    ) {
        Response::SandboxRolledBack {
            vm_id: rolled,
            agent_endpoint,
            ..
        } => {
            assert_eq!(rolled, vm_id, "rollback stays on the same VM id");
            agent_endpoint
        }
        other => panic!("sandbox_rollback destroyed the sandbox or failed: {other:?}"),
    };

    let ep = rollback(&guard);
    assert!(
        vm_ids(&guard).contains(&vm_id),
        "VM missing after rollback: {:?}",
        vm_ids(&guard)
    );
    assert_eq!(sh(&ep, "cat /tmp/m"), "before");
    assert_eq!(sh(&ep, &format!("cat {SCRATCH}/f")), "before");
    assert_one_tap(&pod.path);

    sh(&ep, "echo after-again > /tmp/m");
    let ep = rollback(&guard);
    assert_eq!(sh(&ep, "cat /tmp/m"), "before");
    assert_one_tap(&pod.path);
    assert!(vm_ids(&guard).contains(&vm_id));
    stop(&guard, &vm_id);
}

/// Snapshot, kill the daemon (the VM dies with it), start a new daemon
/// on the same snapshot root: the snapshot is listed and a fork from it
/// boots its state, with its network slot. Delete is refused while that
/// fork is live and succeeds after it stops.
fn restart_then_fork(backend: Backend, tag: &str) {
    if backend == Backend::Firecracker {
        common::ensure_firecracker_installed();
    }
    let snaps = SnapRoot::new(tag);
    let sandbox = format!("sb-{tag}-{}", std::process::id());
    // `k7-br-<cluster>` must fit IFNAMSIZ.
    let cluster = format!("{}{}", &tag[2..], std::process::id() % 9_999_999);
    let snap_id = {
        let guard = spawn_daemon(tag, &snaps, &[]);
        let (_, ep) = create(
            &guard,
            VmConfig {
                network: Some(NetConfig {
                    cluster_id: cluster.clone(),
                    vm_index: None,
                    pod_netns: None,
                }),
                ..config(backend, &sandbox)
            },
        );
        sh(
            &ep,
            &format!("echo kept > /tmp/m && echo kept > {SCRATCH}/f && sync"),
        );
        snapshot(&guard, &sandbox, "pre-restart").0
    };

    let guard = spawn_daemon(tag, &snaps, &[]);
    let listed = list(&guard, None);
    assert_eq!(listed.len(), 1, "snapshot lost across restart: {listed:?}");
    assert_eq!(listed[0].snapshot_id, snap_id);

    let fork_sandbox = format!("{sandbox}-fork");
    let (fork_id, ep) = match call(
        &guard,
        &Request::ForkVm {
            vm_id: None,
            snapshot_id: Some(snap_id.clone()),
            sandbox_id: Some(fork_sandbox.clone()),
            pod_uid: None,
            pod_namespace: None,
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            vm_id,
            agent_endpoint: Some(ep),
            ..
        } => (vm_id, ep),
        other => panic!("fork_vm from {snap_id}: {other:?}"),
    };
    assert_eq!(sh(&ep, "cat /tmp/m"), "kept");
    assert_eq!(sh(&ep, &format!("cat {SCRATCH}/f")), "kept");
    sh(&ep, &format!("echo fork > {SCRATCH}/f && sync"));
    assert!(matches!(
        call(
            &guard,
            &Request::LookupSandbox {
                sandbox_id: fork_sandbox
            }
        ),
        Response::SandboxFound { .. }
    ));

    let msg = match delete(&guard, &snap_id) {
        Response::Error { message } => message,
        other => panic!("delete of a mapped snapshot must be refused, got {other:?}"),
    };
    assert!(msg.contains(&fork_id), "refusal must name the fork: {msg}");

    // A second fork reads the snapshot, not the first fork's writes.
    let (fork2, ep2) = match call(
        &guard,
        &Request::ForkVm {
            vm_id: None,
            snapshot_id: Some(snap_id.clone()),
            sandbox_id: None,
            pod_uid: None,
            pod_namespace: None,
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            vm_id,
            agent_endpoint: Some(ep),
            ..
        } => (vm_id, ep),
        other => panic!("second fork_vm: {other:?}"),
    };
    assert_eq!(sh(&ep2, &format!("cat {SCRATCH}/f")), "kept");

    stop(&guard, &fork_id);
    stop(&guard, &fork2);
    let r = delete(&guard, &snap_id);
    assert!(matches!(r, Response::SnapshotDeleted { .. }), "{r:?}");
}

#[test]
fn test_native_snapshot_survives_restart_and_forks() {
    restart_then_fork(Backend::Native, "rsn");
}

#[test]
fn test_fc_snapshot_survives_restart_and_forks() {
    restart_then_fork(Backend::Firecracker, "rsf");
}

/// Pod teardown is `StopVm`. The snapshot directory and its keyframe
/// id stay. A restarted daemon restores that keyframe into a new
/// sandbox, and the guest memory written before the snapshot is back.
fn teardown_then_restore(backend: Backend, tag: &str) {
    if backend == Backend::Firecracker {
        common::ensure_firecracker_installed();
    }
    let snaps = SnapRoot::new(tag);
    let sandbox = format!("sb-{tag}-{}", std::process::id());
    // Firecracker writes the snapshot on v1.16.2. The daemon that
    // restores it is the default pin (v1.18.0) and must still load the
    // stamped binary.
    let pinned = [("K7D_FC_PINNED_VERSION", "v1.16.2")];
    let writer_env: &[(&str, &str)] = if backend == Backend::Firecracker {
        &pinned
    } else {
        &[]
    };
    let (snap_id, keyframe) = {
        let guard = spawn_daemon(tag, &snaps, writer_env);
        let (vm_id, ep) = create(&guard, config(backend, &sandbox));
        sh(&ep, "echo kept-mem > /tmp/m");
        let snap_id = snapshot(&guard, &sandbox, "suspend").0;
        let listed = list(&guard, Some(&sandbox));
        assert_eq!(listed.len(), 1, "{listed:?}");
        let keyframe = listed[0].keyframe_uuid.clone();
        assert_eq!(keyframe.len(), 36, "{keyframe}");

        stop(&guard, &vm_id);
        let gone = call(
            &guard,
            &Request::LookupSandbox {
                sandbox_id: sandbox.clone(),
            },
        );
        assert!(
            matches!(gone, Response::Error { .. }),
            "pod teardown left the sandbox: {gone:?}"
        );
        let still = list(&guard, None);
        assert_eq!(
            still.len(),
            1,
            "pod teardown removed the snapshot: {still:?}"
        );
        assert_eq!(still[0].snapshot_id, snap_id);
        assert_eq!(still[0].keyframe_uuid, keyframe);
        assert!(
            snaps.0.join(&snap_id).join("snapshot.json").is_file(),
            "snapshot directory gone after StopVm"
        );
        (snap_id, keyframe)
    };

    let guard = spawn_daemon(tag, &snaps, &[]);
    let listed = list(&guard, None);
    assert_eq!(listed.len(), 1, "restart dropped the snapshot: {listed:?}");
    assert_eq!(listed[0].snapshot_id, snap_id);
    assert_eq!(listed[0].keyframe_uuid, keyframe);

    let new_sandbox = format!("{sandbox}-new");
    let before = firecracker_exes();
    let ep = match call(
        &guard,
        &Request::ForkVm {
            vm_id: None,
            snapshot_id: Some(snap_id.clone()),
            sandbox_id: Some(new_sandbox.clone()),
            pod_uid: Some(format!("uid-{new_sandbox}")),
            pod_namespace: Some("labs".into()),
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            agent_endpoint: Some(ep),
            ..
        } => ep,
        other => panic!("fork_vm from keyframe {snap_id}: {other:?}"),
    };
    assert_eq!(sh(&ep, "cat /tmp/m"), "kept-mem");
    assert!(matches!(
        call(
            &guard,
            &Request::LookupSandbox {
                sandbox_id: new_sandbox,
            }
        ),
        Response::SandboxFound { .. }
    ));
    if backend == Backend::Firecracker {
        let stamp = stamped_firecracker_version(&snaps.0, &snap_id);
        assert_eq!(stamp, "v1.16.2", "snapshot stamp {stamp}");
        assert_new_firecracker_matches(&before, &stamp);
    }
}

fn firecracker_exes() -> std::collections::BTreeMap<u32, String> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if !comm.starts_with("firecracker") {
            continue;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.insert(pid, exe);
    }
    out
}

fn stamped_firecracker_version(root: &Path, snapshot_id: &str) -> String {
    let path = root.join(snapshot_id).join("fc.json");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let meta: serde_json::Value = serde_json::from_str(&text).expect("fc.json");
    meta.get("firecracker_version")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| panic!("fc.json has no firecracker_version stamp"))
}

fn file_sha256(path: &str) -> String {
    use sha2::Digest;
    let mut file = std::fs::File::open(path).unwrap_or_else(|e| panic!("open {path}: {e}"));
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher).unwrap_or_else(|e| panic!("hash {path}: {e}"));
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn assert_new_firecracker_matches(before: &std::collections::BTreeMap<u32, String>, stamp: &str) {
    let expected = file_sha256(&format!(
        "/usr/local/lib/k7d/firecracker/{stamp}/firecracker"
    ));
    let after = firecracker_exes();
    let new: Vec<_> = after
        .iter()
        .filter(|(pid, _)| !before.contains_key(pid))
        .collect();
    assert!(
        !new.is_empty(),
        "restore started no Firecracker process for stamp {stamp}"
    );
    for (pid, exe) in new {
        let got = file_sha256(&format!("/proc/{pid}/exe"));
        assert_eq!(
            got, expected,
            "pid {pid} exe {exe} is not the stamped {stamp}"
        );
    }
}

#[test]
fn test_native_snapshot_survives_pod_teardown() {
    teardown_then_restore(Backend::Native, "tdn");
}

#[test]
fn test_fc_snapshot_survives_pod_teardown() {
    teardown_then_restore(Backend::Firecracker, "tdf");
}

/// Budgets refuse instead of evicting, on both backends.
#[test]
fn test_snapshot_budget_refuses_never_evicts() {
    common::ensure_firecracker_installed();
    for (backend, tag) in [(Backend::Native, "bgn"), (Backend::Firecracker, "bgf")] {
        let snaps = SnapRoot::new(tag);
        let guard = spawn_daemon(
            tag,
            &snaps,
            &[("K7D_SNAPSHOT_SANDBOX_BUDGET_BYTES", "1048576")],
        );
        let sandbox = format!("sb-{tag}-{}", std::process::id());
        let (vm_id, ep) = create(&guard, config(backend, &sandbox));
        sh(&ep, "true");
        let msg = refused(
            &guard,
            &Request::SandboxSnapshot {
                sandbox_id: Some(sandbox.clone()),
                pod_uid: None,
                name: "big".to_string(),
                labels: BTreeMap::new(),
                if_name_exists: None,
            },
        );
        assert!(
            msg.contains("budget") && msg.contains("K7D_SNAPSHOT_SANDBOX_BUDGET_BYTES"),
            "{backend:?}: {msg}"
        );
        assert!(
            list(&guard, None).is_empty(),
            "a refused snapshot left a record"
        );
        sh(&ep, "true");
        stop(&guard, &vm_id);
    }
}

/// A virtio-fs share is host state no snapshot can capture: refused,
/// naming the share.
#[test]
fn test_native_snapshot_refuses_virtiofs() {
    let snaps = SnapRoot::new("vfs");
    let guard = spawn_daemon("vfs", &snaps, &[]);
    let share = std::env::temp_dir().join(format!("k7d-snap-share-{}", std::process::id()));
    std::fs::create_dir_all(&share).expect("share dir");
    let sandbox = format!("sb-vfs-{}", std::process::id());
    let (vm_id, ep) = create(
        &guard,
        VmConfig {
            virtiofs: vec![ShareConfig {
                host_dir: share.to_string_lossy().into_owned(),
                guest_mount: "/mnt/share".to_string(),
                readonly: false,
            }],
            scratch_size_bytes: None,
            ..config(Backend::Native, &sandbox)
        },
    );
    sh(&ep, "true");
    let msg = refused(
        &guard,
        &Request::SandboxSnapshot {
            sandbox_id: Some(sandbox),
            pod_uid: None,
            name: "x".to_string(),
            labels: BTreeMap::new(),
            if_name_exists: None,
        },
    );
    assert!(
        msg.contains("virtiofs") && msg.contains(&*share.to_string_lossy()),
        "{msg}"
    );
    assert!(list(&guard, None).is_empty());
    stop(&guard, &vm_id);
    let _ = std::fs::remove_dir_all(&share);
}

/// A named persistent data disk is captured and rolled back on native.
#[test]
fn test_native_rollback_restores_data_disk() {
    let snaps = SnapRoot::new("dd");
    let guard = spawn_daemon("dd", &snaps, &[]);
    let sandbox = format!("sb-dd-{}", std::process::id());
    let disk = format!("snap-test-{}", std::process::id());
    let _ = std::fs::remove_file(k7d::disks::data_disk_path(&disk));
    let (vm_id, ep) = create(
        &guard,
        VmConfig {
            data_disks: vec![DataDiskConfig {
                id: disk.clone(),
                size_bytes: 64 << 20,
                guest_mount: "/run/k7d/data".to_string(),
            }],
            ..config(Backend::Native, &sandbox)
        },
    );
    sh(&ep, "echo v1 > /run/k7d/data/f && sync");
    let (snap_id, _, _, _) = snapshot(&guard, &sandbox, "v1");
    sh(&ep, "echo v2 > /run/k7d/data/f && sync");
    assert!(matches!(
        call(
            &guard,
            &Request::SandboxRollback {
                sandbox_id: Some(sandbox),
                pod_uid: None,
                snapshot_id: snap_id.clone(),
            }
        ),
        Response::SandboxRolledBack { .. }
    ));
    assert_eq!(sh(&ep, "cat /run/k7d/data/f"), "v1");
    stop(&guard, &vm_id);
    assert!(matches!(
        delete(&guard, &snap_id),
        Response::SnapshotDeleted { .. }
    ));
    assert!(matches!(
        call(&guard, &Request::DeleteDataDisk { id: disk }),
        Response::Ok
    ));
}

// --- Kubernetes: a frozen pod stays Running -------------------------------

const POD_READY: Duration = Duration::from_secs(240);
const FROZEN_FOR: Duration = Duration::from_secs(300);

struct PodGuard(String);

impl Drop for PodGuard {
    fn drop(&mut self) {
        let _ = Command::new("kubectl")
            .args([
                "delete",
                "pod",
                &self.0,
                "--ignore-not-found",
                "--wait=true",
                "--timeout=60s",
                "--grace-period=1",
            ])
            .output();
    }
}

fn kubectl_get(pod: &str, path: &str) -> String {
    let out = Command::new("kubectl")
        .args(["get", "pod", pod, "-o", &format!("jsonpath={path}")])
        .output()
        .expect("kubectl get");
    assert!(
        out.status.success(),
        "kubectl get {pod} {path}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn pod_state(pod: &str) -> (String, String, String) {
    (
        kubectl_get(pod, "{.status.phase}"),
        kubectl_get(pod, "{.status.containerStatuses[*].ready}"),
        kubectl_get(pod, "{.status.containerStatuses[*].restartCount}"),
    )
}

/// Running, every container Ready, no restarts.
fn healthy(pod: &str) -> Result<(), String> {
    let (phase, ready, restarts) = pod_state(pod);
    let ok = phase == "Running"
        && !ready.is_empty()
        && ready.split_whitespace().all(|r| r == "true")
        && restarts.split_whitespace().all(|r| r == "0");
    if ok {
        Ok(())
    } else {
        Err(format!("phase={phase} ready={ready} restarts={restarts}"))
    }
}

/// Running, not Ready, no restarts: exec liveness is passing and exec
/// readiness is failing.
fn running_unready(pod: &str) -> Result<(), String> {
    let (phase, ready, restarts) = pod_state(pod);
    let ok = phase == "Running"
        && !ready.is_empty()
        && ready.split_whitespace().all(|r| r == "false")
        && restarts.split_whitespace().all(|r| r == "0");
    if ok {
        Ok(())
    } else {
        Err(format!("phase={phase} ready={ready} restarts={restarts}"))
    }
}

fn daemon(req: &Request) -> Response {
    let mut client = Client::connect_env().expect("connect k7d daemon");
    client.call(req).expect("k7d control call")
}

fn frozen(sandbox: &str) -> bool {
    match daemon(&Request::LookupSandbox {
        sandbox_id: sandbox.to_string(),
    }) {
        Response::SandboxFound { frozen, .. } => frozen,
        other => panic!("lookup_sandbox({sandbox}): {other:?}"),
    }
}

fn kubectl_exec_echo(pod: &str) -> Result<String, String> {
    let out = Command::new("timeout")
        .args(["15", "kubectl", "exec", pod, "--", "echo", "hello"])
        .output()
        .map_err(|e| format!("kubectl exec: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// `sandbox_pause` on a native (`k7`) and a Firecracker (`k7-fc`) pod.
/// Exec liveness and a different exec readiness: both stay Running and
/// unrestarted, and drop Ready, for five minutes. Then `sandbox_resume`
/// brings Ready and real execs back. One pod is addressed by sandbox
/// id, the other by pod UID. A third pod, with an httpGet liveness
/// probe, is refused and the error names that probe.
#[test]
fn test_sandbox_pause_pod_stays_running_five_minutes() {
    common::ensure_firecracker_installed();
    common::ensure_pod_annotations_forwarded();
    let _leaks = common::ensure_shim_installed();
    common::ensure_k7_fc_runtime_registered();

    let http_pod = common::unique_name("test-k7-http-live");
    let http_guard = PodGuard(http_pod.clone());
    let http_yaml = format!(
        r#"
apiVersion: v1
kind: Pod
metadata:
  name: {http_pod}
spec:
  runtimeClassName: k7
  containers:
  - name: sandbox
    image: busybox:1.36
    command: ["sh", "-c", "sleep infinity"]
    readinessProbe:
      exec:
        command: ["/bin/true"]
      periodSeconds: 5
      timeoutSeconds: 5
      failureThreshold: 3
    livenessProbe:
      httpGet:
        path: /healthz
        port: 8080
      initialDelaySeconds: 600
      periodSeconds: 10
      timeoutSeconds: 5
      failureThreshold: 3
"#
    );
    common::kubectl_apply(&common::pin_to_local_node(&http_yaml)).expect("apply http pod");

    let mut pods = Vec::new();
    let mut guards = vec![http_guard];
    for class in ["k7", "k7-fc"] {
        let pod = common::unique_name(&format!("test-{class}-frozen"));
        guards.push(PodGuard(pod.clone()));
        let yaml = format!(
            r#"
apiVersion: v1
kind: Pod
metadata:
  name: {pod}
spec:
  runtimeClassName: {class}
  containers:
  - name: sandbox
    image: busybox:1.36
    command: ["sh", "-c", "sleep infinity"]
    readinessProbe:
      exec:
        command: ["/bin/sh", "-c", "echo ready"]
      periodSeconds: 5
      timeoutSeconds: 5
      failureThreshold: 3
    livenessProbe:
      exec:
        command: ["/bin/true"]
      periodSeconds: 5
      timeoutSeconds: 5
      failureThreshold: 3
"#
        );
        common::kubectl_apply(&common::pin_to_local_node(&yaml)).expect("apply pod");
        pods.push(pod);
    }
    let deadline = Instant::now() + POD_READY;
    for pod in pods.iter().chain(std::iter::once(&http_pod)) {
        while let Err(state) = healthy(pod) {
            assert!(Instant::now() < deadline, "{pod} never Ready: {state}");
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    let http_sandbox = common::pod_sandbox_id(&http_pod);
    match daemon(&Request::SandboxPause {
        sandbox_id: Some(http_sandbox.clone()),
        pod_uid: None,
        pod: None,
    }) {
        Response::Error { message } => {
            assert!(
                message.contains("livenessProbe httpGet port 8080 path /healthz")
                    && message.contains("container sandbox"),
                "{message}"
            );
        }
        other => panic!("http liveness must refuse sandbox_pause, got {other:?}"),
    }
    assert!(
        !frozen(&http_sandbox),
        "a refused pause must leave the sandbox running"
    );

    let sandboxes: Vec<String> = pods.iter().map(|p| common::pod_sandbox_id(p)).collect();
    let addresses = [
        (Some(sandboxes[0].clone()), None),
        (None, Some(kubectl_get(&pods[1], "{.metadata.uid}"))),
    ];
    for (sandbox_id, pod_uid) in addresses.clone() {
        match daemon(&Request::SandboxPause {
            sandbox_id,
            pod_uid,
            pod: None,
        }) {
            Response::SandboxState { frozen: true, .. } => {}
            other => panic!("sandbox_pause: {other:?}"),
        }
    }
    for s in &sandboxes {
        assert!(frozen(s), "lookup_sandbox must report {s} frozen");
    }

    // A probe already inside the guest when the pause lands fails once.
    // The next liveness execs are answered by the shim; readiness execs
    // fail. The five minutes start once both pods are Running, not
    // Ready, and unrestarted.
    let settle = Instant::now() + Duration::from_secs(90);
    for pod in &pods {
        while let Err(state) = running_unready(pod) {
            assert!(
                Instant::now() < settle,
                "{pod} did not drop Ready after sandbox_pause: {state}"
            );
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    for pod in &pods {
        let exec = kubectl_exec_echo(pod);
        assert!(
            exec.is_err(),
            "{pod} kubectl exec succeeded while frozen: {exec:?}"
        );
    }

    let start = Instant::now();
    let mark = std::env::temp_dir().join(format!("k7d-pause-progress-{}", std::process::id()));
    while start.elapsed() < FROZEN_FOR {
        for pod in &pods {
            if let Err(state) = running_unready(pod) {
                let _ = std::fs::write(&mark, format!("unhealthy {pod} {state}\n"));
                panic!(
                    "{pod} left Running/NotReady {:?} into the pause: {state}",
                    start.elapsed()
                );
            }
        }
        let _ = std::fs::write(
            &mark,
            format!(
                "frozen {:?} and still Running, not Ready, restartCount 0\n",
                start.elapsed()
            ),
        );
        std::thread::sleep(Duration::from_secs(10));
    }
    let _ = std::fs::write(&mark, "five minutes held\n");

    for (sandbox_id, pod_uid) in addresses {
        match daemon(&Request::SandboxResume {
            sandbox_id,
            pod_uid,
        }) {
            Response::SandboxState { frozen: false, .. } => {}
            other => panic!("sandbox_resume: {other:?}"),
        }
    }
    let back = Instant::now() + Duration::from_secs(90);
    for (pod, s) in pods.iter().zip(&sandboxes) {
        assert!(!frozen(s));
        while let Err(state) = healthy(pod) {
            assert!(
                Instant::now() < back,
                "{pod} did not become Ready after resume: {state}"
            );
            std::thread::sleep(Duration::from_secs(2));
        }
        let hello = kubectl_exec_echo(pod).unwrap_or_else(|e| panic!("{pod} exec: {e}"));
        assert!(hello.contains("hello"), "{pod}: {hello:?}");
    }
    drop(guards);
}

/// `sandbox_post_fork` on Firecracker: the first call reseeds an open
/// agent, the second must still get in after that call rotated the
/// token, and a fork of the rotated guest must present the token the
/// child's RAM inherited (issue 391). A frozen sandbox is refused.
#[test]
fn test_fc_sandbox_post_fork_reseeds_and_a_fork_authenticates() {
    common::ensure_firecracker_installed();
    let snaps = SnapRoot::new("pf");
    let guard = spawn_daemon("pf", &snaps, &[]);
    let sandbox = format!("sb-pf-{}", std::process::id());
    let mut cfg = config(Backend::Firecracker, &sandbox);
    // A pod uid makes pause ask kubectl for a pod this test never
    // created. The frozen refusal is about the sandbox, not probes.
    cfg.pod_uid = None;
    let (vm_id, ep) = create(&guard, cfg);
    let source_id = "0123456789abcdef0123456789abcdef";
    sh(&ep, &format!("echo {source_id} > /etc/machine-id"));

    let first = post_fork(&guard, &sandbox);
    assert_eq!(first.0, vm_id);
    assert!(first.1, "the CRNG was not reseeded");
    assert_machine_id(&first.2, source_id);
    assert_eq!(sh(&ep, "cat /etc/machine-id"), first.2);

    let second = post_fork(&guard, &sandbox);
    assert_machine_id(&second.2, &first.2);
    assert_eq!(sh(&ep, "cat /etc/machine-id"), second.2);

    let fork_sandbox = format!("{sandbox}-fork");
    let (fork_id, fork_ep) = match call(
        &guard,
        &Request::ForkVm {
            vm_id: Some(vm_id.clone()),
            snapshot_id: None,
            sandbox_id: Some(fork_sandbox.clone()),
            pod_uid: Some(format!("uid-{fork_sandbox}")),
            pod_namespace: Some("labs".into()),
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            vm_id,
            agent_endpoint: Some(ep),
            ..
        } => (vm_id, ep),
        other => panic!("fork_vm: {other:?}"),
    };
    assert_eq!(
        sh(&fork_ep, "cat /etc/machine-id"),
        second.2,
        "the fork must still be holding the source's machine id"
    );
    let forked = post_fork(&guard, &fork_sandbox);
    assert_eq!(forked.0, fork_id);
    assert!(forked.1);
    assert_machine_id(&forked.2, &second.2);
    assert_eq!(sh(&fork_ep, "cat /etc/machine-id"), forked.2);

    match call(
        &guard,
        &Request::SandboxPause {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
            pod: None,
        },
    ) {
        Response::SandboxState { frozen: true, .. } => {}
        other => panic!("pause: {other:?}"),
    }
    match call(
        &guard,
        &Request::SandboxPostFork {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
        },
    ) {
        Response::Error { message } => assert!(message.contains("frozen"), "{message}"),
        other => panic!("a frozen sandbox must be refused, got {other:?}"),
    }
    match call(
        &guard,
        &Request::SandboxResume {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
        },
    ) {
        Response::SandboxState { frozen: false, .. } => {}
        other => panic!("resume: {other:?}"),
    }
    let third = post_fork(&guard, &sandbox);
    assert_machine_id(&third.2, &second.2);

    stop(&guard, &vm_id);
    stop(&guard, &fork_id);
}

/// The token file is keyed by the published UDS. Create, `post_fork`,
/// delete, then create the same sandbox name again: the first VM's
/// file is gone, and the new guest accepts a connection. A snapshot
/// of the rotated guest writes that token into `fc.json` at mode 0600.
#[test]
fn test_fc_recreate_same_name_connects_and_meta_is_0600() {
    common::ensure_firecracker_installed();
    let snaps = SnapRoot::new("re");
    let guard = spawn_daemon("re", &snaps, &[]);
    let sandbox = format!("sb-re-{}", std::process::id());
    let mut cfg = config(Backend::Firecracker, &sandbox);
    cfg.pod_uid = None;
    let before = fc_token_files();

    let (vm_id, _) = create(&guard, cfg.clone());
    let _ = post_fork(&guard, &sandbox);
    let created: Vec<_> = fc_token_files().difference(&before).cloned().collect();
    assert_eq!(
        created.len(),
        1,
        "post_fork should write one token file, got {created:?}"
    );
    let token_file = &created[0];

    let (snap_id, _, _, _) = snapshot(&guard, &sandbox, "clean");
    let meta = snaps.0.join(&snap_id).join("fc.json");
    let mode = std::fs::metadata(&meta)
        .unwrap_or_else(|e| panic!("stat {}: {e}", meta.display()))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "{}", meta.display());

    stop(&guard, &vm_id);
    assert!(
        !token_file.exists(),
        "token file {} survived StopVm",
        token_file.display()
    );

    let (_, ep) = create(&guard, cfg);
    assert_eq!(sh(&ep, "echo ok"), "ok");
    assert!(
        !token_file.exists(),
        "recreate resurrected {}",
        token_file.display()
    );
    assert_eq!(
        fc_token_files(),
        before,
        "recreate wrote a token file for an open agent"
    );
}

/// `fc-*` files in the agent-token directory. The path is
/// `api::AGENT_TOKEN_DIR`; that constant is crate-private.
fn fc_token_files() -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let Ok(rd) = std::fs::read_dir("/run/k7d/agent-tokens") else {
        return out;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("fc-") && !name.ends_with(".tmp") {
            out.insert(ent.path());
        }
    }
    out
}

/// `(vm_id, reseeded, machine_id)`.
fn post_fork(guard: &DaemonGuard, sandbox_id: &str) -> (String, bool, String) {
    match call(
        guard,
        &Request::SandboxPostFork {
            sandbox_id: Some(sandbox_id.to_string()),
            pod_uid: None,
        },
    ) {
        Response::SandboxPostFork {
            vm_id,
            reseeded,
            machine_id,
            ..
        } => (vm_id, reseeded, machine_id),
        other => panic!("sandbox_post_fork({sandbox_id}): {other:?}"),
    }
}

fn assert_machine_id(got: &str, previous: &str) {
    assert_eq!(got.len(), 32, "machine id {got:?}");
    assert!(
        got.chars().all(|c| c.is_ascii_hexdigit()),
        "machine id {got:?} is not hex"
    );
    assert_ne!(got, previous, "machine id was not rewritten");
}
