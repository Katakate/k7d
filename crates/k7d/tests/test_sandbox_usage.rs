//! `usage` reports per-sandbox resident memory, CPU time, and state.
//!
//! A cold native boot is entirely private: its memfd is `MAP_SHARED`,
//! which is not a keyframe. After `sandbox_snapshot` the same sandbox
//! runs on a `MAP_PRIVATE` keyframe, so shared memory is non-zero.
//! Pause and resume change `state` and do not rewind `cpu_time_ns`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use k7d::api::AgentClient;
use k7d::control::{Client, Request, Response, SandboxRunState, SandboxUsageInfo, VmConfig};
use k7d::guest::{AgentEndpoint, Backend};

const MEMORY_BYTES: u64 = 256 * 1024 * 1024;
const SANDBOX: &str = "usage-sb";

fn workspace_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join(relative)
}

struct SnapRoot(PathBuf);

impl SnapRoot {
    fn new(tag: &str) -> Self {
        let path = Path::new(k7d::disks::DISKS_DIR)
            .join(format!("test-usage-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("snapshot root");
        Self(path)
    }
}

impl Drop for SnapRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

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

fn spawn_daemon(tag: &str, snaps: &SnapRoot) -> DaemonGuard {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let socket_dir = tmp.join(format!("k7d-usage-{tag}-{pid}"));
    let _ = std::fs::remove_dir_all(&socket_dir);
    std::fs::create_dir_all(&socket_dir).expect("socket dir");
    let kernel = workspace_path("guest/kernel/vmlinux");
    let initrd = workspace_path("guest/rootfs/initramfs.cpio.gz");
    assert!(
        kernel.exists() && initrd.exists(),
        "guest artifacts missing: {} {}",
        kernel.display(),
        initrd.display()
    );
    let sandbox_root = tmp.join(format!("k7d-usage-sb-{tag}-{pid}"));
    let tree_root = tmp.join(format!("k7d-usage-tr-{tag}-{pid}"));
    let child = Command::new(env!("CARGO_BIN_EXE_k7d"))
        .arg("--socket")
        .arg(socket_dir.join("k7d.sock"))
        .env("RUST_LOG", "info")
        .env("K7D_KERNEL", &kernel)
        .env("K7D_INITRD", &initrd)
        .env("K7D_SANDBOX_ROOT", &sandbox_root)
        .env("K7D_TREE_ROOT", &tree_root)
        .env("K7D_SNAPSHOT_ROOT", &snaps.0)
        .spawn()
        .expect("spawn k7d");
    let guard = DaemonGuard {
        child,
        sandbox_root,
        tree_root,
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

fn error_of(guard: &DaemonGuard, req: &Request) -> String {
    match call(guard, req) {
        Response::Error { message } => message,
        other => panic!("{req:?} must fail, got {other:?}"),
    }
}

fn usage(
    guard: &DaemonGuard,
    sandbox_id: Option<&str>,
    pod_uid: Option<&str>,
) -> Vec<SandboxUsageInfo> {
    match call(
        guard,
        &Request::Usage {
            sandbox_id: sandbox_id.map(str::to_string),
            pod_uid: pod_uid.map(str::to_string),
        },
    ) {
        Response::SandboxUsage { sandboxes } => sandboxes,
        other => panic!("usage: {other:?}"),
    }
}

fn one(rows: &[SandboxUsageInfo]) -> &SandboxUsageInfo {
    assert_eq!(rows.len(), 1, "expected one sandbox, got {rows:?}");
    &rows[0]
}

fn assert_cold(row: &SandboxUsageInfo, vm_id: &str) {
    assert_eq!(row.sandbox_id, SANDBOX);
    assert_eq!(row.pod_uid.as_deref(), Some("uid-usage-sb"));
    assert_eq!(row.vm_id, vm_id);
    assert_eq!(row.state, SandboxRunState::Running);
    assert_eq!(
        row.shared_memory_bytes, 0,
        "cold boot is not a keyframe: {row:?}"
    );
    assert!(
        row.private_memory_bytes > 0,
        "cold boot RSS is zero: {row:?}"
    );
    assert!(
        row.private_memory_bytes <= MEMORY_BYTES,
        "private memory exceeds the guest: {row:?}"
    );
    assert!(row.cpu_time_ns > 0, "vCPU time is zero: {row:?}");
}

fn exec_true(ep: &AgentEndpoint) {
    let mut agent = AgentClient::connect_endpoint(ep, Duration::from_secs(90))
        .unwrap_or_else(|err| panic!("connect agent {ep:?}: {err}"));
    // `true` is a busybox applet, not a file on PATH.
    let out = agent.exec(&["sh", "-c", "true"]).expect("agent exec");
    assert_eq!(out.exit_code, 0, "true failed: {}", out.stderr);
}

#[test]
fn test_sandbox_usage_reports_memory_cpu_and_state() {
    let snaps = SnapRoot::new("native");
    let guard = spawn_daemon("native", &snaps);

    assert!(
        usage(&guard, None, None).is_empty(),
        "a fresh daemon has no sandboxes"
    );
    let both = error_of(
        &guard,
        &Request::Usage {
            sandbox_id: Some(SANDBOX.to_string()),
            pod_uid: Some("uid-usage-sb".to_string()),
        },
    );
    assert!(both.contains("exactly one"), "{both}");
    let missing = error_of(
        &guard,
        &Request::Usage {
            sandbox_id: Some(SANDBOX.to_string()),
            pod_uid: None,
        },
    );
    assert!(missing.contains("no such sandbox"), "{missing}");

    let (vm_id, endpoint) = match call(
        &guard,
        &Request::CreateVm {
            config: VmConfig {
                memory_mb: 256,
                backend: Backend::Native,
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: Some("uid-usage-sb".to_string()),
                pod_namespace: Some("labs".into()),
                ..VmConfig::default()
            },
        },
    ) {
        Response::VmCreated {
            vm_id,
            agent_endpoint: Some(ep),
            ..
        } => (vm_id, ep),
        other => panic!("create_vm: {other:?}"),
    };
    exec_true(&endpoint);

    let cold = one(&usage(&guard, Some(SANDBOX), None)).clone();
    assert_cold(&cold, &vm_id);
    let by_pod = one(&usage(&guard, None, Some("uid-usage-sb"))).clone();
    assert_eq!(by_pod.sandbox_id, cold.sandbox_id);
    assert_eq!(by_pod.vm_id, cold.vm_id);
    assert_eq!(by_pod.state, SandboxRunState::Running);
    assert_eq!(by_pod.shared_memory_bytes, 0);
    assert!(by_pod.private_memory_bytes > 0);
    assert!(by_pod.cpu_time_ns > 0);
    assert_eq!(one(&usage(&guard, None, None)).sandbox_id, SANDBOX);

    // `sandbox_pause` asks the apiserver for this pod UID's probes.
    // This VM was created on the control socket, so pause it directly.
    // `usage` still reports paused: the guest vCPUs are stopped.
    match call(
        &guard,
        &Request::PauseVm {
            vm_id: vm_id.clone(),
        },
    ) {
        Response::Ok => {}
        other => panic!("pause_vm: {other:?}"),
    }
    let paused = one(&usage(&guard, Some(SANDBOX), None)).clone();
    assert_eq!(paused.state, SandboxRunState::Paused, "{paused:?}");
    assert!(
        paused.cpu_time_ns >= cold.cpu_time_ns,
        "cpu went backwards across pause: cold {} paused {}",
        cold.cpu_time_ns,
        paused.cpu_time_ns
    );
    assert_eq!(paused.shared_memory_bytes, 0);

    match call(
        &guard,
        &Request::SandboxResume {
            sandbox_id: None,
            pod_uid: Some("uid-usage-sb".to_string()),
        },
    ) {
        Response::SandboxState { frozen: false, .. } => {}
        other => panic!("sandbox_resume: {other:?}"),
    }
    assert_eq!(
        one(&usage(&guard, Some(SANDBOX), None)).state,
        SandboxRunState::Running
    );

    match call(
        &guard,
        &Request::SandboxSnapshot {
            sandbox_id: Some(SANDBOX.to_string()),
            pod_uid: None,
            name: "usage-kf".to_string(),
            labels: BTreeMap::new(),
            if_name_exists: None,
        },
    ) {
        Response::SnapshotTaken { .. } => {}
        other => panic!("sandbox_snapshot: {other:?}"),
    }
    exec_true(&endpoint);
    let keyed = one(&usage(&guard, Some(SANDBOX), None)).clone();
    assert_eq!(keyed.state, SandboxRunState::Running, "{keyed:?}");
    assert!(
        keyed.shared_memory_bytes > 0,
        "keyframe mapping reported no shared memory: {keyed:?}"
    );
    let resident = keyed
        .private_memory_bytes
        .saturating_add(keyed.shared_memory_bytes);
    assert!(resident > 0, "{keyed:?}");
    assert!(
        resident <= MEMORY_BYTES,
        "resident memory exceeds the guest: {keyed:?}"
    );
    assert!(keyed.cpu_time_ns > 0, "{keyed:?}");

    assert!(matches!(
        call(
            &guard,
            &Request::StopVm {
                vm_id: vm_id.clone(),
            },
        ),
        Response::Ok
    ));
}
