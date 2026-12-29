//! Firecracker stays restorable across a k7d upgrade.
//! The first tests cover the restore after an upgrade. The others cover
//! revocation: the installer and `k7d firecracker gc` (the refuse and
//! remove cases that need a real binary or the CLI).
//!
//! 0.11.0 writes three artefacts with a guest-memory marker, all stamped
//! `v1.18.0`. A build whose pin is the test release `v1.18.9` (the v1.18.0
//! binary with its version string patched — no upstream release is newer
//! than v1.18.0) restores each of them with the v1.18.0 binary. The marker
//! is unchanged. A new cold boot uses `v1.18.9`.
//!
//! An FC tree point lives in the jail and dies with the process, so the
//! durable tree-point artefact is `prepare_fork_source` followed by
//! `tree_suspend`: the export is the memory of that VM, including the
//! value written before the point. The second tree is a suspend with no
//! prepare. The third is a sandbox snapshot.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use k7d::api::AgentClient;
use k7d::control::{Client, NetConfig, Request, Response, TreeBudget, VmConfig};
use k7d::guest::{AgentEndpoint, Backend};

const OLD_K7D: &str = "852fd04e71f8d002a477dd8fc0c8d346b76cd087";
const OLD_TGZ_SHA: &str = "1c7f38b3491f63645164c93f46c1ca8e487470ee5ab82958170d60941bc738a4";
const OLD_FC: &str = "v1.18.0";
const TEST_PIN: &str = "v1.18.9";
const V1162: &str = "v1.16.2";
const V1162_URL: &str = "https://github.com/firecracker-microvm/firecracker/releases/download/v1.16.2/firecracker-v1.16.2-x86_64.tgz";
const V1162_TGZ_SHA: &str = "32e3cdcd4081f91fe2b024a266f57dcb3b4e5fec5033e0cb22467ad7f7820bda";
const V1162_FC_SHA: &str = "8227875ceda44177a4d501052dae4a2f9d7837362f5399f02cf0748e68418377";
const V1162_JAIL_SHA: &str = "99832d2270741af67ffacd46da716b4b016338541af5a742907ab965b2e9ac9e";
const LIB: &str = "/usr/local/lib/k7d/firecracker";
const MARKER: &str = "/tmp/k7-marker";

struct Roots {
    socket: PathBuf,
    tree: PathBuf,
    snap: PathBuf,
    sandbox: PathBuf,
}

struct Daemon {
    child: Child,
    socket: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let pid = self.child.id();
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
    }
}

fn workspace(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join(rel)
}

fn sha256_file(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .unwrap_or_else(|e| panic!("sha256sum {}: {e}", path.display()));
    assert!(
        out.status.success(),
        "sha256sum {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}

fn call(socket: &Path, req: &Request) -> Response {
    let mut client = Client::connect(&socket.to_string_lossy()).expect("connect");
    client.call(req).expect("control call")
}

fn sh(ep: &AgentEndpoint, script: &str) -> String {
    let mut agent = AgentClient::connect_endpoint(ep, Duration::from_secs(90))
        .unwrap_or_else(|e| panic!("connect {ep:?}: {e}"));
    let out = agent
        .exec(&["sh", "-c", script])
        .unwrap_or_else(|e| panic!("exec {script:?}: {e}"));
    assert_eq!(out.exit_code, 0, "{script:?}: {}{}", out.stdout, out.stderr);
    out.stdout.trim().to_string()
}

fn budget() -> TreeBudget {
    TreeBudget {
        max_live_vms: 8,
        max_live_ram_bytes: u64::MAX,
        max_disk_bytes: u64::MAX,
        max_chain_depth: 4,
    }
}

fn fc_config() -> VmConfig {
    VmConfig {
        memory_mb: 256,
        vcpus: 1,
        backend: Backend::Firecracker,
        ..VmConfig::default()
    }
}

/// 0.11.0 `k7d`. Prefer a tarball whose sha256 is the release digest.
/// Otherwise build commit `OLD_K7D` when this machine has that git
/// object. The result is cached under `/var/cache/k7d`.
fn k7d_011() -> PathBuf {
    if let Ok(path) = std::env::var("K7_V011_K7D") {
        let path = PathBuf::from(path);
        assert!(
            path.is_file(),
            "K7_V011_K7D {} is not a file",
            path.display()
        );
        return path;
    }
    let cached = PathBuf::from("/var/cache/k7d/k7d-0.11.0/k7d");
    if cached.is_file() {
        return cached;
    }
    if let Some(bin) = extract_tarball() {
        return bin;
    }
    build_011(&cached)
}

fn tarball_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(path) = std::env::var("K7_V011_TGZ") {
        out.push(PathBuf::from(path));
    }
    for dir in [
        "/var/cache/k7d",
        "/root/k7d/dist",
        "/root/k7d-release",
        "/tmp",
    ] {
        let dir = PathBuf::from(dir);
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let name = ent.file_name();
            let name = name.to_string_lossy();
            if name.contains("0.11.0") && name.ends_with(".tar.gz") {
                out.push(ent.path());
            }
        }
    }
    out
}

fn extract_tarball() -> Option<PathBuf> {
    for tgz in tarball_candidates() {
        if !tgz.is_file() {
            continue;
        }
        let got = sha256_file(&tgz);
        if got != OLD_TGZ_SHA {
            eprintln!(
                "skipping {} (sha256 {got}, want {OLD_TGZ_SHA})",
                tgz.display()
            );
            continue;
        }
        let dest = PathBuf::from("/var/cache/k7d/k7d-0.11.0");
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(&dest).expect("cache dir");
        let status = Command::new("tar")
            .args(["-xzf"])
            .arg(&tgz)
            .arg("-C")
            .arg(&dest)
            .status()
            .expect("tar");
        assert!(status.success(), "tar {} failed", tgz.display());
        let bin = find_named(&dest, "k7d");
        assert!(bin.is_file(), "tarball {} has no k7d binary", tgz.display());
        return Some(bin);
    }
    None
}

fn find_named(dir: &Path, name: &str) -> PathBuf {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|s| s.to_str()) == Some(name) {
                return path;
            }
        }
    }
    PathBuf::new()
}

fn build_011(cached: &Path) -> PathBuf {
    let repo = workspace("");
    let git = repo.join(".git");
    assert!(
        git.exists(),
        "no 0.11.0 tarball (sha256 {OLD_TGZ_SHA}) and {} has no .git to build {OLD_K7D}. \
         Place the tarball at $K7_V011_TGZ or the binary at $K7_V011_K7D.",
        repo.display()
    );
    let src = PathBuf::from("/var/cache/k7d/src-0.11.0");
    if src.join(".git").exists() {
        let _ = Command::new("git")
            .args(["worktree", "remove", "--force"])
            .arg(&src)
            .current_dir(&repo)
            .status();
    }
    let _ = std::fs::remove_dir_all(&src);
    let status = Command::new("git")
        .args(["worktree", "add", "--detach"])
        .arg(&src)
        .arg(OLD_K7D)
        .current_dir(&repo)
        .status()
        .expect("git worktree");
    assert!(status.success(), "git worktree add {OLD_K7D} failed");
    let status = Command::new("cargo")
        .args(["build", "--release", "-p", "k7d", "--bin", "k7d"])
        .current_dir(&src)
        .status()
        .expect("cargo build 0.11.0");
    assert!(status.success(), "cargo build of {OLD_K7D} failed");
    let built = src.join("target/release/k7d");
    std::fs::create_dir_all(cached.parent().expect("parent")).unwrap();
    std::fs::copy(&built, cached).expect("cache the 0.11.0 binary");
    cached.to_path_buf()
}

fn patch_test_pin(bytes: &mut [u8]) {
    let needle = b"1.18.0";
    let mut hits = Vec::new();
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            hits.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    let real: Vec<usize> = hits
        .into_iter()
        .filter(|off| {
            let start = off.saturating_sub(16);
            !bytes[start..*off].ends_with(b"rs-")
        })
        .collect();
    assert_eq!(
        real.len(),
        1,
        "expected one Firecracker version constant, found {real:?}"
    );
    let off = real[0];
    bytes[off..off + needle.len()].copy_from_slice(b"1.18.9");
}

fn install_test_pin(dest_root: &Path) -> PathBuf {
    let src_dir = PathBuf::from(LIB).join(OLD_FC);
    let mut bytes = std::fs::read(src_dir.join("firecracker")).expect("read v1.18.0 firecracker");
    patch_test_pin(&mut bytes);
    let dest = dest_root.join(TEST_PIN);
    assert!(
        dest.starts_with(dest_root),
        "the patched binary must stay under the test directory"
    );
    let leaked = PathBuf::from(LIB).join(TEST_PIN);
    if leaked.exists() {
        std::fs::remove_dir_all(&leaked).expect("remove a leftover test pin from the version root");
    }
    assert!(
        !leaked.exists(),
        "the test pin must not be installed into {LIB}"
    );
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::create_dir_all(&dest).unwrap();
    let fc = dest.join("firecracker");
    std::fs::write(&fc, &bytes).unwrap();
    chmod(&fc);
    let jail = dest.join("jailer");
    std::fs::copy(src_dir.join("jailer"), &jail).unwrap();
    chmod(&jail);
    let pins = format!(
        "FIRECRACKER_VERSION={TEST_PIN}\nFIRECRACKER_SHA256={}\nJAILER_SHA256={}\n",
        sha256_file(&fc),
        sha256_file(&jail)
    );
    std::fs::write(dest.join("pins.env"), pins).unwrap();
    let out = Command::new(&fc)
        .arg("--version")
        .output()
        .expect("test pin --version");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("Firecracker v1.18.9"),
        "test pin reports {text:?} status {}",
        out.status
    );
    dest
}

fn chmod(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

fn fc_exes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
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
        let path = PathBuf::from(format!("/proc/{pid}/exe"));
        if !path.exists() {
            continue;
        }
        out.push((pid, sha256_file(&path)));
    }
    out
}

fn new_exe_shas(before: &BTreeSet<u32>) -> Vec<String> {
    fc_exes()
        .into_iter()
        .filter(|(pid, _)| !before.contains(pid))
        .map(|(_, sha)| sha)
        .collect()
}

fn pids() -> BTreeSet<u32> {
    fc_exes().into_iter().map(|(pid, _)| pid).collect()
}

fn assert_sha(shas: &[String], want: &str, what: &str) {
    assert!(!shas.is_empty(), "{what}: no new firecracker process");
    for sha in shas {
        assert_eq!(sha, want, "{what}: firecracker exe hash");
    }
}

fn fc_stamps(tree_root: &Path, tree_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![tree_root.join(tree_id)];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|s| s.to_str()) == Some("fc.json") {
                let text = std::fs::read_to_string(&path).expect("fc.json");
                out.push(json_string(&text, "firecracker_version"));
            }
        }
    }
    out
}

fn spawn_daemon(bin: &Path, roots: &Roots, pin: Option<&str>, versions: Option<&Path>) -> Daemon {
    let kernel = workspace("guest/kernel/vmlinux");
    let initrd = workspace("guest/rootfs/initramfs.cpio.gz");
    assert!(
        kernel.is_file() && initrd.is_file(),
        "guest artifacts missing"
    );
    let mut cmd = Command::new(bin);
    cmd.arg("--socket")
        .arg(&roots.socket)
        .env("RUST_LOG", "info")
        .env("K7D_KERNEL", &kernel)
        .env("K7D_INITRD", &initrd)
        .env("K7D_TREE_ROOT", &roots.tree)
        .env("K7D_SNAPSHOT_ROOT", &roots.snap)
        .env("K7D_SANDBOX_ROOT", &roots.sandbox)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(pin) = pin {
        cmd.env("K7D_FC_PINNED_VERSION", pin);
    }
    if let Some(dir) = versions {
        cmd.env("K7D_FC_VERSIONS_DIR", dir);
    }
    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {}: {e}", bin.display()));
    let mut daemon = Daemon {
        child,
        socket: roots.socket.clone(),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(mut client) = Client::connect(&roots.socket.to_string_lossy()) {
            if let Ok(Response::Pong { .. }) = client.call(&Request::Ping) {
                return daemon;
            }
        }
        assert!(
            Instant::now() < deadline,
            "daemon {} did not answer ping",
            bin.display()
        );
        if let Ok(Some(status)) = daemon.child.try_wait() {
            panic!("daemon {} exited {status}", bin.display());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn create_tree(socket: &Path, tag: &str) -> (String, AgentEndpoint) {
    match call(
        socket,
        &Request::TreeCreateCluster {
            ksm: false,
            vm_count: 1,
            config: fc_config(),
            budget: Some(budget()),
            tree_id: Some(common::unique_name(&format!("fcver-{tag}"))),
            egress: None,
            dilation_policy: None,
            dilation_config: None,
        },
    ) {
        Response::TreeCreated {
            tree_id,
            mut agent_endpoints,
            ..
        } => {
            assert_eq!(agent_endpoints.len(), 1);
            (tree_id, agent_endpoints.remove(0))
        }
        other => panic!("tree_create_cluster: {other:?}"),
    }
}

fn write_marker(ep: &AgentEndpoint, value: &str) {
    assert_eq!(sh(ep, &format!("echo {value} > {MARKER}")), "");
    assert_eq!(sh(ep, &format!("cat {MARKER}")), value);
}

fn resume(socket: &Path, tree_id: &str) -> AgentEndpoint {
    match call(
        socket,
        &Request::TreeResume {
            tree_id: tree_id.to_string(),
            node_id: "root".into(),
            clock: k7d::fork::ClockMode::Wall,
        },
    ) {
        Response::TreeResumed {
            mut agent_endpoints,
            ..
        } => {
            assert_eq!(agent_endpoints.len(), 1, "{tree_id}");
            agent_endpoints.remove(0)
        }
        other => panic!("tree_resume {tree_id}: {other:?}"),
    }
}

/// The upgrade. One test, because each artefact is a booted microVM.
#[test]
fn fc_upgrade_restores_on_the_old_firecracker() {
    let _ = env_logger::builder().is_test(true).try_init();
    let pinned = common::ensure_firecracker_installed();
    assert_eq!(pinned, OLD_FC, "the product pin stays {OLD_FC}");
    let old_bin = PathBuf::from(LIB).join(OLD_FC).join("firecracker");
    let old_sha = sha256_file(&old_bin);
    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("k7d-fcver-{pid}"));
    let _base_cleanup = RemoveDir(base.clone());
    let versions = base.join("versions");
    std::fs::create_dir_all(&versions).unwrap();
    std::os::unix::fs::symlink(PathBuf::from(LIB).join(OLD_FC), versions.join(OLD_FC))
        .expect("link the real pin into the test version root");
    let test_pin_dir = install_test_pin(&versions);
    let _remove_pin = RemoveDir(test_pin_dir.clone());
    assert!(
        !PathBuf::from(LIB).join(TEST_PIN).exists(),
        "patched Firecracker was installed outside the test directory"
    );
    let pin_sha = sha256_file(&test_pin_dir.join("firecracker"));
    assert_ne!(old_sha, pin_sha, "the test pin must not be byte-identical");
    let roots = Roots {
        socket: base.join("k7d.sock"),
        tree: base.join("trees"),
        snap: base.join("snaps"),
        sandbox: base.join("sandboxes"),
    };
    for dir in [&roots.tree, &roots.snap, &roots.sandbox] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let old = k7d_011();
    eprintln!("0.11.0 k7d: {}", old.display());

    let (tree_point, tree_suspend, snap_id) = {
        let daemon = spawn_daemon(&old, &roots, None, None);
        let (point_id, ep) = create_tree(&daemon.socket, "point");
        write_marker(&ep, "tree-point");
        match call(
            &daemon.socket,
            &Request::TreePrepareForkSource {
                tree_id: point_id.clone(),
                node_id: "root".into(),
                refresh: false,
            },
        ) {
            Response::TreePrepared { .. } => {}
            other => panic!("prepare_fork_source: {other:?}"),
        }
        assert!(matches!(
            call(
                &daemon.socket,
                &Request::TreeSuspend {
                    tree_id: point_id.clone(),
                    node_id: "root".into(),
                },
            ),
            Response::Ok
        ));
        let stamps = fc_stamps(&roots.tree, &point_id);
        assert!(
            stamps.iter().any(|s| s == OLD_FC),
            "tree point stamp {stamps:?}"
        );

        let (sus_id, ep) = create_tree(&daemon.socket, "sus");
        write_marker(&ep, "suspended");
        assert!(matches!(
            call(
                &daemon.socket,
                &Request::TreeSuspend {
                    tree_id: sus_id.clone(),
                    node_id: "root".into(),
                },
            ),
            Response::Ok
        ));
        let stamps = fc_stamps(&roots.tree, &sus_id);
        assert!(
            stamps.iter().any(|s| s == OLD_FC),
            "suspend stamp {stamps:?}"
        );

        let sandbox = format!("sb-fcver-{pid}");
        let (_, ep) = match call(
            &daemon.socket,
            &Request::CreateVm {
                config: VmConfig {
                    sandbox_id: Some(sandbox.clone()),
                    pod_uid: Some(format!("uid-{sandbox}")),
                    pod_namespace: Some("labs".into()),
                    network: Some(NetConfig {
                        cluster_id: format!("fcv{pid}"),
                        vm_index: None,
                        pod_netns: None,
                    }),
                    ..fc_config()
                },
            },
        ) {
            Response::VmCreated {
                agent_endpoint: Some(ep),
                ..
            } => (sandbox.clone(), ep),
            other => panic!("create sandbox vm: {other:?}"),
        };
        write_marker(&ep, "sandbox");
        let snap_id = match call(
            &daemon.socket,
            &Request::SandboxSnapshot {
                sandbox_id: Some(sandbox),
                pod_uid: None,
                name: "pre-upgrade".into(),
                labels: std::collections::BTreeMap::new(),
                if_name_exists: None,
            },
        ) {
            Response::SnapshotTaken { snapshot_id, .. } => snapshot_id,
            other => panic!("sandbox_snapshot: {other:?}"),
        };
        note_snapshot_editor(&roots);
        drop(daemon);
        (point_id, sus_id, snap_id)
    };

    let new_bin = PathBuf::from(env!("CARGO_BIN_EXE_k7d"));
    let daemon = spawn_daemon(&new_bin, &roots, Some(TEST_PIN), Some(&versions));

    let before = pids();
    let ep = resume(&daemon.socket, &tree_point);
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "tree-point");
    assert_sha(&new_exe_shas(&before), &old_sha, "tree point resume");

    let before = pids();
    let child = match call(
        &daemon.socket,
        &Request::TreeFork {
            tree_id: tree_point.clone(),
            source_id: "root".into(),
            label: "heir".into(),
            dilation: None,
            dilation_policy: None,
            dilation_config: None,
        },
    ) {
        Response::TreeForked {
            node_id,
            mut agent_endpoints,
            ..
        } => {
            assert_eq!(agent_endpoints.len(), 1);
            (node_id, agent_endpoints.remove(0))
        }
        other => panic!("tree_fork: {other:?}"),
    };
    assert_eq!(sh(&child.1, &format!("cat {MARKER}")), "tree-point");
    assert_sha(&new_exe_shas(&before), &old_sha, "live fork of restored VM");
    assert!(matches!(
        call(
            &daemon.socket,
            &Request::TreeSuspend {
                tree_id: tree_point.clone(),
                node_id: child.0.clone(),
            },
        ),
        Response::Ok
    ));
    let stamps = fc_stamps(&roots.tree, &tree_point);
    assert!(
        stamps.iter().any(|s| s == OLD_FC),
        "fork snapshot must stay on {OLD_FC}, stamps {stamps:?}"
    );
    assert!(
        !stamps.iter().any(|s| s == TEST_PIN),
        "fork snapshot stamped with the test pin: {stamps:?}"
    );

    let before = pids();
    let ep = resume(&daemon.socket, &tree_suspend);
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "suspended");
    assert_sha(&new_exe_shas(&before), &old_sha, "suspend resume");

    let before = pids();
    let ep = match call(
        &daemon.socket,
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
            agent_endpoint: Some(ep),
            ..
        } => ep,
        other => panic!("fork snapshot: {other:?}"),
    };
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "sandbox");
    assert_sha(&new_exe_shas(&before), &old_sha, "sandbox snapshot fork");

    let before = pids();
    match call(
        &daemon.socket,
        &Request::CreateVm {
            config: fc_config(),
        },
    ) {
        Response::VmCreated { .. } => {}
        other => panic!("cold boot: {other:?}"),
    }
    assert_sha(&new_exe_shas(&before), &pin_sha, "cold boot");

    assert!(matches!(
        call(
            &daemon.socket,
            &Request::TreeSuspend {
                tree_id: tree_suspend.clone(),
                node_id: "root".into(),
            },
        ),
        Response::Ok
    ));
    drop(daemon);

    let aside = PathBuf::from(format!("{LIB}/{OLD_FC}.aside-{pid}"));
    std::fs::rename(PathBuf::from(LIB).join(OLD_FC), &aside).expect("hide v1.18.0");
    let hidden = scopeguard_restore(&aside);
    let daemon = spawn_daemon(&new_bin, &roots, Some(TEST_PIN), Some(&versions));
    let msg = match call(
        &daemon.socket,
        &Request::TreeResume {
            tree_id: tree_suspend,
            node_id: "root".into(),
            clock: k7d::fork::ClockMode::Wall,
        },
    ) {
        Response::Error { message } => message,
        other => panic!("missing version must be refused, got {other:?}"),
    };
    assert!(
        msg.contains(&format!("install.sh --firecracker {OLD_FC}")),
        "{msg}"
    );
    drop(daemon);
    drop(hidden);
    let _ = std::fs::remove_dir_all(&test_pin_dir);
}

/// `guest/fc` is what ships. The patched `v1.18.9` binary exists only
/// under a test directory, never in these files.
#[test]
fn the_test_pin_is_absent_from_shipped_firecracker_files() {
    let dir = workspace("guest/fc");
    let mut saw_pins = false;
    let mut saw_known = false;
    for ent in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let ent = ent.unwrap();
        let path = ent.path();
        if !path.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "pins.env" {
            saw_pins = true;
        }
        if name == "fc-known.env" {
            saw_known = true;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(TEST_PIN) && !text.contains("1.18.9"),
            "{} lists the test pin",
            path.display()
        );
    }
    assert!(saw_pins, "guest/fc/pins.env is missing");
    if saw_known {
        let text = std::fs::read_to_string(dir.join("fc-known.env")).unwrap();
        assert!(
            !text.contains(TEST_PIN),
            "guest/fc/fc-known.env lists {TEST_PIN}"
        );
    }
}

/// `fc-known.env` is the shipped catalog. Exactly the two pins, and
/// each listed tarball digest is the upstream file. The test pin is
/// not a line in it.
#[test]
fn fc_known_lists_exactly_the_two_pins_and_matches_the_upstream_tarballs() {
    let text =
        std::fs::read_to_string(workspace("guest/fc/fc-known.env")).expect("guest/fc/fc-known.env");
    assert!(
        !text.contains(TEST_PIN) && !text.contains("1.18.9"),
        "fc-known.env lists the test pin"
    );
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(cols.len(), 5, "{line}");
        rows.push((
            cols[0].to_string(),
            cols[1].to_string(),
            cols[2].to_string(),
        ));
    }
    let versions: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    assert_eq!(
        versions,
        ["v1.16.2", "v1.18.0"],
        "fc-known.env must list exactly these two versions"
    );
    for (ver, url, sha) in &rows {
        let tgz = cached_release(ver, url, sha);
        assert_eq!(sha256_file(&tgz), *sha, "{ver} tarball digest");
    }
}

fn cached_release(ver: &str, url: &str, sha: &str) -> PathBuf {
    let dest = PathBuf::from(format!(
        "/var/cache/k7d-firecracker/firecracker-{ver}-x86_64.tgz"
    ));
    if dest.is_file() && sha256_file(&dest) == sha {
        return dest;
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let partial = dest.with_extension("partial");
    let status = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&partial)
        .arg(url)
        .status()
        .unwrap_or_else(|e| panic!("curl {url}: {e}"));
    assert!(status.success(), "download {url}");
    let got = sha256_file(&partial);
    assert_eq!(
        got, *sha,
        "{ver} listed digest does not match the upstream tarball"
    );
    std::fs::rename(&partial, &dest).unwrap();
    dest
}

/// The upgrade users make: v1.16.2 is the default, it writes the three
/// artefacts, then the default becomes v1.18.0 and all three restore
/// on the v1.16.2 binary. The formats differ. The compile-time pin
/// stays v1.18.0; `K7D_FC_PINNED_VERSION` is the default for the first
/// daemon.
#[test]
fn fc_v1_16_2_snapshots_restore_after_the_pin_moves_to_v1_18_0() {
    let _ = env_logger::builder().is_test(true).try_init();
    let pinned = common::ensure_firecracker_installed();
    assert_eq!(pinned, OLD_FC, "the product pin stays {OLD_FC}");
    let pin_sha = sha256_file(&PathBuf::from(LIB).join(OLD_FC).join("firecracker"));

    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("k7d-fc1162-{pid}"));
    let _base_cleanup = RemoveDir(base.clone());
    let versions = base.join("versions");
    std::fs::create_dir_all(&versions).unwrap();
    std::os::unix::fs::symlink(PathBuf::from(LIB).join(OLD_FC), versions.join(OLD_FC)).unwrap();
    let editor = place_v1162(&versions);
    let writer_sha = sha256_file(&versions.join(V1162).join("firecracker"));
    assert_eq!(writer_sha, V1162_FC_SHA, "v1.16.2 firecracker digest");
    assert_ne!(writer_sha, pin_sha);

    let roots = Roots {
        socket: base.join("k7d.sock"),
        tree: base.join("trees"),
        snap: base.join("snaps"),
        sandbox: base.join("sandboxes"),
    };
    for dir in [&roots.tree, &roots.snap, &roots.sandbox] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_k7d"));

    let (tree_point, tree_suspend, snap_id) = {
        let daemon = spawn_daemon(&bin, &roots, Some(V1162), Some(&versions));
        let (point_id, sus_id, snap_id) = write_three(&daemon.socket, "1162");
        for (id, what) in [(&point_id, "tree point"), (&sus_id, "suspend")] {
            let stamps = fc_stamps(&roots.tree, id);
            assert!(stamps.iter().any(|s| s == V1162), "{what} stamp {stamps:?}");
        }
        let vmstate = find_file_containing(&roots.tree, "vmstate")
            .unwrap_or_else(|| panic!("no vmstate under {}", roots.tree.display()));
        let printed = vmstate_version(&editor, &vmstate);
        eprintln!("snapshot-editor info-vmstate version ({V1162}): {printed}");
        std::fs::write("/tmp/k7d-vmstate-v1.16.2.txt", &printed).unwrap();
        assert!(
            printed.starts_with('v'),
            "snapshot-editor printed {printed:?}"
        );
        drop(daemon);
        (point_id, sus_id, snap_id)
    };

    let daemon = spawn_daemon(&bin, &roots, None, Some(&versions));
    let before = pids();
    let ep = resume(&daemon.socket, &tree_point);
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "tree-point");
    assert_sha(&new_exe_shas(&before), &writer_sha, "tree point resume");

    let before = pids();
    let ep = resume(&daemon.socket, &tree_suspend);
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "suspended");
    assert_sha(&new_exe_shas(&before), &writer_sha, "suspend resume");

    let before = pids();
    let ep = match call(
        &daemon.socket,
        &Request::ForkVm {
            vm_id: None,
            snapshot_id: Some(snap_id),
            sandbox_id: None,
            pod_uid: None,
            pod_namespace: None,
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            agent_endpoint: Some(ep),
            ..
        } => ep,
        other => panic!("fork snapshot: {other:?}"),
    };
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "sandbox");
    assert_sha(&new_exe_shas(&before), &writer_sha, "sandbox snapshot fork");

    let before = pids();
    match call(
        &daemon.socket,
        &Request::CreateVm {
            config: fc_config(),
        },
    ) {
        Response::VmCreated { .. } => {}
        other => panic!("cold boot: {other:?}"),
    }
    assert_sha(&new_exe_shas(&before), &pin_sha, "cold boot on v1.18.0");
    drop(daemon);
}

fn write_three(socket: &Path, tag: &str) -> (String, String, String) {
    let (point_id, ep) = create_tree(socket, &format!("{tag}-point"));
    write_marker(&ep, "tree-point");
    match call(
        socket,
        &Request::TreePrepareForkSource {
            tree_id: point_id.clone(),
            node_id: "root".into(),
            refresh: false,
        },
    ) {
        Response::TreePrepared { .. } => {}
        other => panic!("prepare_fork_source: {other:?}"),
    }
    assert!(matches!(
        call(
            socket,
            &Request::TreeSuspend {
                tree_id: point_id.clone(),
                node_id: "root".into(),
            },
        ),
        Response::Ok
    ));
    let (sus_id, ep) = create_tree(socket, &format!("{tag}-sus"));
    write_marker(&ep, "suspended");
    assert!(matches!(
        call(
            socket,
            &Request::TreeSuspend {
                tree_id: sus_id.clone(),
                node_id: "root".into(),
            },
        ),
        Response::Ok
    ));
    let sandbox = format!("sb-{tag}-{}", std::process::id());
    let ep = match call(
        socket,
        &Request::CreateVm {
            config: VmConfig {
                sandbox_id: Some(sandbox.clone()),
                pod_uid: Some(format!("uid-{sandbox}")),
                pod_namespace: Some("labs".into()),
                network: Some(NetConfig {
                    cluster_id: format!("fc{tag}{}", std::process::id()),
                    vm_index: None,
                    pod_netns: None,
                }),
                ..fc_config()
            },
        },
    ) {
        Response::VmCreated {
            agent_endpoint: Some(ep),
            ..
        } => ep,
        other => panic!("create sandbox vm: {other:?}"),
    };
    write_marker(&ep, "sandbox");
    let snap_id = match call(
        socket,
        &Request::SandboxSnapshot {
            sandbox_id: Some(sandbox),
            pod_uid: None,
            name: "pre-move".into(),
            labels: std::collections::BTreeMap::new(),
            if_name_exists: None,
        },
    ) {
        Response::SnapshotTaken { snapshot_id, .. } => snapshot_id,
        other => panic!("sandbox_snapshot: {other:?}"),
    };
    (point_id, sus_id, snap_id)
}

fn place_v1162(versions: &Path) -> PathBuf {
    let tgz = v1162_tarball();
    let live = PathBuf::from(LIB).join(V1162).join("firecracker");
    let dest = versions.join(V1162);
    if live.is_file() && sha256_file(&live) == V1162_FC_SHA {
        std::os::unix::fs::symlink(PathBuf::from(LIB).join(V1162), &dest).unwrap();
    } else {
        unpack_v1162(&tgz, &dest);
    }
    snapshot_editor_from(&tgz, versions)
}

fn v1162_tarball() -> PathBuf {
    let dest = PathBuf::from(format!(
        "/var/cache/k7d-firecracker/firecracker-{V1162}-x86_64.tgz"
    ));
    if dest.is_file() && sha256_file(&dest) == V1162_TGZ_SHA {
        return dest;
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let partial = dest.with_extension("partial");
    let status = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&partial)
        .arg(V1162_URL)
        .status()
        .expect("curl v1.16.2");
    assert!(status.success(), "download {V1162_URL}");
    assert_eq!(sha256_file(&partial), V1162_TGZ_SHA, "v1.16.2 tarball");
    std::fs::rename(&partial, &dest).unwrap();
    dest
}

fn unpack_v1162(tgz: &Path, dest: &Path) {
    let unpack = dest.with_file_name(format!("{V1162}-src"));
    let _ = std::fs::remove_dir_all(&unpack);
    std::fs::create_dir_all(&unpack).unwrap();
    let status = Command::new("tar")
        .args(["-xzf"])
        .arg(tgz)
        .arg("-C")
        .arg(&unpack)
        .status()
        .expect("tar");
    assert!(status.success(), "tar {}", tgz.display());
    let fc_src = find_named(&unpack, &format!("firecracker-{V1162}-x86_64"));
    let jail_src = find_named(&unpack, &format!("jailer-{V1162}-x86_64"));
    assert!(fc_src.is_file() && jail_src.is_file(), "tarball layout");
    std::fs::create_dir_all(dest).unwrap();
    std::fs::copy(&fc_src, dest.join("firecracker")).unwrap();
    std::fs::copy(&jail_src, dest.join("jailer")).unwrap();
    chmod(&dest.join("firecracker"));
    chmod(&dest.join("jailer"));
    assert_eq!(sha256_file(&dest.join("firecracker")), V1162_FC_SHA);
    assert_eq!(sha256_file(&dest.join("jailer")), V1162_JAIL_SHA);
    let pins = format!(
        "FIRECRACKER_VERSION={V1162}\nFIRECRACKER_SHA256={V1162_FC_SHA}\nJAILER_SHA256={V1162_JAIL_SHA}\n"
    );
    std::fs::write(dest.join("pins.env"), pins).unwrap();
}

fn snapshot_editor_from(tgz: &Path, dest_root: &Path) -> PathBuf {
    let unpack = dest_root.join("editor-src");
    std::fs::create_dir_all(&unpack).unwrap();
    let member = format!("release-{V1162}-x86_64/snapshot-editor-{V1162}-x86_64");
    let status = Command::new("tar")
        .args(["-xzf"])
        .arg(tgz)
        .arg("-C")
        .arg(&unpack)
        .arg(&member)
        .status()
        .expect("tar snapshot-editor");
    assert!(status.success(), "extract snapshot-editor");
    let bin = unpack.join(&member);
    assert!(bin.is_file(), "missing {member}");
    chmod(&bin);
    bin
}

fn vmstate_version(editor: &Path, vmstate: &Path) -> String {
    let out = Command::new(editor)
        .args([
            "info-vmstate",
            "version",
            "--vmstate-path",
            &vmstate.to_string_lossy(),
        ])
        .output()
        .expect("snapshot-editor");
    assert!(
        out.status.success(),
        "snapshot-editor: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn find_file_containing(dir: &Path, needle: &str) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|name| name.contains(needle))
            {
                return Some(path);
            }
        }
    }
    None
}

fn json_string(text: &str, key: &str) -> String {
    let pat = format!("\"{key}\"");
    let Some(i) = text.find(&pat) else {
        return String::new();
    };
    let rest = &text[i + pat.len()..];
    let Some(q) = rest.find('"') else {
        return String::new();
    };
    let rest = &rest[q + 1..];
    let Some(end) = rest.find('"') else {
        return String::new();
    };
    rest[..end].to_string()
}

struct RemoveDir(PathBuf);

impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Move `aside` back to the version directory when dropped, including
/// on assertion failure.
struct RestoreDir(PathBuf);

fn scopeguard_restore(aside: &Path) -> RestoreDir {
    RestoreDir(aside.to_path_buf())
}

impl Drop for RestoreDir {
    fn drop(&mut self) {
        let dest = PathBuf::from(LIB).join(OLD_FC);
        if self.0.exists() && !dest.exists() {
            let _ = std::fs::rename(&self.0, &dest);
        }
        let pin = PathBuf::from(LIB).join(TEST_PIN);
        let _ = std::fs::remove_dir_all(&pin);
    }
}

fn note_snapshot_editor(roots: &Roots) {
    let Some(editor) = snapshot_editor() else {
        eprintln!("snapshot-editor: not extracted from the Firecracker tarball");
        return;
    };
    let vmstate = find_named(&roots.tree, "vmstate");
    if vmstate.as_os_str().is_empty() {
        eprintln!("snapshot-editor: no vmstate under {}", roots.tree.display());
        return;
    }
    let help = Command::new(&editor).arg("--help").output();
    let version = Command::new(&editor)
        .args([
            "info-vmstate",
            "version",
            "--vmstate-path",
            &vmstate.to_string_lossy(),
        ])
        .output();
    eprintln!("snapshot-editor --help:\n{help:?}");
    eprintln!(
        "snapshot-editor info-vmstate version {}:\n{version:?}",
        vmstate.display()
    );
}

fn snapshot_editor() -> Option<PathBuf> {
    let tgz = PathBuf::from(format!(
        "/var/cache/k7d-firecracker/firecracker-{OLD_FC}-x86_64.tgz"
    ));
    if !tgz.is_file() {
        return None;
    }
    let dest = PathBuf::from("/tmp/k7d-snapshot-editor");
    let _ = std::fs::create_dir_all(&dest);
    let _ = Command::new("tar")
        .args(["-xzf"])
        .arg(&tgz)
        .arg("-C")
        .arg(&dest)
        .arg(format!(
            "release-{OLD_FC}-x86_64/snapshot-editor-{OLD_FC}-x86_64"
        ))
        .status();
    let bin = dest.join(format!(
        "release-{OLD_FC}-x86_64/snapshot-editor-{OLD_FC}-x86_64"
    ));
    bin.is_file().then_some(bin)
}

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "k7d-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn symlink_target(path: &str) -> Option<PathBuf> {
    std::fs::read_link(path).ok()
}

fn ensure_pinned_firecracker() -> PathBuf {
    let dir = PathBuf::from("/usr/local/lib/k7d/firecracker/v1.18.0");
    if dir.join("firecracker").is_file() && dir.join("jailer").is_file() {
        return dir;
    }
    let status = Command::new("bash")
        .arg(workspace("utils/install-firecracker.sh"))
        .status()
        .expect("install-firecracker");
    assert!(status.success(), "utils/install-firecracker.sh failed");
    assert!(dir.join("firecracker").is_file());
    dir
}

#[test]
fn install_firecracker_refuses_a_version_that_is_not_known() {
    let out = Command::new("bash")
        .arg(workspace("packaging/install.sh"))
        .args(["--firecracker", "v9.9.9"])
        .output()
        .expect("install.sh");
    assert!(!out.status.success(), "unknown version was installed");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not listed") && err.contains("v9.9.9"),
        "{err}"
    );
}

#[test]
fn install_firecracker_from_a_directory_does_not_move_the_default() {
    let src = ensure_pinned_firecracker();
    let link_before = symlink_target("/usr/local/bin/firecracker");
    let jail_before = symlink_target("/usr/local/bin/jailer");
    let older = PathBuf::from("/usr/local/lib/k7d/firecracker/v1.16.2");
    let older_was = older.is_dir();
    let scratch = Scratch::new("fcfrom");
    let from = scratch.path.join("from");
    std::fs::create_dir_all(&from).unwrap();
    std::fs::copy(src.join("firecracker"), from.join("firecracker")).unwrap();
    std::fs::copy(src.join("jailer"), from.join("jailer")).unwrap();
    let versions = scratch.path.join("versions");
    let out = Command::new("bash")
        .arg(workspace("packaging/install.sh"))
        .args(["--firecracker-from"])
        .arg(&from)
        .env("K7D_FC_VERSIONS_DIR", &versions)
        .output()
        .expect("install.sh --firecracker-from");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    let pins = std::fs::read_to_string(versions.join("v1.18.0/pins.env")).expect("pins.env");
    assert!(pins.contains("FIRECRACKER_VERSION=v1.18.0"), "{pins}");
    assert_eq!(symlink_target("/usr/local/bin/firecracker"), link_before);
    assert_eq!(symlink_target("/usr/local/bin/jailer"), jail_before);
    if older_was {
        assert!(older.is_dir(), "an already installed version was removed");
    }
    let again = Command::new("bash")
        .arg(workspace("packaging/install.sh"))
        .args(["--firecracker-from"])
        .arg(&from)
        .env("K7D_FC_VERSIONS_DIR", &versions)
        .output()
        .expect("second install");
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert!(versions.join("v1.18.0/firecracker").is_file());
}

#[test]
fn install_firecracker_known_version_checks_the_published_tarball() {
    let link_before = symlink_target("/usr/local/bin/firecracker");
    let scratch = Scratch::new("fcknown");
    let versions = scratch.path.join("versions");
    let known = workspace("guest/fc/fc-known.env");
    let out = Command::new("bash")
        .arg(workspace("packaging/install-firecracker-release.sh"))
        .arg("known-install")
        .arg(&known)
        .arg("v1.18.0")
        .env("K7D_FC_VERSIONS_DIR", &versions)
        .output()
        .expect("known-install");
    let err = String::from_utf8_lossy(&out.stderr);
    let out_text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{err}\n{out_text}");
    assert!(versions.join("v1.18.0/firecracker").is_file());
    assert!(versions.join("v1.18.0/jailer").is_file());
    let older = Command::new("bash")
        .arg(workspace("packaging/install-firecracker-release.sh"))
        .arg("known-install")
        .arg(&known)
        .arg("v1.16.2")
        .env("K7D_FC_VERSIONS_DIR", &versions)
        .output()
        .expect("known-install v1.16.2");
    assert!(
        older.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&older.stderr),
        String::from_utf8_lossy(&older.stdout)
    );
    assert!(versions.join("v1.16.2/firecracker").is_file());
    assert!(versions.join("v1.18.0/firecracker").is_file());
    assert_eq!(symlink_target("/usr/local/bin/firecracker"), link_before);
}

#[test]
fn firecracker_gc_keeps_a_stamped_version_and_the_default() {
    let scratch = Scratch::new("fcgc");
    let versions = scratch.path.join("versions");
    for ver in ["v9.9.9", "v1.2.3", "v7.7.7", "v6.6.6"] {
        std::fs::create_dir_all(versions.join(ver)).unwrap();
    }
    let trees = scratch.path.join("trees");
    std::fs::create_dir_all(trees.join("n")).unwrap();
    std::fs::write(
        trees.join("n/fc.json"),
        "{\"firecracker_version\":\"v1.2.3\"}\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_k7d"))
        .args(["firecracker", "gc", "--keep", "v6.6.6", "--yes"])
        .env("K7D_FC_VERSIONS_DIR", &versions)
        .env("K7D_TREE_ROOT", &trees)
        .env("K7D_SNAPSHOT_ROOT", scratch.path.join("snaps"))
        .env("K7D_EXPORT_ROOT", scratch.path.join("exports"))
        .env("K7D_FC_PINNED_VERSION", "v9.9.9")
        .output()
        .expect("k7d firecracker gc");
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}\n{text}");
    assert!(
        text.contains("v9.9.9") && text.contains("refused: default"),
        "{text}"
    );
    assert!(
        text.contains("v1.2.3") && text.contains("1 artefact"),
        "{text}"
    );
    assert!(text.contains("removed"), "{text}");
    assert!(!versions.join("v7.7.7").exists(), "unused version stayed");
    assert!(
        versions.join("v1.2.3").is_dir(),
        "stamped version was removed"
    );
    assert!(versions.join("v9.9.9").is_dir(), "default was removed");
    assert!(
        text.contains("only sees artefacts on this node")
            && text.contains("v6.6.6")
            && text.contains("refused: kept"),
        "{text}"
    );
    assert!(versions.join("v6.6.6").is_dir(), "kept version was removed");
}

/// A native snapshot written by 0.11.0 restores and forks on native
/// under this daemon. The old binary is sent an explicit `native`
/// backend: this build's create default is Firecracker, and sending
/// that default would make 0.11.0 boot the wrong engine.
#[test]
fn native_011_snapshot_restores_and_forks_on_native() {
    let _ = env_logger::builder().is_test(true).try_init();
    let pid = std::process::id();
    let base = std::env::temp_dir().join(format!("k7d-nat011-{pid}"));
    let _base_cleanup = RemoveDir(base.clone());
    // Native snapshots reflink the memory file. /tmp is not reflink;
    // the disks loopback XFS is. This directory is not disks.img.
    let snap = PathBuf::from(k7d::disks::DISKS_DIR).join(format!("test-nat011-{pid}"));
    let _ = std::fs::remove_dir_all(&snap);
    let _snap_cleanup = RemoveDir(snap.clone());
    let roots = Roots {
        socket: base.join("k7d.sock"),
        tree: base.join("trees"),
        snap,
        sandbox: base.join("sandboxes"),
    };
    for dir in [&roots.tree, &roots.snap, &roots.sandbox] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let old = k7d_011();
    let kernel = workspace("guest/kernel/vmlinux");
    let initrd = workspace("guest/rootfs/initramfs.cpio.gz");
    let sandbox = format!("sb-nat011-{pid}");

    let snap_id = {
        let daemon = spawn_daemon(&old, &roots, None, None);
        let ep = match call(
            &daemon.socket,
            &Request::CreateVm {
                config: VmConfig {
                    kernel: Some(kernel.to_string_lossy().into_owned()),
                    initrd: Some(initrd.to_string_lossy().into_owned()),
                    memory_mb: 256,
                    vcpus: 1,
                    backend: Backend::Native,
                    sandbox_id: Some(sandbox.clone()),
                    ..VmConfig::default()
                },
            },
        ) {
            Response::VmCreated {
                agent_endpoint: Some(ep),
                ..
            } => ep,
            other => panic!("0.11.0 native create: {other:?}"),
        };
        assert!(
            matches!(ep, AgentEndpoint::Vsock { .. }),
            "0.11.0 explicit native must be vsock, got {ep:?}"
        );
        write_marker(&ep, "native-011");
        let snap_id = match call(
            &daemon.socket,
            &Request::SandboxSnapshot {
                sandbox_id: Some(sandbox.clone()),
                pod_uid: None,
                name: "pre-upgrade".into(),
                labels: std::collections::BTreeMap::new(),
                if_name_exists: None,
            },
        ) {
            Response::SnapshotTaken { snapshot_id, .. } => snapshot_id,
            other => panic!("0.11.0 sandbox_snapshot: {other:?}"),
        };
        drop(daemon);
        snap_id
    };

    let record = find_named(&roots.snap, "snapshot.json");
    assert!(
        record.is_file(),
        "0.11.0 wrote no snapshot.json under {}",
        roots.snap.display()
    );
    let text = std::fs::read_to_string(&record).expect("read snapshot.json");
    assert!(
        text.contains("\"native\""),
        "0.11.0 snapshot must record native: {text}"
    );
    assert!(
        !text.contains("firecracker"),
        "0.11.0 native snapshot recorded firecracker: {text}"
    );

    let new_bin = PathBuf::from(env!("CARGO_BIN_EXE_k7d"));
    let daemon = spawn_daemon(&new_bin, &roots, None, None);
    match call(
        &daemon.socket,
        &Request::SandboxSnapshotList {
            sandbox_id: Some(sandbox.clone()),
            pod_uid: None,
        },
    ) {
        Response::SnapshotList { snapshots } => {
            assert_eq!(snapshots.len(), 1, "{snapshots:?}");
            assert_eq!(snapshots[0].snapshot_id, snap_id);
            assert_eq!(snapshots[0].backend, Backend::Native);
        }
        other => panic!("snapshot list: {other:?}"),
    }

    let fork_sandbox = format!("sb-nat011-fork-{pid}");
    let ep = match call(
        &daemon.socket,
        &Request::ForkVm {
            vm_id: None,
            snapshot_id: Some(snap_id),
            sandbox_id: Some(fork_sandbox.clone()),
            pod_uid: None,
            pod_namespace: None,
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            agent_endpoint: Some(ep),
            ..
        } => ep,
        other => panic!("fork of 0.11.0 native snapshot: {other:?}"),
    };
    assert!(
        matches!(ep, AgentEndpoint::Vsock { .. }),
        "fork of a 0.11.0 native snapshot must stay native, got {ep:?}"
    );
    assert_eq!(sh(&ep, &format!("cat {MARKER}")), "native-011");
    match call(
        &daemon.socket,
        &Request::LookupSandbox {
            sandbox_id: fork_sandbox,
        },
    ) {
        Response::SandboxFound {
            backend,
            agent_endpoint,
            ..
        } => {
            assert_eq!(backend, Backend::Native);
            assert!(
                matches!(agent_endpoint, Some(AgentEndpoint::Vsock { .. })),
                "lookup endpoint {agent_endpoint:?}"
            );
        }
        other => panic!("lookup fork: {other:?}"),
    }
}
