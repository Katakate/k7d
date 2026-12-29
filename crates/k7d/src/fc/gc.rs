//! `k7d firecracker gc` lists installed Firecracker versions and
//! removes one only when nothing uses it.
//!
//! `--dry-run` is the default. `--yes` removes a version that is not
//! the default, is not named by `--keep`, has no `fc.json` stamped
//! with it, and has no running VM whose binary matches it. Nothing
//! removes a version by itself.
//!
//! The walk is this node's trees, sandbox snapshots, and exports.
//! An export or a replica held elsewhere is invisible.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::versions::{self, configured_pin};

/// What to walk, and whether to delete.
pub struct GcRequest {
    /// `/usr/local/lib/k7d/firecracker`, or `K7D_FC_VERSIONS_DIR`.
    pub versions_root: PathBuf,
    /// Tree, sandbox-snapshot, and export roots. Missing roots are
    /// zero artefacts, not an error.
    pub artefact_roots: Vec<PathBuf>,
    /// The version new VMs boot. Never removed.
    pub default_version: String,
    /// Versions the operator named with `--keep`. Refused even when
    /// this node has no artefact and no running VM.
    pub keep: BTreeSet<String>,
    /// `false` prints `would remove` and deletes nothing.
    pub yes: bool,
}

/// Printed on every gc run, dry-run and `--yes`.
const THIS_NODE: &str = "\
gc only sees artefacts on this node. An export or a replica held elsewhere \
is invisible, so --yes can remove the only version that can restore it. \
Run gc only after k7 reports no SandboxSnapshot stamped with that version.";

/// Read the process environment and run [`run`].
pub fn run_from_env(yes: bool, keep: &[String]) -> Result<String, String> {
    let versions_root = std::env::var("K7D_FC_VERSIONS_DIR")
        .map_or_else(|_| PathBuf::from(versions::default_root()), PathBuf::from);
    let trees = std::env::var("K7D_TREE_ROOT")
        .map_or_else(|_| PathBuf::from("/var/lib/k7d/trees"), PathBuf::from);
    let snaps = std::env::var(crate::sandbox_snapshot::ROOT_ENV).map_or_else(
        |_| PathBuf::from(crate::sandbox_snapshot::DEFAULT_ROOT),
        PathBuf::from,
    );
    let exports = std::env::var("K7D_EXPORT_ROOT").map_or_else(
        |_| PathBuf::from(k7d_proto::bundle::EXPORT_ROOT),
        PathBuf::from,
    );
    run(&GcRequest {
        versions_root,
        artefact_roots: vec![trees, snaps, exports],
        default_version: configured_pin()?,
        keep: keep.iter().cloned().collect(),
        yes,
    })
}

/// List every installed version. Remove the ones nothing uses when
/// `req.yes` is set.
pub fn run(req: &GcRequest) -> Result<String, String> {
    let installed = version_dirs(&req.versions_root)?;
    if installed.is_empty() {
        return Ok(format!("{THIS_NODE}\nno Firecracker versions installed\n"));
    }
    let artefacts = artefact_counts(&req.artefact_roots)?;
    let running = versions::running_by_sha()?;
    let mut lines = vec![THIS_NODE.to_string()];
    for dir in installed {
        let version = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let sha = versions::file_sha256(&dir.join("firecracker")).unwrap_or_default();
        let n_art = artefacts.get(&version).copied().unwrap_or(0);
        let n_run = running.get(&sha).copied().unwrap_or(0);
        let decision = decide(
            version == req.default_version,
            req.keep.contains(&version),
            n_art,
            n_run,
        );
        let verb = apply(&dir, decision, req.yes)?;
        lines.push(format!(
            "{version}  artefacts={n_art}  running={n_run}  {verb}"
        ));
    }
    if !req.yes {
        lines.push("dry-run: pass --yes to remove".to_string());
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn decide(default: bool, kept: bool, artefacts: usize, running: usize) -> Decision {
    if default {
        return Decision::Refused("default".to_string());
    }
    if kept {
        return Decision::Refused("kept".to_string());
    }
    let mut why = Vec::new();
    if artefacts > 0 {
        why.push(format!(
            "{artefacts} artefact{}",
            if artefacts == 1 { "" } else { "s" }
        ));
    }
    if running > 0 {
        why.push(format!(
            "{running} running VM{}",
            if running == 1 { "" } else { "s" }
        ));
    }
    if why.is_empty() {
        Decision::Remove
    } else {
        Decision::Refused(why.join(", "))
    }
}

enum Decision {
    Remove,
    Refused(String),
}

fn apply(dir: &Path, decision: Decision, yes: bool) -> Result<String, String> {
    match decision {
        Decision::Refused(why) => Ok(format!("refused: {why}")),
        Decision::Remove if !yes => Ok("would remove".to_string()),
        Decision::Remove => {
            std::fs::remove_dir_all(dir).map_err(|e| format!("remove {}: {e}", dir.display()))?;
            Ok("removed".to_string())
        }
    }
}

fn version_dirs(root: &Path) -> Result<Vec<PathBuf>, String> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let rd = std::fs::read_dir(root).map_err(|e| format!("read {}: {e}", root.display()))?;
    let mut dirs = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|e| format!("read {}: {e}", root.display()))?;
        if ent
            .file_type()
            .map_err(|e| format!("{}: {e}", ent.path().display()))?
            .is_dir()
        {
            dirs.push(ent.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn artefact_counts(roots: &[PathBuf]) -> Result<BTreeMap<String, usize>, String> {
    let mut counts = BTreeMap::new();
    for root in roots {
        for path in fc_json_files(root)? {
            let bytes =
                std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let stamp: Stamp =
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            if let Some(ver) = stamp.firecracker_version.filter(|s| !s.is_empty()) {
                *counts.entry(ver).or_default() += 1;
            }
        }
    }
    Ok(counts)
}

#[derive(serde::Deserialize)]
struct Stamp {
    #[serde(default)]
    firecracker_version: Option<String>,
}

fn fc_json_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = std::fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("read {}: {e}", dir.display()))?;
            let path = ent.path();
            let ft = ent
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() && path.file_name().is_some_and(|n| n == "fc.json") {
                out.push(path);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp {
        path: PathBuf,
    }

    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "k7d-fcgc-{}-{}",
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

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct Kill(crate::spawner::Child);

    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn mkdir(path: &Path) {
        std::fs::create_dir_all(path).unwrap();
    }

    /// The host reaper SIGKILLs comm `firecracker` unless the cgroup
    /// path contains `k7d/`.
    fn shield_from_vmm_reaper(pid: u32) {
        let cgroup = PathBuf::from(format!("/sys/fs/cgroup/k7d/{pid}"));
        let _ = std::fs::create_dir_all(&cgroup);
        let _ = std::fs::write(cgroup.join("cgroup.procs"), pid.to_string());
    }

    fn sleep_bin() -> PathBuf {
        for cand in ["/usr/bin/sleep", "/bin/sleep"] {
            let path = PathBuf::from(cand);
            if path.is_file() {
                return path;
            }
        }
        panic!("no sleep binary");
    }

    #[test]
    fn gc_refuses_default_artefacts_and_a_running_vm_then_removes() {
        let tmp = Temp::new();
        let versions = tmp.path.join("versions");
        let trees = tmp.path.join("trees");
        mkdir(&versions.join("v9.9.9"));
        mkdir(&versions.join("v1.2.3"));
        mkdir(&versions.join("v7.7.7"));
        mkdir(&versions.join("v6.6.6"));
        let running_dir = versions.join("v8.8.8");
        mkdir(&running_dir);
        std::fs::copy(sleep_bin(), running_dir.join("firecracker")).unwrap();
        mkdir(&trees.join("node"));
        std::fs::write(
            trees.join("node/fc.json"),
            "{\"firecracker_version\":\"v1.2.3\"}\n",
        )
        .unwrap();
        let proc = crate::spawner::command(running_dir.join("firecracker"))
            .arg("30")
            .spawn()
            .expect("sleep");
        let pid = proc.id();
        shield_from_vmm_reaper(pid);
        let child = Kill(proc);
        let sha = versions::file_sha256(&running_dir.join("firecracker")).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let seen = versions::running_by_sha().unwrap();
            if seen.get(&sha).copied().unwrap_or(0) >= 1 {
                break;
            }
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            assert!(
                deadline > std::time::Instant::now(),
                "running VM pid {pid} comm {comm:?} not visible"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let req = |yes| GcRequest {
            versions_root: versions.clone(),
            artefact_roots: vec![trees.clone(), tmp.path.join("missing-snaps")],
            default_version: "v9.9.9".into(),
            keep: ["v6.6.6".to_string(), "v9.9.9".to_string()]
                .into_iter()
                .collect(),
            yes,
        };
        let dry = run(&req(false)).unwrap();
        assert!(
            dry.contains("v9.9.9") && dry.contains("refused: default"),
            "{dry}"
        );
        assert!(
            dry.contains("v1.2.3") && dry.contains("1 artefact"),
            "{dry}"
        );
        assert!(
            dry.contains("v8.8.8") && dry.contains("1 running VM"),
            "{dry}"
        );
        assert!(
            dry.contains("v7.7.7") && dry.contains("would remove"),
            "{dry}"
        );
        assert!(
            dry.contains("only sees artefacts on this node")
                && dry.contains("v6.6.6")
                && dry.contains("refused: kept"),
            "{dry}"
        );
        assert!(
            dry.contains("v9.9.9") && dry.contains("refused: default"),
            "{dry}"
        );
        assert!(versions.join("v7.7.7").is_dir(), "dry-run deleted");
        let yes = run(&req(true)).unwrap();
        assert!(yes.contains("v7.7.7") && yes.contains("removed"), "{yes}");
        assert!(!versions.join("v7.7.7").exists());
        assert!(versions.join("v8.8.8").is_dir(), "removed a running VM");
        assert!(
            versions.join("v1.2.3").is_dir(),
            "removed a stamped version"
        );
        assert!(versions.join("v9.9.9").is_dir(), "removed the default");
        assert!(versions.join("v6.6.6").is_dir(), "removed a kept version");
        assert!(yes.contains("refused: kept"), "{yes}");
        remove_after_the_vm_exits(child, pid, &sha, &versions, &trees, &req);
    }

    fn remove_after_the_vm_exits(
        child: Kill,
        pid: u32,
        sha: &str,
        versions: &Path,
        trees: &Path,
        req: &impl Fn(bool) -> GcRequest,
    ) {
        drop(child);
        let _ = std::fs::remove_dir(format!("/sys/fs/cgroup/k7d/{pid}"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let seen = versions::running_by_sha().unwrap();
            if seen.get(sha).copied().unwrap_or(0) == 0 {
                break;
            }
            assert!(deadline > std::time::Instant::now(), "VM still visible");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let gone = run(&req(true)).unwrap();
        assert!(
            gone.contains("v8.8.8") && gone.contains("removed"),
            "{gone}"
        );
        assert!(!versions.join("v8.8.8").exists());
        std::fs::remove_file(trees.join("node/fc.json")).unwrap();
        let last = run(&req(true)).unwrap();
        assert!(
            last.contains("v1.2.3") && last.contains("removed"),
            "{last}"
        );
        assert!(!versions.join("v1.2.3").exists());
        assert!(versions.join("v9.9.9").is_dir());
    }

    #[test]
    fn gc_refuses_to_guess_when_fc_json_is_not_json() {
        let tmp = Temp::new();
        let versions = tmp.path.join("versions");
        mkdir(&versions.join("v7.7.7"));
        let trees = tmp.path.join("trees");
        mkdir(&trees);
        std::fs::write(trees.join("fc.json"), "not-json\n").unwrap();
        let err = run(&GcRequest {
            versions_root: versions,
            artefact_roots: vec![trees],
            default_version: "v9.9.9".into(),
            keep: std::collections::BTreeSet::new(),
            yes: true,
        })
        .expect_err("bad fc.json");
        assert!(err.contains("fc.json"), "{err}");
        assert!(
            tmp.path.join("versions/v7.7.7").is_dir(),
            "removed despite a bad artefact"
        );
    }
}
