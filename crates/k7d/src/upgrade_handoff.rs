//! Snapshot every live sandbox before `install.sh` restarts k7d, and
//! the record the next process reads to fork them back.
//!
//! `systemctl restart` delivers SIGTERM to the daemon that is already
//! running. That process is the old release during an upgrade, and its
//! shutdown drops every VM and deletes the sandbox reattach records.
//! Nothing in the new process can keep those guests alive: a native
//! VM's KVM state dies with the process, and a 0.11.0 shutdown also
//! kills Firecracker. The snapshot is taken while the old daemon is
//! still serving, so both backends come back, including guest writes
//! made after the operator's own snapshot.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use k7d_proto::control::{Client, Request, Response, SandboxRecord, VmInfo};

use crate::control::sandbox_root_dir;

/// Directory the VM broker can unlink in. `/var/lib/k7d` itself stays
/// root-owned: uid `k7d` must not be able to delete the node broker's
/// files there, and unlink checks the directory, not the file owner.
pub const HANDOFF_DIR: &str = "/var/lib/k7d/upgrade";

/// On-disk handoff. Overwritten by every checkpoint.
pub const HANDOFF_FILE: &str = "/var/lib/k7d/upgrade/handoff.json";

/// This file's schema. A different number is refused.
const HANDOFF_VERSION: u32 = 1;

/// One sandbox to fork back under its own id.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct HandoffSandbox {
    /// CRI sandbox id the shim already has.
    pub sandbox_id: String,
    /// Snapshot taken immediately before the restart.
    pub snapshot_id: String,
    /// Pod UID, when the sandbox was created with one.
    #[serde(default)]
    pub pod_uid: Option<String>,
    /// Pod namespace, when the sandbox was created with one.
    #[serde(default)]
    pub pod_namespace: Option<String>,
    /// CNI netns the TAP was in, when it was.
    #[serde(default)]
    pub pod_netns: Option<String>,
    /// Why this entry was not restored. Set only in `handoff.failed.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What the next daemon forks back into live sandboxes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Handoff {
    /// [`HANDOFF_VERSION`].
    pub version: u32,
    /// Sandboxes that were live at checkpoint, in `list_vms` order.
    pub sandboxes: Vec<HandoffSandbox>,
}

/// Where the handoff file is. `K7D_UPGRADE_HANDOFF` overrides it.
#[must_use]
pub fn handoff_path() -> PathBuf {
    std::env::var("K7D_UPGRADE_HANDOFF").map_or_else(|_| PathBuf::from(HANDOFF_FILE), PathBuf::from)
}

/// Parse a handoff file. Version mismatches are errors.
pub(crate) fn parse(bytes: &[u8]) -> Result<Handoff, String> {
    let handoff: Handoff =
        serde_json::from_slice(bytes).map_err(|e| format!("parse upgrade handoff: {e}"))?;
    if handoff.version != HANDOFF_VERSION {
        return Err(format!(
            "upgrade handoff is version {}, want {HANDOFF_VERSION}",
            handoff.version
        ));
    }
    Ok(handoff)
}

/// Read the handoff file. `Ok(None)` when there is nothing to restore.
pub(crate) fn load() -> Result<Option<Handoff>, String> {
    let path = handoff_path();
    match fs::read(&path) {
        Ok(bytes) => parse(&bytes).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// `handoff.failed.json` beside [`handoff_path`]. The next start does
/// not read it, so a sandbox that failed to restore is not retried.
#[must_use]
pub fn failed_handoff_path() -> PathBuf {
    handoff_path().with_file_name("handoff.failed.json")
}

/// Remove the handoff so the next start does not fork the sandboxes again.
pub(crate) fn remove() -> Result<(), String> {
    let path = handoff_path();
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {}: {e}", path.display())),
    }
}

fn write_handoff(handoff: &Handoff) -> Result<(), String> {
    let path = handoff_path();
    if path == Path::new(HANDOFF_FILE) {
        fs::create_dir_all(HANDOFF_DIR).map_err(|e| format!("create {HANDOFF_DIR}: {e}"))?;
        let dir = Path::new(HANDOFF_DIR);
        let mut dir_perms = fs::metadata(dir)
            .map_err(|e| format!("stat {HANDOFF_DIR}: {e}"))?
            .permissions();
        dir_perms.set_mode(0o750);
        fs::set_permissions(dir, dir_perms).map_err(|e| format!("chmod {HANDOFF_DIR}: {e}"))?;
        own_k7d(dir)?;
    } else if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(handoff).map_err(|e| format!("serialize handoff: {e}"))?;
    // Root writes here while uid `k7d`, which owns the directory, is
    // running. `create_new` does not follow a link planted at this name,
    // and the owner is set on the open file.
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("remove {}: {e}", tmp.display())),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    file.write_all(&json)
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    // The VM broker is uid `k7d` and is who reads the file on the next
    // start. A root-owned 0600 file is EACCES there, and the daemon then
    // refuses to serve.
    crate::broker::give_file_to_vm_broker(&file).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))
}

/// Record sandboxes whose restore failed, and drop a previous failure
/// file when this start had none. The daemon keeps serving either way.
pub(crate) fn write_failed(sandboxes: &[HandoffSandbox]) -> Result<(), String> {
    let path = failed_handoff_path();
    if sandboxes.is_empty() {
        return match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove {}: {e}", path.display())),
        };
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let handoff = Handoff {
        version: HANDOFF_VERSION,
        sandboxes: sandboxes.to_vec(),
    };
    let json =
        serde_json::to_vec_pretty(&handoff).map_err(|e| format!("serialize handoff: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    let mut perms = fs::metadata(&path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&path, perms).map_err(|e| format!("chmod {}: {e}", path.display()))
}

/// Move a handoff file this process cannot parse out of the way.
/// Leaving it in place would make the next start fail the same way.
pub(crate) fn quarantine_unreadable() -> Result<(), String> {
    let src = handoff_path();
    let dst = failed_handoff_path();
    fs::rename(&src, &dst)
        .map_err(|e| format!("rename {} -> {}: {e}", src.display(), dst.display()))
}

/// `chown k7d:k7d` via `chown(2)`. Checkpoint runs as root, before the
/// daemon's seccomp filter is installed. The account is created by
/// `install.sh`.
fn own_k7d(path: &Path) -> Result<(), String> {
    crate::broker::chown_agent_token_to_vm_broker(path)
}

/// `Ok(None)` when the record file is gone. Any other read or parse
/// failure is an error.
fn sandbox_record(path: &Path) -> Result<Option<SandboxRecord>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("parse {}: {e}", path.display()))
}

/// Delete snapshots a checkpoint took before it aborted. The install
/// stops before the restart, so nothing will fork these, and leaving
/// them would pile up one set per failed upgrade.
fn delete_partial(client: &mut Client, ids: &[String]) -> String {
    let mut notes = Vec::new();
    for id in ids {
        match client.call(&Request::SandboxSnapshotDelete {
            snapshot_id: id.clone(),
        }) {
            Ok(Response::SnapshotDeleted { .. }) => {
                println!("upgrade-checkpoint: deleted partial snapshot {id}");
            }
            Ok(Response::Error { message }) => {
                let note = format!("delete {id}: {message}");
                eprintln!("upgrade-checkpoint: {note}");
                notes.push(note);
            }
            Ok(other) => {
                let note = format!("delete {id}: unexpected response {other:?}");
                eprintln!("upgrade-checkpoint: {note}");
                notes.push(note);
            }
            Err(e) => {
                let note = format!("delete {id}: {e}");
                eprintln!("upgrade-checkpoint: {note}");
                notes.push(note);
            }
        }
    }
    if notes.is_empty() {
        String::new()
    } else {
        format!("; {}", notes.join("; "))
    }
}

/// Snapshot every live sandbox on `socket` and write the handoff file.
///
/// Talks to the daemon that is already running and does not send
/// `hello`: a 0.11.0 daemon accepts `sandbox_snapshot` without it, and
/// a handshake refusal would abort the upgrade before the restart.
/// Returns how many sandboxes were captured. A VM with no sandbox id
/// is skipped — nothing can name it again after the restart. A sandbox
/// whose record file is gone is a dangling entry: it is logged and left
/// out of the handoff, since no shim can reattach to it. When the record
/// directory cannot be read, or no live sandbox has a record, the fault
/// is ours and not one sandbox's: that is an error, and `install.sh`
/// then does not restart.
pub fn checkpoint(socket: &str) -> Result<usize, String> {
    let mut client = Client::connect(socket).map_err(|e| format!("connect to {socket}: {e}"))?;
    let vms = match client.call(&Request::ListVms)? {
        Response::VmList { vms } => vms,
        Response::Error { message } => return Err(format!("list_vms: {message}")),
        other => return Err(format!("list_vms: unexpected response {other:?}")),
    };
    let mut taken_ids = Vec::new();
    let captured = capture(&mut client, vms, &mut taken_ids).and_then(|(sandboxes, dangling)| {
        let n = sandboxes.len();
        write_handoff(&Handoff {
            version: HANDOFF_VERSION,
            sandboxes,
        })?;
        Ok((n, dangling))
    });
    let (n, dangling) = match captured {
        Ok(counts) => counts,
        Err(e) => {
            let extra = delete_partial(&mut client, &taken_ids);
            return Err(format!("{e}{extra}"));
        }
    };
    println!(
        "upgrade-checkpoint: wrote {} ({n} sandbox(es), {dangling} dangling)",
        handoff_path().display()
    );
    Ok(n)
}

/// Snapshot each of `vms` that has a sandbox record, and count the ones
/// that have none. `taken_ids` gets every snapshot taken, on error too.
fn capture(
    client: &mut Client,
    vms: Vec<VmInfo>,
    taken_ids: &mut Vec<String>,
) -> Result<(Vec<HandoffSandbox>, usize), String> {
    let mut sandboxes = Vec::new();
    let mut dangling = 0usize;
    let records = sandbox_root_dir();
    for (index, vm) in vms.into_iter().enumerate() {
        let Some(sandbox_id) = vm.sandbox_id else {
            println!("upgrade-checkpoint: skipping {} (no sandbox id)", vm.vm_id);
            continue;
        };
        let path = records.join(format!("{sandbox_id}.json"));
        let Some(record) = sandbox_record(&path)? else {
            // No directory means the wrong directory, not a sandbox that
            // lost its record.
            fs::read_dir(&records).map_err(|e| {
                format!(
                    "read the sandbox records in {}: {e}; not upgrading",
                    records.display()
                )
            })?;
            eprintln!(
                "upgrade-checkpoint: dangling entry {sandbox_id} (vm {}): no record at {}; \
                 removed from the handoff",
                vm.vm_id,
                path.display()
            );
            dangling += 1;
            continue;
        };
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock: {e}"))?
            .as_secs();
        let taken = client
            .call(&Request::SandboxSnapshot {
                sandbox_id: Some(sandbox_id.clone()),
                pod_uid: None,
                name: format!("k7d-upgrade-{secs}-{index}"),
                labels: BTreeMap::from([("k7d.upgrade".to_string(), "handoff".to_string())]),
                if_name_exists: None,
            })
            .map_err(|e| format!("snapshot sandbox {sandbox_id}: {e}"))?;
        let snapshot_id = match taken {
            Response::SnapshotTaken { snapshot_id, .. } => snapshot_id,
            Response::Error { message } => {
                return Err(format!("snapshot sandbox {sandbox_id}: {message}"));
            }
            other => {
                return Err(format!(
                    "snapshot sandbox {sandbox_id}: unexpected response {other:?}"
                ));
            }
        };
        println!("upgrade-checkpoint: {sandbox_id} -> {snapshot_id}");
        taken_ids.push(snapshot_id.clone());
        sandboxes.push(HandoffSandbox {
            sandbox_id,
            snapshot_id,
            pod_uid: record.pod_uid,
            pod_namespace: record.pod_namespace,
            pod_netns: record.pod_netns,
            error: None,
        });
    }
    if sandboxes.is_empty() && dangling > 0 {
        return Err(format!(
            "none of the {dangling} live sandbox(es) has a record in {}; a restart would lose \
             all of them, so not upgrading. Check K7D_SANDBOX_ROOT, or delete those VMs first",
            records.display()
        ));
    }
    Ok((sandboxes, dangling))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::thread::JoinHandle;

    use k7d_proto::guest::Backend;

    use super::*;

    fn vm(vm_id: &str, sandbox_id: &str) -> VmInfo {
        VmInfo {
            vm_id: vm_id.into(),
            guest_cid: 3,
            state: "running".into(),
            sandbox_id: Some(sandbox_id.into()),
            backend: Backend::Firecracker,
            jail: None,
        }
    }

    /// A daemon on `sock` that lists `vms` and takes and deletes
    /// snapshots. Joining it returns those calls in order.
    fn fake_daemon(sock: &Path, vms: Vec<VmInfo>) -> JoinHandle<Vec<String>> {
        fake_daemon_with(sock, vms, || ())
    }

    /// [`fake_daemon`], calling `on_snapshot` before it answers one.
    fn fake_daemon_with(
        sock: &Path,
        mut vms: Vec<VmInfo>,
        on_snapshot: impl Fn() + Send + 'static,
    ) -> JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(sock).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut out = stream;
            let mut calls = Vec::new();
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 {
                let resp = match serde_json::from_str(line.trim()).unwrap() {
                    Request::ListVms => Response::VmList {
                        vms: std::mem::take(&mut vms),
                    },
                    Request::SandboxSnapshot { sandbox_id, .. } => {
                        let id = sandbox_id.unwrap();
                        calls.push(format!("snapshot {id}"));
                        on_snapshot();
                        Response::SnapshotTaken {
                            snapshot_id: format!("snap-{id}"),
                            keyframe_uuid: String::new(),
                            content_digest: String::new(),
                            sessions_interrupted: false,
                            bytes_mem: 0,
                            bytes_disk: 0,
                            created_at_unix: 1,
                            incremental: false,
                        }
                    }
                    Request::SandboxSnapshotDelete { snapshot_id } => {
                        calls.push(format!("delete {snapshot_id}"));
                        Response::SnapshotDeleted { snapshot_id }
                    }
                    other => panic!("unexpected request {other:?}"),
                };
                writeln!(out, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                line.clear();
            }
            calls
        })
    }

    struct Env {
        dir: PathBuf,
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            for (key, value) in self.saved.drain(..) {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// The old daemon still lists a sandbox whose record is gone. The
    /// checkpoint drops that entry and hands off the others. A record
    /// that is there but cannot be read still stops it.
    #[test]
    fn checkpoint_drops_a_dangling_entry_and_keeps_the_rest() {
        let dir = std::env::temp_dir().join(format!("k7d-checkpoint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let records = dir.join("sandboxes");
        fs::create_dir_all(&records).unwrap();
        let mut env = Env {
            dir: dir.clone(),
            saved: Vec::new(),
        };
        for (key, value) in [
            ("K7D_SANDBOX_ROOT", records.clone()),
            ("K7D_UPGRADE_HANDOFF", dir.join("upgrade/handoff.json")),
        ] {
            env.saved.push((key, std::env::var_os(key)));
            std::env::set_var(key, value);
        }
        fs::write(
            records.join("sb-live.json"),
            r#"{"sandbox_id":"sb-live","vm_id":"vm-b","guest_cid":3,"created_at_unix":1,
                "pod_uid":"uid-live","pod_netns":"/var/run/netns/cni-live"}"#,
        )
        .unwrap();

        let sock = dir.join("k7d.sock");
        let server = fake_daemon(&sock, vec![vm("vm-a", "sb-gone"), vm("vm-b", "sb-live")]);
        assert_eq!(checkpoint(sock.to_str().unwrap()).unwrap(), 1);
        assert_eq!(server.join().unwrap(), ["snapshot sb-live"]);
        let handoff = load().unwrap().expect("handoff written");
        assert_eq!(
            handoff.sandboxes,
            [HandoffSandbox {
                sandbox_id: "sb-live".into(),
                snapshot_id: "snap-sb-live".into(),
                pod_uid: Some("uid-live".into()),
                pod_namespace: None,
                pod_netns: Some("/var/run/netns/cni-live".into()),
                error: None,
            }]
        );

        // No live sandbox has a record: nothing is written over the
        // handoff, and the caller must not restart.
        let sock = dir.join("k7d-all-gone.sock");
        let server = fake_daemon(&sock, vec![vm("vm-a", "sb-gone"), vm("vm-c", "sb-gone-2")]);
        let err = checkpoint(sock.to_str().unwrap()).unwrap_err();
        assert!(err.contains("none of the 2 live"), "{err}");
        assert!(server.join().unwrap().is_empty());
        assert_eq!(load().unwrap(), Some(handoff));

        let bad = records.join("sb-bad.json");
        for (n, want) in [(0, "parse"), (1, "Is a directory")] {
            if n == 0 {
                fs::write(&bad, b"{not json").unwrap();
            } else {
                fs::remove_file(&bad).unwrap();
                fs::create_dir(&bad).unwrap();
            }
            let sock = dir.join(format!("k7d-bad-{n}.sock"));
            let server = fake_daemon(&sock, vec![vm("vm-b", "sb-live"), vm("vm-c", "sb-bad")]);
            let err = checkpoint(sock.to_str().unwrap()).unwrap_err();
            assert!(err.contains(want), "{err}");
            assert!(err.contains(&bad.display().to_string()), "{err}");
            assert_eq!(
                server.join().unwrap(),
                ["snapshot sb-live", "delete snap-sb-live"]
            );
        }

        // The record directory goes away after the first snapshot.
        let sock = dir.join("k7d-no-dir.sock");
        let gone = records.clone();
        let server = fake_daemon_with(
            &sock,
            vec![vm("vm-b", "sb-live"), vm("vm-c", "sb-x")],
            move || fs::remove_dir_all(&gone).unwrap(),
        );
        let err = checkpoint(sock.to_str().unwrap()).unwrap_err();
        assert!(err.contains("read the sandbox records in"), "{err}");
        assert_eq!(
            server.join().unwrap(),
            ["snapshot sb-live", "delete snap-sb-live"]
        );

        // It was never there.
        let sock = dir.join("k7d-never.sock");
        let server = fake_daemon(&sock, vec![vm("vm-b", "sb-live")]);
        let err = checkpoint(sock.to_str().unwrap()).unwrap_err();
        assert!(err.contains("read the sandbox records in"), "{err}");
        assert!(server.join().unwrap().is_empty());

        // No sandbox is live, so no record is missing.
        let sock = dir.join("k7d-idle.sock");
        let server = fake_daemon(&sock, Vec::new());
        assert_eq!(checkpoint(sock.to_str().unwrap()).unwrap(), 0);
        assert!(server.join().unwrap().is_empty());
    }

    /// Root writes the handoff in a directory uid `k7d` owns.
    #[test]
    fn a_link_planted_at_the_temporary_name_is_not_written_through() {
        let dir = std::env::temp_dir().join(format!("k7d-handoff-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env = Env {
            dir: dir.clone(),
            saved: vec![(
                "K7D_UPGRADE_HANDOFF",
                std::env::var_os("K7D_UPGRADE_HANDOFF"),
            )],
        };
        std::env::set_var("K7D_UPGRADE_HANDOFF", dir.join("handoff.json"));
        let victim = dir.join("victim");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("handoff.json.tmp")).unwrap();
        write_handoff(&Handoff {
            version: HANDOFF_VERSION,
            sandboxes: Vec::new(),
        })
        .unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert_eq!(load().unwrap().unwrap().sandboxes, []);
        drop(env);
    }

    #[test]
    fn roundtrip_and_unknown_version() {
        let handoff = Handoff {
            version: HANDOFF_VERSION,
            sandboxes: vec![HandoffSandbox {
                sandbox_id: "abc".into(),
                snapshot_id: "snap-aa".into(),
                pod_uid: Some("uid".into()),
                pod_namespace: None,
                pod_netns: Some("/var/run/netns/cni-1".into()),
                error: None,
            }],
        };
        let bytes = serde_json::to_vec(&handoff).expect("serialize");
        assert_eq!(parse(&bytes).expect("parse"), handoff);
        let err = parse(br#"{"version":2,"sandboxes":[]}"#).expect_err("version");
        assert!(err.contains("version 2"), "{err}");
        assert!(parse(br#"{"sandboxes":[]}"#).is_err());
    }
}
