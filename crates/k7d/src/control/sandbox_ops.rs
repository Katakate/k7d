//! The `sandbox_*` ops: named snapshots of a pod's
//! VM, rollback in place, fork from a snapshot, pause/resume by
//! sandbox. The record store is [`crate::sandbox_snapshot`].

use std::collections::BTreeMap;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::api::{AgentClient, PostFork};

use crate::sandbox_snapshot::{
    allocated_bytes, is_image_slot, keep_image_slot, now_unix, random_uuid, reflink_new,
    reflink_over, SnapshotDisk, SnapshotNet, SnapshotRecord, SnapshotStore, DISKS_SUBDIR,
    IMAGE_SLOTS_SUBDIR,
};

use super::{
    native, native_mut, registry_cid, AgentEndpoint, Backend, BridgeEntry, ClusterNetwork, Daemon,
    ForkBridgeRef, Guest, NetConfig, Response, SandboxRecord, SandboxRunState, SandboxUsageInfo,
    SnapLink, VmConfig, VmEntry,
};

/// Files besides `memory.bin` a native restore reads.
const NATIVE_STATE_FILES: [&str; 5] = [
    "cpu.json",
    "devices.json",
    "irqchip.json",
    "metadata.json",
    "vm_state.json",
];

/// One snapshot op at a time: a delete must not race the fork or
/// rollback that is about to open the snapshot's files. Taken before
/// the registry lock, never while holding it.
static SNAP_OPS: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn snap_ops() -> std::sync::MutexGuard<'static, ()> {
    SNAP_OPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn err(message: String) -> Response {
    Response::Error { message }
}

/// Parked name for the live TAP while a Firecracker rollback builds its
/// replacement. `k7a` plus a `u32` index fits in `IFNAMSIZ`.
fn fc_aside_name(vm_index: u32) -> String {
    format!("k7a{vm_index}")
}

fn link_rename(netns: Option<&Path>, from: &str, to: &str) -> Result<(), String> {
    if crate::broker::client::is_split() {
        crate::broker::client::ok(&crate::broker::Verb::NetLinkRename {
            netns: netns.map(|p| p.display().to_string()),
            from: from.to_string(),
            to: to.to_string(),
        })
        .map_err(|e| e.to_string())
    } else {
        crate::netns::rename_link(netns, from, to).map_err(|e| e.to_string())
    }
}

fn link_rename_delete(netns: Option<&Path>, name: &str) -> Result<(), String> {
    if crate::broker::client::is_split() {
        crate::broker::client::ok(&crate::broker::Verb::NetLinkDelete {
            netns: netns.map(|p| p.display().to_string()),
            link: name.to_string(),
        })
        .map_err(|e| e.to_string())
    } else {
        crate::netns::delete_link(netns, name).map_err(|e| e.to_string())
    }
}

/// `"return"` keeps an existing same-name, same-label snapshot.
/// Omitted or `"error"` refuses a duplicate name.
fn parse_if_name_exists(raw: Option<&str>) -> Result<bool, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("error") => Ok(false),
        Some("return") => Ok(true),
        Some(other) => Err(format!(
            "sandbox_snapshot if_name_exists={other:?} is not \"error\" or \"return\""
        )),
    }
}

/// Exec probes the shim can tell apart while a sandbox is frozen.
#[derive(Debug)]
struct PauseProbes {
    liveness_exec: Vec<Vec<String>>,
    readiness_exec: Vec<Vec<String>>,
}

/// Read the pod and decide whether `sandbox_pause` may freeze it.
/// HTTP, TCP, and gRPC liveness probes are refused: kubelet dials the
/// pod IP, and a paused VM does not answer, so the probe would restart
/// the pod. An app container with no readiness probe is refused too:
/// kubelet would leave it Ready.
///
/// `given` is the pod the caller sent; it must be the sandbox's pod.
fn pause_probes(
    pod_uid: Option<&str>,
    given: Option<&serde_json::Value>,
) -> Result<Option<PauseProbes>, String> {
    match (given, pod_uid) {
        (Some(pod), uid) => {
            let got = pod.pointer("/metadata/uid").and_then(|v| v.as_str());
            if uid.is_some() && got != uid {
                return Err(format!(
                    "sandbox_pause refused: the pod in the request has uid {got:?}, \
                     the sandbox belongs to {uid:?}"
                ));
            }
            probes_for_pause(pod).map(Some)
        }
        (None, Some(uid)) => probes_for_pause(&pod_by_uid(uid)?).map(Some),
        (None, None) => Ok(None),
    }
}

fn pod_by_uid(uid: &str) -> Result<serde_json::Value, String> {
    // `std::process::Command` dies with SIGSYS: the VM broker's seccomp
    // filter has no `execve` (`spawner::only_spawner_execs`). The helper
    // spawner is the one process that may run kubectl.
    let out = crate::spawner::command("kubectl")
        .args(["get", "pods", "-A", "-o", "json"])
        .output()
        .map_err(|e| {
            format!("sandbox_pause refused: cannot list pods to check probes for uid {uid}: {e}")
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            out.status.to_string()
        } else {
            format!("{status}: {stderr}", status = out.status)
        };
        return Err(format!(
            "sandbox_pause refused: cannot list pods to check probes for uid {uid}: {detail}"
        ));
    }
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!("sandbox_pause refused: kubectl pod list is not JSON for uid {uid}: {e}")
    })?;
    let items = list
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            format!("sandbox_pause refused: kubectl pod list has no items array (uid {uid})")
        })?;
    items
        .iter()
        .find(|p| p.pointer("/metadata/uid").and_then(|v| v.as_str()) == Some(uid))
        .cloned()
        .ok_or_else(|| format!("sandbox_pause refused: no pod with uid {uid}"))
}

fn probes_for_pause(pod: &serde_json::Value) -> Result<PauseProbes, String> {
    let ns = pod
        .pointer("/metadata/namespace")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let name = pod
        .pointer("/metadata/name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut liveness_exec = Vec::new();
    let mut readiness_exec = Vec::new();
    let mut problems = Vec::new();
    for (container, app) in pod_containers(pod) {
        let cname = container.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(live) = container.get("livenessProbe") {
            match classify_probe(live) {
                ProbeKind::Exec(cmd) => liveness_exec.push(cmd),
                ProbeKind::Remote(desc) => {
                    problems.push(format!("container {cname} livenessProbe {desc}"));
                }
                ProbeKind::Other => problems.push(format!(
                    "container {cname} livenessProbe is not an exec, httpGet, tcpSocket, or grpc probe"
                )),
            }
        }
        if !app {
            continue;
        }
        match container.get("readinessProbe") {
            None => problems.push(format!(
                "container {cname} has no readinessProbe, so kubelet would keep it Ready"
            )),
            Some(ready) => match classify_probe(ready) {
                ProbeKind::Exec(cmd) => readiness_exec.push(cmd),
                ProbeKind::Remote(_) => {}
                ProbeKind::Other => problems.push(format!(
                    "container {cname} readinessProbe is not an exec, httpGet, tcpSocket, or grpc probe"
                )),
            },
        }
    }
    for live in &liveness_exec {
        if readiness_exec.iter().any(|r| r == live) {
            problems.push(format!(
                "livenessProbe and readinessProbe share exec {live:?}; the shim cannot fail \
                 readiness without failing liveness"
            ));
        }
    }
    if !problems.is_empty() {
        return Err(format!(
            "sandbox_pause refused: pod {ns}/{name}: {}",
            problems.join("; ")
        ));
    }
    Ok(PauseProbes {
        liveness_exec,
        readiness_exec,
    })
}

fn pod_containers(pod: &serde_json::Value) -> Vec<(&serde_json::Value, bool)> {
    let mut out = Vec::new();
    if let Some(cs) = pod.pointer("/spec/containers").and_then(|v| v.as_array()) {
        out.extend(cs.iter().map(|c| (c, true)));
    }
    if let Some(cs) = pod
        .pointer("/spec/initContainers")
        .and_then(|v| v.as_array())
    {
        out.extend(cs.iter().map(|c| (c, false)));
    }
    out
}

enum ProbeKind {
    Exec(Vec<String>),
    /// httpGet / tcpSocket / grpc: kubelet dials the pod IP.
    Remote(String),
    Other,
}

fn classify_probe(probe: &serde_json::Value) -> ProbeKind {
    if let Some(exec) = probe.get("exec") {
        let Some(cmd) = exec.get("command").and_then(|v| v.as_array()) else {
            return ProbeKind::Other;
        };
        return ProbeKind::Exec(
            cmd.iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .collect(),
        );
    }
    if let Some(h) = probe.get("httpGet") {
        return ProbeKind::Remote(format!(
            "httpGet port {} path {}",
            json_port(h.get("port")),
            h.get("path").and_then(|v| v.as_str()).unwrap_or("/")
        ));
    }
    if let Some(t) = probe.get("tcpSocket") {
        return ProbeKind::Remote(format!("tcpSocket port {}", json_port(t.get("port"))));
    }
    if let Some(g) = probe.get("grpc") {
        return ProbeKind::Remote(format!("grpc port {}", json_port(g.get("port"))));
    }
    ProbeKind::Other
}

fn json_port(v: Option<&serde_json::Value>) -> String {
    match v {
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::String(s)) => s.clone(),
        _ => "?".to_string(),
    }
}

/// Snapshots capture guest RAM and block devices; a virtiofs share is a
/// host directory that rollback could not put back.
fn refuse_virtiofs(op: &str, sandbox_id: &str, vm: &Guest) -> Result<(), String> {
    let shares = vm.virtiofs_shares();
    if shares.is_empty() {
        return Ok(());
    }
    let paths: Vec<String> = shares
        .iter()
        .map(|s| format!("{} (guest {})", s.host_dir.display(), s.guest_mount))
        .collect();
    Err(format!(
        "{op}({sandbox_id}) refused: the VM has virtiofs share(s) {} whose host directory state \
         a snapshot does not capture; move those volumes to block devices",
        paths.join(", ")
    ))
}

/// Point a rollback base's writable virtio-blk devices at the live
/// disks. The snapshot recorded the paths of the VM that was running
/// when it was taken. After an upgrade that VM is gone and its scratch
/// file went with it; the sandbox now runs on the disks the handoff
/// fork opened. Restore opens whatever `metadata.json` names, so those
/// names have to be the files the quiescent-window overwrite just
/// filled with the snapshot's bytes.
fn retarget_native_rollback_paths(base: &Path, live: &[(usize, PathBuf)]) -> Result<(), String> {
    let path = base.join("metadata.json");
    let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut meta: crate::snapshot::SnapshotMetadata =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    for (index, host) in live {
        let Some(blk) = meta.block_devices.get_mut(*index) else {
            return Err(format!(
                "rollback base {} has no block device {index}",
                path.display()
            ));
        };
        blk.host_path.clone_from(host);
    }
    let json = serde_json::to_vec_pretty(&meta)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    std::fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Reflink a native keyframe's memory and copy its state files into
/// `base`, the private directory the live VM will run on.
fn populate_base(keyframe: &Path, base: &Path) -> Result<(), String> {
    reflink_new(&keyframe.join("memory.bin"), &base.join("memory.bin"))?;
    for f in NATIVE_STATE_FILES {
        std::fs::copy(keyframe.join(f), base.join(f))
            .map_err(|e| format!("copy {} into {}: {e}", f, base.display()))?;
    }
    Ok(())
}

/// Copy the pod's image slots into `staging` and name the copies in
/// `vm_state.json`, which a fork of the snapshot reads. `metadata.json`
/// keeps the pod's own paths: only a rollback of that pod reads it.
fn keep_native_image_slots(staging: &Path, published: &Path) -> Result<(), String> {
    let path = staging.join("vm_state.json");
    let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut state: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let devices = state["block_devices"]
        .as_array_mut()
        .ok_or_else(|| format!("{} has no block_devices", path.display()))?;
    let mut kept = false;
    for (index, blk) in devices.iter_mut().enumerate() {
        let host = PathBuf::from(blk["host_path"].as_str().unwrap_or_default());
        if blk["readonly"] != true || !is_image_slot(&host) {
            continue;
        }
        let file = crate::block::open_read_only(&host)?;
        let open = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let copy = keep_image_slot(&open, staging, index)?;
        let name = copy.strip_prefix(staging).map_err(|e| e.to_string())?;
        blk["host_path"] = serde_json::json!(published.join(name));
        kept = true;
    }
    if !kept {
        return Ok(());
    }
    let json =
        serde_json::to_vec(&state).map_err(|e| format!("serialize {}: {e}", path.display()))?;
    std::fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Rewrite writable-drive paths in an exported `fc.json` from the
/// staging directory to `published`, the path `publish` will rename it
/// to. Images in the node's image cache keep their paths.
fn retarget_fc_drives(staging: &Path, published: &Path) -> Result<(), String> {
    let path = staging.join(crate::fc::SUSPEND_META);
    let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut meta: crate::fc::SuspendMeta =
        serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let mut moved = 0usize;
    for drive in &mut meta.drives {
        if let Ok(rel) = drive.host_path.strip_prefix(staging) {
            drive.host_path = published.join(rel);
            moved += 1;
        }
    }
    if moved == 0 && meta.drives.iter().any(|d| !d.read_only) {
        return Err(format!(
            "sandbox_snapshot: {} names writable drives outside {}",
            path.display(),
            staging.display()
        ));
    }
    write_fc_meta(&path, &meta)
}

/// Replace the `fc.json` at `path` with `meta`, fsynced, mode 0600.
pub(super) fn write_fc_meta(path: &Path, meta: &crate::fc::SuspendMeta) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(meta)
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    let mut file =
        std::fs::File::create(path).map_err(|e| format!("write {}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, &json)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("fsync {}: {e}", path.display()))?;
    // `File::create` above replaced the inode mode with `0666 & umask`.
    // The token inside this file is a live credential.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
    Ok(())
}

fn record_of(sandbox_id: &str, vm_id: &str, e: &VmEntry, created: u64) -> SandboxRecord {
    SandboxRecord {
        sandbox_id: sandbox_id.to_string(),
        pod_uid: e.snap.pod_uid.clone(),
        pod_namespace: e.snap.pod_namespace.clone(),
        vm_id: vm_id.to_string(),
        guest_cid: e.guest_cid,
        vcpus: e.vm.vcpu_count(),
        cpu_quota: e.cpu_quota,
        cpu_period: e.cpu_period,
        vm_index: e.vm_index,
        cluster_id: e.cluster_id.clone(),
        pod_netns: e
            .pod_netns
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        agent_endpoint: Some(e.vm.agent_endpoint()),
        backend: e.vm.backend(),
        created_at_unix: created,
        agent_token: e.vm.current_agent_token(),
    }
}

impl Daemon {
    /// `(sandbox_id, vm_id)` of a live sandbox named by exactly one of
    /// its CRI id or its pod UID.
    fn resolve_sandbox(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
    ) -> Result<(String, String), String> {
        match (sandbox_id, pod_uid) {
            (Some(sid), None) => self
                .sandboxes
                .lock()
                .unwrap()
                .get(sid)
                .map(|vm| (sid.to_string(), vm.clone()))
                .ok_or_else(|| format!("no such sandbox: {sid}")),
            (None, Some(uid)) => {
                let vms = self.vms.lock().unwrap();
                let hits: Vec<(String, String)> = vms
                    .iter()
                    .filter(|(_, e)| e.snap.pod_uid.as_deref() == Some(uid))
                    .filter_map(|(id, e)| e.sandbox_id.clone().map(|s| (s, id.clone())))
                    .collect();
                match hits.as_slice() {
                    [one] => Ok(one.clone()),
                    [] => Err(format!("no live sandbox has pod UID {uid}")),
                    many => Err(format!(
                        "pod UID {uid} names {} sandboxes ({:?}); address one by sandbox_id",
                        many.len(),
                        many.iter().map(|(s, _)| s).collect::<Vec<_>>()
                    )),
                }
            }
            (s, u) => Err(format!(
                "name the sandbox by exactly one of sandbox_id / pod_uid (got sandbox_id={s:?}, \
                 pod_uid={u:?})"
            )),
        }
    }

    /// The bridge's slot and egress posture of a networked entry.
    fn snapshot_net(
        &self,
        cluster_id: Option<&String>,
        vm_index: Option<u32>,
        in_pod: bool,
    ) -> Result<Option<SnapshotNet>, String> {
        let (Some(cluster), Some(vm_index)) = (cluster_id, vm_index) else {
            return Ok(None);
        };
        let bridges = self.bridges.lock().unwrap();
        let b = bridges
            .get(cluster)
            .ok_or_else(|| format!("no bridge for cluster {cluster}"))?;
        Ok(Some(SnapshotNet {
            vm_index,
            in_pod,
            egress: b.net.egress().clone(),
        }))
    }

    /// `sandbox_snapshot`.
    pub(super) fn sandbox_snapshot(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
        name: &str,
        labels: BTreeMap<String, String>,
        if_name_exists: Option<&str>,
    ) -> Response {
        let return_existing = match parse_if_name_exists(if_name_exists) {
            Ok(v) => v,
            Err(message) => return err(message),
        };
        let _ops = snap_ops();
        match self.sandbox_snapshot_inner(sandbox_id, pod_uid, name, labels, return_existing) {
            Ok((r, sessions_interrupted)) => {
                log::info!(
                    "sandbox_snapshot: {} of {} ({:?}) as {:?}: mem {} B, disk {} B, \
                     incremental={}, sessions_interrupted={sessions_interrupted}",
                    r.snapshot_id,
                    r.sandbox_id,
                    r.backend,
                    r.name,
                    r.bytes_mem,
                    r.bytes_disk,
                    r.incremental
                );
                Response::SnapshotTaken {
                    snapshot_id: r.snapshot_id,
                    keyframe_uuid: r.keyframe_uuid,
                    content_digest: r.content_digest,
                    sessions_interrupted,
                    bytes_mem: r.bytes_mem,
                    bytes_disk: r.bytes_disk,
                    created_at_unix: r.created_at_unix,
                    incremental: r.incremental,
                }
            }
            Err(message) => err(message),
        }
    }

    fn sandbox_snapshot_inner(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
        name: &str,
        labels: BTreeMap<String, String>,
        return_existing: bool,
    ) -> Result<(SnapshotRecord, bool), String> {
        let (sid, vm_id) = self.resolve_sandbox(sandbox_id, pod_uid)?;
        let store = SnapshotStore::from_env()?;
        if return_existing {
            if let Some(existing) = store.by_name(&sid, name)? {
                if existing.labels != labels {
                    return Err(format!(
                        "sandbox {sid} already has a snapshot named {name:?} ({}) with different \
                         labels; delete it or retry with the same labels",
                        existing.snapshot_id
                    ));
                }
                let digest = if existing.content_digest.is_empty() {
                    crate::sandbox_snapshot::content_digest(&store.dir(&existing.snapshot_id))?
                } else {
                    existing.content_digest.clone()
                };
                let mut existing = existing;
                existing.content_digest = digest;
                return Ok((existing, false));
            }
        }
        let (cluster, vm_index, in_pod) = {
            let vms = self.vms.lock().unwrap();
            let e = vms
                .get(&vm_id)
                .ok_or_else(|| format!("sandbox {sid}: VM {vm_id} went away"))?;
            (e.cluster_id.clone(), e.vm_index, e.pod_netns.is_some())
        };
        let net = self.snapshot_net(cluster.as_ref(), vm_index, in_pod)?;

        let mut vms = self.vms.lock().unwrap();
        let entry = vms
            .get_mut(&vm_id)
            .ok_or_else(|| format!("sandbox {sid}: VM {vm_id} went away"))?;
        refuse_virtiofs("sandbox_snapshot", &sid, &entry.vm)?;
        let sessions_interrupted = matches!(entry.vm.backend(), Backend::Native);
        let mut rec = SnapshotRecord {
            snapshot_id: String::new(),
            keyframe_uuid: random_uuid()?,
            content_digest: String::new(),
            sandbox_id: sid.clone(),
            pod_uid: entry.snap.pod_uid.clone(),
            pod_namespace: entry.snap.pod_namespace.clone(),
            vm_id: vm_id.clone(),
            name: name.to_string(),
            labels,
            backend: entry.vm.backend(),
            created_at_unix: now_unix()?,
            bytes_mem: 0,
            bytes_disk: 0,
            incremental: false,
            memory_mb: 0,
            vcpus: entry.vm.vcpu_count(),
            cpu_quota: entry.cpu_quota,
            cpu_period: entry.cpu_period,
            disks: Vec::new(),
            net,
        };
        let backend = entry.vm.backend();
        let staging = match backend {
            Backend::Native => Self::snapshot_native(&store, entry, &mut rec)?,
            Backend::Firecracker => Self::snapshot_fc(&store, entry, &mut rec)?,
        };
        // Removes the staging directory unless publish renamed it away.
        let staging = scopeguard::guard(staging, |d| {
            let _ = std::fs::remove_dir_all(d);
        });
        super::replicate_ops::write_snapshot_stamp(&staging, backend)?;
        let slots_dir = staging.join(IMAGE_SLOTS_SUBDIR);
        let disks_dir = staging.join(DISKS_SUBDIR);
        rec.bytes_disk = if disks_dir.is_dir() {
            allocated_bytes(&disks_dir)?
        } else {
            rec.disks
                .iter()
                .map(|d| allocated_bytes(&staging.join(&d.file)))
                .sum::<Result<u64, String>>()?
        };
        if slots_dir.is_dir() {
            rec.bytes_disk += allocated_bytes(&slots_dir)?;
        }
        rec.bytes_mem = allocated_bytes(&staging)?.saturating_sub(rec.bytes_disk);
        rec.content_digest = crate::sandbox_snapshot::content_digest(&staging)?;
        store.publish(&staging, &rec)?;
        Ok((rec, sessions_interrupted))
    }

    /// Native keyframe + disk clones. The keyframe does not carry a
    /// vsock `TRANSPORT_RESET`; the restore-swap onto a private copy
    /// (same CID) injects it into that copy, exactly as a fork-source
    /// prepare does. The disks are cloned in the swap's quiescent
    /// window. Returns the staging directory.
    fn snapshot_native(
        store: &SnapshotStore,
        entry: &mut VmEntry,
        rec: &mut SnapshotRecord,
    ) -> Result<PathBuf, String> {
        let sid = rec.sandbox_id.clone();
        let vm_id = rec.vm_id.clone();
        let vm = native_mut(&mut entry.vm)?;
        let rw: Vec<(usize, PathBuf)> = vm
            .block_devices()
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.readonly)
            .map(|(i, b)| (i, b.host_path.clone()))
            .collect();
        let mut projected = vm.mem_span();
        for (_, p) in &rw {
            projected = projected.saturating_add(allocated_bytes(p)?);
        }
        store.admit(&sid, &rec.name, projected)?;
        let (id, staging) = store.stage()?;
        let staging = scopeguard::guard(staging, |d| {
            let _ = std::fs::remove_dir_all(d);
        });
        rec.snapshot_id = id;
        rec.memory_mb = vm.memory_size() >> 20;
        let disks_dir = staging.join(DISKS_SUBDIR);
        std::fs::create_dir(&disks_dir)
            .map_err(|e| format!("create {}: {e}", disks_dir.display()))?;
        rec.disks = rw
            .iter()
            .map(|(i, p)| SnapshotDisk {
                index: *i,
                live_path: p.clone(),
                file: format!("disk-{i}"),
            })
            .collect();

        let was_paused = vm.paused();
        if !was_paused {
            vm.pause()
                .map_err(|e| format!("sandbox_snapshot({sid}): pause: {e}"))?;
        }
        let ancestor = vm
            .fork_source_base_path()
            .filter(|p| p.is_file())
            .map(Path::to_path_buf);
        let prepared = vm
            .write_keyframe_paused(&staging, ancestor.as_deref())
            .map_err(|e| format!("sandbox_snapshot({sid}): write keyframe: {e}"))
            .and_then(|(incremental, _)| {
                let base = store.live_base_dir(&vm_id)?;
                populate_base(&staging, &base).inspect_err(|_| {
                    let _ = std::fs::remove_dir_all(&base);
                })?;
                Ok((incremental, base))
            });
        let (incremental, base) = match prepared {
            Ok(p) => p,
            Err(e) => {
                if !was_paused {
                    vm.resume()
                        .map_err(|r| format!("{e}; and resuming the sandbox failed: {r}"))?;
                }
                return Err(e);
            }
        };
        rec.incremental = incremental;
        let disks = rec.disks.clone();
        let mut clone_disks = || -> Result<(), String> {
            for d in &disks {
                reflink_new(&d.live_path, &disks_dir.join(&d.file))?;
            }
            Ok(())
        };
        let swapped = vm.restore_swap_owning_base(&base, &mut clone_disks, true);
        let alive = matches!(swapped, Ok(()) | Err(crate::fork::ForkError::Reflink(_)));
        if alive && was_paused {
            vm.pause()
                .map_err(|e| format!("sandbox_snapshot({sid}): re-pause: {e}"))?;
        }
        entry.guest_cid = registry_cid(&entry.vm);
        if alive {
            Self::reattach_cpu_cgroup(entry, "sandbox_snapshot", &vm_id)?;
        }
        if let Err(e) = swapped {
            return Err(if alive {
                format!("sandbox_snapshot({sid}): disk clone: {e} (sandbox kept running)")
            } else {
                format!(
                    "sandbox_snapshot({sid}): restore-swap of VM {vm_id} failed: {e}; the \
                     sandbox's VM is no longer running"
                )
            });
        }
        keep_native_image_slots(&staging, &store.dir(&rec.snapshot_id))?;
        Ok(scopeguard::ScopeGuard::into_inner(staging))
    }

    /// Firecracker: take a point (Diff onto the last one when the
    /// fork mode allows) and export it — `vmstate`, `memory.bin`,
    /// `disk-*`, `fc.json`.
    fn snapshot_fc(
        store: &SnapshotStore,
        entry: &mut VmEntry,
        rec: &mut SnapshotRecord,
    ) -> Result<PathBuf, String> {
        let sid = rec.sandbox_id.clone();
        let fc = entry.vm.as_fc_mut().map_err(|e| e.to_string())?;
        let rw: Vec<(usize, PathBuf, String)> = fc
            .writable_drives()
            .map(|(i, d)| (i, d.host_path.clone(), d.name.clone()))
            .collect();
        let mut projected = fc.memory_mb() << 20;
        for (_, p, _) in &rw {
            projected = projected.saturating_add(allocated_bytes(p)?);
        }
        store.admit(&sid, &rec.name, projected)?;
        let (id, staging) = store.stage()?;
        let staging = scopeguard::guard(staging, |d| {
            let _ = std::fs::remove_dir_all(d);
        });
        rec.snapshot_id = id;
        rec.memory_mb = fc.memory_mb();
        let written = fc
            .prepare_fork_source()
            .map_err(|e| format!("sandbox_snapshot({sid}): point: {e}"))
            .and_then(|report| {
                fc.export_point(&staging)
                    .map(|()| report)
                    .map_err(|e| format!("sandbox_snapshot({sid}): export: {e}"))
            });
        rec.incremental = written?.incremental;
        rec.disks = rw
            .into_iter()
            .map(|(index, live_path, name)| SnapshotDisk {
                index,
                live_path,
                file: format!("disk-{name}"),
            })
            .collect();
        // `export_point` records the staging directory's absolute path
        // in fc.json. publish renames that directory, so point the
        // writable drives at the name the snapshot will have.
        retarget_fc_drives(&staging, &store.dir(&rec.snapshot_id))?;
        Ok(scopeguard::ScopeGuard::into_inner(staging))
    }

    /// `sandbox_snapshot_list`.
    pub(super) fn sandbox_snapshot_list(
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
    ) -> Response {
        if sandbox_id.is_some() && pod_uid.is_some() {
            return err("sandbox_snapshot_list takes at most one of sandbox_id / pod_uid".into());
        }
        let listed = SnapshotStore::from_env().and_then(|s| s.list());
        match listed {
            Ok(all) => Response::SnapshotList {
                snapshots: all
                    .into_iter()
                    .filter(|r| sandbox_id.is_none_or(|s| r.sandbox_id == s))
                    .filter(|r| pod_uid.is_none_or(|u| r.pod_uid.as_deref() == Some(u)))
                    .collect(),
            },
            Err(message) => err(message),
        }
    }

    /// `sandbox_snapshot_delete`.
    pub(super) fn sandbox_snapshot_delete(&self, snapshot_id: &str) -> Response {
        let _ops = snap_ops();
        let result = (|| -> Result<(), String> {
            let store = SnapshotStore::from_env()?;
            store.get(snapshot_id)?;
            let users = self.snapshot_users(snapshot_id);
            if !users.is_empty() {
                return Err(format!(
                    "snapshot {snapshot_id} is in use by live fork(s) {}; stop them first",
                    users.join(", ")
                ));
            }
            let disks = store.live_fork_disks(snapshot_id)?;
            if !disks.is_empty() {
                return Err(format!(
                    "snapshot {snapshot_id} holds disk copies of live VM(s) forked from it: {}; \
                     stop them first",
                    disks
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            let hold = super::export_ops::hold_path(snapshot_id);
            if hold.exists() {
                return Err(format!(
                    "snapshot {snapshot_id} has an export hold at {}; snapshot_export_release it first",
                    hold.display()
                ));
            }
            store.remove(snapshot_id)
        })();
        match result {
            Ok(()) => {
                log::info!("sandbox_snapshot_delete: {snapshot_id} removed");
                Response::SnapshotDeleted {
                    snapshot_id: snapshot_id.to_string(),
                }
            }
            Err(message) => err(message),
        }
    }

    /// VMs whose memory is `snapshot_id`'s keyframe: registered forks,
    /// and VMs `tree_adopt_cluster` has out of `vms` and may put back.
    fn snapshot_users(&self, snapshot_id: &str) -> Vec<String> {
        let vms = self.vms.lock().unwrap();
        let mut users: Vec<String> = vms
            .iter()
            .filter(|(_, e)| e.snap.from_snapshot.as_deref() == Some(snapshot_id))
            .map(|(id, e)| match &e.sandbox_id {
                Some(s) => format!("{id} (sandbox {s})"),
                None => id.clone(),
            })
            .collect();
        users.extend(
            self.adopting
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, s)| s.as_str() == snapshot_id)
                .map(|(id, _)| format!("{id} (being adopted into a tree)")),
        );
        users
    }

    /// How long `sandbox_post_fork` waits for the guest to finish.
    ///
    /// Each `/etc/k7d/post-fork.d` script is allowed 60s. This covers
    /// the reseed, the machine id, host-key generation, and two hooks.
    /// A guest that never replies is an error, not an open connection.
    const SANDBOX_POST_FORK_WAIT: Duration = Duration::from_secs(180);

    /// `sandbox_post_fork`: reseed the guest CRNG, write a new
    /// `/etc/machine-id`, and regenerate SSH host keys that already
    /// exist. Returns only after the guest has finished. A second call
    /// does the work again.
    pub(super) fn sandbox_post_fork(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
    ) -> Response {
        let (sid, vm_id) = match self.resolve_sandbox(sandbox_id, pod_uid) {
            Ok(found) => found,
            Err(message) => return err(message),
        };
        let (endpoint, token) = {
            let vms = self.vms.lock().unwrap();
            let Some(entry) = vms.get(&vm_id) else {
                return err(format!(
                    "sandbox_post_fork({sid}): sandbox maps to unknown VM {vm_id}"
                ));
            };
            if entry.snap.frozen {
                return err(format!(
                    "sandbox_post_fork({sid}) refused: the sandbox is frozen; resume it first"
                ));
            }
            (
                entry.vm.own_agent_endpoint(),
                entry.vm.current_agent_token(),
            )
        };
        let mut agent = match AgentClient::connect_endpoint(&endpoint, Duration::from_secs(30)) {
            Ok(agent) => agent,
            Err(e) => {
                return err(format!("sandbox_post_fork({sid}): {e}"));
            }
        };
        // `connect_fc_uds` presents a token file keyed by the published
        // UDS. Under the split the daemon dials a `/proc/self/fd` link
        // instead, which has no file, so the VM's copy is sent here.
        // A native connect already authenticated from the CID file.
        let pending = if agent.token().is_none() { token } else { None };
        if let Some(token) = pending {
            if let Err(e) = agent.authenticate(&token) {
                return err(format!("sandbox_post_fork({sid}): {e}"));
            }
        }
        agent.set_request_timeout(Self::SANDBOX_POST_FORK_WAIT);
        let report = match agent.post_fork(&PostFork::tenant(None)) {
            Ok(report) => report,
            Err(e) => return err(format!("sandbox_post_fork({sid}): {e}")),
        };
        if let Some(token) = agent.token().map(str::to_string) {
            let noted = {
                let mut vms = self.vms.lock().unwrap();
                match vms.get_mut(&vm_id) {
                    Some(entry) => entry.vm.note_agent_token(&token),
                    None => {
                        return err(format!(
                            "sandbox_post_fork({sid}): the guest finished ({}); VM {vm_id} went away before the new agent token was stored",
                            report.machine_id
                        ));
                    }
                }
            };
            if let Err(e) = noted {
                return err(format!(
                    "sandbox_post_fork({sid}): the guest finished ({}); the new agent token was not stored: {e}",
                    report.machine_id
                ));
            }
        }
        if let Err(e) = self.refresh_sandbox_token(&sid, &vm_id) {
            return err(format!(
                "sandbox_post_fork({sid}): the guest finished ({}); the sandbox record was not updated: {e}",
                report.machine_id
            ));
        }
        log::info!(
            "sandbox_post_fork: {sid} ({vm_id}) reseeded={} machine_id={} ssh_host_keys={} hooks={}",
            report.reseeded,
            report.machine_id,
            report.ssh_host_keys.len(),
            report.hooks.len()
        );
        Response::SandboxPostFork {
            sandbox_id: sid,
            vm_id,
            reseeded: report.reseeded,
            hostname: report.hostname,
            machine_id: report.machine_id,
            ssh_host_keys: report.ssh_host_keys,
            hooks: report.hooks,
            garp: report.garp,
        }
    }

    /// Rewrite the on-disk sandbox record so its agent token matches
    /// the file `post_fork` just rotated. A native guest's live token
    /// is that file; the record is the copy a later restart reads.
    fn refresh_sandbox_token(&self, sandbox_id: &str, vm_id: &str) -> Result<(), String> {
        let created = super::read_sandbox_created(sandbox_id);
        let record = {
            let vms = self.vms.lock().unwrap();
            let entry = vms.get(vm_id).ok_or_else(|| {
                format!("sandbox {sandbox_id}: VM {vm_id} went away during sandbox_post_fork")
            })?;
            record_of(sandbox_id, vm_id, entry, created)
        };
        super::write_sandbox_record(&record)
    }

    /// `sandbox_pause` / `sandbox_resume`.
    pub(super) fn sandbox_set_paused(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
        pause: bool,
        pod: Option<&serde_json::Value>,
    ) -> Response {
        let (sid, vm_id) = match self.resolve_sandbox(sandbox_id, pod_uid) {
            Ok(r) => r,
            Err(message) => return err(message),
        };
        let probes = if pause {
            let uid = self
                .vms
                .lock()
                .unwrap()
                .get(&vm_id)
                .and_then(|e| e.snap.pod_uid.clone());
            match pause_probes(uid.as_deref(), pod) {
                Ok(p) => p,
                Err(message) => return err(message),
            }
        } else {
            None
        };
        let reply = if pause {
            self.pause_vm(&vm_id)
        } else {
            self.resume_vm(&vm_id)
        };
        if pause && matches!(reply, Response::Ok) {
            match self.vms.lock().unwrap().get_mut(&vm_id) {
                Some(e) => {
                    e.snap.frozen = true;
                    if let Some(p) = probes {
                        e.snap.liveness_exec = p.liveness_exec;
                        e.snap.readiness_exec = p.readiness_exec;
                    }
                }
                None => return err(format!("sandbox {sid}: VM {vm_id} went away")),
            }
        }
        match reply {
            Response::Ok => Response::SandboxState {
                sandbox_id: sid,
                vm_id,
                frozen: pause,
            },
            other => other,
        }
    }

    /// `sandbox_rollback`.
    pub(super) fn sandbox_rollback(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
        snapshot_id: &str,
    ) -> Response {
        let _ops = snap_ops();
        let checked = (|| -> Result<(String, String, SnapshotRecord, PathBuf), String> {
            let (sid, vm_id) = self.resolve_sandbox(sandbox_id, pod_uid)?;
            let store = SnapshotStore::from_env()?;
            let rec = store.get(snapshot_id)?;
            let vms = self.vms.lock().unwrap();
            let e = vms
                .get(&vm_id)
                .ok_or_else(|| format!("sandbox {sid}: VM {vm_id} went away"))?;
            if rec.sandbox_id != sid && e.snap.from_snapshot.as_deref() != Some(snapshot_id) {
                return Err(format!(
                    "snapshot {snapshot_id} is of sandbox {}, not {sid} (nor was {sid} forked \
                     from it); fork_vm from it instead",
                    rec.sandbox_id
                ));
            }
            if rec.backend != e.vm.backend() {
                return Err(format!(
                    "snapshot {snapshot_id} is a {:?} snapshot; sandbox {sid} runs on {:?}",
                    rec.backend,
                    e.vm.backend()
                ));
            }
            refuse_virtiofs("sandbox_rollback", &sid, &e.vm)?;
            if rec.vcpus != e.vm.vcpu_count() {
                return Err(format!(
                    "snapshot {snapshot_id} has {} vCPU(s), sandbox {sid} has {}",
                    rec.vcpus,
                    e.vm.vcpu_count()
                ));
            }
            if rec.net.as_ref().map(|n| n.vm_index) != e.vm_index {
                return Err(format!(
                    "snapshot {snapshot_id} was on network slot {:?}, sandbox {sid} is on {:?}: \
                     the restored guest would speak from an address its TAP does not own",
                    rec.net.as_ref().map(|n| n.vm_index),
                    e.vm_index
                ));
            }
            Ok((sid, vm_id, rec, store.dir(snapshot_id)))
        })();
        let (sid, vm_id, rec, dir) = match checked {
            Ok(c) => c,
            Err(message) => return err(message),
        };
        let done = match rec.backend {
            Backend::Native => self.rollback_native(&sid, &vm_id, &rec, &dir),
            Backend::Firecracker => self.rollback_fc(&sid, &vm_id, &rec, &dir),
        };
        match done {
            Ok((guest_cid, agent_endpoint)) => {
                log::info!("sandbox_rollback: {sid} ({vm_id}) rolled back to {snapshot_id}");
                Response::SandboxRolledBack {
                    sandbox_id: sid,
                    vm_id,
                    snapshot_id: snapshot_id.to_string(),
                    guest_cid,
                    agent_endpoint,
                }
            }
            Err(message) => err(message),
        }
    }

    /// Tear a sandbox whose VM a failed rollback left dead out of the
    /// registry, so the pod sees a loud failure and not a hung guest.
    fn drop_dead_sandbox(&self, vm_id: &str) {
        let entry = self.vms.lock().unwrap().remove(vm_id);
        if let Some(entry) = entry {
            self.teardown_entry(vm_id, entry);
        }
    }

    fn rollback_native(
        &self,
        sid: &str,
        vm_id: &str,
        rec: &SnapshotRecord,
        dir: &Path,
    ) -> Result<(u64, AgentEndpoint), String> {
        let store = SnapshotStore::from_env()?;
        let mut vms = self.vms.lock().unwrap();
        let entry = vms
            .get_mut(vm_id)
            .ok_or_else(|| format!("sandbox {sid}: VM {vm_id} went away"))?;
        let vm = native_mut(&mut entry.vm)?;
        if vm.memory_size() >> 20 != rec.memory_mb {
            return Err(format!(
                "snapshot {} has {} MiB of RAM, sandbox {sid} has {}",
                rec.snapshot_id,
                rec.memory_mb,
                vm.memory_size() >> 20
            ));
        }
        let live: Vec<(usize, PathBuf)> = vm
            .block_devices()
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.readonly)
            .map(|(i, b)| (i, b.host_path.clone()))
            .collect();
        let want: Vec<usize> = rec.disks.iter().map(|d| d.index).collect();
        if live.iter().map(|(i, _)| *i).collect::<Vec<_>>() != want {
            return Err(format!(
                "snapshot {} captured writable devices {want:?}, sandbox {sid} has {:?}",
                rec.snapshot_id,
                live.iter().map(|(i, _)| *i).collect::<Vec<_>>()
            ));
        }
        let pairs: Vec<(PathBuf, PathBuf)> = rec
            .disks
            .iter()
            .zip(&live)
            .map(|(d, (_, p))| (dir.join(DISKS_SUBDIR).join(&d.file), p.clone()))
            .collect();
        for (src, dst) in &pairs {
            let (s, d) = (std::fs::metadata(src), std::fs::metadata(dst));
            match (s, d) {
                (Ok(s), Ok(d)) if s.len() == d.len() => {}
                (s, d) => {
                    return Err(format!(
                        "cannot roll {} back from {}: {:?} vs {:?}",
                        dst.display(),
                        src.display(),
                        s.map(|m| m.len()).map_err(|e| e.to_string()),
                        d.map(|m| m.len()).map_err(|e| e.to_string())
                    ));
                }
            }
        }
        let was_paused = vm.paused();
        if !was_paused {
            vm.pause()
                .map_err(|e| format!("sandbox_rollback({sid}): pause: {e}"))?;
        }
        let base = store.live_base_dir(vm_id).and_then(|base| {
            populate_base(dir, &base)
                .and_then(|()| retarget_native_rollback_paths(&base, &live))
                .map(|()| base.clone())
                .inspect_err(|_| {
                    let _ = std::fs::remove_dir_all(&base);
                })
        });
        let base = match base {
            Ok(b) => b,
            Err(e) => {
                if !was_paused {
                    vm.resume()
                        .map_err(|r| format!("{e}; and resuming the sandbox failed: {r}"))?;
                }
                return Err(format!("sandbox_rollback({sid}): {e}"));
            }
        };
        let mut overwrite = || -> Result<(), String> {
            for (src, dst) in &pairs {
                reflink_over(src, dst)?;
            }
            Ok(())
        };
        if let Err(e) = vm.restore_swap_owning_base(&base, &mut overwrite, false) {
            drop(vms);
            self.drop_dead_sandbox(vm_id);
            return Err(format!(
                "sandbox_rollback({sid}) failed after VM {vm_id} stopped: {e}; the sandbox's VM \
                 is gone"
            ));
        }
        if was_paused {
            vm.pause()
                .map_err(|e| format!("sandbox_rollback({sid}): re-pause: {e}"))?;
        }
        entry.guest_cid = registry_cid(&entry.vm);
        Self::reattach_cpu_cgroup(entry, "sandbox_rollback", vm_id)?;
        Ok((entry.guest_cid, entry.vm.agent_endpoint()))
    }

    /// Firecracker cannot load a snapshot into a running VMM, so a
    /// successful rollback replaces the process, under the same VM id
    /// and the same network slot. The replacement is loaded before the
    /// old process is killed. The live TAP is parked under another name
    /// first: it is `IFF_PERSIST` and, once CNI has moved it, `Drop`
    /// used to delete it in the wrong netns, so the new
    /// `ip link set <tap> netns <pod>` returned `File exists` and the
    /// sandbox was torn down (issue 376). A failure puts the parked TAP
    /// back and leaves the running VM in the registry.
    #[allow(clippy::too_many_lines)]
    fn rollback_fc(
        &self,
        sid: &str,
        vm_id: &str,
        rec: &SnapshotRecord,
        dir: &Path,
    ) -> Result<(u64, AgentEndpoint), String> {
        {
            let vms = self.vms.lock().unwrap();
            let e = vms
                .get(vm_id)
                .ok_or_else(|| format!("sandbox {sid}: VM {vm_id} went away"))?;
            let fc = e.vm.as_fc().map_err(|e| e.to_string())?;
            let named = fc.data_disks();
            if !named.is_empty() {
                return Err(format!(
                    "sandbox_rollback({sid}) refused on Firecracker: the new VMM would run on \
                     clones, so named data disk(s) {:?} would stop being what the pod writes",
                    named.iter().map(|d| d.id().to_string()).collect::<Vec<_>>()
                ));
            }
            if fc.memory_mb() != rec.memory_mb {
                return Err(format!(
                    "snapshot {} has {} MiB of RAM, sandbox {sid} has {}",
                    rec.snapshot_id,
                    rec.memory_mb,
                    fc.memory_mb()
                ));
            }
        }
        let Some(entry) = self.vms.lock().unwrap().remove(vm_id) else {
            return Err(format!("sandbox {sid}: VM {vm_id} went away"));
        };
        let was_paused = entry.vm.paused();
        let created = super::read_sandbox_created(sid);
        let tap_name = entry
            .vm
            .as_fc()
            .ok()
            .and_then(|fc| fc.tap().map(|t| t.name().to_string()));
        let origin_ns = entry
            .vm
            .as_fc()
            .ok()
            .and_then(|fc| fc.tap().and_then(crate::network::TapDevice::netns_path));
        // A pod attach moves the link out of the netns it was opened in.
        let live_ns = entry.pod_netns.clone().or(origin_ns);
        let aside = entry.vm_index.map(fc_aside_name);
        let cluster_id = entry.cluster_id.clone();
        let vm_index = entry.vm_index;
        let pod_netns = entry.pod_netns.clone();

        let mut parked = false;
        let mut broker_disarmed = false;
        let mut slot_replaced = false;
        let mut saved_entry = None;
        let mut saved_place = None;

        if let (Some(name), Some(aside_name)) = (&tap_name, &aside) {
            // A leftover from a crashed rollback would make the park
            // rename fail with `File exists`. It is not the live device.
            let _ = link_rename_delete(live_ns.as_deref(), aside_name);
            if let Err(e) = link_rename(live_ns.as_deref(), name, aside_name) {
                self.vms.lock().unwrap().insert(vm_id.to_string(), entry);
                return Err(format!(
                    "sandbox_rollback({sid}): could not park {name} ({e}); the VM is still running"
                ));
            }
            parked = true;
            if crate::broker::client::is_split() {
                if let (Some(c), Some(idx)) = (&cluster_id, vm_index) {
                    if let Err(e) = crate::broker::client::ok(&crate::broker::Verb::NetTapDisarm {
                        tree_id: c.clone(),
                        vm_index: idx,
                        disarmed: true,
                    }) {
                        self.undo_fc_rollback(
                            vm_id,
                            entry,
                            live_ns.as_deref(),
                            Some(name),
                            Some(aside_name),
                            true,
                            Some(c),
                            Some(idx),
                            false,
                            false,
                            None,
                            None,
                        );
                        return Err(format!(
                            "sandbox_rollback({sid}): disarm {name} ({e}); the VM is still running"
                        ));
                    }
                    broker_disarmed = true;
                }
            }
        }

        let tap = match (&cluster_id, vm_index) {
            (Some(c), Some(idx)) => {
                let mut bridges = self.bridges.lock().unwrap();
                let Some(b) = bridges.get_mut(c) else {
                    drop(bridges);
                    self.undo_fc_rollback(
                        vm_id,
                        entry,
                        live_ns.as_deref(),
                        tap_name.as_deref(),
                        aside.as_deref(),
                        parked,
                        Some(c),
                        Some(idx),
                        broker_disarmed,
                        false,
                        None,
                        None,
                    );
                    return Err(format!(
                        "sandbox_rollback({sid}): no bridge for cluster {c}; the VM is still \
                         running"
                    ));
                };
                saved_place = Some(b.net.set_place_taps(pod_netns.is_none()));
                saved_entry = b.net.remove_entry(idx);
                let made = b.net.add_tap_at(idx);
                drop(bridges);
                match made {
                    Ok(tap) => {
                        slot_replaced = true;
                        Some(tap)
                    }
                    Err(e) => {
                        self.undo_fc_rollback(
                            vm_id,
                            entry,
                            live_ns.as_deref(),
                            tap_name.as_deref(),
                            aside.as_deref(),
                            parked,
                            Some(c),
                            Some(idx),
                            broker_disarmed,
                            false,
                            saved_entry.take(),
                            saved_place.take(),
                        );
                        return Err(format!(
                            "sandbox_rollback({sid}): new TAP ({e}); the VM is still running"
                        ));
                    }
                }
            }
            _ => None,
        };
        let (mut fc, _) =
            match crate::fc::FcVm::load_exported(dir, tap, crate::fork::ClockMode::Wall) {
                Ok(v) => v,
                Err(e) => {
                    self.undo_fc_rollback(
                        vm_id,
                        entry,
                        live_ns.as_deref(),
                        tap_name.as_deref(),
                        aside.as_deref(),
                        parked,
                        cluster_id.as_deref(),
                        vm_index,
                        broker_disarmed,
                        slot_replaced,
                        saved_entry.take(),
                        saved_place.take(),
                    );
                    return Err(format!(
                        "sandbox_rollback({sid}): load snapshot: {e}; the VM is still running"
                    ));
                }
            };
        let attached = match (&cluster_id, vm_index) {
            (Some(c), Some(idx)) => {
                match self.attach_pod_netns(c, idx, pod_netns.as_deref().and_then(Path::to_str)) {
                    Ok(path) => path,
                    Err(e) => {
                        drop(fc);
                        self.undo_fc_rollback(
                            vm_id,
                            entry,
                            live_ns.as_deref(),
                            tap_name.as_deref(),
                            aside.as_deref(),
                            parked,
                            Some(c),
                            Some(idx),
                            broker_disarmed,
                            slot_replaced,
                            saved_entry.take(),
                            saved_place.take(),
                        );
                        return Err(format!(
                            "sandbox_rollback({sid}): {e}; the VM is still running"
                        ));
                    }
                }
            }
            _ => None,
        };
        if let Some(ns) = &attached {
            fc.note_tap_relocated(ns);
        }
        if was_paused {
            if let Err(e) = fc.pause() {
                drop(fc);
                self.undo_fc_rollback(
                    vm_id,
                    entry,
                    live_ns.as_deref(),
                    tap_name.as_deref(),
                    aside.as_deref(),
                    parked,
                    cluster_id.as_deref(),
                    vm_index,
                    broker_disarmed,
                    slot_replaced,
                    saved_entry.take(),
                    saved_place.take(),
                );
                return Err(format!(
                    "sandbox_rollback({sid}): re-pause: {e}; the VM is still running"
                ));
            }
        }
        let VmEntry {
            mut vm,
            cpu_cgroup,
            cpu_quota,
            cpu_period,
            guest_cid: _,
            sandbox_id,
            cluster_id,
            vm_index,
            pod_netns: _,
            snap,
        } = entry;
        if let Ok(old) = vm.as_fc_mut() {
            old.disarm_tap();
        }
        // Close the old VMM's fd before deleting the parked name. The
        // link is `IFF_PERSIST`, so the close does not remove it, and
        // `Drop` is disarmed so it does not delete the replacement,
        // which now owns the canonical name.
        drop(vm);
        drop(cpu_cgroup);
        if parked {
            if let Some(aside_name) = &aside {
                if let Err(e) = link_rename_delete(live_ns.as_deref(), aside_name) {
                    log::error!("sandbox_rollback({sid}): delete parked {aside_name}: {e}");
                }
            }
        }
        let guest = Guest::from(fc);
        let new_entry = VmEntry {
            guest_cid: registry_cid(&guest),
            vm: guest,
            cpu_cgroup: None,
            cpu_quota,
            cpu_period,
            sandbox_id,
            cluster_id,
            vm_index,
            pod_netns: attached,
            snap,
        };
        let record = record_of(sid, vm_id, &new_entry, created);
        let reply = (new_entry.guest_cid, new_entry.vm.agent_endpoint());
        self.vms
            .lock()
            .unwrap()
            .insert(vm_id.to_string(), new_entry);
        super::write_sandbox_record(&record)
            .map_err(|e| format!("sandbox_rollback({sid}): persist sandbox record: {e}"))?;
        Ok(reply)
    }

    /// Put a Firecracker rollback's running VM back after the
    /// replacement failed. The caller has already dropped the
    /// replacement, which frees the TAP slot on the node broker.
    #[allow(clippy::too_many_arguments)]
    fn undo_fc_rollback(
        &self,
        vm_id: &str,
        entry: VmEntry,
        live_ns: Option<&Path>,
        name: Option<&str>,
        aside: Option<&str>,
        parked: bool,
        cluster_id: Option<&str>,
        vm_index: Option<u32>,
        broker_disarmed: bool,
        slot_replaced: bool,
        saved_entry: Option<crate::network::VmNetworkEntry>,
        saved_place: Option<bool>,
    ) {
        if parked {
            if let (Some(aside), Some(name)) = (aside, name) {
                if let Err(e) = link_rename(live_ns, aside, name) {
                    log::error!("sandbox_rollback({vm_id}): rename {aside} back to {name}: {e}");
                }
            }
        }
        if let (Some(c), Some(idx)) = (cluster_id, vm_index) {
            if slot_replaced && crate::broker::client::is_split() {
                if let Err(e) = crate::broker::client::ok(&crate::broker::Verb::NetTapClaim {
                    tree_id: c.to_string(),
                    vm_index: idx,
                    netns: live_ns.map(|p| p.display().to_string()),
                }) {
                    log::error!("sandbox_rollback({vm_id}): reclaim TAP: {e}");
                }
            } else if broker_disarmed && crate::broker::client::is_split() {
                if let Err(e) = crate::broker::client::ok(&crate::broker::Verb::NetTapDisarm {
                    tree_id: c.to_string(),
                    vm_index: idx,
                    disarmed: false,
                }) {
                    log::error!("sandbox_rollback({vm_id}): rearm TAP: {e}");
                }
            }
            let mut bridges = self.bridges.lock().unwrap();
            if let Some(b) = bridges.get_mut(c) {
                if slot_replaced {
                    b.net.remove_entry(idx);
                }
                if let Some(place) = saved_place {
                    b.net.set_place_taps(place);
                }
                if let Some(old) = saved_entry {
                    b.net.restore_entry(old);
                }
            }
        }
        self.vms.lock().unwrap().insert(vm_id.to_string(), entry);
    }

    /// `fork_vm` with `snapshot_id`: a new VM from a named snapshot.
    /// The fork gets its own bridge at the snapshot's network slot,
    /// with the egress posture the source had.
    pub(super) fn fork_from_snapshot(
        &self,
        snapshot_id: &str,
        fork_sandbox_id: Option<&String>,
        fork_pod_uid: Option<String>,
        fork_pod_namespace: Option<String>,
        pod_netns: Option<&str>,
        dilation: Option<u32>,
    ) -> Response {
        let _ops = snap_ops();
        match self.fork_from_snapshot_inner(
            snapshot_id,
            fork_sandbox_id,
            fork_pod_uid,
            fork_pod_namespace,
            pod_netns,
            dilation,
        ) {
            Ok(r) => r,
            Err(message) => err(message),
        }
    }

    /// The VM `sandbox_id` runs, when it is the fork of `snapshot_id`
    /// for the same pod. k7 creates the resume pod, whose shim forks the
    /// snapshot at Create (`k7.katakate.org/resume`),
    /// and then calls `replicate_fork` for that sandbox, so the call
    /// returns this VM. Any other VM under the sandbox is an error: a
    /// second fork would collide with its bridge.
    pub(super) fn existing_snapshot_fork(
        &self,
        snapshot_id: &str,
        sandbox_id: &str,
        pod_uid: Option<&str>,
    ) -> Result<Option<String>, String> {
        let Some(vm_id) = self.sandboxes.lock().unwrap().get(sandbox_id).cloned() else {
            return Ok(None);
        };
        let vms = self.vms.lock().unwrap();
        let entry = vms
            .get(&vm_id)
            .ok_or_else(|| format!("sandbox {sandbox_id} maps to unknown VM {vm_id}"))?;
        match entry.snap.from_snapshot.as_deref() {
            Some(from) if from == snapshot_id => {}
            from => {
                let what = from.map_or_else(
                    || "which was not forked from a snapshot".to_string(),
                    |s| format!("which was forked from {s}"),
                );
                return Err(format!(
                    "sandbox {sandbox_id} already runs VM {vm_id}, {what}; its pod must carry \
                     k7.katakate.org/resume: {snapshot_id} so the shim forks the snapshot at \
                     sandbox Create instead of booting it fresh"
                ));
            }
        }
        if let (Some(want), Some(have)) = (pod_uid, entry.snap.pod_uid.as_deref()) {
            if want != have {
                return Err(format!(
                    "sandbox {sandbox_id} runs fork {vm_id} of {snapshot_id} for pod {have}, \
                     not pod {want}"
                ));
            }
        }
        Ok(Some(vm_id))
    }

    #[allow(clippy::too_many_lines)]
    fn fork_from_snapshot_inner(
        &self,
        snapshot_id: &str,
        fork_sandbox_id: Option<&String>,
        fork_pod_uid: Option<String>,
        fork_pod_namespace: Option<String>,
        pod_netns: Option<&str>,
        dilation: Option<u32>,
    ) -> Result<Response, String> {
        if dilation.is_some() {
            return Err(
                "fork_vm from a snapshot takes the snapshot's dilation; omit `dilation`".into(),
            );
        }
        let store = SnapshotStore::from_env()?;
        let rec = store.get(snapshot_id)?;
        let dir = store.dir(snapshot_id);
        match (&rec.net, pod_netns) {
            (None, Some(p)) => {
                return Err(format!(
                    "fork of snapshot {snapshot_id}: it has no network, cannot attach the fork \
                     to pod netns {p}"
                ));
            }
            (Some(n), None) if n.in_pod && fork_sandbox_id.is_some() => {
                return Err(format!(
                    "fork of snapshot {snapshot_id}: its sandbox was attached to its pod netns \
                     but the fork pod names none — the fork would bypass its pod's network policy"
                ));
            }
            _ => {}
        }
        let fork_id = self.mint_vm_id();
        let fork_key = Self::fork_bridge_key(fork_sandbox_id, &fork_id).to_string();
        let fc = rec.backend == Backend::Firecracker;
        let attachment = match &rec.net {
            Some(net) => {
                {
                    let mut bridges = self.bridges.lock().unwrap();
                    if bridges.contains_key(&fork_key) {
                        return Err(format!(
                            "fork of snapshot {snapshot_id}: bridge {fork_key} already exists"
                        ));
                    }
                    let n = ClusterNetwork::create_with_egress(&fork_key, net.egress.clone())
                        .map_err(|e| format!("fork bridge {fork_key}: {e}"))?;
                    bridges.insert(
                        fork_key.clone(),
                        BridgeEntry {
                            net: n,
                            refcount: 0,
                        },
                    );
                }
                Some(self.acquire_network(
                    &NetConfig {
                        cluster_id: fork_key.clone(),
                        vm_index: Some(net.vm_index),
                        pod_netns: pod_netns.map(str::to_string),
                    },
                    fc,
                )?)
            }
            None => None,
        };
        let vm_index = attachment.as_ref().map(|a| a.vm_index);
        let mut attached = attachment.as_ref().and_then(|a| a.pod_netns.clone());
        let tap = attachment.map(|a| a.tap);
        let mut bridge_ref = vm_index.map(|idx| ForkBridgeRef {
            daemon: self,
            cluster_id: fork_key.clone(),
            vm_index: idx,
            armed: true,
        });

        let (guest, cpu_cgroup) = if fc {
            let (mut child, _) =
                crate::fc::FcVm::load_exported(&dir, tap, crate::fork::ClockMode::Wall)
                    .map_err(|e| format!("fork of snapshot {snapshot_id}: {e}"))?;
            if let Some(idx) = vm_index {
                attached = self.attach_pod_netns(&fork_key, idx, pod_netns)?;
            }
            if let Some(ns) = &attached {
                child.note_tap_relocated(ns);
            }
            (Guest::from(child), None)
        } else {
            let vm = Self::build_from_native_snapshot(&rec, &dir, tap, &fork_id)?;
            let cap = VmConfig {
                cpu_quota: rec.cpu_quota,
                cpu_period: rec.cpu_period,
                // Applied to a native restore. The cap reads only the
                // quota fields; the engine is named so this is not a
                // Firecracker config.
                backend: Backend::Native,
                ..VmConfig::default()
            };
            let guest = Guest::from(vm);
            let cg = Self::apply_cpu_cap(&fork_id, native(&guest)?, &cap)?;
            (guest, cg)
        };
        let guest_cid = registry_cid(&guest);
        let agent_endpoint = guest.agent_endpoint();
        let fork_dilation = match &guest {
            Guest::Native(vm) => vm.dilation(),
            Guest::Firecracker(vm) => vm.dilation(),
        };
        let entry = VmEntry {
            vm: guest,
            cpu_cgroup,
            cpu_quota: rec.cpu_quota,
            cpu_period: rec.cpu_period,
            guest_cid,
            sandbox_id: fork_sandbox_id.cloned(),
            cluster_id: vm_index.map(|_| fork_key.clone()),
            vm_index,
            pod_netns: attached,
            snap: SnapLink {
                pod_uid: fork_pod_uid,
                pod_namespace: fork_pod_namespace,
                from_snapshot: Some(snapshot_id.to_string()),
                frozen: false,
                ..SnapLink::default()
            },
        };
        let record =
            fork_sandbox_id.map(|s| record_of(s, &fork_id, &entry, now_unix().unwrap_or(0)));
        self.vms.lock().unwrap().insert(fork_id.clone(), entry);
        if let Some(r) = bridge_ref.as_mut() {
            r.armed = false;
        }
        if let Some(record) = record {
            if let Err(e) = super::write_sandbox_record(&record) {
                let entry = self.vms.lock().unwrap().remove(&fork_id);
                if let Some(entry) = entry {
                    self.teardown_entry(&fork_id, entry);
                }
                return Err(format!(
                    "persist sandbox record for fork {}: {e}",
                    record.sandbox_id
                ));
            }
            self.sandboxes
                .lock()
                .unwrap()
                .insert(record.sandbox_id.clone(), fork_id.clone());
        }
        log::info!(
            "forked snapshot {snapshot_id} ({:?}) -> {fork_id} (guest_cid={guest_cid}, net={:?})",
            rec.backend,
            vm_index.map(|i| (&fork_key, i))
        );
        Ok(Response::VmForked {
            vm_id: fork_id,
            guest_cid,
            source_guest_cid: 0,
            dilation: fork_dilation,
            agent_endpoint: Some(agent_endpoint),
        })
    }

    /// Fork every sandbox in the upgrade handoff back under its own id.
    ///
    /// No file is success. A sandbox that is already live is left
    /// alone. Each entry is restored on its own: a missing or corrupt
    /// snapshot is logged and written to `handoff.failed.json`, and
    /// the daemon still serves. The handoff file is removed either
    /// way, so systemd does not restart into the same failure.
    pub fn restore_upgrade_handoff(&self) {
        let handoff = match crate::upgrade_handoff::load() {
            Ok(Some(handoff)) => handoff,
            Ok(None) => return,
            Err(e) => {
                log::error!("upgrade handoff: {e}; moving the file aside and serving");
                if let Err(e) = crate::upgrade_handoff::quarantine_unreadable() {
                    log::error!("upgrade handoff: {e}");
                }
                return;
            }
        };
        let mut failed = Vec::new();
        let mut restored = 0usize;
        for mut sb in handoff.sandboxes {
            if self.sandboxes.lock().unwrap().contains_key(&sb.sandbox_id) {
                log::info!(
                    "upgrade handoff: sandbox {} is already live; not forking it again",
                    sb.sandbox_id
                );
                continue;
            }
            let resp = self.fork_from_snapshot(
                &sb.snapshot_id,
                Some(&sb.sandbox_id),
                sb.pod_uid.clone(),
                sb.pod_namespace.clone(),
                sb.pod_netns.as_deref(),
                None,
            );
            match resp {
                Response::VmForked { vm_id, .. } => {
                    log::info!(
                        "upgrade handoff: restored sandbox {} as {vm_id} from {}",
                        sb.sandbox_id,
                        sb.snapshot_id
                    );
                    restored += 1;
                }
                Response::Error { message } => {
                    log::error!(
                        "upgrade handoff: restore sandbox {} from {} failed: {message}",
                        sb.sandbox_id,
                        sb.snapshot_id
                    );
                    sb.error = Some(message);
                    failed.push(sb);
                }
                other => {
                    let message = format!("unexpected response {other:?}");
                    log::error!(
                        "upgrade handoff: restore sandbox {} from {} failed: {message}",
                        sb.sandbox_id,
                        sb.snapshot_id
                    );
                    sb.error = Some(message);
                    failed.push(sb);
                }
            }
        }
        let n_failed = failed.len();
        if let Err(e) = crate::upgrade_handoff::write_failed(&failed) {
            log::error!("upgrade handoff: recording failures: {e}");
        }
        if let Err(e) = crate::upgrade_handoff::remove() {
            log::error!("upgrade handoff: {e}");
        }
        log::info!("upgrade handoff: restored {restored} sandbox(es), {n_failed} failed");
    }

    /// A running native VM from a snapshot directory: `MAP_PRIVATE` of
    /// its `memory.bin`, the captured state, writable devices
    /// reflinked out of its disk clones.
    fn build_from_native_snapshot(
        rec: &SnapshotRecord,
        dir: &Path,
        tap: Option<crate::network::TapDevice>,
        fork_id: &str,
    ) -> Result<crate::vm::Vm, String> {
        let path = dir.join("vm_state.json");
        let json =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let mut state: crate::snapshot::VmState =
            serde_json::from_str(&json).map_err(|e| format!("parse {}: {e}", path.display()))?;
        for d in &rec.disks {
            let blk = state.block_devices.get_mut(d.index).ok_or_else(|| {
                format!(
                    "snapshot {}: disk index {} not in its vm_state.json",
                    rec.snapshot_id, d.index
                )
            })?;
            if blk.readonly {
                return Err(format!(
                    "snapshot {}: device {} is read-only in vm_state.json but was captured as \
                     writable",
                    rec.snapshot_id, d.index
                ));
            }
            blk.host_path = dir.join(DISKS_SUBDIR).join(&d.file);
        }
        let keyframe = dir.join("memory.bin");
        let span = crate::mem_layout::MemLayout::from_ram(state.memory_size).span();
        let addr = crate::fork::mmap_base_mem_private(&keyframe, span)
            .map_err(|e| format!("map {}: {e}", keyframe.display()))?;
        let label = format!("snapshot:{}", rec.snapshot_id);
        let built = match tap {
            Some(tap) => {
                crate::fork::build_vm_from_state_and_mem_with_tap(&state, addr, &label, tap)
            }
            None => crate::fork::build_vm_from_state_and_mem_with_clock(
                &state,
                addr,
                &label,
                crate::fork::ClockMode::Wall,
            ),
        };
        let mut vm =
            built.map_err(|e| format!("restore {fork_id} from {}: {e}", rec.snapshot_id))?;
        vm.enable_dirty_tracking()
            .map_err(|e| format!("{fork_id}: enable dirty tracking: {e}"))?;
        vm.start().map_err(|e| format!("{fork_id}: start: {e}"))?;
        vm.set_fork_source_base_path(keyframe);
        Ok(vm)
    }

    /// `usage`. Neither name lists every sandbox. Exactly one name
    /// selects that sandbox. Both set, or an unknown id, is an error.
    pub(super) fn sandbox_usage(
        &self,
        sandbox_id: Option<&str>,
        pod_uid: Option<&str>,
    ) -> Response {
        let targets = match (sandbox_id, pod_uid) {
            (None, None) => {
                let vms = self.vms.lock().unwrap();
                let mut ids: Vec<(String, String)> = vms
                    .iter()
                    .filter_map(|(id, entry)| entry.sandbox_id.clone().map(|sid| (sid, id.clone())))
                    .collect();
                ids.sort();
                ids
            }
            _ => match self.resolve_sandbox(sandbox_id, pod_uid) {
                Ok(one) => vec![one],
                Err(message) => return err(message),
            },
        };
        let mut rows = Vec::with_capacity(targets.len());
        for (sid, vm_id) in targets {
            match self.one_sandbox_usage(&sid, &vm_id) {
                Ok(row) => rows.push(row),
                Err(message) => return err(message),
            }
        }
        rows.sort_by(|left, right| left.sandbox_id.cmp(&right.sandbox_id));
        Response::SandboxUsage { sandboxes: rows }
    }

    fn one_sandbox_usage(&self, sid: &str, vm_id: &str) -> Result<SandboxUsageInfo, String> {
        let sample = {
            let vms = self.vms.lock().unwrap();
            let entry = vms
                .get(vm_id)
                .ok_or_else(|| format!("sandbox {sid}: VM {vm_id} is gone"))?;
            sample_usage(sid, vm_id, entry)?
        };
        measure_usage(&sample)
    }
}

struct UsageSample {
    sandbox_id: String,
    pod_uid: Option<String>,
    vm_id: String,
    state: SandboxRunState,
    keyframe: bool,
    target: UsageTarget,
}

enum UsageTarget {
    Native {
        start: u64,
        len: u64,
        tids: Vec<u32>,
    },
    Firecracker {
        pid: u32,
        jail_vm_id: String,
        memory_bytes: u64,
        vcpus: u32,
    },
}

fn sample_usage(sid: &str, vm_id: &str, entry: &VmEntry) -> Result<UsageSample, String> {
    let state = if entry.vm.paused() || entry.snap.frozen {
        SandboxRunState::Paused
    } else if entry.vm.is_running() {
        SandboxRunState::Running
    } else {
        return Err(format!(
            "sandbox {sid}: VM {vm_id} is neither running nor paused"
        ));
    };
    let target = match &entry.vm {
        Guest::Native(vm) => {
            let tids = vm
                .vcpu_kernel_tids(std::time::Duration::ZERO)
                .ok_or_else(|| {
                    format!("sandbox {sid}: vCPU threads have not published kernel tids")
                })?;
            UsageTarget::Native {
                start: vm.mem_host_addr(),
                len: vm.mem_span(),
                tids,
            }
        }
        Guest::Firecracker(vm) => {
            let memory_bytes = vm
                .memory_mb()
                .checked_mul(1024 * 1024)
                .ok_or_else(|| format!("sandbox {sid}: memory_mb {} overflows", vm.memory_mb()))?;
            UsageTarget::Firecracker {
                pid: vm.pid(),
                jail_vm_id: vm.vm_id().to_string(),
                memory_bytes,
                vcpus: vm.vcpu_count(),
            }
        }
    };
    Ok(UsageSample {
        sandbox_id: sid.to_string(),
        pod_uid: entry.snap.pod_uid.clone(),
        vm_id: vm_id.to_string(),
        state,
        keyframe: entry.vm.keyframe_shared_memory(),
        target,
    })
}

fn measure_usage(sample: &UsageSample) -> Result<SandboxUsageInfo, String> {
    let (totals, ticks) = match &sample.target {
        UsageTarget::Native { start, len, tids } => {
            let totals = native_totals(&sample.sandbox_id, *start, *len)?;
            let ticks = crate::sandbox_usage::thread_ticks(tids)
                .map_err(|err| format!("sandbox {}: {err}", sample.sandbox_id))?;
            (totals, ticks)
        }
        UsageTarget::Firecracker {
            pid,
            jail_vm_id,
            memory_bytes,
            vcpus,
        } => firecracker_totals(&sample.sandbox_id, *pid, jail_vm_id, *memory_bytes, *vcpus)?,
    };
    let resident = crate::sandbox_usage::split_resident(totals, sample.keyframe)
        .map_err(|err| format!("sandbox {}: {err}", sample.sandbox_id))?;
    let cpu_time_ns = crate::sandbox_usage::ticks_to_ns(ticks, crate::cpu_sample::clk_tck())
        .map_err(|err| format!("sandbox {}: {err}", sample.sandbox_id))?;
    Ok(SandboxUsageInfo {
        sandbox_id: sample.sandbox_id.clone(),
        pod_uid: sample.pod_uid.clone(),
        vm_id: sample.vm_id.clone(),
        private_memory_bytes: resident.private_bytes,
        shared_memory_bytes: resident.shared_bytes,
        cpu_time_ns,
        state: sample.state,
    })
}

fn native_totals(
    sid: &str,
    start: u64,
    len: u64,
) -> Result<crate::sandbox_usage::SmapsTotals, String> {
    if crate::broker::client::is_split() {
        let snap = broker_guest_mem(&[crate::broker::KsmRange { start, len }], None, 0)
            .map_err(|err| format!("sandbox {sid}: {err}"))?;
        if snap.cpu_ticks != 0 || snap.cpu_threads != 0 {
            return Err(format!(
                "sandbox {sid}: native guest mem reply carried cpu ticks"
            ));
        }
        return Ok(snap.totals);
    }
    let vmas = crate::sandbox_usage::read_smaps(std::process::id())
        .map_err(|err| format!("sandbox {sid}: {err}"))?;
    crate::sandbox_usage::totals_covering(&vmas, start, len)
        .map_err(|err| format!("sandbox {sid}: {err}"))
}

fn firecracker_totals(
    sid: &str,
    pid: u32,
    jail_vm_id: &str,
    memory_bytes: u64,
    vcpus: u32,
) -> Result<(crate::sandbox_usage::SmapsTotals, u64), String> {
    if crate::broker::client::is_split() {
        let snap = broker_guest_mem(&[], Some(jail_vm_id.to_string()), memory_bytes)
            .map_err(|err| format!("sandbox {sid}: {err}"))?;
        if snap.cpu_threads != vcpus {
            return Err(format!(
                "sandbox {sid}: found {} vcpu threads, VM has {vcpus}",
                snap.cpu_threads
            ));
        }
        return Ok((snap.totals, snap.cpu_ticks));
    }
    if pid == 0 {
        return Err(format!("sandbox {sid}: Firecracker pid is not known"));
    }
    let vmas =
        crate::sandbox_usage::read_smaps(pid).map_err(|err| format!("sandbox {sid}: {err}"))?;
    let totals = crate::sandbox_usage::totals_of_size(&vmas, memory_bytes)
        .map_err(|err| format!("sandbox {sid}: {err}"))?;
    let (ticks, threads) =
        crate::sandbox_usage::vcpu_ticks(pid).map_err(|err| format!("sandbox {sid}: {err}"))?;
    if threads != vcpus {
        return Err(format!(
            "sandbox {sid}: found {threads} vcpu threads, VM has {vcpus}"
        ));
    }
    Ok((totals, ticks))
}

struct GuestMemSnap {
    totals: crate::sandbox_usage::SmapsTotals,
    cpu_ticks: u64,
    cpu_threads: u32,
}

fn broker_guest_mem(
    ranges: &[crate::broker::KsmRange],
    fc_vm_id: Option<String>,
    memory_bytes: u64,
) -> Result<GuestMemSnap, String> {
    let (reply, fds) = crate::broker::client::call(
        &crate::broker::Verb::GuestMem {
            ranges: ranges.to_vec(),
            fc_vm_id,
            memory_bytes,
        },
        &[],
    )
    .map_err(|err| format!("guest mem: {err}"))?;
    if !fds.is_empty() {
        return Err(format!("guest mem reply carried {} descriptors", fds.len()));
    }
    match reply {
        crate::broker::Reply::GuestMem {
            rss_kb,
            private_kb,
            shared_kb,
            ksm_kb,
            anonymous_kb,
            cpu_ticks,
            cpu_threads,
        } => Ok(GuestMemSnap {
            totals: crate::sandbox_usage::SmapsTotals {
                rss_kb,
                private_kb,
                shared_kb,
                ksm_kb,
                anonymous_kb,
            },
            cpu_ticks,
            cpu_threads,
        }),
        crate::broker::Reply::Failed { message, .. } => Err(message),
        other => Err(format!("guest mem: unexpected reply {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::Request;
    use super::*;

    fn message(resp: Response) -> String {
        match resp {
            Response::Error { message } => message,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// The pod's shim deletes its image slots with the pod. A snapshot
    /// taken before, or of a fork that still has them open, must keep
    /// their bytes.
    #[test]
    fn a_native_snapshot_keeps_the_image_slots_of_a_deleted_pod() {
        let root = std::env::temp_dir().join(format!("k7d-keep-slots-{}", std::process::id()));
        let shim = root.join("k7d-shim-a/image-slots");
        let staging = root.join("staging");
        let published = root.join("snap-a");
        std::fs::create_dir_all(&shim).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        let slot = shim.join("slot-0.img");
        std::fs::write(&slot, [7u8; 512]).unwrap();
        let state = serde_json::json!({"block_devices": [
            {"host_path": "/var/lib/k7d/images/a.erofs", "readonly": true},
            {"host_path": root.join("scratch.img"), "readonly": false},
            {"host_path": slot, "readonly": true},
        ], "tsc": u64::MAX});
        std::fs::write(staging.join("vm_state.json"), state.to_string()).unwrap();

        let running = crate::block::open_read_only(&slot).unwrap();
        std::fs::remove_dir_all(root.join("k7d-shim-a")).unwrap();
        keep_native_image_slots(&staging, &published).unwrap();
        drop(running);
        assert!(crate::block::open_read_only(&slot).is_err());

        std::fs::rename(&staging, &published).unwrap();
        let kept: serde_json::Value =
            serde_json::from_slice(&std::fs::read(published.join("vm_state.json")).unwrap())
                .unwrap();
        let copy = published.join("image-slots/slot-2.img");
        assert_eq!(
            kept["block_devices"][2]["host_path"],
            serde_json::json!(copy)
        );
        assert_eq!(std::fs::read(&copy).unwrap(), [7u8; 512]);
        for (i, device) in state["block_devices"].as_array().unwrap()[..2]
            .iter()
            .enumerate()
        {
            assert_eq!(&kept["block_devices"][i], device);
        }
        assert_eq!(kept["tsc"], state["tsc"]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn fork_vm_wire_keeps_vm_id_and_adds_snapshot_id() {
        let old: Request = serde_json::from_str(r#"{"op":"fork_vm","vm_id":"vm-1"}"#).unwrap();
        assert!(matches!(
            old,
            Request::ForkVm { vm_id: Some(ref v), snapshot_id: None, .. } if v == "vm-1"
        ));
        let snap: Request =
            serde_json::from_str(r#"{"op":"fork_vm","snapshot_id":"snap-0123456789abcdef"}"#)
                .unwrap();
        assert!(matches!(
            snap,
            Request::ForkVm {
                vm_id: None,
                snapshot_id: Some(_),
                ..
            }
        ));
        let take: Request = serde_json::from_str(
            r#"{"op":"sandbox_snapshot","pod_uid":"u","name":"n","labels":{"k":"v"}}"#,
        )
        .unwrap();
        assert_eq!(take.op_name(), "sandbox_snapshot");
        assert!(take.is_mutating());
        let list: Request = serde_json::from_str(r#"{"op":"sandbox_snapshot_list"}"#).unwrap();
        assert!(!list.is_mutating(), "listing is read-only");
    }

    #[test]
    fn ops_need_exactly_one_address() {
        let d = Daemon::new();
        let both = message(d.handle(Request::ForkVm {
            vm_id: Some("a".into()),
            snapshot_id: Some("snap-0123456789abcdef".into()),
            sandbox_id: None,
            pod_uid: None,
            pod_namespace: None,
            pod_netns: None,
            dilation: None,
        }));
        assert!(both.contains("exactly one"), "{both}");
        let neither = message(d.handle(Request::SandboxPause {
            sandbox_id: None,
            pod_uid: None,
            pod: None,
        }));
        assert!(neither.contains("exactly one"), "{neither}");
        let unknown = message(d.handle(Request::SandboxResume {
            sandbox_id: None,
            pod_uid: Some("no-such-uid".into()),
        }));
        assert!(unknown.contains("no-such-uid"), "{unknown}");
        let gone = message(d.handle(Request::SandboxRollback {
            sandbox_id: Some("no-such-sandbox".into()),
            pod_uid: None,
            snapshot_id: "snap-0123456789abcdef".into(),
        }));
        assert!(gone.contains("no-such-sandbox"), "{gone}");
        let post = message(d.handle(Request::SandboxPostFork {
            sandbox_id: None,
            pod_uid: None,
        }));
        assert!(post.contains("exactly one"), "{post}");
        let post_both = message(d.handle(Request::SandboxPostFork {
            sandbox_id: Some("sb".into()),
            pod_uid: Some("uid".into()),
        }));
        assert!(post_both.contains("exactly one"), "{post_both}");
        let post_gone = message(d.handle(Request::SandboxPostFork {
            sandbox_id: Some("no-such-sandbox".into()),
            pod_uid: None,
        }));
        assert!(post_gone.contains("no-such-sandbox"), "{post_gone}");
        let bad = message(d.handle(Request::SandboxSnapshot {
            sandbox_id: Some("s".into()),
            pod_uid: None,
            name: "n".into(),
            labels: BTreeMap::new(),
            if_name_exists: Some("maybe".into()),
        }));
        assert!(bad.contains("if_name_exists"), "{bad}");
    }

    #[test]
    fn sandbox_post_fork_wire_is_a_write_and_names_one_sandbox() {
        let req: Request =
            serde_json::from_str(r#"{"op":"sandbox_post_fork","sandbox_id":"sb-1"}"#).unwrap();
        assert_eq!(req.op_name(), "sandbox_post_fork");
        assert!(req.is_mutating());
        let by_pod: Request =
            serde_json::from_str(r#"{"op":"sandbox_post_fork","pod_uid":"pod-1"}"#).unwrap();
        assert!(matches!(
            by_pod,
            Request::SandboxPostFork {
                sandbox_id: None,
                pod_uid: Some(_),
            }
        ));
    }

    #[test]
    fn pause_reads_the_probes_of_the_pod_in_the_request() {
        let pod = serde_json::json!({
            "metadata": {"namespace": "labs", "name": "job", "uid": "pod-1"},
            "spec": {"containers": [{
                "name": "sandbox",
                "readinessProbe": {"exec": {"command": ["ready"]}}
            }]}
        });
        let probes = pause_probes(Some("pod-1"), Some(&pod)).unwrap().unwrap();
        assert_eq!(probes.readiness_exec, vec![vec!["ready"]]);
        let other = pause_probes(Some("pod-2"), Some(&pod)).err().unwrap();
        assert!(
            other.contains("pod-1") && other.contains("pod-2"),
            "{other}"
        );
        assert!(pause_probes(None, None).unwrap().is_none());
    }

    #[test]
    fn pause_refuses_http_liveness_and_splits_exec_probes() {
        let ok = probes_for_pause(&serde_json::json!({
            "metadata": {"namespace": "labs", "name": "job"},
            "spec": {"containers": [{
                "name": "sandbox",
                "livenessProbe": {"exec": {"command": ["/bin/true"]}},
                "readinessProbe": {"exec": {"command": ["/bin/sh", "-c", "echo ready"]}}
            }]}
        }))
        .unwrap();
        assert_eq!(ok.liveness_exec, vec![vec!["/bin/true"]]);
        assert_eq!(ok.readiness_exec, vec![vec!["/bin/sh", "-c", "echo ready"]]);

        let http = probes_for_pause(&serde_json::json!({
            "metadata": {"namespace": "labs", "name": "job"},
            "spec": {"containers": [{
                "name": "sandbox",
                "livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
                "readinessProbe": {"exec": {"command": ["/bin/true"]}}
            }]}
        }))
        .unwrap_err();
        assert!(http.contains("labs/job"), "{http}");
        assert!(http.contains("container sandbox"), "{http}");
        assert!(
            http.contains("livenessProbe httpGet port 8080 path /healthz"),
            "{http}"
        );

        let tcp = probes_for_pause(&serde_json::json!({
            "metadata": {"namespace": "labs", "name": "job"},
            "spec": {"containers": [{
                "name": "sandbox",
                "livenessProbe": {"tcpSocket": {"port": "metrics"}},
                "readinessProbe": {"httpGet": {"path": "/", "port": 80}}
            }]}
        }))
        .unwrap_err();
        assert!(
            tcp.contains("livenessProbe tcpSocket port metrics"),
            "{tcp}"
        );

        let same = probes_for_pause(&serde_json::json!({
            "metadata": {"namespace": "labs", "name": "job"},
            "spec": {"containers": [{
                "name": "sandbox",
                "livenessProbe": {"exec": {"command": ["/bin/true"]}},
                "readinessProbe": {"exec": {"command": ["/bin/true"]}}
            }]}
        }))
        .unwrap_err();
        assert!(same.contains("share exec"), "{same}");

        let bare = probes_for_pause(&serde_json::json!({
            "metadata": {"namespace": "labs", "name": "job"},
            "spec": {"containers": [{"name": "sandbox"}]}
        }))
        .unwrap_err();
        assert!(bare.contains("no readinessProbe"), "{bare}");
    }

    /// A handoff that names a snapshot the store does not have must not
    /// fail the start. The entry is recorded and the handoff file is
    /// consumed, which is what keeps systemd from crash-looping.
    #[test]
    fn missing_snapshot_is_set_aside_and_the_daemon_stays_up() {
        let dir = std::env::temp_dir().join(format!(
            "k7d-handoff-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let handoff_path = dir.join("handoff.json");
        let snaps = dir.join("snaps");
        std::fs::create_dir_all(&snaps).unwrap();
        std::fs::write(
            &handoff_path,
            r#"{"version":1,"sandboxes":[
                {"sandbox_id":"already","snapshot_id":"snap-aaaaaaaaaaaaaaaa"},
                {"sandbox_id":"missing","snapshot_id":"snap-bbbbbbbbbbbbbbbb","pod_netns":"/var/run/netns/cni-x"}
            ]}"#,
        )
        .unwrap();
        struct EnvRestore {
            handoff: Option<String>,
            root: Option<String>,
            dir: std::path::PathBuf,
        }
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                match self.handoff.take() {
                    Some(v) => std::env::set_var("K7D_UPGRADE_HANDOFF", v),
                    None => std::env::remove_var("K7D_UPGRADE_HANDOFF"),
                }
                match self.root.take() {
                    Some(v) => std::env::set_var("K7D_SNAPSHOT_ROOT", v),
                    None => std::env::remove_var("K7D_SNAPSHOT_ROOT"),
                }
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
        let _env = EnvRestore {
            handoff: std::env::var("K7D_UPGRADE_HANDOFF").ok(),
            root: std::env::var("K7D_SNAPSHOT_ROOT").ok(),
            dir: dir.clone(),
        };
        std::env::set_var("K7D_UPGRADE_HANDOFF", &handoff_path);
        std::env::set_var("K7D_SNAPSHOT_ROOT", &snaps);
        let daemon = Daemon::new();
        daemon
            .sandboxes
            .lock()
            .unwrap()
            .insert("already".into(), "vm-x".into());
        daemon.restore_upgrade_handoff();
        assert!(
            !handoff_path.exists(),
            "the handoff file must be consumed so the next start does not retry it"
        );
        let failed = std::fs::read_to_string(dir.join("handoff.failed.json"))
            .expect("failed entries are recorded");
        assert!(failed.contains("missing"), "{failed}");
        assert!(failed.contains("no such snapshot"), "{failed}");
        assert!(
            !failed.contains("already"),
            "a live sandbox is not a failure: {failed}"
        );
    }
}
