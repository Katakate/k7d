//! The control socket's published contract.
//!
//! `proto/k7d-control-request.schema.json` and
//! `proto/k7d-control-response.schema.json` are JSON Schema for every
//! control request and reply, generated from the `k7d-proto` types.
//! `proto/fixtures/<op>.json` is one golden request/reply pair per op.
//!
//! The test fails when a type changed and those files were not
//! regenerated. Rebuild them with `K7D_UPDATE_PROTO=1 cargo test -p
//! k7d-proto --features schema --test published_schema`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use k7d_proto::autowarp::{AutoWarpMode, AutoWarpStats};
use k7d_proto::bundle::{
    BundleFile, BundleFileKind, BundleManifest, ChunkRecord, CpuProfile, Virt, DEFAULT_CHUNK_SIZE,
    HMAC_ANNOTATION, MEDIA_TYPE_CHUNK, MEDIA_TYPE_CHUNK_ZSTD, MEDIA_TYPE_CONFIG, SCHEMA_VERSION,
    ZSTD_LEVEL,
};
use k7d_proto::clock::ClockMode;
use k7d_proto::control::{
    BlockDeviceConfig, ContainerScratchConfig, DataDiskConfig, DockerConfig, JailInfo, NetConfig,
    Request, Response, SandboxRunState, SandboxUsageInfo, ShareConfig, TreeForkedBranch,
    TreeSummary, TreeUsageInfo, TreeWatchSnapshot, VmConfig, VmInfo,
};
use k7d_proto::dilation::{DilationPolicyConfig, DilationPolicyMode};
use k7d_proto::guest::{AgentEndpoint, Backend};
use k7d_proto::netjail::{CidrPort, EgressMode, EgressPolicy};
use k7d_proto::snapshot::{SnapshotDisk, SnapshotNet, SnapshotRecord};
use k7d_proto::tree::{NodeInfo, NodeState, PayloadKind, RetainedKeyframe};
use k7d_proto::{
    default_tree_budget, for_backend, CONTROL_PROTO_NAME, CONTROL_PROTO_VERSION, DEFAULT_SOCKET,
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

const VM: &str = "vm-1";
const SANDBOX: &str = "sandbox-1";
const POD: &str = "pod-uid-1";
const TREE: &str = "tree-1";
const NODE: &str = "root";
const SNAP: &str = "snap-0123456789abcdef";
const CLUSTER: &str = "cluster-1";

#[derive(Serialize)]
struct Fixture<'a> {
    read_only: bool,
    request: &'a Request,
    reply: &'a Response,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn pretty(value: &impl Serialize) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("json");
    text.push('\n');
    text
}

fn schema_of<T: JsonSchema>() -> String {
    pretty(&schemars::schema_for!(T))
}

fn publish(path: &Path, body: &str, update: bool) {
    if update {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
        return;
    }
    let on_disk = fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "missing {}\n{e}\nregenerate with K7D_UPDATE_PROTO=1 cargo test -p k7d-proto --features schema --test published_schema",
            path.display()
        )
    });
    assert_eq!(
        on_disk, body,
        "{} is stale; regenerate with K7D_UPDATE_PROTO=1 cargo test -p k7d-proto --features schema --test published_schema",
        path.display()
    );
}

fn singleton_string(schema: &Value) -> Option<String> {
    if let Some(Value::String(text)) = schema.get("const") {
        return Some(text.clone());
    }
    let Value::Array(items) = schema.get("enum")? else {
        return None;
    };
    if items.len() == 1 {
        if let Value::String(text) = &items[0] {
            return Some(text.clone());
        }
    }
    None
}

/// Every single-value `tag` enum in `schema` (`op` on requests, `status`
/// on replies). A new variant shows up here, so the fixture list has to
/// grow with it.
fn collect_tag(schema: &Value, tag: &str, out: &mut BTreeSet<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(Value::Object(props)) = map.get("properties") {
                if let Some(field) = props.get(tag) {
                    if let Some(name) = singleton_string(field) {
                        out.insert(name);
                    }
                }
            }
            for child in map.values() {
                collect_tag(child, tag, out);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_tag(child, tag, out);
            }
        }
        _ => {}
    }
}

fn status_of(reply: &Response) -> String {
    let value = serde_json::to_value(reply).expect("reply");
    value
        .get("status")
        .and_then(Value::as_str)
        .expect("tagged reply")
        .to_string()
}

fn vm() -> VmConfig {
    VmConfig {
        kernel: Some("/usr/local/share/k7d/vmlinux".to_string()),
        initrd: None,
        cmdline: Some("root=/dev/vda console=ttyS0".to_string()),
        memory_mb: 512,
        vcpus: 2,
        cpu_quota: Some(100_000),
        cpu_period: Some(100_000),
        vsock: true,
        virtiofs: vec![ShareConfig {
            host_dir: "/var/lib/k7d/share".to_string(),
            guest_mount: "/share".to_string(),
            readonly: true,
        }],
        block_devices: vec![BlockDeviceConfig {
            host_path: "/var/lib/k7d/root.img".to_string(),
            readonly: true,
            guest_mount: Some("/".to_string()),
            fstype: Some("erofs".to_string()),
        }],
        guest_dirs: vec!["/run/empty".to_string()],
        scratch_size_bytes: Some(1_073_741_824),
        container_scratch: vec![ContainerScratchConfig {
            name: "app".to_string(),
            size_bytes: 268_435_456,
        }],
        data_disks: vec![DataDiskConfig {
            id: "data-1".to_string(),
            size_bytes: 1_073_741_824,
            guest_mount: "/data".to_string(),
        }],
        docker: Some(DockerConfig {
            graph_size_bytes: 8_589_934_592,
        }),
        sandbox_id: Some(SANDBOX.to_string()),
        pod_uid: Some(POD.to_string()),
        pod_namespace: Some("labs".to_string()),
        network: Some(NetConfig {
            cluster_id: CLUSTER.to_string(),
            vm_index: Some(0),
            pod_netns: Some("/var/run/netns/pod-1".to_string()),
        }),
        dilation: Some(1),
        backend: Backend::Native,
        fc_shared_load_mem: false,
        transport: k7d_proto::Transport::Mmio,
    }
}

fn endpoint() -> AgentEndpoint {
    AgentEndpoint::Vsock { cid: 42 }
}

fn node() -> NodeInfo {
    NodeInfo {
        id: NODE.to_string(),
        parent: None,
        children: vec!["child".to_string()],
        state: NodeState::Live,
        dirty_page_count: 0,
        has_base_snapshot: true,
        label: "root".to_string(),
        created_at_unix: 1_700_000_000,
        last_active_at_unix: 1_700_000_100,
        protected: false,
        kind: PayloadKind::Vm,
        vm_count: 1,
        parked_disk_dirs: Vec::new(),
        auto_suspended: false,
        base_identity: 1,
        retained_keyframes: vec![RetainedKeyframe {
            identity: 1,
            disk_bytes: 4096,
        }],
        base_disk_bytes: Some(4096),
    }
}

fn bundle_manifest() -> BundleManifest {
    BundleManifest {
        schema_version: SCHEMA_VERSION,
        snapshot_id: SNAP.to_string(),
        chunk_size: DEFAULT_CHUNK_SIZE,
        cpu_profile: CpuProfile {
            vendor: "AuthenticAMD".to_string(),
            family: 25,
            model: 97,
            stepping: 2,
            cpuid_hash: "ab".repeat(32),
            kvm_capabilities: vec![1],
            virt: Virt::Metal,
        },
        backend: Backend::Native,
        record: snapshot(),
        files: vec![BundleFile {
            kind: BundleFileKind::Snapshot,
            path: "memory.bin".to_string(),
            digest: "cd".repeat(32),
            chunks: vec![ChunkRecord {
                offset: 0,
                len: 4096,
                hole: true,
                uncompressed_sha256: None,
            }],
        }],
        zstd_level: ZSTD_LEVEL,
        media_type_raw: MEDIA_TYPE_CHUNK.to_string(),
        media_type_zstd: MEDIA_TYPE_CHUNK_ZSTD.to_string(),
        hmac_annotation: HMAC_ANNOTATION.to_string(),
        media_type_config: MEDIA_TYPE_CONFIG.to_string(),
    }
}

fn snapshot() -> SnapshotRecord {
    SnapshotRecord {
        snapshot_id: SNAP.to_string(),
        keyframe_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
        content_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_string(),
        sandbox_id: SANDBOX.to_string(),
        pod_uid: Some(POD.to_string()),
        pod_namespace: Some("labs".to_string()),
        vm_id: VM.to_string(),
        name: "before-write".to_string(),
        labels: BTreeMap::from([("episode".to_string(), "1".to_string())]),
        backend: Backend::Native,
        created_at_unix: 1_700_000_000,
        bytes_mem: 4096,
        bytes_disk: 8192,
        incremental: true,
        memory_mb: 512,
        vcpus: 2,
        cpu_quota: Some(100_000),
        cpu_period: Some(100_000),
        disks: vec![SnapshotDisk {
            index: 0,
            live_path: PathBuf::from("/var/lib/k7d/root.img"),
            file: "disk-0.img".to_string(),
        }],
        net: Some(SnapshotNet {
            vm_index: 0,
            in_pod: true,
            egress: EgressPolicy {
                mode: EgressMode::Whitelist,
                allow: vec![CidrPort {
                    cidr: "10.200.0.0/24".to_string(),
                    port: 443,
                }],
                allow_dns: Some(Ipv4Addr::new(10, 200, 0, 1)),
            },
        }),
    }
}

fn usage() -> TreeUsageInfo {
    TreeUsageInfo {
        live_vm_count: 1,
        live_ram_bytes: 512 * 1024 * 1024,
        disk_bytes: 4096,
        total_nodes: 1,
        live_node_count: 1,
    }
}

fn policy() -> DilationPolicyConfig {
    DilationPolicyConfig {
        window: Some(8),
        saturated: Some(0.9),
        quiet: Some(0.2),
        cadence_ms: None,
        ladder: Some(vec![8, 4, 2, 1]),
    }
}

fn auto_warp_reply() -> Response {
    Response::AutoWarp {
        cluster_id: CLUSTER.to_string(),
        mode: AutoWarpMode::Jump,
        holders: vec!["gym".to_string()],
        stats: AutoWarpStats {
            cycles: 4,
            warps: 1,
            guest_ns_added: 1_000_000,
            ..AutoWarpStats::default()
        },
    }
}

fn tree_forked() -> Response {
    Response::TreeForked {
        node_id: "child".to_string(),
        guest_cids: vec![43],
        agent_endpoints: vec![AgentEndpoint::Vsock { cid: 43 }],
        fork_memory_full_copy: vec![false],
        latency_ns: 1_000,
        dilation: 1,
        pause_skew_ns: None,
    }
}

#[allow(clippy::too_many_lines)]
fn examples() -> Vec<(Request, Response)> {
    let labels = BTreeMap::from([("episode".to_string(), "1".to_string())]);
    vec![
        (
            Request::Ping,
            Response::Pong {
                version: "0.10.0".to_string(),
                fork_nonquiescent_blk: 0,
                fork_nonquiescent_net: 0,
            },
        ),
        (
            Request::Hello {
                proto: CONTROL_PROTO_NAME.to_string(),
                version: CONTROL_PROTO_VERSION,
            },
            Response::Hello {
                proto: CONTROL_PROTO_NAME.to_string(),
                version: CONTROL_PROTO_VERSION,
                daemon_version: "0.10.0".to_string(),
            },
        ),
        (
            Request::Capabilities,
            Response::Capabilities {
                backends: vec![
                    for_backend(Backend::Native, true),
                    for_backend(Backend::Firecracker, false),
                ],
                dilation_probe_error: None,
            },
        ),
        (
            Request::CreateVm { config: vm() },
            Response::VmCreated {
                vm_id: VM.to_string(),
                guest_cid: 42,
                vm_index: Some(0),
                pod_netns_attached: true,
                pooled: false,
                agent_endpoint: Some(endpoint()),
            },
        ),
        (
            Request::VmStatus {
                vm_id: VM.to_string(),
            },
            Response::VmState {
                vm_id: VM.to_string(),
                state: "running".to_string(),
                guest_cid: 42,
                virtiofs_shares: 1,
                block_devices: 2,
                fork_memory_full_copy: false,
                kernel: "/usr/local/share/k7d/vmlinux".to_string(),
                backend: Backend::Native,
            },
        ),
        (
            Request::DumpSerial {
                vm_id: Some(VM.to_string()),
                guest_cid: None,
            },
            Response::SerialDump {
                vm_id: VM.to_string(),
                guest_cid: 42,
                console: "Linux version\n".to_string(),
            },
        ),
        (
            Request::ListVms,
            Response::VmList {
                vms: vec![VmInfo {
                    vm_id: VM.to_string(),
                    guest_cid: 42,
                    state: "running".to_string(),
                    sandbox_id: Some(SANDBOX.to_string()),
                    backend: Backend::Firecracker,
                    jail: Some(JailInfo {
                        pid: 100,
                        uid: 12_345,
                        chroot: "/srv/jail/vm-1".to_string(),
                    }),
                }],
            },
        ),
        (
            Request::StopVm {
                vm_id: VM.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::DeleteDataDisk {
                id: "data-1".to_string(),
            },
            Response::Ok,
        ),
        (
            Request::UpdateDrive {
                vm_id: VM.to_string(),
                device_index: 0,
                host_path: "/var/lib/k7d/filled.img".to_string(),
            },
            Response::Ok,
        ),
        (
            Request::LookupSandbox {
                sandbox_id: SANDBOX.to_string(),
            },
            sandbox_found(false),
        ),
        (
            Request::ReattachSandbox {
                sandbox_id: SANDBOX.to_string(),
            },
            sandbox_found(false),
        ),
        (
            Request::ForkVm {
                vm_id: Some(VM.to_string()),
                snapshot_id: None,
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: Some(POD.to_string()),
                pod_namespace: Some("labs".to_string()),
                pod_netns: Some("/var/run/netns/fork-1".to_string()),
                dilation: Some(1),
            },
            Response::VmForked {
                vm_id: "vm-2".to_string(),
                guest_cid: 43,
                source_guest_cid: 42,
                dilation: 1,
                agent_endpoint: Some(AgentEndpoint::Vsock { cid: 43 }),
            },
        ),
        (
            Request::PauseVm {
                vm_id: VM.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::ResumeVm {
                vm_id: VM.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::SandboxSnapshot {
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: None,
                name: "before-write".to_string(),
                labels: labels.clone(),
                if_name_exists: None,
            },
            Response::SnapshotTaken {
                snapshot_id: SNAP.to_string(),
                keyframe_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                content_digest:
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_string(),
                sessions_interrupted: true,
                bytes_mem: 4096,
                bytes_disk: 8192,
                created_at_unix: 1_700_000_000,
                incremental: true,
            },
        ),
        (
            Request::SandboxSnapshotList {
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: None,
            },
            Response::SnapshotList {
                snapshots: vec![snapshot()],
            },
        ),
        (
            Request::SandboxSnapshotDelete {
                snapshot_id: SNAP.to_string(),
            },
            Response::SnapshotDeleted {
                snapshot_id: SNAP.to_string(),
            },
        ),
        (
            Request::SnapshotExport {
                snapshot_id: SNAP.to_string(),
            },
            Response::SnapshotExported {
                snapshot_id: SNAP.to_string(),
                manifest: bundle_manifest(),
            },
        ),
        (
            Request::SnapshotImport {
                dir: format!("/var/lib/k7d/exports/{SNAP}"),
            },
            Response::SnapshotImported {
                snapshot_id: SNAP.to_string(),
            },
        ),
        (
            Request::SnapshotExportRelease {
                snapshot_id: SNAP.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::SandboxRollback {
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: None,
                snapshot_id: SNAP.to_string(),
            },
            Response::SandboxRolledBack {
                sandbox_id: SANDBOX.to_string(),
                vm_id: VM.to_string(),
                snapshot_id: SNAP.to_string(),
                guest_cid: 42,
                agent_endpoint: endpoint(),
            },
        ),
        (
            Request::SandboxPause {
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: None,
                pod: None,
            },
            sandbox_state(true),
        ),
        (
            Request::SandboxResume {
                sandbox_id: None,
                pod_uid: Some(POD.to_string()),
            },
            sandbox_state(false),
        ),
        (
            Request::SandboxPostFork {
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: None,
            },
            sandbox_post_fork_reply(),
        ),
        (
            Request::Usage {
                sandbox_id: Some(SANDBOX.to_string()),
                pod_uid: None,
            },
            Response::SandboxUsage {
                sandboxes: vec![SandboxUsageInfo {
                    sandbox_id: SANDBOX.to_string(),
                    pod_uid: Some(POD.to_string()),
                    vm_id: VM.to_string(),
                    private_memory_bytes: 64 * 1024 * 1024,
                    shared_memory_bytes: 192 * 1024 * 1024,
                    cpu_time_ns: 1_500_000_000,
                    state: SandboxRunState::Running,
                }],
            },
        ),
        (
            Request::WarpClock {
                cluster_id: CLUSTER.to_string(),
                delta_ms: 90_000,
            },
            Response::Warped {
                cluster_id: CLUSTER.to_string(),
                vm_ids: vec![VM.to_string()],
                delta_ms: 90_000,
                latency_ns: 1_000,
            },
        ),
        (
            Request::SetDilation {
                cluster_id: CLUSTER.to_string(),
                factor: 4,
            },
            Response::DilationSet {
                cluster_id: CLUSTER.to_string(),
                vm_ids: vec![VM.to_string()],
                factor: 4,
                latency_ns: 1_000,
            },
        ),
        (
            Request::AutoWarp {
                cluster_id: CLUSTER.to_string(),
                mode: AutoWarpMode::Jump,
            },
            auto_warp_reply(),
        ),
        (
            Request::AutoWarpStatus {
                cluster_id: CLUSTER.to_string(),
            },
            auto_warp_reply(),
        ),
        (
            Request::AutoWarpHold {
                cluster_id: CLUSTER.to_string(),
                holder: "gym".to_string(),
                hold: true,
            },
            auto_warp_reply(),
        ),
        (
            Request::TreeCreate {
                config: vm(),
                budget: Some(default_tree_budget()),
                tree_id: Some(TREE.to_string()),
                dilation_policy: Some(DilationPolicyMode::Fixed),
                dilation_config: None,
            },
            tree_created(),
        ),
        (
            Request::TreeCreateCluster {
                vm_count: 3,
                config: vm(),
                budget: None,
                tree_id: Some(TREE.to_string()),
                egress: Some(EgressPolicy {
                    mode: EgressMode::Deny,
                    ..EgressPolicy::default()
                }),
                dilation_policy: Some(DilationPolicyMode::Track),
                dilation_config: Some(policy()),
                ksm: false,
            },
            tree_created(),
        ),
        (
            Request::TreeAdoptCluster {
                vm_ids: vec![VM.to_string()],
                budget: None,
                tree_id: Some(TREE.to_string()),
                egress: None,
                dilation_policy: None,
                dilation_config: None,
                ksm: false,
            },
            tree_created(),
        ),
        (
            Request::TreeFork {
                tree_id: TREE.to_string(),
                source_id: NODE.to_string(),
                label: "child".to_string(),
                dilation: Some(1),
                dilation_policy: None,
                dilation_config: None,
            },
            tree_forked(),
        ),
        (
            Request::TreeForkBatch {
                tree_id: TREE.to_string(),
                source_id: NODE.to_string(),
                labels: vec!["a".to_string(), "b".to_string()],
                dilation: None,
                dilation_policy: None,
                dilation_config: None,
            },
            Response::TreeForkBatch {
                forks: vec![TreeForkedBranch {
                    node_id: "a".to_string(),
                    guest_cids: vec![43],
                    agent_endpoints: vec![AgentEndpoint::Vsock { cid: 43 }],
                    fork_memory_full_copy: vec![false],
                    latency_ns: 2_000,
                    dilation: 1,
                    pause_skew_ns: None,
                }],
                latency_ns: 2_000,
                pause_skew_ns: None,
            },
        ),
        (
            Request::TreePrepareForkSource {
                tree_id: TREE.to_string(),
                node_id: NODE.to_string(),
                refresh: false,
            },
            Response::TreePrepared {
                node_id: NODE.to_string(),
                wrote_base: true,
                wrote_base_incremental: true,
                base_disk_bytes: 4096,
                latency_ns: 2_000,
                guest_cids: vec![42],
                agent_endpoints: vec![endpoint()],
            },
        ),
        (
            Request::TreeRollback {
                tree_id: TREE.to_string(),
                node_id: NODE.to_string(),
                label: "rolled".to_string(),
            },
            tree_forked(),
        ),
        (
            Request::TreeProtect {
                tree_id: TREE.to_string(),
                node_id: NODE.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::TreeUnprotect {
                tree_id: TREE.to_string(),
                node_id: NODE.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::TreeSuspend {
                tree_id: TREE.to_string(),
                node_id: NODE.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::TreeResume {
                tree_id: TREE.to_string(),
                node_id: NODE.to_string(),
                clock: ClockMode::Wall,
            },
            Response::TreeResumed {
                node_id: NODE.to_string(),
                guest_cids: vec![44],
                agent_endpoints: vec![AgentEndpoint::Vsock { cid: 44 }],
                at_rest_ms: 10_000,
            },
        ),
        (
            Request::TreePrune {
                tree_id: TREE.to_string(),
                node_id: "child".to_string(),
            },
            Response::Ok,
        ),
        (
            Request::TreeAutoEvict {
                tree_id: TREE.to_string(),
            },
            Response::TreeEvicted {
                evicted: vec!["child".to_string()],
            },
        ),
        (
            Request::TreeNodes {
                tree_id: TREE.to_string(),
            },
            tree_node_list(),
        ),
        (
            Request::TreeList,
            Response::TreeList {
                trees: vec![summary()],
            },
        ),
        (
            Request::TreeWatch {
                tree_id: Some(TREE.to_string()),
            },
            Response::TreeWatching {
                trees: vec![TreeWatchSnapshot {
                    tree_id: TREE.to_string(),
                    kind: "vm".to_string(),
                    nodes: vec![node()],
                    usage: usage(),
                    budget: default_tree_budget(),
                    live_guest_cids: HashMap::new(),
                    pause_skew_ns: None,
                }],
            },
        ),
        (
            Request::TreeDrop {
                tree_id: TREE.to_string(),
            },
            Response::Ok,
        ),
        (
            Request::TreeOpen {
                tree_id: TREE.to_string(),
            },
            Response::TreeOpened {
                tree_id: TREE.to_string(),
                root_id: NODE.to_string(),
                nodes: vec![node()],
            },
        ),
        (
            Request::PoolStatus,
            Response::PoolStatus {
                size: 2,
                idle: 1,
                hits: 3,
                misses: 1,
            },
        ),
        (
            Request::Doctor,
            Response::Doctor {
                kvm: true,
                vhost_vsock: true,
                tun: true,
                cgroup_v2: true,
                ok: true,
                fc_fork_mode: "diff".to_string(),
                ksm_run: Some(0),
                details: vec!["ok kvm".to_string()],
            },
        ),
        (
            Request::SetDilationPolicy {
                tree_id: TREE.to_string(),
                node_id: None,
                mode: DilationPolicyMode::Down,
                config: Some(policy()),
            },
            Response::DilationPolicySet {
                tree_id: TREE.to_string(),
                mode: DilationPolicyMode::Down,
                nodes: vec![NODE.to_string()],
                ladder: vec![8, 4, 2, 1],
            },
        ),
        (
            Request::ReplicateCopy {
                src: "/var/lib/k7d/disks/snapshots/snap-aa".to_string(),
                dst: "/var/lib/k7d/replicate-staging/snap-aa".to_string(),
            },
            Response::ReplicateCopied {
                sent: 4096,
                skipped: 0,
                holes: 0,
                members: 1,
            },
        ),
        (
            Request::ReplicateRestore {
                dir: "/var/lib/k7d/replicate-staging/snap-aa".to_string(),
            },
            Response::ReplicateRestored {
                snapshot_ids: vec!["snap-aa".to_string()],
            },
        ),
        (
            Request::ReplicateFork {
                snapshot_ids: vec!["snap-aa".to_string()],
                sandbox_id: Some("sandbox-1".to_string()),
                pod_uid: Some("pod-uid-1".to_string()),
                pod_namespace: Some("labs".to_string()),
                pod_netns: Some("/var/run/netns/fork-1".to_string()),
            },
            Response::ReplicateForked {
                vm_ids: vec!["vm-1".to_string()],
            },
        ),
    ]
}

fn sandbox_found(frozen: bool) -> Response {
    Response::SandboxFound {
        vm_id: VM.to_string(),
        guest_cid: 42,
        vcpus: 2,
        vm_index: Some(0),
        cluster_id: Some(CLUSTER.to_string()),
        pod_netns_attached: true,
        agent_endpoint: Some(endpoint()),
        backend: Backend::Native,
        frozen,
        liveness_exec: if frozen {
            vec![vec!["true".to_string()]]
        } else {
            Vec::new()
        },
        readiness_exec: if frozen {
            vec![vec!["true".to_string()]]
        } else {
            Vec::new()
        },
    }
}

fn sandbox_state(frozen: bool) -> Response {
    Response::SandboxState {
        sandbox_id: SANDBOX.to_string(),
        vm_id: VM.to_string(),
        frozen,
    }
}

fn sandbox_post_fork_reply() -> Response {
    Response::SandboxPostFork {
        sandbox_id: SANDBOX.to_string(),
        vm_id: VM.to_string(),
        reseeded: true,
        hostname: String::new(),
        machine_id: "0123456789abcdef0123456789abcdef".to_string(),
        ssh_host_keys: vec!["/etc/ssh/ssh_host_ed25519_key".to_string()],
        hooks: vec!["/etc/k7d/post-fork.d/10-mark".to_string()],
        garp: vec!["eth0".to_string()],
    }
}

fn tree_created() -> Response {
    Response::TreeCreated {
        tree_id: TREE.to_string(),
        root_id: NODE.to_string(),
        guest_cids: vec![42],
        agent_endpoints: vec![endpoint()],
        pause_ns: vec![500],
        max_pause_ns: 500,
    }
}

fn summary() -> TreeSummary {
    TreeSummary {
        tree_id: TREE.to_string(),
        kind: "vm".to_string(),
        nodes: 1,
        usage: usage(),
        budget: default_tree_budget(),
    }
}

fn tree_node_list() -> Response {
    // The maps stay empty. A populated `HashMap` serialises in an
    // unspecified order, and a golden file cannot depend on that.
    Response::TreeNodeList {
        nodes: vec![node()],
        usage: usage(),
        budget: default_tree_budget(),
        live_guest_cids: HashMap::new(),
        live_agent_endpoints: HashMap::new(),
        live_dilation: HashMap::new(),
        dilation_policy: HashMap::new(),
        dilation_trajectory: Box::new(HashMap::new()),
        live_ksm: Box::new(HashMap::new()),
        live_cpu: Box::new(HashMap::new()),
        dilation_ladder: Box::new(HashMap::new()),
    }
}

#[test]
fn published_schema_and_fixtures_match_the_types() {
    let update = std::env::var_os("K7D_UPDATE_PROTO").is_some();
    let root = repo_root();
    let pairs = examples();

    let mut seen = BTreeSet::new();
    for (request, reply) in &pairs {
        let name = request.op_name();
        assert!(seen.insert(name), "two fixtures for {name}");
        let encoded = serde_json::to_value(request).expect("request");
        let decoded: Request = serde_json::from_value(encoded.clone()).expect("round-trip");
        assert_eq!(decoded.op_name(), name);
        assert_eq!(serde_json::to_value(&decoded).expect("re-encode"), encoded);
        assert_eq!(
            encoded.get("op").and_then(Value::as_str),
            Some(name),
            "{encoded}"
        );
        let reply_value = serde_json::to_value(reply).expect("reply");
        let decoded_reply: Response = serde_json::from_value(reply_value.clone()).expect("reply");
        assert_eq!(
            serde_json::to_value(&decoded_reply).expect("re-encode reply"),
            reply_value
        );
    }

    let request_schema = schema_of::<Request>();
    let response_schema = schema_of::<Response>();
    let request_value: Value = serde_json::from_str(&request_schema).expect("request schema");
    let response_value: Value = serde_json::from_str(&response_schema).expect("response schema");

    let mut schema_ops = BTreeSet::new();
    collect_tag(&request_value, "op", &mut schema_ops);
    assert!(
        !schema_ops.is_empty(),
        "request schema has no op tags; root keys are {}",
        request_value
            .as_object()
            .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
            .unwrap_or_default()
    );
    assert_eq!(
        seen.iter().copied().collect::<BTreeSet<_>>(),
        schema_ops
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
    );

    let mut schema_status = BTreeSet::new();
    collect_tag(&response_value, "status", &mut schema_status);
    assert!(
        schema_status.contains("error"),
        "error is a reply: {schema_status:?}"
    );
    assert!(schema_status.contains("ok"));
    for (_, reply) in &pairs {
        let status = status_of(reply);
        assert!(
            schema_status.contains(&status),
            "reply status {status} is not in the response schema"
        );
    }

    publish(
        &root.join("proto/k7d-control-request.schema.json"),
        &request_schema,
        update,
    );
    publish(
        &root.join("proto/k7d-control-response.schema.json"),
        &response_schema,
        update,
    );

    let mut files = BTreeMap::new();
    for (request, reply) in &pairs {
        let name = request.op_name();
        let body = pretty(&Fixture {
            read_only: !request.is_mutating(),
            request,
            reply,
        });
        files.insert(format!("{name}.json"), body);
    }
    let fixture_dir = root.join("proto/fixtures");
    if update {
        fs::create_dir_all(&fixture_dir).unwrap();
        for entry in fs::read_dir(&fixture_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().expect("utf-8 fixture name");
            if name.ends_with(".json") && !files.contains_key(&name) {
                fs::remove_file(entry.path()).unwrap();
            }
        }
    }
    for (name, body) in &files {
        publish(&fixture_dir.join(name), body, update);
    }
    if !update {
        let on_disk: BTreeSet<_> = fs::read_dir(&fixture_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".json"))
            .collect();
        assert_eq!(on_disk, files.keys().cloned().collect());
    }

    let doc = fs::read_to_string(root.join("docs/api.md")).expect("docs/api.md");
    let read_only = read_only_section(&doc);
    for (request, _) in &pairs {
        if request.is_mutating() {
            continue;
        }
        let name = request.op_name();
        assert!(
            read_only.contains(&format!("`{name}`")),
            "docs/api.md read-only section must name `{name}`"
        );
    }
    assert!(
        doc.contains(DEFAULT_SOCKET),
        "docs/api.md must name the socket"
    );
    assert!(doc.contains("K7D_SOCKET"));
    assert!(doc.contains("one JSON object per line"));
    assert!(doc.contains(r#""status": "error""#) || doc.contains(r#""status":"error""#));
    assert!(doc.contains("daemon_version"));
    assert!(doc.contains(CONTROL_PROTO_NAME));
    assert!(
        doc.contains(&format!("\"version\": {CONTROL_PROTO_VERSION}")),
        "docs/api.md must show the hello protocol version"
    );
}

fn read_only_section(doc: &str) -> &str {
    let start = doc
        .find("## Read-only")
        .expect("docs/api.md needs a ## Read-only section");
    let rest = &doc[start..];
    match rest[3..].find("\n## ") {
        Some(end) => &rest[..end + 3],
        None => rest,
    }
}
