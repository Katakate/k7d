//! MultiKueue job storm, forked as one fleet (Demo 2).
//!
//! Cluster A is the manager. Cluster B is the worker, with
//! `FAKE_GPU_COUNT=8` on its three real agents (24 mock GPUs). No KWOK
//! nodes: the spec's first version stays on real agents. No
//! `DilationPolicyMode::Track`: that needs patched KVM modules and skews
//! guest certificates into the host's future (CHALLENGES #191). Job
//! durations are `sleep 86400` so the admitted set stays put across the
//! six-VM prepare. Quota 16 leaves a deep pending queue; the fork-only
//! policy raises both clusters' GPU quota to 24.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use k7d::fork::fork_cluster_warm;
use k7d::vm::Vm;

use common::ml_platform::{
    apply_gpu_dcgm_fixture, gpu_diagnostics, wait_gpu_registered_n, BUSYBOX,
};
use common::ubuntu::{failed_units, host_mem_available_kb, NodeSize};
use common::ubuntu_helm::{ensure_host_pod_routes_multi, node_pod_cidrs_in, ServiceOverlay};
use common::ubuntu_k3s::{
    apply_yaml, assert_no_restarts, bring_up_clusters, curl_get_at, guest_kubectl, kubectl,
    nodes_ready_via_at, snapshot_pods_json, snapshot_via_bridge_at, ClusterSpec, UbuntuCni,
    CLUSTER_DNS, CLUSTER_DNS_B, CONVERGE, K3S_TOKEN, K3S_TOKEN_B, POD_CIDR, POD_CIDR_B,
    POD_CIDR_B_PREFIX, POD_CIDR_PREFIX, SERVICE_CIDR, SERVICE_CIDR_B,
};

const A_SERVER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
const B_SERVER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 5);

const KUEUE_VERSION: &str = "v0.19.2";
const KUEUE_MANIFESTS_URL: &str =
    "https://github.com/kubernetes-sigs/kueue/releases/download/v0.19.2/manifests.yaml";
const KUEUE_MANIFESTS_SHA256: &str =
    "88881eb50734eb920b67486ebc2aa978ed325e1b12d99b22fc51a6d7e9e4d370";
const KUEUE_IMAGE_UNPINNED: &str = "registry.k8s.io/kueue/kueue:v0.19.2";
const KUEUE_IMAGE: &str = "registry.k8s.io/kueue/kueue:v0.19.2@sha256:8a77be2df3d441d1a99b60eb1625c835b5f4feda5db02ece26818cf2a30c4d86";
const KUEUE_NS: &str = "kueue-system";
const QUEUE: &str = "user-queue";
const CQ: &str = "cluster-queue";
const MK_CLUSTER: &str = "worker-b";
const GPU_QUOTA: u32 = 16;
const GPU_QUOTA_FORK: u32 = 24;
const GPUS_PER_NODE: u32 = 8;
const STORM: usize = 80;
const KUEUE_READY: Duration = Duration::from_secs(300);
const ADMIT_READY: Duration = Duration::from_secs(600);

struct Cut {
    admitted: BTreeSet<String>,
    pending: BTreeSet<String>,
    /// `state` of the MultiKueue admission check, per job. Empty on the worker.
    check: BTreeMap<String, String>,
    gpu: u64,
}

fn sha256_file(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum");
    assert!(out.status.success(), "sha256sum {path:?} failed");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}

fn fetch_kueue_manifests() -> PathBuf {
    let dest = PathBuf::from(format!(
        "/tmp/k7d-kueue-{KUEUE_VERSION}-{}.yaml",
        std::process::id()
    ));
    let status = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&dest)
        .arg(KUEUE_MANIFESTS_URL)
        .status()
        .expect("spawn curl kueue manifests");
    assert!(status.success(), "download {KUEUE_MANIFESTS_URL} failed");
    let got = sha256_file(&dest);
    assert_eq!(got, KUEUE_MANIFESTS_SHA256, "Kueue manifests sha256 {got}");
    let text = std::fs::read_to_string(&dest).expect("read kueue manifests");
    assert!(
        text.contains(KUEUE_IMAGE_UNPINNED),
        "manifests missing {KUEUE_IMAGE_UNPINNED}"
    );
    let pinned = text.replace(
        &format!("image: {KUEUE_IMAGE_UNPINNED}"),
        &format!("image: {KUEUE_IMAGE}"),
    );
    std::fs::write(&dest, &pinned).expect("write pinned manifests");
    // The on-disk file is no longer the release hash. Mark it so the
    // second cluster does not download over the pin.
    let marker = dest.with_extension("pinned");
    std::fs::write(&marker, &pinned).expect("write pin marker");
    dest
}

fn manifests_path() -> PathBuf {
    let dest = PathBuf::from(format!(
        "/tmp/k7d-kueue-{KUEUE_VERSION}-{}.yaml",
        std::process::id()
    ));
    let marker = dest.with_extension("pinned");
    if marker.is_file() {
        return dest;
    }
    fetch_kueue_manifests()
}

fn crd_established(kubeconfig: &Path, crd: &str) -> bool {
    kubectl(
        kubeconfig,
        &[
            "get",
            "crd",
            crd,
            "-o",
            "jsonpath={.status.conditions[?(@.type==\"Established\")].status}",
        ],
    )
    .unwrap_or_default()
    .trim()
        == "True"
}

/// Kueue v0.19.2's default `integrations.frameworks` includes JobSet and
/// several other CRDs. The local controller still becomes Ready without
/// those CRDs, but MultiKueue's remote client treats a missing JobSet
/// mapping as `ClientConnectionFailed` and never marks the worker Active.
/// Keep batch/job only; that is the storm this test dispatches.
fn kueue_batch_jobs_only(kubeconfig: &Path) {
    let body = kget(
        kubeconfig,
        &[
            "get",
            "cm",
            "kueue-manager-config",
            "-n",
            KUEUE_NS,
            "-o",
            "json",
        ],
    );
    let mut v: serde_json::Value =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("kueue config json: {e}"));
    let yaml = v["data"]["controller_manager_config.yaml"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let trimmed = batch_only_frameworks(&yaml);
    v["data"]["controller_manager_config.yaml"] = serde_json::Value::String(trimmed);
    let path = PathBuf::from(format!("/tmp/k7d-kueue-cm-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(&v).expect("encode configmap"))
        .expect("write configmap");
    kubectl(kubeconfig, &["replace", "-f", &path.to_string_lossy()])
        .unwrap_or_else(|e| panic!("replace kueue config: {e}"));
    kubectl(
        kubeconfig,
        &[
            "rollout",
            "restart",
            "deploy/kueue-controller-manager",
            "-n",
            KUEUE_NS,
        ],
    )
    .unwrap_or_else(|e| panic!("restart kueue: {e}"));
    kubectl(
        kubeconfig,
        &[
            "rollout",
            "status",
            "deploy/kueue-controller-manager",
            "-n",
            KUEUE_NS,
            "--timeout=180s",
        ],
    )
    .unwrap_or_else(|e| panic!("kueue rollout after batch-only config: {e}"));
}

fn batch_only_frameworks(yaml: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    let mut saw = false;
    for line in yaml.lines() {
        if line.trim() == "frameworks:" {
            out.push_str(line);
            out.push('\n');
            let indent = line.find('f').unwrap_or(0);
            out.push_str(&" ".repeat(indent));
            out.push_str("- \"batch/job\"\n");
            skipping = true;
            saw = true;
            continue;
        }
        if skipping {
            let t = line.trim();
            if t.is_empty() || t.starts_with('-') || t.starts_with('#') {
                continue;
            }
            skipping = false;
        }
        out.push_str(line);
        out.push('\n');
    }
    assert!(saw, "kueue config has no integrations.frameworks list");
    assert!(
        !out.contains("jobset"),
        "jobset integration still enabled:\n{out}"
    );
    out
}

fn install_kueue(kubeconfig: &Path) {
    let manifests = manifests_path();
    kubectl(
        kubeconfig,
        &["apply", "--server-side", "-f", &manifests.to_string_lossy()],
    )
    .unwrap_or_else(|e| panic!("apply Kueue {KUEUE_VERSION}: {e}"));
    let start = Instant::now();
    loop {
        let crds = [
            "clusterqueues.kueue.x-k8s.io",
            "localqueues.kueue.x-k8s.io",
            "resourceflavors.kueue.x-k8s.io",
            "workloads.kueue.x-k8s.io",
            "admissionchecks.kueue.x-k8s.io",
            "multikueueconfigs.kueue.x-k8s.io",
            "multikueueclusters.kueue.x-k8s.io",
        ]
        .iter()
        .all(|c| crd_established(kubeconfig, c));
        let deploy = kubectl(
            kubeconfig,
            &[
                "rollout",
                "status",
                "deploy/kueue-controller-manager",
                "-n",
                KUEUE_NS,
                "--timeout=15s",
            ],
        );
        let ca = kubectl(
            kubeconfig,
            &[
                "get",
                "validatingwebhookconfiguration",
                "kueue-validating-webhook-configuration",
                "-o",
                "jsonpath={.webhooks[0].clientConfig.caBundle}",
            ],
        )
        .unwrap_or_default();
        if crds && deploy.is_ok() && !ca.trim().is_empty() {
            eprintln!(
                "multikueue: Kueue {KUEUE_VERSION} Ready after {:?}",
                start.elapsed()
            );
            return;
        }
        if start.elapsed() > KUEUE_READY {
            panic!(
                "Kueue never Ready after {KUEUE_READY:?} (crds={crds} deploy={:?})\n{}",
                deploy.as_ref().err(),
                gpu_diagnostics(kubeconfig)
            );
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn apply_retry(kubeconfig: &Path, tag: &str, yaml: &str) {
    let start = Instant::now();
    loop {
        let path = PathBuf::from(format!("/tmp/k7d-{tag}-{}.yaml", std::process::id()));
        std::fs::write(&path, yaml).expect("write yaml");
        match kubectl(kubeconfig, &["apply", "-f", &path.to_string_lossy()]) {
            Ok(_) => return,
            Err(e) if start.elapsed() < Duration::from_secs(90) => {
                eprintln!("multikueue: apply {tag} retry: {e}");
                std::thread::sleep(Duration::from_secs(3));
            }
            Err(e) => panic!("apply {tag} failed: {e}\n{}", gpu_diagnostics(kubeconfig)),
        }
    }
}

fn queues(gpu: u32, multikueue: bool) -> String {
    let check = if multikueue {
        r#"
  admissionChecksStrategy:
    admissionChecks:
    - name: mk-check
"#
    } else {
        ""
    };
    let mk = if multikueue {
        r#"
apiVersion: kueue.x-k8s.io/v1beta2
kind: MultiKueueConfig
metadata:
  name: mk-config
spec:
  clusters:
  - worker-b
---
apiVersion: kueue.x-k8s.io/v1beta2
kind: MultiKueueCluster
metadata:
  name: worker-b
spec:
  clusterSource:
    kubeConfig:
      locationType: Secret
      location: worker-b
---
apiVersion: kueue.x-k8s.io/v1beta2
kind: AdmissionCheck
metadata:
  name: mk-check
spec:
  controllerName: kueue.x-k8s.io/multikueue
  parameters:
    apiGroup: kueue.x-k8s.io
    kind: MultiKueueConfig
    name: mk-config
---
"#
    } else {
        ""
    };
    format!(
        r#"apiVersion: kueue.x-k8s.io/v1beta2
kind: ResourceFlavor
metadata:
  name: default-flavor
---
{mk}apiVersion: kueue.x-k8s.io/v1beta2
kind: ClusterQueue
metadata:
  name: {CQ}
spec:
  namespaceSelector: {{}}
  resourceGroups:
  - coveredResources: ["nvidia.com/gpu", "cpu", "memory"]
    flavors:
    - name: default-flavor
      resources:
      - name: nvidia.com/gpu
        nominalQuota: {gpu}
      - name: cpu
        nominalQuota: 32
      - name: memory
        nominalQuota: 64Gi
{check}---
apiVersion: kueue.x-k8s.io/v1beta2
kind: LocalQueue
metadata:
  namespace: default
  name: {QUEUE}
spec:
  clusterQueue: {CQ}
"#
    )
}

fn worker_rbac() -> &'static str {
    r#"apiVersion: v1
kind: ServiceAccount
metadata:
  name: multikueue-sa
  namespace: kueue-system
---
apiVersion: v1
kind: Secret
metadata:
  name: multikueue-sa
  namespace: kueue-system
  annotations:
    kubernetes.io/service-account.name: multikueue-sa
type: kubernetes.io/service-account-token
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: multikueue-sa-role
rules:
- apiGroups: ["batch"]
  resources: ["jobs"]
  verbs: ["create", "delete", "get", "list", "watch"]
- apiGroups: ["batch"]
  resources: ["jobs/status"]
  verbs: ["get"]
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["create", "delete", "get", "list", "watch"]
- apiGroups: ["kueue.x-k8s.io"]
  resources: ["workloads"]
  verbs: ["create", "delete", "get", "list", "watch", "update", "patch"]
- apiGroups: ["kueue.x-k8s.io"]
  resources: ["workloads/status"]
  verbs: ["get", "patch", "update"]
- apiGroups: ["kueue.x-k8s.io"]
  resources: ["clusterqueues", "localqueues", "resourceflavors"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: multikueue-sa-crb
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: multikueue-sa-role
subjects:
- kind: ServiceAccount
  name: multikueue-sa
  namespace: kueue-system
"#
}

fn b64_decode(data: &str) -> String {
    let out = Command::new("base64")
        .arg("-d")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin
                .as_mut()
                .unwrap()
                .write_all(data.trim().as_bytes())?;
            c.wait_with_output()
        })
        .expect("base64 -d");
    assert!(out.status.success(), "base64 -d failed");
    String::from_utf8(out.stdout).expect("token utf8")
}

fn install_worker_kubeconfig(a_kube: &Path, b_kube: &Path) {
    apply_yaml(b_kube, "mk-rbac", worker_rbac());
    let start = Instant::now();
    let (token_b64, ca_b64) = loop {
        let body = kubectl(
            b_kube,
            &[
                "get",
                "secret",
                "multikueue-sa",
                "-n",
                KUEUE_NS,
                "-o",
                "json",
            ],
        );
        if let Ok(body) = body {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                let token = v["data"]["token"].as_str().unwrap_or("");
                let ca = v["data"]["ca.crt"].as_str().unwrap_or("");
                if !token.is_empty() && !ca.is_empty() {
                    break (token.to_string(), ca.to_string());
                }
            }
        }
        if start.elapsed() > Duration::from_secs(60) {
            panic!("worker SA token never appeared");
        }
        std::thread::sleep(Duration::from_secs(2));
    };
    let token = b64_decode(&token_b64);
    let kc = format!(
        r#"apiVersion: v1
kind: Config
clusters:
- name: {MK_CLUSTER}
  cluster:
    server: https://{B_SERVER}:6443
    certificate-authority-data: {ca_b64}
contexts:
- name: {MK_CLUSTER}
  context:
    cluster: {MK_CLUSTER}
    user: multikueue-sa
current-context: {MK_CLUSTER}
users:
- name: multikueue-sa
  user:
    token: {token}
"#
    );
    let path = PathBuf::from(format!(
        "/tmp/k7d-worker-b-{}.kubeconfig",
        std::process::id()
    ));
    std::fs::write(&path, kc).expect("write worker kubeconfig");
    kubectl(
        a_kube,
        &[
            "create",
            "secret",
            "generic",
            MK_CLUSTER,
            "-n",
            KUEUE_NS,
            &format!("--from-file=kubeconfig={}", path.display()),
        ],
    )
    .unwrap_or_else(|e| panic!("create worker kubeconfig secret: {e}"));
}

fn storm_yaml() -> String {
    let mut out = String::new();
    for i in 0..STORM {
        if i > 0 {
            out.push_str("---\n");
        }
        out.push_str(&format!(
            r#"apiVersion: batch/v1
kind: Job
metadata:
  name: storm-{i:03}
  namespace: default
  labels:
    kueue.x-k8s.io/queue-name: {QUEUE}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
      - name: work
        image: {BUSYBOX}
        imagePullPolicy: IfNotPresent
        command: ["sleep", "86400"]
        resources:
          requests:
            cpu: "50m"
            memory: "32Mi"
            nvidia.com/gpu: "1"
          limits:
            nvidia.com/gpu: "1"
"#
        ));
    }
    out
}

fn kget(kube: &Path, args: &[&str]) -> String {
    kubectl(kube, args).unwrap_or_else(|e| panic!("kubectl {}: {e}", args.join(" ")))
}

fn parse_workloads(text: &str) -> (BTreeSet<String>, BTreeSet<String>, BTreeMap<String, String>) {
    let mut admitted = BTreeSet::new();
    let mut pending = BTreeSet::new();
    let mut check = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        let Some(job) = parts.next() else { continue };
        let job = job.trim();
        if job.is_empty() {
            continue;
        }
        let status = parts.next().unwrap_or("").trim();
        let state = parts.next().unwrap_or("").trim();
        if status == "True" {
            admitted.insert(job.to_string());
        } else {
            pending.insert(job.to_string());
        }
        if !state.is_empty() {
            check.insert(job.to_string(), state.to_string());
        }
    }
    (admitted, pending, check)
}

const WL_PATH: &str = "{range .items[*]}{.metadata.ownerReferences[0].name}{\"\\t\"}{.status.conditions[?(@.type==\"Admitted\")].status}{\"\\t\"}{.status.admissionChecks[0].state}{\"\\n\"}{end}";

fn cut_from_kubectl(kube: &Path) -> Cut {
    let text = kget(
        kube,
        &[
            "get",
            "workloads.kueue.x-k8s.io",
            "-o",
            &format!("jsonpath={WL_PATH}"),
        ],
    );
    let (admitted, pending, check) = parse_workloads(&text);
    let gpu = gpu_total(&kget(kube, &["get", "clusterqueue", CQ, "-o", "json"]));
    Cut {
        admitted,
        pending,
        check,
        gpu,
    }
}

fn cut_from_guest(agent: &mut k7d::api::AgentClient) -> Cut {
    let text = guest_kubectl(
        agent,
        &[
            "get",
            "workloads.kueue.x-k8s.io",
            "-o",
            &format!("jsonpath={WL_PATH}"),
        ],
    )
    .unwrap_or_else(|e| panic!("guest workloads: {e}"));
    let (admitted, pending, check) = parse_workloads(&text);
    let body = guest_kubectl(agent, &["get", "clusterqueue", CQ, "-o", "json"])
        .unwrap_or_else(|e| panic!("guest clusterqueue: {e}"));
    Cut {
        admitted,
        pending,
        check,
        gpu: gpu_total(&body),
    }
}

fn gpu_total(body: &str) -> u64 {
    let v: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|e| panic!("cq json: {e}: {body}"));
    let empty = Vec::new();
    for flavor in v["status"]["flavorsUsage"].as_array().unwrap_or(&empty) {
        for res in flavor["resources"].as_array().unwrap_or(&empty) {
            if res["name"].as_str() == Some("nvidia.com/gpu") {
                let total = res["total"].as_str().unwrap_or("0");
                return total
                    .parse()
                    .unwrap_or_else(|_| panic!("gpu total {total} is not an integer in {body}"));
            }
        }
    }
    0
}

fn job_names(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn running_on_b(kube: &Path, job: &str) -> bool {
    let phase = kubectl(
        kube,
        &[
            "get",
            "pods",
            "-l",
            &format!("job-name={job}"),
            "-o",
            "jsonpath={.items[0].status.phase}",
        ],
    )
    .unwrap_or_default();
    phase.trim() == "Running"
}

fn pods_snapshot(
    bridge: &str,
    certs: &Path,
    server: Ipv4Addr,
) -> BTreeMap<String, (String, BTreeMap<String, u64>)> {
    let mut all = snapshot_via_bridge_at(bridge, certs, server)
        .unwrap_or_else(|e| panic!("pods {server} via {bridge}: {e}"));
    if let Ok(body) = curl_get_at(
        bridge,
        certs,
        server,
        &format!("/api/v1/namespaces/{KUEUE_NS}/pods"),
    ) {
        all.extend(snapshot_pods_json(&body));
    }
    all
}

fn quota_patch(gpu: u32) -> String {
    format!(
        r#"{{"spec":{{"resourceGroups":[{{"coveredResources":["nvidia.com/gpu","cpu","memory"],"flavors":[{{"name":"default-flavor","resources":[{{"name":"nvidia.com/gpu","nominalQuota":{gpu}}},{{"name":"cpu","nominalQuota":32}},{{"name":"memory","nominalQuota":"64Gi"}}]}}]}}]}}}}"#
    )
}

fn set_fake_gpu_count(kubeconfig: &Path, n: u32) {
    kubectl(
        kubeconfig,
        &[
            "set",
            "env",
            "ds/fake-gpu-plugin",
            &format!("FAKE_GPU_COUNT={n}"),
        ],
    )
    .unwrap_or_else(|e| {
        panic!(
            "set FAKE_GPU_COUNT={n}: {e}\n{}",
            gpu_diagnostics(kubeconfig)
        )
    });
    kubectl(
        kubeconfig,
        &["rollout", "status", "ds/fake-gpu-plugin", "--timeout=180s"],
    )
    .unwrap_or_else(|e| panic!("gpu rollout: {e}\n{}", gpu_diagnostics(kubeconfig)));
}

/// `SIGTERM` skips `Drop`, and the fleet bridge `k7-br-mkq` (plus the
/// fork's `k7-br-mkqf`) would keep owning `10.200.0.0/24`. This reaper
/// sits in its own session, so a process-group `SIGTERM` does not kill
/// it, and it deletes those netns once this process is gone.
fn arm_netns_reaper() {
    let parent = std::process::id();
    // The outer shell exits immediately. `setsid` is the process that
    // outlives this test, so a process-group SIGTERM does not kill it,
    // and `status()` has a child to wait on.
    let launch = format!(
        "setsid sh -c 'while kill -0 {parent} 2>/dev/null; do sleep 0.2; done; \
         ip link delete k7-br-mkq 2>/dev/null || true; \
         ip netns delete k7-br-mkq 2>/dev/null || true; \
         ip link delete k7-br-mkqf 2>/dev/null || true; \
         ip netns delete k7-br-mkqf 2>/dev/null || true' \
         </dev/null >/dev/null 2>&1 &"
    );
    let status = Command::new("sh")
        .args(["-c", &launch])
        .status()
        .expect("multikueue netns reaper");
    assert!(status.success(), "multikueue netns reaper did not start");
}

/// Manager A dispatches a GPU storm onto worker B; the fork keeps the
/// same admitted set, then a fork-only quota bump admits one more job.
#[test]
fn test_ubuntu_multikueue_storm_fork() {
    let _ = env_logger::builder().is_test(true).try_init();
    arm_netns_reaper();

    let specs = [
        ClusterSpec {
            tag: "mka",
            server_index: 0,
            pod_cidr: POD_CIDR,
            svc_cidr: SERVICE_CIDR,
            dns: CLUSTER_DNS,
            token: K3S_TOKEN,
            cni: UbuntuCni::Flannel,
            size: NodeSize::DEFAULT,
            data: None,
        },
        ClusterSpec {
            tag: "mkb",
            server_index: 3,
            pod_cidr: POD_CIDR_B,
            svc_cidr: SERVICE_CIDR_B,
            dns: CLUSTER_DNS_B,
            token: K3S_TOKEN_B,
            cni: UbuntuCni::Flannel,
            size: NodeSize::DEFAULT,
            data: None,
        },
    ];
    let mut fleet = bring_up_clusters("mkq", &specs);
    let a_nodes = node_pod_cidrs_in(&fleet.clusters[0].kubeconfig, POD_CIDR_PREFIX, 3);
    let b_nodes = node_pod_cidrs_in(&fleet.clusters[1].kubeconfig, POD_CIDR_B_PREFIX, 3);
    let bridge = fleet.bridge().to_string();
    let a_via = A_SERVER.to_string();
    let b_via = B_SERVER.to_string();
    ensure_host_pod_routes_multi(
        &bridge,
        &[
            ServiceOverlay {
                nodes: &a_nodes,
                service_cidr: SERVICE_CIDR,
                via: &a_via,
            },
            ServiceOverlay {
                nodes: &b_nodes,
                service_cidr: SERVICE_CIDR_B,
                via: &b_via,
            },
        ],
    );

    apply_gpu_dcgm_fixture(&mut fleet.clusters[1]);
    let b_kube = fleet.clusters[1].kubeconfig.clone();
    let a_kube = fleet.clusters[0].kubeconfig.clone();
    let a_certs = fleet.clusters[0].certs_dir.clone();
    let b_certs = fleet.clusters[1].certs_dir.clone();
    set_fake_gpu_count(&b_kube, GPUS_PER_NODE);
    let b_names = fleet.clusters[1].names();
    wait_gpu_registered_n(&b_kube, &b_names, GPUS_PER_NODE, Duration::from_secs(180));

    install_kueue(&b_kube);
    install_kueue(&a_kube);
    // The manager is the process that opens the worker client.
    kueue_batch_jobs_only(&a_kube);
    apply_retry(&b_kube, "worker-queues", &queues(GPU_QUOTA, false));
    install_worker_kubeconfig(&a_kube, &b_kube);
    apply_retry(&a_kube, "manager-queues", &queues(GPU_QUOTA, true));

    let start = Instant::now();
    loop {
        let active = kget(
            &a_kube,
            &[
                "get",
                "multikueuecluster",
                MK_CLUSTER,
                "-o",
                "jsonpath={.status.conditions[?(@.type==\"Active\")].status}",
            ],
        );
        if active.trim() == "True" {
            eprintln!(
                "multikueue: {MK_CLUSTER} Active after {:?}",
                start.elapsed()
            );
            break;
        }
        if start.elapsed() > KUEUE_READY {
            let body = kget(
                &a_kube,
                &["get", "multikueuecluster", MK_CLUSTER, "-o", "yaml"],
            );
            panic!("{MK_CLUSTER} never Active:\n{body}");
        }
        std::thread::sleep(Duration::from_secs(3));
    }

    apply_retry(&a_kube, "storm", &storm_yaml());
    let start = Instant::now();
    let before = loop {
        let cut = cut_from_kubectl(&a_kube);
        let mirrored = job_names(&kget(
            &b_kube,
            &[
                "get",
                "jobs",
                "-o",
                "jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}",
            ],
        ));
        let sample = cut.admitted.iter().next().cloned();
        let running = sample.as_ref().is_some_and(|j| running_on_b(&b_kube, j));
        let remote = sample
            .as_ref()
            .is_some_and(|j| cut.check.get(j).map(String::as_str) == Some("Ready"));
        eprintln!(
            "multikueue: admitted={} pending={} gpu={} mirrored={} running={running} remote={remote}",
            cut.admitted.len(),
            cut.pending.len(),
            cut.gpu,
            mirrored.len()
        );
        let saturated = cut.gpu == u64::from(GPU_QUOTA)
            && cut.admitted.len() == GPU_QUOTA as usize
            && cut.admitted.len() + cut.pending.len() == STORM;
        if saturated && running && remote && mirrored.is_superset(&cut.admitted) {
            // One more read, so a queue still filling is not the cut.
            std::thread::sleep(Duration::from_secs(5));
            let again = cut_from_kubectl(&a_kube);
            if again.admitted == cut.admitted
                && again.pending == cut.pending
                && again.gpu == cut.gpu
            {
                eprintln!(
                    "multikueue: queue stable, admitted {} / pending {} / gpu {}",
                    again.admitted.len(),
                    again.pending.len(),
                    again.gpu
                );
                break again;
            }
        }
        if start.elapsed() > ADMIT_READY {
            panic!(
                "storm never saturated (admitted {} pending {} gpu {})\n{}",
                cut.admitted.len(),
                cut.pending.len(),
                cut.gpu,
                gpu_diagnostics(&b_kube)
            );
        }
        std::thread::sleep(Duration::from_secs(5));
    };
    let b_jobs_before = job_names(&kget(
        &b_kube,
        &[
            "get",
            "jobs",
            "-o",
            "jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}",
        ],
    ));
    assert!(
        b_jobs_before.is_superset(&before.admitted),
        "admitted jobs missing on B: {:?} vs {:?}",
        before.admitted.difference(&b_jobs_before),
        b_jobs_before
    );

    let before_pods_a = pods_snapshot(&bridge, &a_certs, A_SERVER);
    let before_pods_b = pods_snapshot(&bridge, &b_certs, B_SERVER);

    for cluster in &mut fleet.clusters {
        cluster
            .server
            .prepare_fork_source()
            .expect("prepare server");
        cluster
            .agent1
            .prepare_fork_source()
            .expect("prepare agent-1");
        cluster
            .agent2
            .prepare_fork_source()
            .expect("prepare agent-2");
    }
    for cluster in &fleet.clusters {
        // After every member is prepared, so earlier VMs include pages
        // dirtied while the later snapshots ran.
        eprintln!(
            "MEASUREMENT dirty pages since prepare_fork_source {}: server={} agent1={} agent2={}",
            cluster.server_ip,
            cluster.server.accumulated_dirty_pages().unwrap_or(0),
            cluster.agent1.accumulated_dirty_pages().unwrap_or(0),
            cluster.agent2.accumulated_dirty_pages().unwrap_or(0),
        );
    }
    let mem_before = host_mem_available_kb();
    let failed = [
        fleet.clusters[0].source_failed.clone(),
        fleet.clusters[1].source_failed.clone(),
    ];
    let fork_start = Instant::now();
    let (fork_net, mut forks) = {
        let net = fleet.net.as_ref().expect("fleet owns its network");
        let (left, right) = fleet.clusters.split_at_mut(1);
        let a = &mut left[0];
        let b = &mut right[0];
        let mut sources: Vec<(&mut Vm, u32)> = vec![
            (&mut a.server, a.server_index),
            (&mut a.agent1, a.server_index + 1),
            (&mut a.agent2, a.server_index + 2),
            (&mut b.server, b.server_index),
            (&mut b.agent1, b.server_index + 1),
            (&mut b.agent2, b.server_index + 2),
        ];
        fork_cluster_warm(
            net,
            &mut sources,
            "mkqf",
            &[None, None, None, None, None, None],
            &[None, None, None, None, None, None],
            &["mk0", "mk1", "mk2", "mk3", "mk4", "mk5"],
        )
        .expect("warm fork of the MultiKueue fleet")
    };
    let fork_latency = fork_start.elapsed();
    eprintln!(
        "MEASUREMENT multikueue fleet warm fork (6 VMs, storm in flight): {fork_latency:?} \
         MemAvailable before {mem_before} KiB"
    );
    let child_bridge = fork_net.bridge_name().to_string();
    for (i, child) in forks.iter_mut().enumerate() {
        child
            .start()
            .unwrap_or_else(|e| panic!("child-{i} start: {e}"));
        let mut ag = child
            .connect_agent(Duration::from_secs(90))
            .unwrap_or_else(|e| panic!("child-{i} agent: {e}"));
        let child_failed = failed_units(&mut ag, &format!("child-{i}"));
        let newly: Vec<_> = child_failed.difference(&failed[i / 3][i % 3]).collect();
        assert!(newly.is_empty(), "child-{i} new failed units: {newly:?}");
    }

    let names_a = common::ubuntu_k3s::UbuntuCluster::node_names(A_SERVER);
    let names_b = common::ubuntu_k3s::UbuntuCluster::node_names(B_SERVER);
    let start = Instant::now();
    loop {
        let ready = nodes_ready_via_at(&bridge, &a_certs, A_SERVER, &names_a)
            && nodes_ready_via_at(&bridge, &b_certs, B_SERVER, &names_b)
            && nodes_ready_via_at(&child_bridge, &a_certs, A_SERVER, &names_a)
            && nodes_ready_via_at(&child_bridge, &b_certs, B_SERVER, &names_b);
        if ready {
            break;
        }
        if start.elapsed() > CONVERGE {
            panic!("clusters not Ready after the fork");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    assert_no_restarts(
        &before_pods_a,
        &pods_snapshot(&bridge, &a_certs, A_SERVER),
        "source A",
    );
    assert_no_restarts(
        &before_pods_b,
        &pods_snapshot(&bridge, &b_certs, B_SERVER),
        "source B",
    );
    assert_no_restarts(
        &before_pods_a,
        &pods_snapshot(&child_bridge, &a_certs, A_SERVER),
        "fork A",
    );
    assert_no_restarts(
        &before_pods_b,
        &pods_snapshot(&child_bridge, &b_certs, B_SERVER),
        "fork B",
    );

    let src = cut_from_kubectl(&a_kube);
    let mut fork_a = forks[0]
        .connect_agent(Duration::from_secs(60))
        .expect("fork A agent");
    let fork = cut_from_guest(&mut fork_a);
    let src_jobs = job_names(&kget(
        &b_kube,
        &[
            "get",
            "jobs",
            "-o",
            "jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}",
        ],
    ));
    let mut fork_b = forks[3]
        .connect_agent(Duration::from_secs(60))
        .expect("fork B agent");
    let fork_jobs_txt = guest_kubectl(
        &mut fork_b,
        &[
            "get",
            "jobs",
            "-o",
            "jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}",
        ],
    )
    .unwrap_or_else(|e| panic!("fork B jobs: {e}"));
    let fork_jobs = job_names(&fork_jobs_txt);
    eprintln!(
        "multikueue cut: source admitted {} pending {} gpu {} jobs {}; \
         fork admitted {} pending {} gpu {} jobs {}",
        src.admitted.len(),
        src.pending.len(),
        src.gpu,
        src_jobs.len(),
        fork.admitted.len(),
        fork.pending.len(),
        fork.gpu,
        fork_jobs.len()
    );
    if src.admitted != before.admitted || fork.admitted != before.admitted {
        eprintln!(
            "multikueue: admitted set drifted from the pre-fork read \
             (source==fork is the invariant; the pre-fork read is before prepare)"
        );
    }
    assert_eq!(
        src.admitted, fork.admitted,
        "admitted sets diverged at the cut"
    );
    assert_eq!(
        src.pending, fork.pending,
        "pending sets diverged at the cut"
    );
    assert_eq!(src.gpu, fork.gpu, "GPU usage diverged at the cut");
    assert_eq!(
        src_jobs, fork_jobs,
        "jobs mirrored to B diverged at the cut"
    );
    assert!(
        src.admitted
            .iter()
            .all(|j| src.check.get(j).map(String::as_str) == Some("Ready")),
        "an admitted workload lost its Ready MultiKueue check: {:?}",
        src.check
    );

    let patch = quota_patch(GPU_QUOTA_FORK);
    guest_kubectl(
        &mut fork_a,
        &["patch", "clusterqueue", CQ, "--type=merge", "-p", &patch],
    )
    .unwrap_or_else(|e| panic!("patch fork manager quota: {e}"));
    guest_kubectl(
        &mut fork_b,
        &["patch", "clusterqueue", CQ, "--type=merge", "-p", &patch],
    )
    .unwrap_or_else(|e| panic!("patch fork worker quota: {e}"));

    let held_pending = src.pending.clone();
    let start = Instant::now();
    loop {
        let src_now = cut_from_kubectl(&a_kube);
        let fork_now = cut_from_guest(&mut fork_a);
        let newly: Vec<_> = held_pending.intersection(&fork_now.admitted).collect();
        let leaked: Vec<_> = held_pending.intersection(&src_now.admitted).collect();
        if !newly.is_empty() && leaked.is_empty() && src_now.gpu == src.gpu {
            eprintln!(
                "multikueue: fork admitted {} from the pending set; source gpu stays {}",
                newly.len(),
                src_now.gpu
            );
            break;
        }
        if start.elapsed() > ADMIT_READY {
            panic!(
                "fork quota bump did not admit a new job only on the fork \
                 (fork newly {newly:?}, source leaked {leaked:?}, \
                 source gpu {} fork gpu {})",
                src_now.gpu, fork_now.gpu
            );
        }
        std::thread::sleep(Duration::from_secs(5));
    }

    let mem_after = host_mem_available_kb();
    eprintln!(
        "MEASUREMENT multikueue host MemAvailable after fork: {mem_after} KiB \
         (before {mem_before})"
    );
    for child in &mut forks {
        child.shutdown();
    }
    drop(fork_net);
}
