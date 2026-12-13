//! Host Helm helpers for the Ubuntu k3s fixture.
//!
//! Helm stays a host tool — never baked into the guest. Cilium install
//! flags are the load-bearing set (native routing + kubernetes
//! IPAM); Tetragon reuses them so it does not copy `bring_up_cluster`
//! or drift the CNI.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use super::ubuntu_k3s::{kubectl, POD_CIDR, POD_CIDR_PREFIX};

/// Pinned so a node with some other helm cannot silently change the
/// chart renderer.
pub const HELM_VERSION: &str = "v3.16.4";
const HELM_TGZ: &str = "helm-v3.16.4-linux-amd64.tar.gz";
const HELM_URL: &str = "https://get.helm.sh/helm-v3.16.4-linux-amd64.tar.gz";

/// Pinned so the two substrates stay comparable.
pub const CILIUM_CHART: &str = "1.16.10";
pub const CILIUM_NS: &str = "kube-system";
/// Cilium must be told the same pod CIDR k3s was given, or it
/// masquerades pod-to-pod traffic instead of routing it natively.
pub const NATIVE_CIDR: &str = POD_CIDR;

/// Both clusters' pod CIDRs (`10.244.0.0/16`, `10.246.0.0/16`) and
/// service CIDRs (`10.245.0.0/16`, `10.247.0.0/16`). Cilium SNATs
/// destinations outside `ipv4NativeRoutingCIDR`, so a per-cluster pod
/// CIDR would hide the other cluster's pods. `10.0.0.0/8` would also
/// cover the `10.200.0.0/24` node subnet and the host's own k3s ranges.
pub const MESH_NATIVE_CIDR: &str = "10.244.0.0/14";

/// One remote Cluster Mesh API, reached on that cluster's node IPs.
pub struct MeshPeer {
    pub name: String,
    pub ips: Vec<Ipv4Addr>,
    /// NodePort of the remote `clustermesh-apiserver` Service. Must
    /// differ from the local one: with kube-proxy replacement, Cilium
    /// steals a NodePort that exists locally even when the packet is
    /// addressed to a remote node (Cilium #24692).
    pub node_port: u16,
}

/// Helm install of Cilium 1.16 with Cluster Mesh, on top of the flags
/// [`helm_install_cilium`] already uses for one cluster.
pub struct CiliumMesh {
    pub cluster_name: String,
    pub cluster_id: u8,
    pub native_cidr: String,
    pub server_ip: Ipv4Addr,
    pub node_port: u16,
    pub peer: MeshPeer,
    /// Shared CA, base64-encoded PEM. `tls.ca.cert` / `tls.ca.key`.
    /// Helm's `buildCustomCert` base64-decodes these and signs every
    /// clustermesh certificate with the result, so both clusters must
    /// be given the same pair. Per-cluster client certs are then
    /// omitted from `clustermesh.config`: the chart uses the local
    /// `remote` certificate, which the shared CA signed.
    pub ca_cert_b64: String,
    pub ca_key_b64: String,
}

pub fn ensure_helm() -> PathBuf {
    let dest_dir = PathBuf::from(format!("/usr/local/lib/k7d-helm/{HELM_VERSION}"));
    let helm = dest_dir.join("helm");
    if helm.is_file() {
        if let Ok(out) = Command::new(&helm).args(["version", "--short"]).output() {
            let v = String::from_utf8_lossy(&out.stdout);
            if v.contains(HELM_VERSION) {
                return helm;
            }
        }
    }

    let cache = PathBuf::from("/var/cache/k7d-helm");
    std::fs::create_dir_all(&cache).expect("helm cache dir");
    let tgz = cache.join(HELM_TGZ);
    let sum = cache.join(format!("{HELM_TGZ}.sha256sum"));
    if !tgz.is_file() {
        eprintln!("host: downloading pinned helm {HELM_VERSION}");
        let st = Command::new("curl")
            .args(["-fsSL", "-o", &tgz.to_string_lossy(), HELM_URL])
            .status()
            .expect("curl helm tarball");
        assert!(st.success(), "curl {HELM_URL} failed");
    }
    if !sum.is_file() {
        let st = Command::new("curl")
            .args([
                "-fsSL",
                "-o",
                &sum.to_string_lossy(),
                &format!("{HELM_URL}.sha256sum"),
            ])
            .status()
            .expect("curl helm checksum");
        assert!(st.success(), "curl helm sha256sum failed");
    }
    let check = Command::new("sha256sum")
        .args(["-c", &sum.to_string_lossy()])
        .current_dir(&cache)
        .output()
        .expect("sha256sum -c");
    assert!(
        check.status.success(),
        "helm tarball digest mismatch: {}{}",
        String::from_utf8_lossy(&check.stderr),
        String::from_utf8_lossy(&check.stdout)
    );

    std::fs::create_dir_all(&dest_dir).expect("helm dest");
    let st = Command::new("tar")
        .args([
            "-xzf",
            &tgz.to_string_lossy(),
            "-C",
            &dest_dir.to_string_lossy(),
            "--strip-components=1",
            "linux-amd64/helm",
        ])
        .status()
        .expect("tar helm");
    assert!(st.success(), "extract helm failed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helm, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let out = Command::new(&helm)
        .args(["version", "--short"])
        .output()
        .expect("helm version");
    let v = String::from_utf8_lossy(&out.stdout);
    assert!(
        v.contains(HELM_VERSION),
        "pinned helm reports {v}, want {HELM_VERSION}"
    );
    eprintln!("host: helm {HELM_VERSION} at {}", helm.display());
    helm
}

pub fn helm_install_cilium(helm: &Path, kubeconfig: &Path, server_ip: Ipv4Addr) {
    let status = kubectl(
        kubeconfig,
        &["get", "ns", CILIUM_NS, "-o", "jsonpath={.metadata.name}"],
    );
    assert_eq!(
        status.ok().as_deref().map(str::trim),
        Some(CILIUM_NS),
        "kube-system must exist before helm talks to it"
    );

    let out = Command::new(helm)
        .args([
            "install",
            "cilium",
            "cilium",
            "--version",
            CILIUM_CHART,
            "--repo",
            "https://helm.cilium.io/",
            "--namespace",
            CILIUM_NS,
            "--kubeconfig",
            &kubeconfig.to_string_lossy(),
            "--set",
            "operator.replicas=1",
            "--set",
            "routingMode=native",
            "--set",
            &format!("ipv4NativeRoutingCIDR={NATIVE_CIDR}"),
            "--set",
            "autoDirectNodeRoutes=true",
            "--set",
            "kubeProxyReplacement=true",
            // Userspace virtio-net: Cilium auto-enables host-legacy
            // routing, so pod-to-pod is a host FORWARD. Per-endpoint
            // routes send that through the guest stack (the path
            // host-ns curl already proved) instead of bpf_redirect.
            "--set",
            "endpointRoutes.enabled=true",
            "--set",
            "bpf.hostLegacyRouting=true",
            // Cilium L2 neigh discovery stores the remote *lxc* MAC in
            // ipcache. SYN-ACK is then dest'd to that MAC, which is not
            // on the k7 bridge, so the host FDB never delivers it to the
            // client TAP (CHALLENGES.md #117). Host-ns replies use the
            // node MAC and complete. Fail closed: do not resolve pod MACs.
            "--set",
            "l2NeighDiscovery.enabled=false",
            "--set",
            "ipam.mode=kubernetes",
            "--set",
            "k8s.requireIPv4PodCIDR=true",
            "--set",
            &format!("k8sServiceHost={server_ip}"),
            "--set",
            "k8sServicePort=6443",
        ])
        .output()
        .expect("spawn helm install");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "helm install cilium {CILIUM_CHART} failed: {stderr}{stdout}"
    );
    eprintln!("helm: installed cilium {CILIUM_CHART}\n{stdout}");
}

/// Install Cilium with Cluster Mesh enabled. The peer is listed under
/// `clustermesh.config` (node IPs, that cluster's NodePort). Kvstoremesh
/// is off: with it on, the chart rewrites the agent endpoint to
/// `clustermesh-apiserver.kube-system.svc`, and the hostNetwork agent
/// never resolves that name (`dnsPolicy` is empty). The agent then
/// dials `{peer}.mesh.cilium.io:{port}` itself; the chart's hostAliases
/// map that name onto `peer.ips`, and the server certificate's
/// `*.mesh.cilium.io` SAN matches. No `cilium` CLI.
pub fn helm_install_cilium_mesh(helm: &Path, kubeconfig: &Path, mesh: &CiliumMesh) {
    assert!(
        (1..=255).contains(&mesh.cluster_id),
        "cluster id {} is outside 1..=255",
        mesh.cluster_id
    );
    assert!(
        mesh.node_port != mesh.peer.node_port,
        "local and peer clustermesh NodePorts must differ (Cilium #24692)"
    );
    assert!(
        !mesh.peer.ips.is_empty(),
        "clustermesh peer {} has no node IPs",
        mesh.peer.name
    );
    let name_ok = |s: &str| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 32
            && b[0].is_ascii_lowercase()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    };
    assert!(
        name_ok(&mesh.cluster_name) && name_ok(&mesh.peer.name),
        "cluster names must match Cilium's constraints: {} / {}",
        mesh.cluster_name,
        mesh.peer.name
    );
    assert!(
        !mesh.ca_cert_b64.is_empty() && !mesh.ca_key_b64.is_empty(),
        "shared CA cert and key are required"
    );

    let ips: String = mesh
        .peer
        .ips
        .iter()
        .map(|ip| format!("        - {ip}"))
        .collect::<Vec<_>>()
        .join("\n");
    let yaml = format!(
        r#"cluster:
  name: {name}
  id: {id}
routingMode: native
ipv4NativeRoutingCIDR: {native}
autoDirectNodeRoutes: true
kubeProxyReplacement: "true"
endpointRoutes:
  enabled: true
bpf:
  hostLegacyRouting: true
l2NeighDiscovery:
  enabled: false
ipam:
  mode: kubernetes
k8s:
  requireIPv4PodCIDR: true
k8sServiceHost: {server}
k8sServicePort: 6443
operator:
  replicas: 1
tls:
  ca:
    cert: "{cert}"
    key: "{key}"
clustermesh:
  useAPIServer: true
  apiserver:
    kvstoremesh:
      enabled: false
    service:
      type: NodePort
      nodePort: {port}
    tls:
      auto:
        enabled: true
        method: helm
  config:
    enabled: true
    clusters:
    - name: {peer}
      port: {peer_port}
      ips:
{ips}
"#,
        name = mesh.cluster_name,
        id = mesh.cluster_id,
        native = mesh.native_cidr,
        server = mesh.server_ip,
        cert = mesh.ca_cert_b64,
        key = mesh.ca_key_b64,
        port = mesh.node_port,
        peer = mesh.peer.name,
        peer_port = mesh.peer.node_port,
    );
    let values = PathBuf::from(format!(
        "/tmp/k7d-cilium-mesh-{}-{}.yaml",
        mesh.cluster_name,
        std::process::id()
    ));
    std::fs::write(&values, yaml).expect("write cilium mesh values");

    let status = kubectl(
        kubeconfig,
        &["get", "ns", CILIUM_NS, "-o", "jsonpath={.metadata.name}"],
    );
    assert_eq!(
        status.ok().as_deref().map(str::trim),
        Some(CILIUM_NS),
        "kube-system must exist before helm talks to it"
    );

    let out = Command::new(helm)
        .args([
            "install",
            "cilium",
            "cilium",
            "--version",
            CILIUM_CHART,
            "--repo",
            "https://helm.cilium.io/",
            "--namespace",
            CILIUM_NS,
            "--kubeconfig",
            &kubeconfig.to_string_lossy(),
            "--values",
            &values.to_string_lossy(),
        ])
        .output()
        .expect("spawn helm install");
    // The values file holds the CA private key.
    let _ = std::fs::remove_file(&values);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "helm install cilium mesh {CILIUM_CHART} ({}) failed: {stderr}{stdout}",
        mesh.cluster_name
    );
    eprintln!(
        "helm: installed cilium {CILIUM_CHART} mesh cluster {} id {}\n{stdout}",
        mesh.cluster_name, mesh.cluster_id
    );
}

pub fn wait_clustermesh_apiserver(kubeconfig: &Path, ceiling: Duration) -> Duration {
    let start = Instant::now();
    loop {
        let ready = kubectl(
            kubeconfig,
            &[
                "-n",
                CILIUM_NS,
                "get",
                "deploy",
                "clustermesh-apiserver",
                "-o",
                "jsonpath={.status.readyReplicas}",
            ],
        )
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
        if ready >= 1 {
            let elapsed = start.elapsed();
            eprintln!("clustermesh-apiserver ready after {elapsed:?}");
            return elapsed;
        }
        if start.elapsed() > ceiling {
            let diag = cilium_diagnostics(kubeconfig);
            panic!("clustermesh-apiserver never Ready in {ceiling:?} (ready={ready})\n{diag}");
        }
        eprintln!("clustermesh-apiserver not ready yet: readyReplicas={ready}");
        std::thread::sleep(Duration::from_secs(5));
    }
}

pub fn wait_cilium_ready(kubeconfig: &Path, ceiling: Duration) -> Duration {
    let start = Instant::now();
    loop {
        let agents = kubectl(
            kubeconfig,
            &[
                "-n",
                CILIUM_NS,
                "get",
                "ds",
                "cilium",
                "-o",
                "jsonpath={.status.numberReady}",
            ],
        )
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
        let operator = kubectl(
            kubeconfig,
            &[
                "-n",
                CILIUM_NS,
                "get",
                "deploy",
                "cilium-operator",
                "-o",
                "jsonpath={.status.readyReplicas}",
            ],
        )
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
        if agents == 3 && operator >= 1 {
            let elapsed = start.elapsed();
            eprintln!("Cilium ready: 3/3 agents + operator after {elapsed:?}");
            return elapsed;
        }
        if start.elapsed() > ceiling {
            let diag = cilium_diagnostics(kubeconfig);
            panic!(
                "Cilium never Ready in {ceiling:?} (agents={agents}/3 operator={operator})\n{diag}"
            );
        }
        eprintln!("Cilium not ready yet: agents={agents}/3 operator={operator}");
        std::thread::sleep(Duration::from_secs(5));
    }
}

pub fn cilium_diagnostics(kubeconfig: &Path) -> String {
    let mut out = String::new();
    for args in [
        vec!["-n", CILIUM_NS, "get", "pods", "-o", "wide"],
        vec!["get", "nodes", "-o", "wide"],
        vec!["-n", CILIUM_NS, "get", "events", "--sort-by=.lastTimestamp"],
        vec![
            "-n",
            CILIUM_NS,
            "logs",
            "-l",
            "k8s-app=cilium",
            "--all-containers",
            "--prefix",
            "--tail=80",
        ],
        vec![
            "-n",
            CILIUM_NS,
            "logs",
            "-l",
            "name=cilium-operator",
            "--tail=40",
        ],
    ] {
        let got = kubectl(kubeconfig, &args).unwrap_or_else(|e| e);
        out.push_str(&format!("--- kubectl {} ---\n{got}\n", args.join(" ")));
    }
    out
}

/// `(name, podCIDR, InternalIP)` for every node. Guest overlay routes
/// on the k7 gateway need these (CHALLENGES.md #117).
pub fn node_pod_cidrs(kubeconfig: &Path) -> Vec<(String, String, String)> {
    node_pod_cidrs_in(kubeconfig, POD_CIDR_PREFIX, 3)
}

/// [`node_pod_cidrs`] for a cluster whose pod CIDR is not
/// [`POD_CIDR_PREFIX`]. `expect` is the node count.
pub fn node_pod_cidrs_in(
    kubeconfig: &Path,
    prefix: &str,
    expect: usize,
) -> Vec<(String, String, String)> {
    let body = kubectl(kubeconfig, &["get", "nodes", "-o", "json"])
        .unwrap_or_else(|e| panic!("get nodes json: {e}"));
    let v: serde_json::Value =
        serde_json::from_str(&body).unwrap_or_else(|e| panic!("nodes json: {e}"));
    let empty = Vec::new();
    let mut out = Vec::new();
    for n in v["items"].as_array().unwrap_or(&empty) {
        let name = n["metadata"]["name"].as_str().unwrap_or("").to_string();
        let cidr = n["spec"]["podCIDR"]
            .as_str()
            .unwrap_or_else(|| panic!("node {name} has no spec.podCIDR"))
            .to_string();
        assert!(
            cidr.starts_with(prefix),
            "node {name} podCIDR {cidr} is outside the cluster prefix {prefix}"
        );
        let ip = n["status"]["addresses"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .find(|a| a["type"].as_str() == Some("InternalIP"))
            .and_then(|a| a["address"].as_str())
            .unwrap_or_else(|| panic!("node {name} has no InternalIP"))
            .to_string();
        out.push((name, cidr, ip));
    }
    assert_eq!(
        out.len(),
        expect,
        "expected {expect} nodes with podCIDRs: {out:?}"
    );
    out
}

/// One cluster's overlay: every node's podCIDR, plus `service_cidr`
/// via `via` (that cluster's server).
pub struct ServiceOverlay<'a> {
    pub nodes: &'a [(String, String, String)],
    pub service_cidr: &'a str,
    pub via: &'a str,
}

/// Overlay routes in the network's namespace so the k7 gateway forwards
/// guest podCIDR / ClusterIP between guests (CHALLENGES.md #117).
pub fn ensure_host_pod_routes(bridge: &str, cidrs: &[(String, String, String)]) {
    assert!(!cidrs.is_empty(), "ensure_host_pod_routes: no nodes");
    let via0 = cidrs[0].2.as_str();
    ensure_host_pod_routes_multi(
        bridge,
        &[ServiceOverlay {
            nodes: cidrs,
            service_cidr: k7d::network::GUEST_SERVICE_OVERLAY,
            via: via0,
        }],
    );
}

/// [`ensure_host_pod_routes`] for every cluster on one bridge. Each
/// cluster contributes its node podCIDRs and one service-CIDR route
/// via that cluster's server. Nothing is left installed that this
/// call did not name: the installer replaces exactly these prefixes,
/// and network teardown deletes every `via 10.200.` route in the
/// namespace.
pub fn ensure_host_pod_routes_multi(bridge: &str, clusters: &[ServiceOverlay<'_>]) {
    k7d::network::restore_host_cni_connected_route()
        .unwrap_or_else(|e| panic!("restore host cni0 before overlay routes: {e}"));
    assert!(
        !clusters.is_empty(),
        "ensure_host_pod_routes_multi: no clusters"
    );
    let mut owned: Vec<(String, String)> = Vec::new();
    for cluster in clusters {
        assert!(
            !cluster.nodes.is_empty(),
            "overlay cluster has no nodes for {}",
            cluster.service_cidr
        );
        for (name, cidr, via) in cluster.nodes {
            eprintln!("netns {bridge}: {cidr} via {via} ({name})");
            owned.push((cidr.clone(), via.clone()));
        }
        eprintln!(
            "netns {bridge}: {} via {} (ClusterIP)",
            cluster.service_cidr, cluster.via
        );
        owned.push((cluster.service_cidr.to_string(), cluster.via.to_string()));
    }
    let routes: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, v)| (p.as_str(), v.as_str()))
        .collect();
    k7d::network::install_guest_overlay_routes(bridge, &routes).unwrap_or_else(|e| {
        panic!("guest overlay routes on {bridge}: {e}");
    });
}
