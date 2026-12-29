//! Cilium Cluster Mesh across two Ubuntu clusters on one k7d network,
//! forked together.
//!
//! Native routing, not a tunnel. `autoDirectNodeRoutes` installs
//! `podCIDR via nodeIP` for remote-cluster nodes too (Cilium 1.16
//! `linuxNodeHandler.NodeAdd` has no cluster filter). Kvstoremesh is
//! off, so the agent learns those nodes from the remote etcd itself.
//! Every node shares L2 on the bridge, so that next hop is the remote
//! node's MAC.
//! `l2NeighDiscovery` stays off (CHALLENGES #117). `ipv4NativeRoutingCIDR`
//! is [`MESH_NATIVE_CIDR`] so Cilium does not SNAT the other cluster.

mod common;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use k7d::fork::fork_cluster_warm;
use k7d::vm::Vm;

use common::ubuntu::{
    connect_or_dump, failed_units, host_mem_available_kb, relax_guest_rp_filter, sh_ok, NodeSize,
    NODE_VCPUS,
};
use common::ubuntu_helm::{
    ensure_helm, ensure_host_pod_routes_multi, helm_install_cilium_mesh, node_pod_cidrs_in,
    wait_cilium_ready, wait_clustermesh_apiserver, CiliumMesh, MeshPeer, ServiceOverlay, CILIUM_NS,
    MESH_NATIVE_CIDR,
};
use common::ubuntu_k3s::{
    apply_yaml, assert_no_restarts, bring_up_clusters, curl_api_at, curl_get_at, guest_kubectl,
    kubectl, nodes_ready_via_at, pod_phase, snapshot_via_bridge_at, ClusterSpec, UbuntuCluster,
    UbuntuCni, BUSYBOX, CHURN_PAUSE, CLUSTER_DNS, CLUSTER_DNS_B, CONVERGE, K3S_TOKEN, K3S_TOKEN_B,
    POD_CIDR, POD_CIDR_B, POD_CIDR_B_PREFIX, POD_CIDR_PREFIX, SERVICE_CIDR, SERVICE_CIDR_B,
};

const A_SERVER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
const B_SERVER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 5);
/// Distinct NodePorts. kube-proxy replacement grabs a NodePort that
/// exists locally even when the destination node is remote (Cilium #24692).
const A_MESH_PORT: u16 = 32379;
const B_MESH_PORT: u16 = 32380;
const A_NAME: &str = "clustera";
const B_NAME: &str = "clusterb";

/// Cilium plus a clustermesh-apiserver on the server node. The
/// single-cluster fixture fits in 2 GiB; this one does not.
const MESH_NODE: NodeSize = NodeSize {
    memory_mb: 3072,
    vcpus: NODE_VCPUS,
    dilation: 1,
};

const CILIUM_READY: Duration = Duration::from_secs(900);
const MESH_READY: Duration = Duration::from_secs(300);

fn ip_route(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().expect("spawn ip");
    assert!(
        out.status.success(),
        "ip {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn b64_file(path: &Path) -> String {
    let out = Command::new("base64")
        .args(["-w0", &path.to_string_lossy()])
        .output()
        .expect("base64");
    assert!(
        out.status.success(),
        "base64 {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// One CA for both installs. Dropped so the private key does not stay
/// in `/tmp` after the test.
struct SharedCa {
    cert_b64: String,
    key_b64: String,
    dir: PathBuf,
}

impl SharedCa {
    fn mint() -> Self {
        let dir = PathBuf::from(format!("/tmp/k7d-cilium-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("ca dir");
        let crt = dir.join("ca.crt");
        let key = dir.join("ca.key");
        let st = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &crt.to_string_lossy(),
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=Cilium CA",
            ])
            .status()
            .expect("openssl");
        assert!(st.success(), "openssl CA failed");
        let ca = Self {
            cert_b64: b64_file(&crt),
            key_b64: b64_file(&key),
            dir,
        };
        assert!(ca.cert_b64.starts_with("LS0t"), "CA cert is not base64 PEM");
        ca
    }
}

impl Drop for SharedCa {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait_phase(kube: &Path, pod: &str, phase: &str, ceiling: Duration) {
    let start = Instant::now();
    loop {
        let got = pod_phase(kube, pod);
        if got == phase {
            eprintln!("{pod}: {phase} after {:?}", start.elapsed());
            return;
        }
        if start.elapsed() > ceiling {
            let desc = kubectl(kube, &["describe", "pod", pod]).unwrap_or_else(|e| e);
            panic!("{pod}: never {phase} after {ceiling:?} (phase {got})\n{desc}");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn exec_out(kube: &Path, pod: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = vec!["exec", pod, "--"];
    cmd.extend_from_slice(args);
    kubectl(kube, &cmd)
}

fn mesh_status(kube: &Path) -> String {
    kubectl(
        kube,
        &[
            "-n",
            CILIUM_NS,
            "exec",
            "-c",
            "cilium-agent",
            "ds/cilium",
            "--",
            "cilium-dbg",
            "status",
            "--verbose",
        ],
    )
    .unwrap_or_else(|e| e)
}

fn status_names_peer(status: &str, peer: &str) -> bool {
    // Cilium prints `clusterb: not-ready` (hyphen). A substring check
    // for "ready" matches that line.
    status.lines().any(|line| {
        let line = line.trim();
        let Some(rest) = line.strip_prefix(peer) else {
            return false;
        };
        let rest = rest.trim_start_matches([':', ' ', '\t']);
        let token = rest.split([',', ' ', '\t']).next().unwrap_or("");
        token.eq_ignore_ascii_case("ready")
    })
}

fn wait_mesh(kube: &Path, peer: &str, ceiling: Duration) -> String {
    let start = Instant::now();
    loop {
        let status = mesh_status(kube);
        if status_names_peer(&status, peer) {
            eprintln!(
                "mesh: {peer} connected after {:?}\n{status}",
                start.elapsed()
            );
            return status;
        }
        if start.elapsed() > ceiling {
            let logs = kubectl(
                kube,
                &[
                    "-n",
                    CILIUM_NS,
                    "logs",
                    "ds/cilium",
                    "-c",
                    "cilium-agent",
                    "--tail=40",
                ],
            )
            .unwrap_or_else(|e| e);
            panic!("mesh: {peer} never connected after {ceiling:?}\n{status}\nagent:\n{logs}");
        }
        eprintln!("mesh: waiting for {peer}\n{status}");
        std::thread::sleep(Duration::from_secs(10));
    }
}

fn assert_remote_routes(vm: &mut Vm, whose: &str, remote: &[(String, String, String)]) {
    let mut ag = connect_or_dump(vm, whose);
    for (name, cidr, via) in remote {
        let want = format!("{cidr} via {via}");
        // The agent installs it some time after the mesh connects.
        let start = Instant::now();
        loop {
            let routes = sh_ok(&mut ag, "ip route show");
            if routes.contains(&want) {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "{whose}: no direct route to {name} ({want}). \
                 autoDirectNodeRoutes did not install the remote pod CIDR:\n{routes}"
            );
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    eprintln!("{whose}: remote pod CIDRs are direct node routes");
}

fn global_service(name: &str, port: u16) -> String {
    format!(
        r#"apiVersion: v1
kind: Service
metadata:
  name: {name}
  annotations:
    service.cilium.io/global: "true"
spec:
  selector:
    app: {name}
  ports:
  - port: {port}
    targetPort: {port}
"#
    )
}

fn echo_deploy(reply: &str) -> String {
    format!(
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: echo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: echo
  template:
    metadata:
      labels:
        app: echo
    spec:
      containers:
      - name: nc
        image: {BUSYBOX}
        imagePullPolicy: IfNotPresent
        command: ["sh", "-c", "while true; do echo {reply} | nc -l -p 8080; done"]
"#
    )
}

fn held_deploy() -> String {
    format!(
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: held
spec:
  replicas: 1
  selector:
    matchLabels:
      app: held
  template:
    metadata:
      labels:
        app: held
    spec:
      containers:
      - name: nc
        image: {BUSYBOX}
        imagePullPolicy: IfNotPresent
        command: ["sh", "-c", "i=0; while true; do i=$((i+1)); echo $i; sleep 1; done | nc -l -p 8081"]
"#
    )
}

fn held_client(ip: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: held-cli
spec:
  restartPolicy: Always
  containers:
  - name: nc
    image: {BUSYBOX}
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "echo START > /tmp/all; nc {ip} 8081 | while read -r n; do echo $n >> /tmp/all; done; echo EXIT >> /tmp/all"]
"#
    )
}

fn guard_deploy() -> String {
    format!(
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: guard
spec:
  replicas: 1
  selector:
    matchLabels:
      app: guard
  template:
    metadata:
      labels:
        app: guard
    spec:
      containers:
      - name: nc
        image: {BUSYBOX}
        imagePullPolicy: IfNotPresent
        command: ["sh", "-c", "while true; do echo open-b | nc -l -p 8080; done"]
"#
    )
}

fn deny_from_a() -> String {
    format!(
        r#"apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: deny-from-clustera
  namespace: default
spec:
  endpointSelector:
    matchLabels:
      app: guard
  ingress:
  - fromEndpoints:
    - matchLabels:
        io.cilium.k8s.policy.cluster: {B_NAME}
"#
    )
}

fn probe_pod(name: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: {name}
spec:
  restartPolicy: Always
  containers:
  - name: pause
    image: {BUSYBOX}
    imagePullPolicy: IfNotPresent
    command: ["sleep", "3600"]
"#
    )
}

fn pause_deploy() -> String {
    format!(
        r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: b-scale
spec:
  replicas: 1
  selector:
    matchLabels:
      app: b-scale
  template:
    metadata:
      labels:
        app: b-scale
    spec:
      containers:
      - name: pause
        image: {CHURN_PAUSE}
        imagePullPolicy: IfNotPresent
"#
    )
}

fn cluster_ip(kube: &Path, name: &str) -> String {
    let ip = kubectl(
        kube,
        &["get", "svc", name, "-o", "jsonpath={.spec.clusterIP}"],
    )
    .unwrap_or_else(|e| panic!("svc {name}: {e}"));
    let ip = ip.trim().to_string();
    assert!(
        !ip.is_empty() && ip != "None",
        "svc {name} has no ClusterIP ({ip})"
    );
    ip
}

fn wait_reply(
    kube: &Path,
    pod: &str,
    ip: &str,
    port: u16,
    want: &str,
    ceiling: Duration,
) -> String {
    let start = Instant::now();
    let port = port.to_string();
    let mut last;
    loop {
        last = match exec_out(kube, pod, &["nc", "-w", "5", ip, port.as_str()]) {
            Ok(s) if s.contains(want) => {
                eprintln!(
                    "{pod} -> {ip}:{port} got {want} after {:?}",
                    start.elapsed()
                );
                return s;
            }
            Ok(s) => s,
            Err(e) => e,
        };
        if start.elapsed() > ceiling {
            panic!("{pod} never got {want} from {ip}:{port} after {ceiling:?}\n{last}");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// A is denied, B is allowed. A timeout or a refused connect is a deny.
/// A reply of `open-b` is not.
fn wait_guard(a_kube: &Path, b_kube: &Path, a_ip: &str, b_ip: &str, ceiling: Duration) {
    let start = Instant::now();
    loop {
        let deny = exec_out(a_kube, "a-probe", &["nc", "-w", "5", a_ip, "8080"]);
        let allow = exec_out(b_kube, "b-probe", &["nc", "-w", "5", b_ip, "8080"]);
        let denied = match &deny {
            Ok(s) => !s.contains("open-b"),
            Err(e) => !e.contains("NotFound") && !e.contains("open-b"),
        };
        let allowed = allow.as_ref().ok().is_some_and(|s| s.contains("open-b"));
        if denied && allowed {
            eprintln!(
                "policy: clustera denied, clusterb allowed after {:?}",
                start.elapsed()
            );
            return;
        }
        if start.elapsed() > ceiling {
            panic!("guard policy did not converge\ndeny={deny:?}\nallow={allow:?}");
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn running(kube: &Path, selector: &str) -> usize {
    let out = kubectl(
        kube,
        &[
            "get",
            "pods",
            "-l",
            selector,
            "--field-selector=status.phase=Running",
            "--no-headers",
        ],
    )
    .unwrap_or_default();
    out.lines().filter(|l| !l.trim().is_empty()).count()
}

fn pod_file(kube: &Path, pod: &str, path: &str) -> String {
    kubectl(kube, &["exec", pod, "--", "cat", path]).unwrap_or_else(|e| panic!("exec {pod}: {e}"))
}

fn max_count(log: &str) -> u64 {
    log.lines()
        .filter_map(|l| l.trim().parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

fn cluster_pods(
    bridge: &str,
    cluster: &UbuntuCluster,
) -> BTreeMap<String, (String, BTreeMap<String, u64>)> {
    snapshot_via_bridge_at(bridge, &cluster.certs_dir, cluster.server_ip)
        .unwrap_or_else(|e| panic!("pods via {bridge} {}: {e}", cluster.server_ip))
}

fn not_found(body: Result<String, String>) -> bool {
    body.as_ref()
        .map(|b| b.contains("NotFound") || b.contains("not found"))
        .unwrap_or(true)
        || body
            .as_ref()
            .err()
            .map(|e| e.contains("404") || e.contains("NotFound"))
            .unwrap_or(false)
}

fn node_ips(server: Ipv4Addr) -> Vec<Ipv4Addr> {
    let [a, b, c, d] = server.octets();
    (0..3u8)
        .map(|off| Ipv4Addr::new(a, b, c, d + off))
        .collect()
}

fn mesh_side(
    local: &str,
    id: u8,
    server: Ipv4Addr,
    port: u16,
    peer: MeshPeer,
    ca: &SharedCa,
) -> CiliumMesh {
    CiliumMesh {
        cluster_name: local.to_string(),
        cluster_id: id,
        native_cidr: MESH_NATIVE_CIDR.to_string(),
        server_ip: server,
        node_port: port,
        peer,
        ca_cert_b64: ca.cert_b64.clone(),
        ca_key_b64: ca.key_b64.clone(),
    }
}

/// Six Ubuntu nodes, Cilium Cluster Mesh, one warm fork.
#[test]
fn test_ubuntu_clustermesh_fork() {
    let _ = env_logger::builder().is_test(true).try_init();

    let specs = [
        ClusterSpec {
            tag: "cma",
            server_index: 0,
            pod_cidr: POD_CIDR,
            svc_cidr: SERVICE_CIDR,
            dns: CLUSTER_DNS,
            token: K3S_TOKEN,
            cni: UbuntuCni::None,
            size: MESH_NODE,
            data: None,
        },
        ClusterSpec {
            tag: "cmb",
            server_index: 3,
            pod_cidr: POD_CIDR_B,
            svc_cidr: SERVICE_CIDR_B,
            dns: CLUSTER_DNS_B,
            token: K3S_TOKEN_B,
            cni: UbuntuCni::None,
            size: MESH_NODE,
            data: None,
        },
    ];
    let mut fleet = bring_up_clusters("cm2", &specs);
    assert_eq!(fleet.clusters[0].server_ip, A_SERVER);
    assert_eq!(fleet.clusters[1].server_ip, B_SERVER);

    let ca = SharedCa::mint();
    let helm = ensure_helm();
    let a_kube = fleet.clusters[0].kubeconfig.clone();
    let b_kube = fleet.clusters[1].kubeconfig.clone();
    helm_install_cilium_mesh(
        &helm,
        &a_kube,
        &mesh_side(
            A_NAME,
            1,
            A_SERVER,
            A_MESH_PORT,
            MeshPeer {
                name: B_NAME.to_string(),
                ips: node_ips(B_SERVER),
                node_port: B_MESH_PORT,
            },
            &ca,
        ),
    );
    helm_install_cilium_mesh(
        &helm,
        &b_kube,
        &mesh_side(
            B_NAME,
            2,
            B_SERVER,
            B_MESH_PORT,
            MeshPeer {
                name: A_NAME.to_string(),
                ips: node_ips(A_SERVER),
                node_port: A_MESH_PORT,
            },
            &ca,
        ),
    );
    drop(ca);

    wait_cilium_ready(&a_kube, CILIUM_READY);
    wait_clustermesh_apiserver(&a_kube, CILIUM_READY);
    wait_cilium_ready(&b_kube, CILIUM_READY);
    wait_clustermesh_apiserver(&b_kube, CILIUM_READY);

    for cluster in &mut fleet.clusters {
        let ip = cluster.server_ip;
        for (vm, whose) in [
            (&mut cluster.server, "server"),
            (&mut cluster.agent1, "agent-1"),
            (&mut cluster.agent2, "agent-2"),
        ] {
            let mut ag = connect_or_dump(vm, &format!("{ip}-{whose}"));
            relax_guest_rp_filter(&mut ag, &format!("{ip}-{whose}"));
        }
    }

    let names_a = UbuntuCluster::node_names(A_SERVER);
    let names_b = UbuntuCluster::node_names(B_SERVER);
    common::ubuntu_k3s::wait_nodes_ready(&a_kube, &names_a, CONVERGE);
    common::ubuntu_k3s::wait_nodes_ready(&b_kube, &names_b, CONVERGE);

    let a_nodes = node_pod_cidrs_in(&a_kube, POD_CIDR_PREFIX, 3);
    let b_nodes = node_pod_cidrs_in(&b_kube, POD_CIDR_B_PREFIX, 3);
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

    wait_mesh(&a_kube, B_NAME, MESH_READY);
    wait_mesh(&b_kube, A_NAME, MESH_READY);
    assert_remote_routes(&mut fleet.clusters[0].server, "clustera-server", &b_nodes);
    assert_remote_routes(&mut fleet.clusters[1].server, "clusterb-server", &a_nodes);

    apply_yaml(&a_kube, "echo-svc", &global_service("echo", 8080));
    apply_yaml(&b_kube, "echo-svc", &global_service("echo", 8080));
    apply_yaml(&a_kube, "echo", &echo_deploy("from-a"));
    apply_yaml(&b_kube, "echo", &echo_deploy("from-b"));
    apply_yaml(&a_kube, "a-probe", &probe_pod("a-probe"));
    apply_yaml(&b_kube, "b-probe", &probe_pod("b-probe"));
    wait_phase(&a_kube, "a-probe", "Running", CONVERGE);
    wait_phase(&b_kube, "b-probe", "Running", CONVERGE);
    kubectl(
        &a_kube,
        &["rollout", "status", "deploy/echo", "--timeout=180s"],
    )
    .expect("echo A");
    kubectl(
        &b_kube,
        &["rollout", "status", "deploy/echo", "--timeout=180s"],
    )
    .expect("echo B");

    kubectl(&a_kube, &["scale", "deploy/echo", "--replicas=0"]).expect("scale echo A to 0");
    let scale_start = Instant::now();
    loop {
        if running(&a_kube, "app=echo") == 0 {
            break;
        }
        if scale_start.elapsed() > CONVERGE {
            panic!("echo pods in A did not leave Running");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let echo_a = cluster_ip(&a_kube, "echo");
    let got = wait_reply(&a_kube, "a-probe", &echo_a, 8080, "from-b", MESH_READY);
    assert!(
        !got.contains("from-a"),
        "A still answered after its backends were scaled to zero:\n{got}"
    );
    eprintln!("global service: A scaled to zero, client in A reached B ({got})");

    apply_yaml(&a_kube, "held-svc", &global_service("held", 8081));
    apply_yaml(&b_kube, "held-svc", &global_service("held", 8081));
    apply_yaml(&b_kube, "held", &held_deploy());
    kubectl(
        &b_kube,
        &["rollout", "status", "deploy/held", "--timeout=180s"],
    )
    .expect("held B");
    let held_ip = cluster_ip(&a_kube, "held");
    apply_yaml(&a_kube, "held-cli", &held_client(&held_ip));
    wait_phase(&a_kube, "held-cli", "Running", CONVERGE);
    let start_hold = Instant::now();
    let before_count = loop {
        let log = pod_file(&a_kube, "held-cli", "/tmp/all");
        let n = max_count(&log);
        if n >= 3 && !log.contains("EXIT") {
            eprintln!("held global stream reached {n} before the fork");
            break n;
        }
        if start_hold.elapsed() > CONVERGE {
            panic!("held stream never advanced (log {log:?})");
        }
        std::thread::sleep(Duration::from_secs(1));
    };

    apply_yaml(&a_kube, "guard-svc", &global_service("guard", 8080));
    apply_yaml(&b_kube, "guard-svc", &global_service("guard", 8080));
    apply_yaml(&b_kube, "guard", &guard_deploy());
    kubectl(
        &b_kube,
        &["rollout", "status", "deploy/guard", "--timeout=180s"],
    )
    .expect("guard B");
    apply_yaml(&b_kube, "deny-a", &deny_from_a());
    let guard_a = cluster_ip(&a_kube, "guard");
    let guard_b = cluster_ip(&b_kube, "guard");
    wait_guard(&a_kube, &b_kube, &guard_a, &guard_b, MESH_READY);

    apply_yaml(&b_kube, "b-scale", &pause_deploy());
    kubectl(
        &b_kube,
        &["rollout", "status", "deploy/b-scale", "--timeout=180s"],
    )
    .expect("b-scale");

    let a_certs = fleet.clusters[0].certs_dir.clone();
    let b_certs = fleet.clusters[1].certs_dir.clone();
    let before_a = cluster_pods(&bridge, &fleet.clusters[0]);
    let before_b = cluster_pods(&bridge, &fleet.clusters[1]);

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
        let pages = [
            cluster.server.accumulated_dirty_pages(),
            cluster.agent1.accumulated_dirty_pages(),
            cluster.agent2.accumulated_dirty_pages(),
        ];
        eprintln!(
            "MEASUREMENT dirty pages since prepare {}: {pages:?}",
            cluster.server_ip
        );
    }

    let mem_before_fork = host_mem_available_kb();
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
            "cm2f",
            &[None, None, None, None, None, None],
            &[None, None, None, None, None, None],
            &["cm-0", "cm-1", "cm-2", "cm-3", "cm-4", "cm-5"],
        )
        .expect("warm fork of the mesh")
    };
    let fork_latency = fork_start.elapsed();
    eprintln!(
        "MEASUREMENT clustermesh warm fork (6 VMs): {fork_latency:?} \
         MemAvailable before {mem_before_fork} KiB"
    );
    assert_eq!(forks.len(), 6, "fork must clone every member");
    let child_bridge = fork_net.bridge_name().to_string();

    for (i, child) in forks.iter_mut().enumerate() {
        child
            .start()
            .unwrap_or_else(|e| panic!("child-{i} start: {e}"));
        let mut ag = child
            .connect_agent(Duration::from_secs(90))
            .unwrap_or_else(|e| panic!("child-{i} agent: {e}"));
        let child_failed = failed_units(&mut ag, &format!("child-{i}"));
        let src = &failed[i / 3][i % 3];
        let newly: Vec<_> = child_failed.difference(src).collect();
        assert!(
            newly.is_empty(),
            "child-{i}: units failed that were fine on the source: {newly:?}"
        );
    }

    let start = Instant::now();
    loop {
        let src_a = cluster_pods(&bridge, &fleet.clusters[0]);
        let src_b = cluster_pods(&bridge, &fleet.clusters[1]);
        let fork_a = snapshot_via_bridge_at(&child_bridge, &a_certs, A_SERVER)
            .unwrap_or_else(|e| panic!("fork A pods: {e}"));
        let fork_b = snapshot_via_bridge_at(&child_bridge, &b_certs, B_SERVER)
            .unwrap_or_else(|e| panic!("fork B pods: {e}"));
        assert_no_restarts(&before_a, &src_a, "source A");
        assert_no_restarts(&before_b, &src_b, "source B");
        assert_no_restarts(&before_a, &fork_a, "fork A");
        assert_no_restarts(&before_b, &fork_b, "fork B");
        let ready = nodes_ready_via_at(&bridge, &a_certs, A_SERVER, &names_a)
            && nodes_ready_via_at(&bridge, &b_certs, B_SERVER, &names_b)
            && nodes_ready_via_at(&child_bridge, &a_certs, A_SERVER, &names_a)
            && nodes_ready_via_at(&child_bridge, &b_certs, B_SERVER, &names_b);
        if ready && start.elapsed() >= Duration::from_secs(5) {
            eprintln!("fork: all four clusters Ready after {:?}", start.elapsed());
            break;
        }
        if start.elapsed() > CONVERGE {
            panic!("fork: clusters did not converge Ready in {CONVERGE:?}");
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    let hold_again = Instant::now();
    let src_count = loop {
        let src_log = pod_file(&a_kube, "held-cli", "/tmp/all");
        if src_log.contains("EXIT") {
            panic!("source held stream reconnected:\n{src_log}");
        }
        let n = max_count(&src_log);
        if n > before_count {
            break n;
        }
        if hold_again.elapsed() > Duration::from_secs(60) {
            panic!("source held stream stuck at {n} (was {before_count}):\n{src_log}");
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let mut fork_a = forks[0]
        .connect_agent(Duration::from_secs(60))
        .expect("fork A server agent");
    let fork_log = guest_kubectl(&mut fork_a, &["exec", "held-cli", "--", "cat", "/tmp/all"])
        .unwrap_or_else(|e| panic!("fork held cat: {e}"));
    assert!(
        !fork_log.contains("EXIT"),
        "fork held stream reconnected:\n{fork_log}"
    );
    let fork_count = max_count(&fork_log);
    assert!(
        fork_count > before_count,
        "fork held stream stuck at {fork_count} (was {before_count}):\n{fork_log}"
    );
    eprintln!(
        "held global stream continued: cut {before_count}, source {src_count}, fork {fork_count}"
    );

    let fork_status = guest_kubectl(
        &mut fork_a,
        &[
            "-n",
            CILIUM_NS,
            "exec",
            "-c",
            "cilium-agent",
            "ds/cilium",
            "--",
            "cilium-dbg",
            "status",
            "--verbose",
        ],
    )
    .unwrap_or_else(|e| e);
    assert!(
        status_names_peer(&fork_status, B_NAME),
        "fork mesh lost {B_NAME}:\n{fork_status}"
    );
    let src_status = mesh_status(&a_kube);
    assert!(
        status_names_peer(&src_status, B_NAME),
        "source mesh lost {B_NAME} after the fork:\n{src_status}"
    );

    let deny_src = exec_out(
        &a_kube,
        "a-probe",
        &["nc", "-w", "5", guard_a.as_str(), "8080"],
    );
    assert!(
        match &deny_src {
            Ok(s) => !s.contains("open-b"),
            Err(e) => !e.contains("open-b"),
        },
        "source policy stopped denying A → B: {deny_src:?}"
    );
    let deny_fork = guest_kubectl(
        &mut fork_a,
        &[
            "exec",
            "a-probe",
            "--",
            "nc",
            "-w",
            "5",
            guard_a.as_str(),
            "8080",
        ],
    );
    assert!(
        match &deny_fork {
            Ok(s) => !s.contains("open-b"),
            Err(e) => !e.contains("open-b"),
        },
        "fork policy stopped denying A → B: {deny_fork:?}"
    );
    eprintln!("policy still denies A → B on the source and the fork");

    let src_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"only-on-source-b","namespace":"default"}}"#;
    let created = curl_api_at(
        &bridge,
        &b_certs,
        B_SERVER,
        "POST",
        "/api/v1/namespaces/default/configmaps",
        Some(src_cm),
    )
    .expect("create CM on source B");
    assert!(
        created.contains("only-on-source-b"),
        "source B did not store the ConfigMap: {created}"
    );
    let fork_see = curl_get_at(
        &child_bridge,
        &b_certs,
        B_SERVER,
        "/api/v1/namespaces/default/configmaps/only-on-source-b",
    );
    assert!(
        not_found(fork_see.clone()),
        "fork B saw source B's ConfigMap: {fork_see:?}"
    );

    let mut fork_b = forks[3]
        .connect_agent(Duration::from_secs(60))
        .expect("fork B server agent");
    guest_kubectl(&mut fork_b, &["scale", "deploy/b-scale", "--replicas=3"])
        .unwrap_or_else(|e| panic!("scale fork B: {e}"));
    let fork_reps = guest_kubectl(
        &mut fork_b,
        &[
            "get",
            "deploy",
            "b-scale",
            "-o",
            "jsonpath={.spec.replicas}",
        ],
    )
    .unwrap_or_else(|e| panic!("fork replicas: {e}"));
    assert_eq!(fork_reps.trim(), "3", "fork B did not scale ({fork_reps})");
    let src_reps = kubectl(
        &b_kube,
        &[
            "get",
            "deploy",
            "b-scale",
            "-o",
            "jsonpath={.spec.replicas}",
        ],
    )
    .unwrap_or_else(|e| panic!("source replicas: {e}"));
    assert_eq!(
        src_reps.trim(),
        "1",
        "fork scale changed the source deployment ({src_reps})"
    );

    let mem_after = host_mem_available_kb();
    eprintln!(
        "MEASUREMENT clustermesh host MemAvailable after fork: {mem_after} KiB \
         (before fork {mem_before_fork})"
    );

    for child in &mut forks {
        child.shutdown();
    }
    drop(fork_net);
    drop(fleet);
    let host_after = ip_route(&["-4", "route", "show"]);
    assert!(
        !host_after.contains("10.246.") && !host_after.contains("10.247."),
        "overlay prefixes left on the host main table:\n{host_after}"
    );
}
