//! Two k3s clusters on one k7d network, forked together.
//!
//! Cluster A keeps today's CIDRs and token. Cluster B uses a disjoint
//! pod/service range and its own token. A held cross-cluster TCP stream
//! survives the fork on both sides.

mod common;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use k7d::fork::fork_cluster_warm;
use k7d::vm::Vm;

use common::ubuntu::{failed_units, host_mem_available_kb, NodeSize};
use common::ubuntu_helm::{ensure_host_pod_routes_multi, node_pod_cidrs_in, ServiceOverlay};
use common::ubuntu_k3s::{
    apply_yaml, assert_no_restarts, bring_up_clusters, curl_api_at, curl_get_at, guest_kubectl,
    kubectl, nodes_ready_via_at, pod_phase, snapshot_via_bridge_at, ClusterSpec, UbuntuCluster,
    UbuntuCni, BUSYBOX, CHURN_PAUSE, CLUSTER_DNS, CLUSTER_DNS_B, CONVERGE, K3S_TOKEN, K3S_TOKEN_B,
    POD_CIDR, POD_CIDR_B, POD_CIDR_B_PREFIX, POD_CIDR_PREFIX, SERVICE_CIDR, SERVICE_CIDR_B,
};

const A_SERVER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
const B_SERVER: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 5);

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

fn pod_file(kube: &Path, pod: &str, path: &str) -> String {
    kubectl(kube, &["exec", pod, "--", "cat", path]).unwrap_or_else(|e| panic!("exec {pod}: {e}"))
}

fn max_count(log: &str) -> u64 {
    log.lines()
        .filter_map(|l| l.trim().parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

fn oneshot(name: &str, listen_port: u16, reply: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: {name}
  labels:
    app: {name}
spec:
  restartPolicy: Always
  containers:
  - name: nc
    image: {BUSYBOX}
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "while true; do echo {reply} | nc -l -p {listen_port}; done"]
"#
    )
}

fn node_port(name: &str, port: u16, node_port: u16) -> String {
    format!(
        r#"apiVersion: v1
kind: Service
metadata:
  name: {name}
spec:
  type: NodePort
  selector:
    app: {name}
  ports:
  - port: {port}
    targetPort: {port}
    nodePort: {node_port}
"#
    )
}

fn client_pod(name: &str, dest: Ipv4Addr, node_port: u16, reply: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: {name}
spec:
  restartPolicy: Never
  containers:
  - name: nc
    image: {BUSYBOX}
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "nc -w 8 {dest} {node_port} | grep -q {reply}"]
"#
    )
}

fn held_server() -> String {
    format!(
        r#"apiVersion: v1
kind: Pod
metadata:
  name: held-srv
  labels:
    app: held-srv
spec:
  restartPolicy: Always
  containers:
  - name: nc
    image: {BUSYBOX}
    imagePullPolicy: IfNotPresent
    command: ["sh", "-c", "i=0; while true; do i=$((i+1)); echo $i; sleep 1; done | nc -l -p 8081"]
"#
    )
}

fn held_client(dest: Ipv4Addr) -> String {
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
    command: ["sh", "-c", "echo START > /tmp/all; nc {dest} 30081 | while read -r n; do echo $n >> /tmp/all; done; echo EXIT >> /tmp/all"]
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

fn replicas(kube: &Path) -> String {
    kubectl(
        kube,
        &[
            "get",
            "deploy",
            "b-scale",
            "-o",
            "jsonpath={.spec.replicas}",
        ],
    )
    .unwrap_or_else(|e| panic!("get b-scale: {e}"))
}

fn cluster_pods(
    bridge: &str,
    cluster: &UbuntuCluster,
) -> BTreeMap<String, (String, BTreeMap<String, u64>)> {
    snapshot_via_bridge_at(bridge, &cluster.certs_dir, cluster.server_ip)
        .unwrap_or_else(|e| panic!("pods via {bridge} {}: {e}", cluster.server_ip))
}

fn assert_cidrs(cluster: &UbuntuCluster, prefix: &str) {
    let body = kubectl(
        &cluster.kubeconfig,
        &[
            "get",
            "nodes",
            "-o",
            "jsonpath={range .items[*]}{.spec.podCIDR}{\"\\n\"}{end}",
        ],
    )
    .unwrap_or_else(|e| panic!("podCIDRs: {e}"));
    let mut n = 0;
    for line in body.lines() {
        let cidr = line.trim();
        if cidr.is_empty() {
            continue;
        }
        n += 1;
        assert!(
            cidr.starts_with(prefix),
            "{} podCIDR {cidr} is not in {prefix}",
            cluster.server_ip
        );
    }
    assert_eq!(n, 3, "expected 3 podCIDRs, got {body:?}");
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

/// Six Ubuntu nodes, two clusters, one bridge, one warm fork.
#[test]
fn test_ubuntu_two_clusters_one_network_fork() {
    let _ = env_logger::builder().is_test(true).try_init();

    let specs = [
        ClusterSpec {
            tag: "mca",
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
            tag: "mcb",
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
    let mut fleet = bring_up_clusters("mc2", &specs);
    assert_eq!(fleet.clusters.len(), 2);
    assert_eq!(fleet.clusters[0].server_ip, A_SERVER);
    assert_eq!(fleet.clusters[1].server_ip, B_SERVER);
    assert_cidrs(&fleet.clusters[0], POD_CIDR_PREFIX);
    assert_cidrs(&fleet.clusters[1], POD_CIDR_B_PREFIX);

    let a_nodes = node_pod_cidrs_in(&fleet.clusters[0].kubeconfig, POD_CIDR_PREFIX, 3);
    let b_nodes = node_pod_cidrs_in(&fleet.clusters[1].kubeconfig, POD_CIDR_B_PREFIX, 3);
    let a_via = A_SERVER.to_string();
    let b_via = B_SERVER.to_string();
    let bridge = fleet.bridge().to_string();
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
    let ns_routes = ip_route(&["-n", &bridge, "-4", "route", "show"]);
    for prefix in [SERVICE_CIDR, SERVICE_CIDR_B] {
        assert!(
            ns_routes.contains(prefix),
            "netns {bridge} missing {prefix}:\n{ns_routes}"
        );
    }
    for (_, cidr, _) in a_nodes.iter().chain(b_nodes.iter()) {
        assert!(
            ns_routes.contains(cidr.as_str()),
            "netns {bridge} missing pod route {cidr}:\n{ns_routes}"
        );
    }
    let host_routes = ip_route(&["-4", "route", "show"]);
    assert!(
        !host_routes.contains("10.246.") && !host_routes.contains("10.247."),
        "host main table has a second-cluster overlay route:\n{host_routes}"
    );

    let a_kube = fleet.clusters[0].kubeconfig.clone();
    let b_kube = fleet.clusters[1].kubeconfig.clone();
    let a_certs = fleet.clusters[0].certs_dir.clone();
    let b_certs = fleet.clusters[1].certs_dir.clone();

    apply_yaml(&b_kube, "b-pong", &oneshot("b-pong", 8080, "pong-b"));
    apply_yaml(&b_kube, "b-pong-svc", &node_port("b-pong", 8080, 30080));
    wait_phase(&b_kube, "b-pong", "Running", CONVERGE);
    apply_yaml(
        &a_kube,
        "a-to-b",
        &client_pod("a-to-b", B_SERVER, 30080, "pong-b"),
    );
    wait_phase(&a_kube, "a-to-b", "Succeeded", CONVERGE);

    apply_yaml(&a_kube, "a-pong", &oneshot("a-pong", 8080, "pong-a"));
    apply_yaml(&a_kube, "a-pong-svc", &node_port("a-pong", 8080, 30080));
    wait_phase(&a_kube, "a-pong", "Running", CONVERGE);
    apply_yaml(
        &b_kube,
        "b-to-a",
        &client_pod("b-to-a", A_SERVER, 30080, "pong-a"),
    );
    wait_phase(&b_kube, "b-to-a", "Succeeded", CONVERGE);
    eprintln!("cross-cluster: A→B and B→A NodePort both answered");

    apply_yaml(&b_kube, "held-srv", &held_server());
    apply_yaml(&b_kube, "held-svc", &node_port("held-srv", 8081, 30081));
    wait_phase(&b_kube, "held-srv", "Running", CONVERGE);
    apply_yaml(&a_kube, "held-cli", &held_client(B_SERVER));
    wait_phase(&a_kube, "held-cli", "Running", CONVERGE);
    apply_yaml(&b_kube, "b-scale", &pause_deploy());
    kubectl(
        &b_kube,
        &["rollout", "status", "deploy/b-scale", "--timeout=180s"],
    )
    .expect("b-scale rollout");
    assert_eq!(replicas(&b_kube).trim(), "1");

    let start_hold = Instant::now();
    let before_count = loop {
        let log = pod_file(&a_kube, "held-cli", "/tmp/all");
        let n = max_count(&log);
        if n >= 3 && !log.contains("EXIT") {
            eprintln!("held stream reached {n} before the fork");
            break n;
        }
        if start_hold.elapsed() > CONVERGE {
            panic!("held stream never advanced (log {log:?})");
        }
        std::thread::sleep(Duration::from_secs(1));
    };

    let before_a = cluster_pods(&bridge, &fleet.clusters[0]);
    let before_b = cluster_pods(&bridge, &fleet.clusters[1]);
    assert!(!before_a.is_empty() && !before_b.is_empty());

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
            "mc2f",
            &[None, None, None, None, None, None],
            &[None, None, None, None, None, None],
            &["mc-0", "mc-1", "mc-2", "mc-3", "mc-4", "mc-5"],
        )
        .expect("warm fork of both clusters")
    };
    let fork_latency = fork_start.elapsed();
    eprintln!(
        "MEASUREMENT two-cluster warm fork (6 VMs): {fork_latency:?} \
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

    let names_a = UbuntuCluster::node_names(A_SERVER);
    let names_b = UbuntuCluster::node_names(B_SERVER);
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
    let mut fork_agent = forks[0]
        .connect_agent(Duration::from_secs(60))
        .expect("fork A server agent");
    let fork_log = guest_kubectl(
        &mut fork_agent,
        &["exec", "held-cli", "--", "cat", "/tmp/all"],
    )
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
        "held stream continued on both sides: cut {before_count}, source {src_count}, fork {fork_count}"
    );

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
    let src_reps = replicas(&b_kube);
    assert_eq!(
        src_reps.trim(),
        "1",
        "fork scale changed the source deployment ({src_reps})"
    );

    let mem_after = host_mem_available_kb();
    eprintln!(
        "MEASUREMENT two-cluster host MemAvailable after fork: {mem_after} KiB \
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
