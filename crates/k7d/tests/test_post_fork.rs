//! Integration tests: fork and restore fix-ups, on
//! the native and the Firecracker backend.
//!
//! A fork copies every secret its source held: the CRNG key, the
//! machine id, SSH host keys, the hostname. `post_fork` changes what
//! the caller asks for and nothing else, so an RL rollout that wants
//! byte-identical forks still gets them. The agent also refuses a vsock
//! connection that does not present the token from the guest's kernel
//! cmdline (bug-candidates #67), and a stored snapshot wakes at the
//! host's wall time while a live fork's children wake where their
//! source is.

mod common;

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use k7d::api::{new_agent_token, AgentClient, PostFork, PostForkReport};
use k7d::fc::{FcConfig, FcVm};
use k7d::fork::ClockMode;
use k7d::network::ClusterNetwork;
use k7d::vm::{Vm, DEFAULT_GUEST_CMDLINE};

/// What the source's `/etc/machine-id` says before it is forked.
const SOURCE_MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";

const HOOK: &str = "/etc/k7d/post-fork.d/10-mark";

/// How long a snapshot sits on disk before it is loaded. The spec's
/// case is ten minutes; the clock arithmetic is linear in the gap and
/// this is long enough that a frozen load is unmistakably behind.
const STORED_GAP: Duration = Duration::from_secs(20);

const MAX_SKEW_SECS: i64 = 2;

fn token_cmdline(token: &str) -> String {
    format!("{DEFAULT_GUEST_CMDLINE} k7d.agent_token={token}")
}

fn sh(agent: &mut AgentClient, script: &str) -> String {
    let out = agent
        .exec(&["sh", "-c", script])
        .expect("guest command runs");
    assert_eq!(out.exit_code, 0, "`{script}` failed in the guest: {out:?}");
    out.stdout.trim().to_string()
}

fn host_epoch() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("host clock is past the epoch")
            .as_secs(),
    )
    .expect("epoch fits in i64")
}

fn guest_skew(agent: &mut AgentClient) -> i64 {
    let guest: i64 = sh(agent, "date +%s")
        .parse()
        .expect("`date +%s` is a number");
    guest - host_epoch()
}

/// Give the source a known machine id and a hook that records it ran.
fn seed_source(agent: &mut AgentClient) {
    sh(
        agent,
        &format!(
            "echo {SOURCE_MACHINE_ID} > /etc/machine-id && mkdir -p /etc/k7d/post-fork.d \
             && printf '#!/bin/sh\\necho \"$K7D_POST_FORK\" > /tmp/hook-ran\\n' > {HOOK} \
             && chmod 755 {HOOK}"
        ),
    );
}

/// What the guest's random sources produce right now: 32 bytes of
/// `/dev/urandom` and a kernel UUID (`get_random_bytes`, the CRNG
/// `getrandom()` reads).
fn random_draw(agent: &mut AgentClient) -> (String, String) {
    (
        sh(
            agent,
            "head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n'",
        ),
        sh(agent, "cat /proc/sys/kernel/random/uuid"),
    )
}

/// One child asks for a reseed only, the other for a reseed, a machine
/// id and a hostname. Their random streams differ; only the second
/// one's machine id does.
fn assert_forks_diverge_only_where_asked(backend: &str, a: &mut AgentClient, b: &mut AgentClient) {
    let t0 = Instant::now();
    let report_a = a
        .post_fork(&PostFork {
            reseed_rng: true,
            ..PostFork::default()
        })
        .expect("post_fork on child a");
    let report_b = b
        .post_fork(&PostFork {
            reseed_rng: true,
            hostname: Some("fork-b".into()),
            machine_id: true,
            ssh_host_keys: false,
        })
        .expect("post_fork on child b");
    eprintln!(
        "MEASUREMENT {backend} two post_fork calls: {:?}",
        t0.elapsed()
    );
    let draw_a = random_draw(a);
    let draw_b = random_draw(b);
    eprintln!("{backend} child a: {report_a:?} {draw_a:?}");
    eprintln!("{backend} child b: {report_b:?} {draw_b:?}");

    assert!(report_a.reseeded && report_b.reseeded);
    assert_ne!(
        draw_a.0, draw_b.0,
        "{backend}: reseeded forks read the same /dev/urandom"
    );
    assert_ne!(
        draw_a.1, draw_b.1,
        "{backend}: reseeded forks drew the same kernel random"
    );

    assert_eq!(
        report_a.machine_id, "",
        "child a did not ask for a machine id"
    );
    assert_eq!(sh(a, "cat /etc/machine-id"), SOURCE_MACHINE_ID);
    assert_eq!(report_b.machine_id.len(), 32);
    assert_ne!(report_b.machine_id, SOURCE_MACHINE_ID);
    assert_eq!(sh(b, "cat /etc/machine-id"), report_b.machine_id);

    assert_eq!(report_b.hostname, "fork-b");
    assert_eq!(sh(b, "hostname"), "fork-b");

    for (child, report) in [(&mut *a, &report_a), (&mut *b, &report_b)] {
        assert_eq!(report.hooks, [HOOK], "{backend}: hook list");
        assert_eq!(sh(child, "cat /tmp/hook-ran"), "1", "{backend}: hook env");
    }
}

/// Two children that get no `post_fork` at all. Whether their streams
/// match is the kernel's business; it is logged as the baseline the
/// reseed is measured against.
fn log_unseeded_baseline(backend: &str, a: &mut AgentClient, b: &mut AgentClient) {
    let (draw_a, draw_b) = (random_draw(a), random_draw(b));
    eprintln!(
        "MEASUREMENT {backend} forks without reseed: urandom identical={} uuid identical={}",
        draw_a.0 == draw_b.0,
        draw_a.1 == draw_b.1
    );
}

/// A guest booted with a token answers nothing before `auth`, refuses a
/// wrong token and closes, and serves a client that presents it.
fn assert_token_enforced(backend: &str, mut connect: impl FnMut() -> AgentClient, token: &str) {
    let err = connect()
        .ping()
        .expect_err("an unauthenticated ping must be refused")
        .to_string();
    assert!(err.contains("authentication required"), "{backend}: {err}");

    let err = connect()
        .authenticate(&"0".repeat(64))
        .expect_err("a wrong token must be refused")
        .to_string();
    assert!(err.contains("wrong agent token"), "{backend}: {err}");

    let mut agent = connect();
    agent.authenticate(token).expect("the right token");
    agent.ping().expect("ping after auth");
    let err = agent
        .authenticate(token)
        .expect_err("auth is only the first line")
        .to_string();
    assert!(err.contains("first line"), "{backend}: {err}");
}

/// Without `ssh-keygen` an asked-for key regeneration fails and says
/// why; with it, the key changes.
fn assert_ssh_host_keys(backend: &str, agent: &mut AgentClient) {
    sh(
        agent,
        "mkdir -p /etc/ssh && echo old > /etc/ssh/ssh_host_ed25519_key \
         && echo old > /etc/ssh/ssh_host_ed25519_key.pub",
    );
    let has_keygen = agent
        .exec(&["sh", "-c", "command -v ssh-keygen"])
        .expect("exec")
        .exit_code
        == 0;
    let result = agent.post_fork(&PostFork {
        ssh_host_keys: true,
        ..PostFork::default()
    });
    if has_keygen {
        let report = result.expect("ssh host keys regenerate");
        assert_eq!(report.ssh_host_keys, ["ed25519"]);
        assert_ne!(sh(agent, "cat /etc/ssh/ssh_host_ed25519_key"), "old");
    } else {
        let err = result.expect_err("no ssh-keygen must fail").to_string();
        assert!(err.contains("ssh-keygen"), "{backend}: {err}");
        assert_eq!(sh(agent, "cat /etc/ssh/ssh_host_ed25519_key"), "old");
    }
    sh(agent, "rm -rf /etc/ssh");
}

fn boot_native(cmdline: &str) -> Vm {
    let mut vm = Vm::builder()
        .kernel_and_initrd()
        .cmdline(cmdline)
        .memory_mb(256)
        .vsock(true)
        .build()
        .expect("VM builds");
    vm.start().expect("VM starts");
    vm
}

fn native_agent(vm: &Vm) -> AgentClient {
    vm.connect_agent(Duration::from_secs(90))
        .expect("agent connects")
}

#[test]
fn test_native_forks_diverge_only_where_asked() {
    let _ = env_logger::builder().is_test(true).try_init();
    let token = new_agent_token().expect("token");
    let mut source = boot_native(&token_cmdline(&token));
    seed_source(&mut native_agent(&source));
    source.prepare_fork_source().expect("prepare_fork_source");

    let mut children = source
        .fork_warm_batch(&["pf-a", "pf-b", "pf-c", "pf-d"], None)
        .expect("warm fork batch");
    for child in &mut children {
        child.start().expect("child starts");
    }
    let mut agents: Vec<AgentClient> = children.iter().map(native_agent).collect();
    let [a, b, c, d] = agents.as_mut_slice() else {
        panic!("four children");
    };
    assert_forks_diverge_only_where_asked("native", a, b);
    log_unseeded_baseline("native", c, d);
    assert_ssh_host_keys("native", c);

    drop(agents);
    for mut child in children {
        child.shutdown();
    }
    source.shutdown();
}

#[test]
fn test_native_agent_refuses_a_connection_without_the_token() {
    let _ = env_logger::builder().is_test(true).try_init();
    let token = new_agent_token().expect("token");
    let mut vm = boot_native(&token_cmdline(&token));
    assert_token_enforced(
        "native",
        || {
            AgentClient::connect_vsock_unauthenticated(vm.guest_cid(), Duration::from_secs(90))
                .expect("agent connects")
        },
        &token,
    );
    vm.shutdown();
}

/// [`arp_listener`] made inside `netns`, where the TAP lives. `setns`
/// moves only the calling thread, so it runs on one of its own; the
/// socket stays in the namespace it was made in.
fn arp_listener_in(netns: Option<std::path::PathBuf>, ifname: &str) -> OwnedFd {
    let ifname = ifname.to_string();
    std::thread::spawn(move || {
        if let Some(ns) = netns {
            let f = std::fs::File::open(&ns).expect("open netns");
            // SAFETY: f is an open netns fd; only this thread moves.
            let rc = unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) };
            assert_eq!(
                rc,
                0,
                "setns {}: {}",
                ns.display(),
                std::io::Error::last_os_error()
            );
        }
        arp_listener(&ifname)
    })
    .join()
    .expect("listener thread")
}

/// `AF_PACKET` socket on `ifname`. `ETH_P_ALL`, not `ETH_P_ARP`: the
/// TAP is a bridge port, and the bridge consumes a frame before any
/// protocol-specific packet socket on the port would see it.
fn arp_listener(ifname: &str) -> OwnedFd {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, i32::from(proto)) };
    assert!(
        fd >= 0,
        "AF_PACKET socket: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: fd was just created and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let name = std::ffi::CString::new(ifname).expect("ifname");
    // SAFETY: name is a valid C string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(index, 0, "no interface {ifname}");
    // SAFETY: sockaddr_ll is plain data.
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = proto;
    addr.sll_ifindex = i32::try_from(index).expect("ifindex");
    // SAFETY: fd is a packet socket and addr a valid sockaddr_ll.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        )
    };
    assert_eq!(rc, 0, "bind {ifname}: {}", std::io::Error::last_os_error());
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 200_000,
    };
    // SAFETY: fd is a socket and tv a valid timeval.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of::<libc::timeval>() as u32,
        )
    };
    fd
}

/// Wait up to `within` for an ARP frame whose sender and target IP are
/// both `ip` — a gratuitous ARP for it.
fn saw_gratuitous_arp(fd: &OwnedFd, ip: std::net::Ipv4Addr, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        // SAFETY: buf is valid for its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let Ok(n) = usize::try_from(n) else { continue };
        // Ethernet (14) + ARP for IPv4 over Ethernet (28).
        if n < 42 || buf[12..14] != [0x08, 0x06] {
            continue;
        }
        let arp = &buf[14..42];
        let (sender, target) = (&arp[14..18], &arp[24..28]);
        if sender == ip.octets() && target == ip.octets() {
            return true;
        }
    }
    false
}

#[test]
fn test_native_post_fork_announces_ipv4() {
    let _ = env_logger::builder().is_test(true).try_init();
    let _ = k7d::network::cleanup_stale_k7_bridges();
    let mut net = ClusterNetwork::create("pf-garp").expect("cluster network");
    let tap = net.add_tap().expect("tap");
    let (guest_ip, tap_name, netns) = (tap.guest_ip(), tap.name().to_string(), tap.netns_path());
    let mut vm = Vm::builder()
        .kernel_and_initrd()
        .memory_mb(256)
        .vsock(true)
        .network(tap)
        .build()
        .expect("VM builds");
    vm.start().expect("VM starts");
    let mut agent = vm.connect_agent(Duration::from_secs(90)).expect("agent");
    sh(
        &mut agent,
        &format!("ifconfig eth0 {guest_ip} netmask 255.255.255.0 up"),
    );

    let listener = arp_listener_in(netns, &tap_name);
    while saw_gratuitous_arp(&listener, guest_ip, Duration::from_millis(300)) {}
    let report: PostForkReport = agent.post_fork(&PostFork::default()).expect("post_fork");
    assert_eq!(report.garp, ["eth0"]);
    assert!(
        saw_gratuitous_arp(&listener, guest_ip, Duration::from_secs(3)),
        "no gratuitous ARP for {guest_ip} on {tap_name} after post_fork"
    );
    assert_eq!(
        sh(&mut agent, "cat /proc/sys/net/ipv4/conf/eth0/arp_notify"),
        "0",
        "arp_notify must be put back"
    );
    drop(agent);
    vm.shutdown();
}

fn fc_config(name: &str, cmdline: String) -> FcConfig {
    let (kernel, initrd) = k7d::vm::default_guest_paths();
    FcConfig {
        vm_id: format!("vm-{name}-{}", std::process::id()),
        memory_mb: 256,
        vcpus: 1,
        kernel,
        initrd: Some(initrd),
        cmdline,
        cpu_quota_us: None,
        cpu_period_us: None,
        drives: Vec::new(),
        net: None,
        track_dirty_pages: true,
        share_load_mem: false,
        pci: false,
    }
}

fn boot_fc(name: &str, cmdline: String) -> FcVm {
    common::ensure_firecracker_installed();
    let mut fc = FcVm::create(&fc_config(name, cmdline), None).expect("create Firecracker VM");
    fc.start().expect("start Firecracker VM");
    fc
}

fn fc_agent(fc: &FcVm, token: Option<&str>) -> AgentClient {
    let mut agent = fc
        .connect_agent(Duration::from_secs(30))
        .expect("Firecracker agent");
    if let Some(token) = token {
        agent.authenticate(token).expect("agent token");
    }
    agent
}

#[test]
fn test_fc_forks_diverge_only_where_asked() {
    let _ = env_logger::builder().is_test(true).try_init();
    let token = new_agent_token().expect("token");
    let mut source = boot_fc("pf-fork", token_cmdline(&token));
    seed_source(&mut fc_agent(&source, Some(&token)));

    let (_, children) = source.fork_batch(4, None).expect("fork_batch");
    let mut agents: Vec<AgentClient> = children.iter().map(|c| fc_agent(c, Some(&token))).collect();
    let [a, b, c, d] = agents.as_mut_slice() else {
        panic!("four children");
    };
    assert_forks_diverge_only_where_asked("fc", a, b);
    log_unseeded_baseline("fc", c, d);
    assert_ssh_host_keys("fc", c);
}

/// Only the jail's uid and the k7d group may open a Firecracker VM's
/// vsock socket, so a host user who is neither cannot reach the agent
/// at all — the native backend's `AF_VSOCK` has no such gate, which is
/// what the token is for.
#[test]
fn test_fc_agent_refuses_a_connection_without_the_token() {
    let _ = env_logger::builder().is_test(true).try_init();
    let token = new_agent_token().expect("token");
    let mut fc = boot_fc("pf-auth", token_cmdline(&token));
    assert_token_enforced("fc", || fc_agent(&fc, None), &token);

    let uds = fc.agent_uds();
    let nobody = Command::new("setpriv")
        .args([
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--",
            "test",
            "-w",
        ])
        .arg(&uds)
        .status()
        .expect("run setpriv");
    assert!(
        !nobody.success(),
        "uid 65534 can write {}, so it can reach the agent",
        uds.display()
    );

    // A snapshot resets the vsock; the client redials and presents the
    // token again on its own.
    let mut agent = fc_agent(&fc, Some(&token));
    fc.prepare_fork_source().expect("prepare_fork_source");
    agent.ping().expect("ping after the vsock reset");
    assert!(
        agent.fc_reconnects() >= 1,
        "the reset must have forced a redial"
    );
}

/// A stored snapshot loads at the host's wall time; `frozen` is the
/// control that shows the gap was real. A child of a source that sat
/// paused since its last point is not behind its source either.
#[test]
fn test_fc_stored_restore_is_wall_and_live_children_are_not_behind() {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut fc = boot_fc("pf-clock", DEFAULT_GUEST_CMDLINE.to_string());
    let skew = guest_skew(&mut fc_agent(&fc, None));
    assert!(skew.abs() <= MAX_SKEW_SECS, "fresh boot skew {skew}s");

    let dir = tempfile::tempdir().expect("tempdir");
    fc.pause().expect("pause");
    fc.snapshot(dir.path()).expect("snapshot");
    drop(fc);
    std::thread::sleep(STORED_GAP);

    let gap = i64::try_from(STORED_GAP.as_secs()).expect("gap");
    let frozen_skew = load_and_skew(dir.path(), ClockMode::Frozen).1;
    eprintln!("MEASUREMENT fc frozen stored load: skew {frozen_skew}s after {gap}s at rest");
    assert!(
        frozen_skew <= -(gap - MAX_SKEW_SECS),
        "a frozen load must stay at the snapshot instant, skew {frozen_skew}s"
    );
    let (mut restored, wall_skew) = load_and_skew(dir.path(), ClockMode::Wall);
    eprintln!("MEASUREMENT fc wall stored load: skew {wall_skew}s after {gap}s at rest");
    assert!(
        wall_skew.abs() <= MAX_SKEW_SECS,
        "a stored snapshot must wake at wall time, skew {wall_skew}s"
    );

    restored.pause().expect("pause the restored VM");
    restored
        .prepare_fork_source()
        .expect("point on a paused VM");
    std::thread::sleep(STORED_GAP);
    let (report, children) = restored.fork_batch(1, None).expect("fork a paused source");
    restored.resume().expect("resume the source");
    let source_skew = guest_skew(&mut fc_agent(&restored, None));
    let child_skew = guest_skew(&mut fc_agent(&children[0], None));
    eprintln!(
        "MEASUREMENT fc child of a paused source: point written={}, source skew {source_skew}s, \
         child skew {child_skew}s",
        report.wrote
    );
    assert!(
        (child_skew - source_skew).abs() <= MAX_SKEW_SECS,
        "the child of a source paused {gap}s is {}s off its source",
        child_skew - source_skew
    );
}

fn load_and_skew(dir: &Path, clock: ClockMode) -> (FcVm, i64) {
    let (vm, _) = FcVm::load_exported(dir, None, clock).expect("load the stored snapshot");
    let skew = guest_skew(&mut fc_agent(&vm, None));
    (vm, skew)
}
