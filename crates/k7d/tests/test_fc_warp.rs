//! In-place time warp on k7-fc: the native `warp_clock`, applied to a
//! stock Firecracker VM through copies of its KVM fds (`pidfd_getfd`)
//! and the carried KVM patch's foreign-mm exemption.
//!
//! Not part of `make check`, for the reason `test_dilation.rs` is not:
//! every test here needs `utils/kvm-dilation` loaded, and every other
//! suite runs on stock modules. `make fc-warp-test` (`make
//! remote-fc-warp-test`, which brackets it with install and revert) is
//! the way in. On stock modules these tests fail loudly with the command
//! that installs the patch; the stock-host half — the warp refused by
//! name — is `test_fc_pod_hostpath_and_warp_are_refused` in `make check`.
//!
//! What each test proves, against the installed split daemon (node
//! broker + VM broker, so `fc.vm_fd` and `fc.vcpu_fds` are on the path):
//!
//! - **Single VM** (`test_fc_warp_single_vm_jumps_fires_and_keeps_vsock`):
//!   the guest's monotonic and real clocks jump by Δ, a sleep whose
//!   deadline the jump passed fires at once, one it did not pass fires
//!   Δ early in wall time, an agent connection opened before the warp
//!   still answers after it, and the daemon's pause → warp → resume
//!   cycle stays inside [`FC_WARP_CLOCK`].
//! - **Fork** (same test): a fork taken after the warp keeps Δ — the
//!   warp lives in the vmstate's kvmclock and TSC, and Firecracker's
//!   `clock_realtime` restore adds only the at-rest gap on top — and the
//!   fork can be warped again on its own.
//! - **Cluster** (`test_fc_warp_cluster_moves_in_lockstep`): one warp
//!   moves three VMs on one cluster bridge by the same Δ, leaves their
//!   mutual skew where it was, and they still reach each other.
//! - **Dilated restore** (`test_fc_dilated_restore_rests_in_guest_time`):
//!   a ×8 Firecracker VM snapshotted, left on disk, and loaded `Wall`
//!   comes back `gap × 8` later in guest time, as a native restore does —
//!   Firecracker's `clock_realtime` adds the gap once, k7d the other 7×
//!   through the same foreign `KVM_SET_CLOCK`.
//! - **No foreign mapping** (`test_fc_vcpu_fd_copy_cannot_be_mapped`):
//!   a vCPU fd copy taken as the broker takes it is refused `mmap`
//!   (`EIO`), so its holder cannot forge Firecracker's exit data, and the
//!   warp still works.

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use k7d::api::AgentClient;
use k7d::control::{Client, NetConfig, Request, Response, VmConfig};
use k7d::guest::{AgentEndpoint, Backend};
use k7d::latency::FC_WARP_CLOCK;
use k7d::vsock::AGENT_VSOCK_PORT;

const DELTA: Duration = Duration::from_secs(60);
/// `test_dilation.rs`'s bound on a dilated guest's rate.
const RATE_TOLERANCE: f64 = 0.10;

fn daemon() -> Client {
    common::ensure_firecracker_installed();
    common::ensure_k7d_daemon_running();
    assert!(
        k7d::vm::host_supports_foreign_warp().expect("probe /dev/kvm"),
        "the loaded KVM modules are stock or predate the foreign-mm exemption — \
         run `make remote-fc-warp-test`, or `bash utils/kvm-dilation/install.sh` on the node"
    );
    Client::connect_env().expect("connect k7d daemon")
}

fn call(client: &mut Client, req: &Request) -> Response {
    client.call(req).expect("control-plane call")
}

/// A running FC VM on `cluster_id`, and the host path of its agent UDS.
struct FcGuest {
    vm_id: String,
    uds: PathBuf,
}

fn create(client: &mut Client, cluster_id: &str, vm_index: Option<u32>) -> FcGuest {
    let config = VmConfig {
        memory_mb: 512,
        vcpus: 2,
        backend: Backend::Firecracker,
        network: Some(NetConfig {
            cluster_id: cluster_id.to_string(),
            vm_index,
            pod_netns: None,
        }),
        ..VmConfig::default()
    };
    match call(client, &Request::CreateVm { config }) {
        Response::VmCreated {
            vm_id,
            agent_endpoint: Some(AgentEndpoint::FcUds { path }),
            ..
        } => FcGuest {
            vm_id,
            uds: PathBuf::from(path),
        },
        other => panic!("create_vm on firecracker: {other:?}"),
    }
}

fn stop(client: &mut Client, vm_id: &str) {
    let _ = client.call(&Request::StopVm {
        vm_id: vm_id.to_string(),
    });
}

fn agent(uds: &std::path::Path) -> AgentClient {
    AgentClient::connect_fc_uds(uds, AGENT_VSOCK_PORT, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("agent over {}: {e}", uds.display()))
}

fn sh(agent: &mut AgentClient, script: &str) -> String {
    let r = agent.exec(&["sh", "-c", script]).expect("agent exec");
    assert_eq!(r.exit_code, 0, "`{script}`: {}", r.stderr);
    r.stdout.trim().to_string()
}

/// Guest clocks minus host wall time, in seconds: (`CLOCK_BOOTTIME`
/// from `/proc/uptime` against a host `Instant`, `CLOCK_REALTIME`
/// against the host epoch).
fn offsets(agent: &mut AgentClient, origin: Instant) -> (f64, i64) {
    let out = sh(agent, "cut -d' ' -f1 /proc/uptime; date +%s");
    let host_mono = origin.elapsed().as_secs_f64();
    let host_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("host clock past the epoch")
        .as_secs();
    let mut lines = out.lines();
    let uptime: f64 = lines.next().and_then(|l| l.parse().ok()).expect("uptime");
    let epoch: i64 = lines.next().and_then(|l| l.parse().ok()).expect("epoch");
    (
        uptime - host_mono,
        epoch - i64::try_from(host_epoch).expect("epoch fits"),
    )
}

fn warp(client: &mut Client, cluster_id: &str) -> (Vec<String>, Duration) {
    match call(
        client,
        &Request::WarpClock {
            cluster_id: cluster_id.to_string(),
            delta_ms: u64::try_from(DELTA.as_millis()).expect("delta fits"),
        },
    ) {
        Response::Warped {
            vm_ids, latency_ns, ..
        } => (vm_ids, Duration::from_nanos(latency_ns)),
        other => panic!("warp_clock({cluster_id}): {other:?}"),
    }
}

fn assert_jumped(what: &str, before: (f64, i64), after: (f64, i64)) {
    let mono = after.0 - before.0;
    let wall = after.1 - before.1;
    eprintln!("{what}: monotonic +{mono:.2}s, realtime +{wall}s");
    assert!(
        (mono - DELTA.as_secs_f64()).abs() < 1.0,
        "{what}: guest monotonic moved {mono:.2}s, want {DELTA:?}"
    );
    assert!(
        (wall - i64::try_from(DELTA.as_secs()).expect("fits")).abs() <= 2,
        "{what}: guest realtime moved {wall}s, want {DELTA:?}"
    );
}

#[test]
fn test_fc_warp_single_vm_jumps_fires_and_keeps_vsock() {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut client = daemon();
    let cluster = common::unique_name("fcw1");
    let vm = create(&mut client, &cluster, None);
    let guard_vm = vm.vm_id.clone();
    let _cleanup = scopeguard::guard((), |()| {
        if let Ok(mut c) = Client::connect_env() {
            stop(&mut c, &guard_vm);
        }
    });

    // One connection, held across the warp.
    let mut held = agent(&vm.uds);
    let origin = Instant::now();
    let before = offsets(&mut held, origin);

    // Δ passes the first deadline and not the second.
    sh(
        &mut held,
        "rm -f /tmp/short /tmp/long; \
         (sleep 40; touch /tmp/short) >/dev/null 2>&1 & \
         (sleep 75; touch /tmp/long) >/dev/null 2>&1 &",
    );
    let (vm_ids, latency) = warp(&mut client, &cluster);
    let warped_at = Instant::now();
    assert_eq!(vm_ids, vec![vm.vm_id.clone()]);
    eprintln!("MEASUREMENT fc warp_clock 1 VM: {latency:?}");
    assert!(
        latency < FC_WARP_CLOCK,
        "fc warp took {latency:?}, budget {FC_WARP_CLOCK:?}"
    );

    let after = offsets(&mut held, origin);
    assert_jumped("single VM", before, after);

    let fired = |agent: &mut AgentClient, file: &str, within: Duration| -> Option<Duration> {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if sh(agent, &format!("test -e {file} && echo y || echo n")) == "y" {
                return Some(warped_at.elapsed());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    };
    let short = fired(&mut held, "/tmp/short", Duration::from_secs(3))
        .expect("a 40 s sleep a 60 s warp passed must fire at once");
    eprintln!("40 s sleep fired {short:?} after the warp");
    assert!(
        sh(&mut held, "test -e /tmp/long && echo y || echo n") == "n",
        "a 75 s sleep must not fire on a 60 s warp"
    );
    let long = fired(&mut held, "/tmp/long", Duration::from_secs(30))
        .expect("a 75 s sleep must fire ~15 s after a 60 s warp");
    eprintln!("75 s sleep fired {long:?} after the warp");
    assert!(
        long > Duration::from_secs(8) && long < Duration::from_secs(20),
        "a 75 s sleep fired {long:?} after a 60 s warp, want ~15 s"
    );

    // A fresh connection works too (the vsock UDS muxer is Firecracker's).
    assert_eq!(sh(&mut agent(&vm.uds), "echo ok"), "ok");

    // Fork after the warp: the child keeps Δ, and warps on its own.
    let (fork_id, fork_uds) = match call(
        &mut client,
        &Request::ForkVm {
            vm_id: Some(vm.vm_id.clone()),
            snapshot_id: None,
            sandbox_id: None,
            pod_uid: None,
            pod_namespace: None,
            pod_netns: None,
            dilation: None,
        },
    ) {
        Response::VmForked {
            vm_id,
            agent_endpoint: Some(AgentEndpoint::FcUds { path }),
            ..
        } => (vm_id, PathBuf::from(path)),
        other => panic!("fork_vm: {other:?}"),
    };
    let fork_guard = fork_id.clone();
    let _fork_cleanup = scopeguard::guard((), |()| {
        if let Ok(mut c) = Client::connect_env() {
            stop(&mut c, &fork_guard);
        }
    });
    let mut child = agent(&fork_uds);
    let child_before = offsets(&mut child, origin);
    let drift = child_before.0 - after.0;
    eprintln!("fork: monotonic offset {drift:+.2}s from the warped parent");
    assert!(
        drift.abs() < 2.0,
        "the fork lost or gained {drift:.2}s against its warped parent — the warp \
         did not survive Firecracker's snapshot/restore"
    );
    let (child_ids, child_latency) = warp(&mut client, &fork_id);
    assert_eq!(child_ids, vec![fork_id.clone()]);
    eprintln!("MEASUREMENT fc warp_clock fork: {child_latency:?}");
    assert_jumped("fork", child_before, offsets(&mut child, origin));
}

/// The pid of the jailed Firecracker serving `vm_id`: the `firecracker*`
/// process (the exec file is versioned) whose `--id` is `vm_id`, or that sits in cgroup `k7d/<vm_id>`.
/// Not its root: after `pivot_root` that reads `/` from outside.
fn vmm_pid(vm_id: &str) -> u32 {
    let read =
        |pid: u32, file: &str| std::fs::read(format!("/proc/{pid}/{file}")).unwrap_or_default();
    let firecrackers: Vec<(u32, String, String)> = std::fs::read_dir("/proc")
        .expect("read /proc")
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .filter(|&pid| read(pid, "comm").starts_with(b"firecracker"))
        .map(|pid| {
            let cmdline = String::from_utf8_lossy(&read(pid, "cmdline")).replace('\0', " ");
            let cgroup = String::from_utf8_lossy(&read(pid, "cgroup"))
                .trim()
                .to_string();
            (pid, cmdline, cgroup)
        })
        .collect();
    let id_arg = format!("--id {vm_id} ");
    let cgroup = format!("k7d/{vm_id}");
    let pids: Vec<u32> = firecrackers
        .iter()
        .filter(|(_, cmdline, cg)| cmdline.contains(&id_arg) || cg.contains(&cgroup))
        .map(|(pid, ..)| *pid)
        .collect();
    let [pid] = pids.as_slice() else {
        panic!("want one firecracker for {vm_id}, found {pids:?} among {firecrackers:?}");
    };
    *pid
}

/// The carried patch answers a few vCPU ioctls to a holder of a vCPU fd
/// copy, but must not let it map the vCPU: `kvm_run`, the PIO page and
/// the coalesced-MMIO ring are exit data Firecracker trusts.
#[test]
fn test_fc_vcpu_fd_copy_cannot_be_mapped() {
    use std::os::fd::{AsFd, AsRawFd};
    let _ = env_logger::builder().is_test(true).try_init();
    let mut client = daemon();
    let cluster = common::unique_name("fcwm");
    let vm = create(&mut client, &cluster, None);
    let guard_vm = vm.vm_id.clone();
    let _cleanup = scopeguard::guard((), |()| {
        if let Ok(mut c) = Client::connect_env() {
            stop(&mut c, &guard_vm);
        }
    });
    assert_eq!(sh(&mut agent(&vm.uds), "echo ok"), "ok");

    let pid = vmm_pid(&vm.vm_id);
    let pidfd = k7d::seqmsg::pidfd_open(pid).expect("pidfd_open the VMM");
    let vcpus = k7d::fc::take_vcpu_fds(pidfd.as_fd(), pid, 0, 2).expect("take vCPU fds");
    for (i, fd) in vcpus.iter().enumerate() {
        for (prot, what) in [
            (libc::PROT_READ, "read-only"),
            (libc::PROT_READ | libc::PROT_WRITE, "read-write"),
        ] {
            // SAFETY: a fresh shared mapping of one page at a kernel-chosen
            // address; unmapped below if the kernel wrongly grants it.
            let map = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    prot,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            let err = std::io::Error::last_os_error();
            if map != libc::MAP_FAILED {
                // SAFETY: `map` is the one-page mapping just created.
                unsafe { libc::munmap(map, 4096) };
                panic!("vCPU {i}: a foreign {what} mmap of kvm_run was granted");
            }
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EIO),
                "vCPU {i}: a foreign {what} mmap must be EIO, got {err}"
            );
        }
    }
    drop(vcpus);

    // The refusal is the mapping only: the warp's ioctls still work, and
    // the VMM's own mapping still carries its exits.
    let (ids, _) = warp(&mut client, &cluster);
    assert_eq!(ids, vec![vm.vm_id.clone()]);
    assert_eq!(sh(&mut agent(&vm.uds), "echo ok"), "ok");
}

#[test]
fn test_fc_warp_cluster_moves_in_lockstep() {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut client = daemon();
    let cluster = common::unique_name("fcw3");
    let vms: Vec<FcGuest> = (0..3)
        .map(|i| create(&mut client, &cluster, Some(i)))
        .collect();
    let ids: Vec<String> = vms.iter().map(|v| v.vm_id.clone()).collect();
    let _cleanup = scopeguard::guard(ids.clone(), |ids| {
        if let Ok(mut c) = Client::connect_env() {
            for id in &ids {
                stop(&mut c, id);
            }
        }
    });

    let origin = Instant::now();
    let mut agents: Vec<AgentClient> = vms.iter().map(|v| agent(&v.uds)).collect();
    // The minimal guest leaves eth0 unconfigured; member i is 10.200.0.(2 + i).
    let ips: Vec<String> = (0..agents.len())
        .map(|i| format!("10.200.0.{}", 2 + i))
        .collect();
    for (a, ip) in agents.iter_mut().zip(&ips) {
        sh(a, &format!("ifconfig eth0 {ip} netmask 255.255.255.0 up"));
    }
    ring_ping(&mut agents, &ips, "before the warp");
    let before: Vec<(f64, i64)> = agents.iter_mut().map(|a| offsets(a, origin)).collect();

    let (warped, latency) = warp(&mut client, &cluster);
    assert_eq!(warped.len(), 3, "every member must be warped: {warped:?}");
    eprintln!("MEASUREMENT fc warp_clock 3 VMs: {latency:?}");
    assert!(
        latency < FC_WARP_CLOCK * 3,
        "a 3-VM fc warp took {latency:?}, budget {:?}",
        FC_WARP_CLOCK * 3
    );

    let after: Vec<(f64, i64)> = agents.iter_mut().map(|a| offsets(a, origin)).collect();
    for (i, (b, a)) in before.iter().zip(&after).enumerate() {
        assert_jumped(&format!("member {i}"), *b, *a);
    }
    let skew = |o: &[(f64, i64)]| o[1].0 - o[0].0;
    assert!(
        (skew(&after) - skew(&before)).abs() < 0.5,
        "lockstep: members 0/1 skew went {:.2}s → {:.2}s",
        skew(&before),
        skew(&after)
    );
    ring_ping(&mut agents, &ips, "after the warp");
}

#[test]
fn test_fc_dilated_restore_rests_in_guest_time() {
    const N: u32 = 8;
    const REST: Duration = Duration::from_secs(5);
    let _ = env_logger::builder().is_test(true).try_init();
    daemon();

    let (kernel, initrd) = k7d::vm::default_guest_paths();
    let mut fc = k7d::fc::FcVm::create(
        &k7d::fc::FcConfig {
            vm_id: format!("vm-fcw-rest-{}", std::process::id()),
            memory_mb: 256,
            vcpus: 1,
            kernel,
            initrd: Some(initrd),
            cmdline: k7d::vm::DEFAULT_GUEST_CMDLINE.to_string(),
            cpu_quota_us: None,
            cpu_period_us: None,
            drives: Vec::new(),
            net: None,
            track_dirty_pages: true,
            share_load_mem: false,
            pci: false,
        },
        None,
    )
    .expect("create Firecracker VM");
    fc.start().expect("Firecracker VM starts");
    fc.dilate_running(N).expect("dilate the running FC VM");
    let mut agent = fc.connect_agent(Duration::from_secs(30)).expect("FC agent");
    let origin = Instant::now();
    let before = offsets(&mut agent, origin);
    drop(agent);

    let dir = tempfile::tempdir().expect("tempdir");
    let t_pause = origin.elapsed();
    fc.pause().expect("pause the source");
    fc.snapshot(dir.path()).expect("snapshot a dilated FC VM");
    drop(fc);
    let t_gone = origin.elapsed();
    std::thread::sleep(REST);
    let t_load = origin.elapsed();

    let (restored, at_rest_ms) =
        k7d::fc::FcVm::load_exported(dir.path(), None, k7d::fork::ClockMode::Wall)
            .expect("load the dilated snapshot");
    let t_loaded = origin.elapsed();
    assert_eq!(restored.dilation(), N, "the restored VM lost its factor");
    let mut agent = restored
        .connect_agent(Duration::from_secs(30))
        .expect("restored agent");
    let after = offsets(&mut agent, origin);
    let wall = origin.elapsed().as_secs_f64();
    eprintln!(
        "timeline: pause {t_pause:?}, source gone {t_gone:?}, load {t_load:?}, loaded \
         {t_loaded:?}, measured {wall:.3}s"
    );
    // `offsets` subtracts host time; add it back for the guest's advance.
    let guest_mono = after.0 - before.0 + wall;
    let rate = guest_mono / wall;
    eprintln!(
        "MEASUREMENT fc dilated restore: {guest_mono:.1}s guest over {wall:.1}s wall = \
         {rate:.2}x (asked {N}x, at rest {at_rest_ms} ms)"
    );
    assert!(
        (rate - f64::from(N)).abs() <= f64::from(N) * RATE_TOLERANCE,
        "a x{N} Firecracker restore advanced {rate:.2}x across the rest, not {N}x — \
         the at-rest gap was not scaled (Firecracker's clock_realtime alone adds it x1)"
    );
    let t0 = Instant::now();
    let a0 = offsets(&mut agent, origin);
    std::thread::sleep(Duration::from_secs(3));
    let a1 = offsets(&mut agent, origin);
    let running = (a1.0 - a0.0 + t0.elapsed().as_secs_f64()) / t0.elapsed().as_secs_f64();
    eprintln!("MEASUREMENT fc restored guest-per-wall {running:.2}x (asked {N}x)");
    assert!(
        (running - f64::from(N)).abs() <= f64::from(N) * RATE_TOLERANCE,
        "the restored VM runs {running:.2}x, not {N}x"
    );
}

/// Each member pings the next one on the cluster bridge, retrying
/// until the bridge has learned every port.
fn ring_ping(agents: &mut [AgentClient], ips: &[String], when: &str) {
    for i in 0..agents.len() {
        let peer = &ips[(i + 1) % ips.len()];
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let r = agents[i]
                .exec(&["ping", "-c", "1", "-W", "2", peer])
                .expect("agent exec");
            if r.exit_code == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{when}: member {i} cannot reach {peer}: {}{}",
                r.stdout,
                r.stderr
            );
        }
    }
}
