//! The smallest open-source cluster on k7d's virtio-pci bus: a
//! single-node OKD, installed from public registries with no Red Hat
//! pull secret and no commercial installer, until the node is `Ready`
//! and one pod is `Running`.
//!
//! OKD 4.22 runs on CentOS Stream CoreOS 10 (`6.12.0-*.el10` kernel,
//! `# CONFIG_VIRTIO_MMIO is not set`, `CONFIG_VIRTIO_PCI=y`), so like
//! RHCOS it needs the PCI transport, and since it boots from its own
//! ostree deployment it needs the disk-boot path from
//! `test_rhcos_boot.rs` (`crates/k7d/src/bls.rs`).
//!
//! The flow is OKD's documented single-node "bootstrap in place":
//!
//! 1. `openshift-install create single-node-ignition-config` with a
//!    placeholder pull secret (every image is public on `quay.io/okd`)
//!    gives one Ignition config for the live system. k7d appends it to
//!    the live initramfs as `/config.ign` — it is 300 KiB, far past the
//!    kernel command line, and the live PXE path reads it from there.
//! 2. The live SCOS boots on `transport: pci`, runs the bootstrap
//!    control plane, `coreos-installer`s itself onto `/dev/vda` with
//!    `master.ign`, and reboots. The reboot ends the VM.
//! 3. k7d reads the installed disk's BLS entry and boots it. The node
//!    may reboot itself again (node-image pull, MCO); each exit is
//!    answered by another boot from the disk's then-current entry.
//! 4. The host's `oc`, with the installer's admin kubeconfig, watches
//!    the API at the guest's address until the node is `Ready` and a
//!    pod is `Running`.
//!
//! Not in scope: more nodes, workloads beyond the cluster's own pods,
//! anything that needs a pull secret.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::coreos::{
    assert_alive, assert_pci_probe, cpio_with_file, live_artifacts, probe_section, tail,
    wait_serial, PROBE_END,
};
use common::okd::{
    bootstrap_progress, cluster_state, generate_ignition, kargs, oc, okd_binary, run, Api,
    BOOTSTRAP_CEILING, BOOT_CEILING, CACHE_DIR, CLIENT, CLUSTER_CEILING, DISK_BYTES, INITRAMFS,
    INSTALLER, KERNEL, MAX_DISK_BOOTS, MEMORY_MB, OKD_RELEASE, ROOTFS, SCOS_MIRROR, VCPUS,
};
use k7d::bls::DiskBoot;
use k7d::network::{ClusterNetwork, TapDevice};
use k7d::virtio_mmio::Transport;
use k7d::vm::Vm;

/// What GRUB would have to pass for this VMM: `reboot=k` (CHALLENGES
/// #308), and `noapic` for the MP table's IOAPIC.
const VMM_KARGS: &str = "noapic reboot=k panic=1";

/// The live system's bootstrap, to install-to-disk.sh's last words
/// before `shutdown -r +1`. A guest that leaves earlier is a failure
/// with its whole console attached.
fn wait_bootstrap(vm: &Vm) -> String {
    let deadline = Instant::now() + BOOTSTRAP_CEILING;
    loop {
        let out = vm.serial_output(Duration::from_millis(500));
        if out.contains("Going to reboot") {
            return out;
        }
        assert!(
            !vm.guest_exited(),
            "bootstrap: the live system reset before install-to-disk finished\n--- serial ---\n{out}"
        );
        assert!(
            !out.contains("Kernel panic"),
            "bootstrap: guest panicked\n--- serial (tail) ---\n{}",
            tail(&out, 80)
        );
        assert!(
            Instant::now() < deadline,
            "bootstrap: not installed within {BOOTSTRAP_CEILING:?}\n--- serial (tail) ---\n{}",
            tail(&out, 120)
        );
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn boot_installed(boot: &DiskBoot, disk: &Path, tap: TapDevice, whose: &str) -> Vm {
    eprintln!(
        "{whose}: BLS entry {} ({}) linux={} firstboot={}\n  options: {}",
        boot.entry.name, boot.entry.title, boot.entry.linux, boot.firstboot, boot.cmdline
    );
    assert!(boot.cmdline.contains(" noapic"), "{}", boot.cmdline);
    assert!(boot.cmdline.contains(" reboot=k"), "{}", boot.cmdline);
    let mut vm = Vm::builder()
        .boot_from(boot)
        .memory_mb(MEMORY_MB)
        .vcpus(VCPUS)
        .vsock(false)
        .transport(Transport::Pci)
        .block_device(disk, false)
        .network(tap)
        .build()
        .unwrap_or_else(|e| panic!("{whose}: installed OKD node should build: {e}"));
    assert_eq!(vm.transport(), Transport::Pci);
    vm.start()
        .unwrap_or_else(|e| panic!("{whose}: installed OKD node should start: {e}"));
    vm
}

#[test]
fn test_okd_single_node_comes_up_on_virtio_pci_and_runs_a_pod() {
    let _ = env_logger::builder().is_test(true).try_init();
    let _ = k7d::network::cleanup_stale_k7_bridges();

    let installer = okd_binary(INSTALLER, "openshift-install");
    let client = okd_binary(CLIENT, "oc");
    let (kernel, live_initrd) = live_artifacts(CACHE_DIR, SCOS_MIRROR, KERNEL, INITRAMFS, ROOTFS);
    eprintln!(
        "OKD {OKD_RELEASE}: {}",
        run(Command::new(&installer).arg("version"))
            .lines()
            .next()
            .unwrap_or_default()
    );

    let work = tempfile::tempdir().expect("workdir");
    let disk = work.path().join("okd.img");
    fs::File::create(&disk)
        .expect("create disk")
        .set_len(DISK_BYTES)
        .expect("size disk");

    let mut net = ClusterNetwork::create("okd").expect("bridge");
    let tap = net.add_tap().expect("tap");
    let guest_ip = tap.guest_ip();
    // The node keeps this address for life (it is in its BLS options),
    // so every boot must own the same per-TAP identity (CHALLENGES #307).
    let vm_index = tap.vm_index();

    // --- 1. Installer output, appended to the live initramfs. ---
    let (ign, kubeconfig) = generate_ignition(
        &installer,
        &work.path().join("install"),
        guest_ip,
        &kargs(VMM_KARGS, guest_ip),
    );
    let api = Api {
        client: &client,
        kubeconfig,
        netns: tap.netns_path(),
        guest_ip,
    };
    eprintln!("bootstrap-in-place ignition: {} bytes", ign.len());
    let initrd = work.path().join("live-initrd.img");
    let mut data = fs::read(&live_initrd).expect("read live initrd");
    data.extend(cpio_with_file("config.ign", &ign));
    fs::write(&initrd, &data).expect("write initrd with config");

    // --- 2. Live system: bootstrap in place, install to /dev/vda. ---
    let mut live = Vm::builder()
        .kernel(&kernel)
        .initrd(&initrd)
        .cmdline(&format!(
            "{} ignition.firstboot ignition.platform.id=metal rd.neednet=1",
            kargs(VMM_KARGS, guest_ip)
        ))
        .memory_mb(MEMORY_MB)
        .vcpus(VCPUS)
        .vsock(false)
        .transport(Transport::Pci)
        .block_device(&disk, false)
        .network(tap)
        .build()
        .expect("SCOS live VM should build");
    assert_eq!(live.transport(), Transport::Pci);
    let t0 = Instant::now();
    live.start().expect("SCOS live VM should start");
    // systemd's "Reached target" lines do not reach this console; the
    // probe's end marker is the first line that marks a booted system.
    let out = wait_serial(&live, "live", PROBE_END, BOOT_CEILING);
    eprintln!(
        "MEASUREMENT scos 10 live boot to the probe: {:?}",
        t0.elapsed()
    );
    let probe = probe_section(&out);
    eprintln!("live: probe output:\n{probe}");
    assert!(probe.contains(".el10."), "SCOS 10 kernel: {probe}");
    assert!(
        probe.contains("CentOS Stream CoreOS"),
        "SCOS userspace: {probe}"
    );
    assert_pci_probe(probe, "live");

    // install-to-disk.sh's last words before `shutdown -r +1`.
    let out = wait_bootstrap(&live);
    eprintln!(
        "MEASUREMENT okd bootstrap-in-place to install-to-disk done: {:?}",
        t0.elapsed()
    );
    eprintln!("bootstrap: progress lines:\n{}", bootstrap_progress(&out));
    common::coreos::wait_guest_exit(&live, "bootstrap", Duration::from_secs(180));
    drop(live);

    // --- 3. Boot from the disk until the node is Ready and runs a pod. ---
    let deadline = Instant::now() + CLUSTER_CEILING;
    let mut boots = 0;
    let mut last_err = String::new();
    'boots: while boots < MAX_DISK_BOOTS {
        boots += 1;
        let whose = format!("disk-boot-{boots}");
        let boot = DiskBoot::load(&disk, &work.path().join(format!("boot{boots}")))
            .unwrap_or_else(|e| panic!("{whose}: read the installed disk: {e}"));
        net.remove_entry(vm_index);
        let tap = net.add_tap_at(vm_index).expect("tap");
        let t = Instant::now();
        let vm = boot_installed(&boot, &disk, tap, &whose);
        let mut next_poll = Instant::now();
        loop {
            assert!(
                Instant::now() < deadline,
                "{whose}: no Ready node with a running pod within {CLUSTER_CEILING:?} of the first disk boot (last oc error: {last_err})\n--- serial (tail) ---\n{}",
                tail(&vm.serial_output(Duration::from_millis(100)), 80)
            );
            if vm.guest_exited() {
                eprintln!(
                    "{whose}: the node rebooted itself after {:?}\n--- serial (tail) ---\n{}",
                    t.elapsed(),
                    tail(&vm.serial_output(Duration::from_millis(100)), 30)
                );
                continue 'boots;
            }
            let out = vm.serial_output(Duration::from_millis(100));
            assert!(
                !out.contains("Kernel panic"),
                "{whose}: guest panicked\n--- serial (tail) ---\n{}",
                tail(&out, 80)
            );
            if Instant::now() >= next_poll {
                next_poll = Instant::now() + Duration::from_secs(30);
                match cluster_state(&api) {
                    Ok((ready, pods)) => {
                        eprintln!(
                            "{whose} +{:?}: node ready={ready}, {} running pods",
                            t.elapsed(),
                            pods.len()
                        );
                        if ready && !pods.is_empty() {
                            eprintln!(
                                "MEASUREMENT okd single node Ready with a running pod: {:?} after the first disk boot, {} disk boots\n{}",
                                t.elapsed(),
                                boots,
                                pods.join("\n")
                            );
                            eprintln!(
                                "{}",
                                oc(&api, &["get", "nodes", "-o", "wide"]).unwrap_or_default()
                            );
                            assert_alive(&vm, &whose);
                            return;
                        }
                    }
                    Err(e) => last_err = e,
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    panic!("the node rebooted {MAX_DISK_BOOTS} times without reaching Ready with a pod (last oc error: {last_err})");
}
