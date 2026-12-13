//! Single-node OKD 4.22 on the `k7-fc` backend: stock Firecracker
//! (the pinned release, unpatched) with its own virtio-pci
//! transport, `--enable-pci`.
//!
//! The recipe is `test_okd_sno.rs`'s, byte for byte where it can be
//! (`common::okd`): bootstrap-in-place from public `quay.io/okd`
//! images, no pull secret, Ignition appended to the live initramfs,
//! then every boot off the installed disk read from its BLS entry by
//! `k7d::bls::DiskBoot`, until the node is `Ready` with a pod
//! `Running`. What differs is the VMM, and only k7d-side:
//!
//! - Firecracker boots an ELF `vmlinux` only, so each kernel (the live
//!   one, and each one the node's ostree deployments install) goes
//!   through `k7d::fc::kernel::elf_vmlinux` first.
//! - Firecracker's bus is ACPI + ECAM + MSI-X with a real IOAPIC, so
//!   the kargs drop `noapic`. `reboot=k` stays: the i8042 reset makes
//!   Firecracker exit, and that exit *is* the reboot — the test re-reads
//!   the disk and spawns the next Firecracker, as GRUB would re-read
//!   `/boot/loader/entries` (CHALLENGES #309).
//! - The console is Firecracker's stdout, which k7d keeps in the jail's
//!   log (`FcVm::serial_output`).

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::coreos::{cpio_with_file, live_artifacts, probe_section, tail, HEARTBEAT, PROBE_END};
use common::okd::{
    bootstrap_progress, cluster_state, generate_ignition, kargs, oc, okd_binary, run, Api,
    BOOTSTRAP_CEILING, BOOT_CEILING, CACHE_DIR, CLIENT, CLUSTER_CEILING, DISK_BYTES, INITRAMFS,
    INSTALLER, KERNEL, MAX_DISK_BOOTS, MEMORY_MB, OKD_RELEASE, ROOTFS, SCOS_MIRROR, VCPUS,
};
use k7d::bls::DiskBoot;
use k7d::fc::kernel::elf_vmlinux;
use k7d::fc::{FcConfig, FcDrive, FcNet, FcVm};
use k7d::network::{ClusterNetwork, TapDevice};

/// No `noapic`: Firecracker's IOAPIC and MSI-X are real.
const VMM_KARGS: &str = "reboot=k panic=1";

fn console(vm: &FcVm) -> String {
    vm.serial_output().expect("read the Firecracker console")
}

/// One Firecracker VM on the PCI bus: the OKD disk as `/dev/vda`, the
/// node's TAP, 8 vCPUs / 16 GiB.
fn boot(
    vm_id: &str,
    kernel: &Path,
    initrd: &Path,
    cmdline: &str,
    disk: &Path,
    tap: TapDevice,
) -> FcVm {
    let config = FcConfig {
        vm_id: vm_id.to_string(),
        memory_mb: MEMORY_MB,
        vcpus: VCPUS,
        kernel: kernel.to_path_buf(),
        initrd: Some(initrd.to_path_buf()),
        cmdline: cmdline.to_string(),
        cpu_quota_us: None,
        cpu_period_us: None,
        drives: vec![FcDrive {
            name: "okd.img".into(),
            host_path: disk.to_path_buf(),
            read_only: false,
        }],
        net: Some(FcNet {
            host_dev_name: tap.name().to_string(),
            guest_mac: tap.mac(),
        }),
        track_dirty_pages: false,
        share_load_mem: false,
        pci: true,
    };
    let mut vm = FcVm::create(&config, Some(tap))
        .unwrap_or_else(|e| panic!("{vm_id}: Firecracker VM should build: {e}"));
    vm.start()
        .unwrap_or_else(|e| panic!("{vm_id}: Firecracker VM should start: {e}"));
    vm
}

fn assert_no_panic(out: &str, whose: &str) {
    assert!(
        !out.contains("Kernel panic"),
        "{whose}: guest panicked\n--- console (tail) ---\n{}",
        tail(out, 80)
    );
}

fn wait_console(vm: &FcVm, whose: &str, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let out = console(vm);
        if out.contains(needle) {
            return out;
        }
        assert_no_panic(&out, whose);
        assert!(
            vm.is_running(),
            "{whose}: Firecracker exited before {needle:?}\n--- console (tail) ---\n{}",
            tail(&out, 80)
        );
        assert!(
            Instant::now() < deadline,
            "{whose}: no {needle:?} within {timeout:?}\n--- console (tail) ---\n{}",
            tail(&out, 80)
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// A guest reboot ends the Firecracker process; the console's last
/// kernel words tell it from a crash.
fn wait_reboot(vm: &FcVm, whose: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while vm.is_running() {
        assert!(
            Instant::now() < deadline,
            "{whose}: still running {timeout:?} after asking for a reboot\n--- console (tail) ---\n{}",
            tail(&console(vm), 40)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let out = console(vm);
    assert!(
        out.contains("reboot: Restarting system"),
        "{whose}: Firecracker exited without the kernel's reboot line (a crash, not a reboot)\n--- console (tail) ---\n{}",
        tail(&out, 40)
    );
}

/// The probe's view of Firecracker's bus: SCOS on virtio-pci, every
/// virtio device under the PCI root, none on virtio-mmio, and the
/// gateway answering over the PCI NIC.
fn assert_fc_pci_probe(probe: &str, whose: &str) {
    for (what, needle) in [
        ("SCOS 10 kernel", ".el10."),
        ("SCOS userspace", "CentOS Stream CoreOS"),
        ("lspci blk", "1af4:1042"),
        ("lspci net", "1af4:1041"),
        (
            "virtio0 on the PCI root",
            "virtio0 -> /sys/devices/pci0000:00/",
        ),
        ("gateway over the PCI NIC", "K7D-PING-OK"),
    ] {
        assert!(
            probe.contains(needle),
            "{whose}: probe lacks {what} ({needle:?}):\n{probe}"
        );
    }
    assert!(
        !probe.contains("virtio-mmio"),
        "{whose}: a device is on virtio-mmio:\n{probe}"
    );
}

/// A heartbeat newer than the last one seen within 60 s.
fn assert_alive(vm: &FcVm, whose: &str) {
    let count = |vm: &FcVm| console(vm).matches(HEARTBEAT).count();
    let before = count(vm);
    let deadline = Instant::now() + Duration::from_secs(60);
    while count(vm) <= before {
        assert!(
            Instant::now() < deadline,
            "{whose}: no new heartbeat in 60 s (had {before})\n--- console (tail) ---\n{}",
            tail(&console(vm), 40)
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[test]
fn test_fc_okd_single_node_comes_up_on_firecracker_pci_and_runs_a_pod() {
    let _ = env_logger::builder().is_test(true).try_init();
    let _ = k7d::network::cleanup_stale_k7_bridges();
    // Writable drives are hard-linked into the jail: the disk must be on
    // the chroot base's filesystem.
    k7d::disks::ensure_reflink_fc_root().expect("Firecracker chroot base on the reflink XFS");

    let installer = okd_binary(INSTALLER, "openshift-install");
    let client = okd_binary(CLIENT, "oc");
    let (live_kernel, live_initrd) =
        live_artifacts(CACHE_DIR, SCOS_MIRROR, KERNEL, INITRAMFS, ROOTFS);
    eprintln!(
        "OKD {OKD_RELEASE}: {}",
        run(Command::new(&installer).arg("version"))
            .lines()
            .next()
            .unwrap_or_default()
    );

    let work = tempfile::tempdir_in(k7d::disks::DISKS_DIR).expect("workdir on the XFS");
    let disk = work.path().join("okd.img");
    fs::File::create(&disk)
        .expect("create disk")
        .set_len(DISK_BYTES)
        .expect("size disk");

    let mut net = ClusterNetwork::create("okdfc").expect("bridge");
    let tap = net.add_tap().expect("tap");
    let guest_ip = tap.guest_ip();
    // The node keeps this address for life (it is in its BLS options).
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
    let initrd = work.path().join("live-initrd.img");
    let mut data = fs::read(&live_initrd).expect("read live initrd");
    data.extend(cpio_with_file("config.ign", &ign));
    fs::write(&initrd, &data).expect("write initrd with config");
    let kernel = elf_vmlinux(&live_kernel, &work.path().join("live-kernel"))
        .expect("unpack the SCOS live bzImage");
    assert_ne!(kernel, live_kernel, "the SCOS live kernel is a bzImage");

    // --- 2. Live system: bootstrap in place, install to /dev/vda. ---
    let pid = std::process::id();
    let t0 = Instant::now();
    let live = boot(
        &format!("okdfc-{pid}-live"),
        &kernel,
        &initrd,
        &format!(
            "{} ignition.firstboot ignition.platform.id=metal rd.neednet=1",
            kargs(VMM_KARGS, guest_ip)
        ),
        &disk,
        tap,
    );
    // systemd's "Reached target" lines do not reach this console; the
    // probe's end marker is the first line that marks a booted system.
    let out = wait_console(&live, "live", PROBE_END, BOOT_CEILING);
    eprintln!(
        "MEASUREMENT k7-fc scos 10 live boot to the probe: {:?}",
        t0.elapsed()
    );
    let probe = probe_section(&out);
    eprintln!("live: probe output:\n{probe}");
    assert_fc_pci_probe(probe, "live");

    let out = wait_console(&live, "bootstrap", "Going to reboot", BOOTSTRAP_CEILING);
    eprintln!(
        "MEASUREMENT k7-fc okd bootstrap-in-place to install-to-disk done: {:?}",
        t0.elapsed()
    );
    eprintln!("bootstrap: progress lines:\n{}", bootstrap_progress(&out));
    wait_reboot(&live, "bootstrap", Duration::from_secs(180));
    drop(live);

    // --- 3. Boot from the disk until the node is Ready and runs a pod. ---
    let deadline = Instant::now() + CLUSTER_CEILING;
    let mut last_err = String::new();
    for boots in 1..=MAX_DISK_BOOTS {
        let whose = format!("disk-boot-{boots}");
        let out_dir = work.path().join(format!("boot{boots}"));
        let entry = DiskBoot::load(&disk, &out_dir)
            .unwrap_or_else(|e| panic!("{whose}: read the installed disk: {e}"));
        eprintln!(
            "{whose}: BLS entry {} ({}) linux={} firstboot={}\n  options: {}",
            entry.entry.name, entry.entry.title, entry.entry.linux, entry.firstboot, entry.cmdline
        );
        assert!(
            !entry.cmdline.contains("noapic") && entry.cmdline.contains(" reboot=k"),
            "{whose}: the installed BLS options are not Firecracker's: {}",
            entry.cmdline
        );
        let kernel = elf_vmlinux(&entry.kernel, &out_dir)
            .unwrap_or_else(|e| panic!("{whose}: unpack {}: {e}", entry.kernel.display()));
        net.remove_entry(vm_index);
        let tap = net.add_tap_at(vm_index).expect("tap");
        let t = Instant::now();
        let vm = boot(
            &format!("okdfc-{pid}-disk{boots}"),
            &kernel,
            &entry.initrd,
            &entry.cmdline,
            &disk,
            tap,
        );
        let mut next_poll = Instant::now();
        loop {
            assert!(
                Instant::now() < deadline,
                "{whose}: no Ready node with a running pod within {CLUSTER_CEILING:?} of the first disk boot (last oc error: {last_err})\n--- console (tail) ---\n{}",
                tail(&console(&vm), 80)
            );
            if !vm.is_running() {
                let out = console(&vm);
                assert!(
                    out.contains("reboot: Restarting system"),
                    "{whose}: Firecracker exited without a reboot after {:?}\n--- console (tail) ---\n{}",
                    t.elapsed(),
                    tail(&out, 80)
                );
                eprintln!(
                    "{whose}: the node rebooted itself after {:?}\n--- console (tail) ---\n{}",
                    t.elapsed(),
                    tail(&out, 30)
                );
                break;
            }
            assert_no_panic(&console(&vm), &whose);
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
                                "MEASUREMENT k7-fc okd single node Ready with a running pod: {:?} after the first disk boot, {boots} disk boots, {:?} total\n{}",
                                t.elapsed(),
                                t0.elapsed(),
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
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    panic!("the node rebooted {MAX_DISK_BOOTS} times without reaching Ready with a pod (last oc error: {last_err})");
}
