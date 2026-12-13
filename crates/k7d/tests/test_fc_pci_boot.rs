//! Firecracker's own virtio-pci transport (`--enable-pci`), end to end
//! on the Ubuntu node image: the minutes-long gate for the path the
//! OKD node takes on `k7-fc` (`test_fc_okd_sno.rs`).
//!
//! It covers every k7d-side piece of that path: the flag on the jailer's
//! Firecracker argv, the host-side bzImage → ELF unpack (this kernel's
//! payload is zstd, SCOS's is gzip), the console Firecracker writes to
//! its stdout, and a guest reboot showing up as the Firecracker process
//! exiting after `reboot: Restarting system`.

mod common;

use std::time::{Duration, Instant};

use k7d::api::AgentClient;
use k7d::fc::kernel::elf_vmlinux;
use k7d::fc::{FcConfig, FcDrive, FcNet, FcVm};
use k7d::network::ClusterNetwork;

use common::ubuntu::{node_cmdline, node_image, sh, sh_ok, VmDisk, NODE_MEMORY_MB, NODE_VCPUS};

/// The Ubuntu node line minus `pci=off` (Firecracker's bus) and
/// `noapic` (Firecracker's IOAPIC is real).
fn fc_pci_cmdline(guest_ip: std::net::Ipv4Addr) -> String {
    node_cmdline(guest_ip)
        .split_whitespace()
        .filter(|t| *t != "pci=off" && *t != "noapic")
        .collect::<Vec<_>>()
        .join(" ")
}

fn config(vm_id: &str, kernel: &std::path::Path, cmdline: String, disk: &VmDisk) -> FcConfig {
    FcConfig {
        vm_id: vm_id.to_string(),
        memory_mb: NODE_MEMORY_MB,
        vcpus: NODE_VCPUS,
        kernel: kernel.to_path_buf(),
        initrd: None,
        cmdline,
        cpu_quota_us: None,
        cpu_period_us: None,
        drives: vec![FcDrive {
            name: "root.img".into(),
            host_path: disk.path.clone(),
            read_only: false,
        }],
        net: None,
        track_dirty_pages: false,
        share_load_mem: false,
        pci: true,
    }
}

fn connect(vm: &FcVm) -> AgentClient {
    vm.connect_agent(common::ubuntu::BOOT_TO_AGENT_CEILING)
        .unwrap_or_else(|e| {
            panic!(
                "no agent over Firecracker's PCI vsock: {e}\n--- console ---\n{}",
                vm.serial_output().unwrap_or_else(|e| e.to_string())
            )
        })
}

#[test]
fn test_fc_pci_ubuntu_node_boots_and_reboot_ends_the_vmm() {
    let _ = env_logger::builder().is_test(true).try_init();
    let _ = k7d::network::cleanup_stale_k7_bridges();
    k7d::disks::ensure_reflink_fc_root().expect("Firecracker chroot base on the reflink XFS");

    let image = node_image();
    let disk = VmDisk::clone_of(&image.base_image(), "fc-pci");
    let work = tempfile::tempdir_in(k7d::disks::DISKS_DIR).expect("workdir");
    let kernel = elf_vmlinux(&image.kernel(), work.path()).expect("unpack the Ubuntu bzImage");
    assert_ne!(
        kernel,
        image.kernel(),
        "the Ubuntu node kernel is a bzImage"
    );

    let mut net = ClusterNetwork::create("fcpci").expect("bridge");
    let tap = net.add_tap().expect("tap");
    let mut cfg = config(
        &format!("fcpci-{}", std::process::id()),
        &kernel,
        fc_pci_cmdline(tap.guest_ip()),
        &disk,
    );
    cfg.net = Some(FcNet {
        host_dev_name: tap.name().to_string(),
        guest_mac: tap.mac(),
    });
    let t0 = Instant::now();
    let mut vm = FcVm::create(&cfg, Some(tap)).expect("Firecracker PCI VM should build");
    vm.start().expect("Firecracker PCI VM should start");
    let mut agent = connect(&vm);
    eprintln!(
        "MEASUREMENT k7-fc pci ubuntu boot to agent: {:?}",
        t0.elapsed()
    );

    // Every virtio device is a PCI function driven by virtio-pci, none
    // is on virtio-mmio, and the transports carry real traffic.
    let funcs = sh_ok(
        &mut agent,
        "for d in /sys/bus/pci/devices/*; do echo $(cat $d/vendor):$(cat $d/device); done",
    );
    eprintln!("PCI functions:\n{funcs}");
    for (what, id) in [
        ("blk", "0x1af4:0x1042"),
        ("net", "0x1af4:0x1041"),
        ("vsock", "0x1af4:0x1053"),
    ] {
        assert!(
            funcs.contains(id),
            "no virtio-pci {what} function ({id}):\n{funcs}"
        );
    }
    let paths = sh_ok(&mut agent, "readlink -f /sys/bus/virtio/devices/*");
    assert!(
        paths
            .lines()
            .all(|l| l.starts_with("/sys/devices/pci0000:00/")),
        "a virtio device is not under the PCI root:\n{paths}"
    );
    assert_eq!(
        sh_ok(&mut agent, "ls /sys/bus/virtio/devices | wc -l").trim(),
        "3",
        "virtio-pci did not bind blk, net and vsock"
    );
    assert_eq!(sh_ok(&mut agent, "findmnt -no SOURCE /").trim(), "/dev/vda");
    sh_ok(&mut agent, "ping -c 1 -W 3 10.200.0.1");
    let (msix, _, _) = sh(&mut agent, "grep -q PCI-MSI /proc/interrupts");
    assert_eq!(msix, 0, "Firecracker's virtio-pci devices should use MSI-X");

    // The console is captured: the kernel's banner and the bus it found.
    let out = vm.serial_output().expect("console");
    assert!(
        out.contains("Linux version"),
        "no kernel banner on the console:\n{out}"
    );
    assert!(
        !out.contains("pci=off"),
        "Firecracker was not started with --enable-pci (it appended pci=off)"
    );

    // A guest reboot ends Firecracker, after the kernel's reboot line.
    let _ = sh(&mut agent, "(sleep 1; systemctl reboot) >/dev/null 2>&1 &");
    drop(agent);
    let deadline = Instant::now() + Duration::from_secs(120);
    while vm.is_running() {
        assert!(
            Instant::now() < deadline,
            "Firecracker still running 120 s after the guest asked to reboot\n{}",
            vm.serial_output().unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    let out = vm.serial_output().expect("console after the reboot");
    assert!(
        out.contains("reboot: Restarting system"),
        "Firecracker exited without the kernel's reboot line:\n{out}"
    );
}

/// `pci: true` with `pci=off` on the cmdline is a dead bus: refused at
/// create, naming the token, before any guest runs.
#[test]
fn test_fc_pci_refuses_pci_off() {
    k7d::disks::ensure_reflink_fc_root().expect("Firecracker chroot base on the reflink XFS");
    let image = node_image();
    let disk = VmDisk::clone_of(&image.base_image(), "fc-pci-neg");
    let work = tempfile::tempdir_in(k7d::disks::DISKS_DIR).expect("workdir");
    let kernel = elf_vmlinux(&image.kernel(), work.path()).expect("unpack the Ubuntu bzImage");
    let cfg = config(
        &format!("fcpcineg-{}", std::process::id()),
        &kernel,
        node_cmdline(std::net::Ipv4Addr::new(10, 200, 0, 2)),
        &disk,
    );
    let err = FcVm::create(&cfg, None)
        .err()
        .map(|e| e.to_string())
        .expect("pci with pci=off must not build");
    assert!(
        err.contains("pci=off"),
        "error does not name pci=off: {err}"
    );
}
