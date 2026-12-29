//! `k7-replicate copy` and `k7-replicate restore`.
//!
//! The source stamp is `host-stamp.json` in the snapshot. The target
//! CPU is the profile the daemon published at `/run/k7d/cpu_profile.json`.
//! The target VMM version is measured here (`KVM_GET_API_VERSION`, or
//! `firecracker --version`). Forking the restored snapshot is the
//! daemon's `replicate_fork`.

#![warn(clippy::pedantic)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]

use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, ExitCode};

use k7_replicate::{copy_tree, read_tree_stamp, restore, staging_root, HostStamp};
use k7d_bundle::CpuProfile;

fn main() -> ExitCode {
    env_logger::init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("k7-replicate: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    match cmd.as_str() {
        "copy" => {
            let src = args.next().ok_or("missing <src>")?;
            let dst = args.next().ok_or("missing <dst>")?;
            if args.next().is_some() {
                return Err("unexpected extra argument".into());
            }
            let source = read_tree_stamp(Path::new(&src))?;
            let local = local_stamp(&source.vmm)?;
            let stats = copy_tree(Path::new(&src), Path::new(&dst), &local)?;
            println!(
                "sent={} skipped={} holes={} members={}",
                stats.sent, stats.skipped, stats.holes, stats.members
            );
            Ok(())
        }
        "restore" => {
            let src = args.next().ok_or("missing <src>")?;
            let store = args.next().ok_or("missing <store>")?;
            if args.next().is_some() {
                return Err("unexpected extra argument".into());
            }
            let source = read_tree_stamp(Path::new(&src))?;
            let local = local_stamp(&source.vmm)?;
            for id in restore(Path::new(&src), Path::new(&store), &local)? {
                println!("snapshot_id={id}");
            }
            Ok(())
        }
        _ => Err(format!(
            "usage: k7-replicate copy <src> <dst> | restore <src> <store>\n\
             source stamp is host-stamp.json; target CPU is /run/k7d/cpu_profile.json;\n\
             staging default is {}",
            staging_root().display()
        )),
    }
}

fn local_stamp(source_vmm: &str) -> Result<HostStamp, String> {
    let cpu = read_cpu("/run/k7d/cpu_profile.json")?;
    let vmm = if source_vmm.starts_with("kvm:") {
        format!("kvm:{}", kvm_api()?)
    } else if source_vmm.starts_with("firecracker:") {
        format!("firecracker:{}", firecracker_release()?)
    } else {
        return Err(format!(
            "snapshot vmm {source_vmm:?} is not kvm:<api> or firecracker:<release>"
        ));
    };
    Ok(HostStamp { cpu, vmm })
}

fn read_cpu(path: &str) -> Result<CpuProfile, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parse {path}: {e}"))
}

fn kvm_api() -> Result<i32, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|e| format!("open /dev/kvm: {e}"))?;
    // SAFETY: `file` is `/dev/kvm`. `KVM_GET_API_VERSION` is `_IO(KVMIO, 0x00)`
    // and does not dereference a pointer. The kernel returns EINVAL when
    // the argument is nonzero, so the third argument is 0.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), 0xae00, 0) };
    if rc < 0 {
        return Err(format!(
            "KVM_GET_API_VERSION: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(rc)
}

fn firecracker_release() -> Result<String, String> {
    let bin =
        std::env::var("K7D_FC_BINARY").unwrap_or_else(|_| "/usr/local/bin/firecracker".to_string());
    let out = Command::new(&bin)
        .arg("--version")
        .output()
        .map_err(|e| format!("run {bin} --version: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{bin} --version failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout =
        String::from_utf8(out.stdout).map_err(|e| format!("{bin} --version is not UTF-8: {e}"))?;
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let ver = line.strip_prefix("Firecracker ").unwrap_or(line);
    if ver.len() < 2
        || !ver.starts_with('v')
        || !ver.chars().nth(1).is_some_and(|c| c.is_ascii_digit())
    {
        return Err(format!(
            "firecracker --version returned {line:?}, want Firecracker v<version>"
        ));
    }
    Ok(ver.to_string())
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    /// Same gate as the daemon's KVM tests: Miri cannot issue the
    /// ioctl, and absent `/dev/kvm` (`ENOENT`, `ENODEV`, `ENXIO`)
    /// returns so `cargo test` on a machine without KVM does not fail.
    /// Any other open error still fails the test.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn kvm_get_api_version_requires_a_zero_argument() {
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
        {
            Ok(file) => file,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) =>
            {
                return;
            }
            Err(e) => panic!("open /dev/kvm: {e}"),
        };
        // SAFETY: `/dev/kvm` fd we own. Nonzero arg is EINVAL; 0 is the
        // API version. Same call as `kvm_api`.
        let bad = unsafe { libc::ioctl(file.as_raw_fd(), 0xae00, 1) };
        assert!(bad < 0, "nonzero arg must be EINVAL, got {bad}");
        let good = unsafe { libc::ioctl(file.as_raw_fd(), 0xae00, 0) };
        assert!(good > 0, "{}", std::io::Error::last_os_error());
        assert_eq!(good, super::kvm_api().unwrap());
    }
}
