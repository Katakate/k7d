//! `replicate_copy`, `replicate_restore`, and the host stamp a snapshot
//! carries.
//!
//! The request names directories. The source stamp is `host-stamp.json`
//! in the snapshot. This process measures the target CPU and the KVM or
//! Firecracker version. A client cannot supply either one.

use std::fs;
use std::os::fd::AsRawFd;
use std::path::Path;

use k7_replicate::{
    confine, copy_tree, read_tree_stamp, restore as restore_tree, staging_root, HostStamp,
};

use crate::guest::Backend;
use crate::sandbox_snapshot::SnapshotStore;

use super::Response;

/// `replicate_copy`. `src` is inside the snapshot store. `dst` is
/// inside the staging directory.
pub(super) fn copy(src: &str, dst: &str) -> Response {
    match copy_with(src, dst) {
        Ok(stats) => Response::ReplicateCopied {
            sent: stats.sent,
            skipped: stats.skipped,
            holes: stats.holes,
            members: stats.members,
        },
        Err(message) => Response::Error { message },
    }
}

/// `replicate_restore`. `dir` is inside the staging directory. The
/// snapshot store is this daemon's store.
pub(super) fn restore(dir: &str) -> Response {
    match restore_with(dir) {
        Ok(snapshot_ids) => Response::ReplicateRestored { snapshot_ids },
        Err(message) => Response::Error { message },
    }
}

/// Write this host's stamp into a snapshot directory that is about to
/// be published.
pub(super) fn write_snapshot_stamp(dir: &Path, backend: Backend) -> Result<(), String> {
    let stamp = HostStamp {
        cpu: crate::cpu_profile::collect()?,
        vmm: measure_backend(backend)?,
    };
    k7_replicate::write_stamp(dir, &stamp)
}

fn copy_with(src: &str, dst: &str) -> Result<k7_replicate::CopyStats, String> {
    let store = SnapshotStore::from_env()?;
    let staging = ensure_staging()?;
    let src = confine(Path::new(src), store.root())?;
    let dst = confine(Path::new(dst), &staging)?;
    let local = local_stamp(&read_tree_stamp(&src)?.vmm)?;
    copy_tree(&src, &dst, &local)
}

fn restore_with(dir: &str) -> Result<Vec<String>, String> {
    let store = SnapshotStore::from_env()?;
    let staging = ensure_staging()?;
    let dir = confine(Path::new(dir), &staging)?;
    let local = local_stamp(&read_tree_stamp(&dir)?.vmm)?;
    restore_tree(&dir, store.root(), &local)
}

fn local_stamp(source_vmm: &str) -> Result<HostStamp, String> {
    let backend = if source_vmm.starts_with("kvm:") {
        Backend::Native
    } else if source_vmm.starts_with("firecracker:") {
        Backend::Firecracker
    } else {
        return Err(format!(
            "snapshot vmm {source_vmm:?} is not kvm:<api> or firecracker:<release>"
        ));
    };
    Ok(HostStamp {
        cpu: crate::cpu_profile::collect()?,
        vmm: measure_backend(backend)?,
    })
}

fn measure_backend(backend: Backend) -> Result<String, String> {
    match backend {
        Backend::Native => Ok(format!("kvm:{}", kvm_api_version()?)),
        Backend::Firecracker => {
            let ver = crate::fc::running_firecracker_version().map_err(|e| e.to_string())?;
            Ok(format!("firecracker:{ver}"))
        }
    }
}

fn kvm_api_version() -> Result<i32, String> {
    let kvm = kvm_ioctls::Kvm::new().map_err(|e| format!("open /dev/kvm: {e}"))?;
    // SAFETY: `kvm` is `/dev/kvm`. `KVM_GET_API_VERSION` is `_IO(KVMIO, 0x00)`
    // and does not dereference a pointer. The kernel returns EINVAL when
    // the argument is nonzero (`if (arg) goto out` in `kvm_dev_ioctl`),
    // so the third argument has to be 0. Leaving it off passes stack
    // garbage and the snapshot stamp fails.
    let rc = unsafe { libc::ioctl(kvm.as_raw_fd(), 0xae00, 0) };
    if rc < 0 {
        return Err(format!(
            "KVM_GET_API_VERSION: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(rc)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    /// Same gate as `test_kvm_long_mode_io`: Miri cannot issue the
    /// ioctl. Absent `/dev/kvm` (`ENOENT`, `ENODEV`, `ENXIO`) returns
    /// so `cargo test` on a machine without KVM does not fail. Any
    /// other open error still fails the test.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn kvm_get_api_version_requires_a_zero_argument() {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
        {
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) =>
            {
                return;
            }
            Err(e) => panic!("open /dev/kvm: {e}"),
        }
        let kvm = kvm_ioctls::Kvm::new().expect("open /dev/kvm");
        let fd = kvm.as_raw_fd();
        // SAFETY: same ioctl as `kvm_api_version`, on an fd we own.
        let bad = unsafe { libc::ioctl(fd, 0xae00, 1) };
        assert!(bad < 0, "nonzero arg must be EINVAL, got {bad}");
        let good = unsafe { libc::ioctl(fd, 0xae00, 0) };
        assert!(good > 0, "{}", std::io::Error::last_os_error());
        assert_eq!(good, super::kvm_api_version().unwrap());
    }
}

fn ensure_staging() -> Result<std::path::PathBuf, String> {
    let root = staging_root();
    fs::create_dir_all(&root).map_err(|e| format!("create {}: {e}", root.display()))?;
    Ok(root)
}
