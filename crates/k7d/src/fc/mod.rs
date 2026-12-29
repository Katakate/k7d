//! Firecracker backend: a microVM run by stock upstream Firecracker
//! under the stock jailer.
//!
//! k7d owns no guest memory and issues no KVM ioctl on this path. It
//! stages a chroot, runs the pinned `jailer`, drives the pinned
//! `firecracker` over its API socket, and talks to the same guest agent
//! over Firecracker's vsock UDS. What that buys — and what it costs —
//! matter; the short version is that a
//! guest→VMM escape lands in an unprivileged, chrooted, seccomp'd
//! process with one VM in it instead of in the daemon that owns the
//! node's whole fleet.
//!
//! It boots the same `config-minimal` kernel + busybox initramfs the
//! native backend boots, attaches disks and a TAP, and takes snapshot
//! points and forks ([`snapshot`]).

pub mod api;
pub mod gc;
pub mod kernel;
pub mod snapshot;
pub mod spawn;
pub mod stage;
pub mod versions;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::api::AgentClient;
use crate::vsock::AGENT_VSOCK_PORT;

use self::api::FcApi;
use self::snapshot::{
    ForkSnapshot, MemoryBackend, NetworkOverride, SnapshotCreateParams, SnapshotLoadParams,
};
use self::stage::{Chroot, UidLease, SNAP_SUBDIR};

/// Guest kernel name inside the chroot.
pub const CHROOT_KERNEL_NAME: &str = "vmlinux";
/// Initramfs name inside the chroot.
pub const CHROOT_INITRD_NAME: &str = "initramfs.cpio.gz";
/// API socket path as Firecracker sees it (chroot-relative).
pub const CHROOT_API_SOCKET: &str = "/run/firecracker.socket";
/// vsock UDS path as Firecracker sees it (chroot-relative).
pub const CHROOT_VSOCK_UDS: &str = "/run/v.sock";

/// Firecracker's id for the VM's only network interface. The guest
/// sees it as `eth0`, the same name the native backend's virtio-net
/// device gets, so the agent's network configuration is unchanged.
pub const NET_IFACE_ID: &str = "eth0";

/// Render a MAC for Firecracker's `guest_mac` field.
#[must_use]
fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Guest-side vsock CID for every Firecracker VM.
///
/// Unlike the native backend's host-global `AF_VSOCK` CIDs, this one is
/// private to the microVM: the host does not reach the guest through
/// the vsock namespace at all, it connects to
/// `<chroot>/run/v.sock` and asks Firecracker to forward. So every FC
/// VM can use the same CID, and none of them collide with a native VM.
pub const FC_GUEST_CID: u32 = 3;

/// How long a stopped Firecracker process is given to disappear after
/// `SIGKILL` before k7d gives up and logs loudly.
const KILL_WAIT: Duration = Duration::from_secs(2);

/// Failures on the Firecracker path.
#[derive(Debug, thiserror::Error)]
pub enum FcError {
    /// Bad or missing configuration (env, binaries, paths).
    #[error("firecracker config: {message}")]
    Config {
        /// What is wrong and what to set.
        message: String,
    },
    /// Chroot staging failed.
    #[error("firecracker staging {path}: {message}")]
    Stage {
        /// Path involved.
        path: PathBuf,
        /// Underlying reason.
        message: String,
    },
    /// A disk and the chroot are on different filesystems, so it cannot
    /// be hard-linked into the jail.
    ///
    /// Only writable disks reach this: read-only artifacts cross the
    /// boundary through `stage::ro_cache_dir`, but a writable disk
    /// cannot be copied — the guest's writes have to land in the host's
    /// file, which means the same inode, which means one filesystem.
    #[error(
        "cannot hard-link {src} ({src_fs}) into {dst} ({dst_fs}): a hard link cannot \
         cross filesystems, and a writable disk cannot be copied in without the \
         guest's writes being thrown away with the jail — put the jailer chroot base \
         on the same filesystem as {src_fs} (`disks::ensure_reflink_fc_root`, or \
         K7D_FC_CHROOT_BASE)"
    )]
    CrossFilesystem {
        /// Disk image that could not be linked in.
        src: PathBuf,
        /// Filesystem holding it.
        src_fs: String,
        /// Chroot directory.
        dst: PathBuf,
        /// Filesystem holding it.
        dst_fs: String,
    },
    /// Every uid in the configured range is in use.
    #[error("no free Firecracker uid in [{base}, {base}+{count}) — too many live FC VMs")]
    UidsExhausted {
        /// `K7D_FC_UID_BASE`.
        base: u32,
        /// Range size.
        count: u32,
    },
    /// The jailer could not be started, or exited non-zero.
    #[error("jailer: {message}")]
    Spawn {
        /// Reason, including the jailer's stderr when it produced any.
        message: String,
    },
    /// Firecracker never bound its API socket.
    #[error("firecracker API socket {path} did not accept within {timeout:?}")]
    SocketTimeout {
        /// Socket we waited on.
        path: PathBuf,
        /// How long we waited.
        timeout: Duration,
    },
    /// A Firecracker API call failed.
    #[error("firecracker {method} {uri}: {message}")]
    Api {
        /// HTTP method.
        method: &'static str,
        /// Request URI.
        uri: String,
        /// Firecracker's `fault_message`, or a transport failure.
        message: String,
    },
    /// Talking to the guest agent over the vsock UDS failed.
    #[error("firecracker agent at {path}: {message}")]
    Agent {
        /// vsock UDS path.
        path: PathBuf,
        /// Reason.
        message: String,
    },
}

/// What a Firecracker VM is created from.
#[derive(Debug, Clone)]
pub struct FcConfig {
    /// VM identity (jailer `--id`, chroot leaf, cgroup leaf).
    pub vm_id: String,
    /// Guest RAM in MiB.
    pub memory_mb: u64,
    /// vCPU count.
    pub vcpus: u32,
    /// Host path of the guest kernel (the daemon's `K7D_KERNEL`).
    pub kernel: PathBuf,
    /// Host path of the initramfs (the daemon's `K7D_INITRD`).
    pub initrd: Option<PathBuf>,
    /// Kernel command line. Firecracker appends its own
    /// `virtio_mmio.device=` tokens.
    pub cmdline: String,
    /// Pod CFS quota (µs), applied as the cgroup's `cpu.max`.
    pub cpu_quota_us: Option<u64>,
    /// Pod CFS period (µs).
    pub cpu_period_us: Option<u64>,
    /// Block devices **in guest device order**: entry `i` is the
    /// guest's `/dev/vd{a+i}`. The caller (`control::create_vm`) builds
    /// this in exactly the order the native backend attaches them, so
    /// the `/dev/vdX` names a shim computed from `block_devices`
    /// positions mean the same thing on both backends.
    pub drives: Vec<FcDrive>,
    /// virtio-net device, when the VM joins a cluster bridge.
    pub net: Option<FcNet>,
    /// KVM dirty-page logging (`PUT /machine-config track_dirty_pages`).
    /// On for every VM that can become a fork source — a tree member —
    /// so its Diff snapshots are exactly the pages written since the
    /// last point. Off for a pod VM: nothing forks it, and the
    /// logging costs a write fault per first touch of every page.
    pub track_dirty_pages: bool,
    /// Stage a fork child's jailed `load.mem` as a hard link of the
    /// point's `restore-N.mem` rather than a reflink, so siblings share
    /// one page cache (`VmConfig::fc_shared_load_mem`). Cloned into
    /// every child, so it holds for the whole tree.
    pub share_load_mem: bool,
    /// Firecracker's own virtio-pci transport (`--enable-pci`: ACPI,
    /// ECAM, MSI-X) instead of virtio-mmio, for guests whose kernel has
    /// no `CONFIG_VIRTIO_MMIO` (RHCOS, SCOS). A process
    /// flag, so every spawn of this VM — boot, fork child, resume —
    /// carries it: a snapshot taken on the PCI bus only loads on one.
    /// The cmdline must not carry `pci=off`.
    pub pci: bool,
}

/// One block device to hand Firecracker.
#[derive(Debug, Clone)]
pub struct FcDrive {
    /// File name inside the chroot's `img/` or `disk/` directory.
    pub name: String,
    /// Host path of the backing file, linked into the chroot at stage.
    pub host_path: PathBuf,
    /// Read-only images (erofs rootfs, image slots) vs writable disks
    /// (scratch, container scratch, data, docker graph).
    pub read_only: bool,
}

/// The virtio-net device of a Firecracker VM.
#[derive(Debug, Clone)]
pub struct FcNet {
    /// Host TAP interface name, already up on the cluster bridge and
    /// released by k7d ([`crate::network::TapDevice::detach_for_vmm`]).
    pub host_dev_name: String,
    /// MAC the guest sees — the bridge allocator's, so the guest's L2
    /// identity does not depend on which VMM booted it.
    pub guest_mac: [u8; 6],
}

/// A writable disk handed to a Firecracker VM, kept alive by the
/// [`FcVm`] so the image outlives the guest that is writing to it.
///
/// The native backend parks these in the `Vm` for the same reason.
/// Which one it is decides what happens at teardown, and that is the
/// type's own business: a [`crate::disks::ScratchDisk`] unlinks its
/// image on drop, a [`crate::disks::DataDisk`] deliberately does not.
#[derive(Debug)]
pub enum FcDisk {
    /// Sandbox, per-container or Docker-graph scratch: dropped with
    /// the VM.
    Scratch(crate::disks::ScratchDisk),
    /// Named persistent disk: outlives the VM.
    Data(crate::disks::DataDisk),
}

/// A snapshot point of a live [`FcVm`]: what a child or a rollback loads.
///
/// Only the latest point is kept. The tree API rolls back to "the
/// node's restore point", singular, and a child already loaded from an
/// older point holds its own reflink of it — so an older point's files
/// would keep only extents nothing else references.
#[derive(Debug)]
struct Point {
    index: u32,
    /// `<vm_dir>/snap/vmstate-N`, root-owned, `0444`.
    vmstate: PathBuf,
    /// `<vm_dir>/snap/restore-N.mem`, a reflink of `base.mem`.
    restore_mem: PathBuf,
    /// `(drive index, <vm_dir>/snap/disk-N-<name>)` for every writable
    /// drive — reflinked at the same pause as the memory, so a child's
    /// disk and memory are from one instant.
    disks: Vec<(usize, PathBuf)>,
    /// Data bytes of the Diff that produced this point.
    diff_bytes: u64,
    /// Dilation factor the VM ran at when the point was taken. The
    /// vmstate carries guest-unit clocks but not the factor, so a child
    /// would come up at 1x without it.
    dilation: u32,
    /// Host wall clock when the vmstate was captured, ns since the
    /// epoch; 0 when unknown. A dilated `clock_realtime` load scales the
    /// gap since then by the factor ([`FcVm::scale_rest_gap`]).
    captured_unix_ns: u64,
}

/// On-disk record of a suspended Firecracker VM.
///
/// Written next to `vmstate` + `memory.bin` so resume can re-stage a
/// jail without keeping the original chroot. Read-only drive paths are
/// the originals (kernel, erofs); writable ones are reflinks of the
/// point's disk clones, taken at the same pause as the Full snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspendMeta {
    /// Guest RAM in MiB.
    pub memory_mb: u64,
    /// vCPU count.
    pub vcpus: u32,
    /// Host kernel path.
    pub kernel: PathBuf,
    /// Host initrd path.
    pub initrd: Option<PathBuf>,
    /// Boot args the guest was created with.
    pub cmdline: String,
    /// Pod CFS quota (µs).
    pub cpu_quota_us: Option<u64>,
    /// Pod CFS period (µs).
    pub cpu_period_us: Option<u64>,
    /// Always `true` on resume: a restored VM must be able to become a
    /// fork source.
    pub track_dirty_pages: bool,
    /// Drives in guest device order.
    pub drives: Vec<SuspendDrive>,
    /// Guest MAC when the VM had a TAP.
    #[serde(default)]
    pub guest_mac: Option<[u8; 6]>,
    /// Dilation factor at suspend (see `Point::dilation`).
    #[serde(default = "undilated")]
    pub dilation: u32,
    /// Host wall clock at export, ms since the epoch; 0 in files from
    /// before it was recorded, whose at-rest gap reads 0.
    #[serde(default)]
    pub captured_unix_ms: u64,
    /// [`FcConfig::pci`].
    #[serde(default)]
    pub pci: bool,
    /// Firecracker release that wrote this snapshot (`v1.18.0`).
    /// Absent on snapshots written before 0.11.0. Load refuses a
    /// missing stamp and a stamp that is not the running binary.
    #[serde(default)]
    pub firecracker_version: Option<String>,
    /// Token the guest agent was checking when this snapshot was
    /// taken. Absent when the agent was still open (no cmdline token
    /// and no `post_fork` yet). Restore writes it for the new UDS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
}

fn undilated() -> u32 {
    1
}

/// One drive in [`SuspendMeta`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspendDrive {
    /// File name inside the chroot's `img/` or `disk/` directory.
    pub name: String,
    /// Host path to link or reflink from on resume.
    pub host_path: PathBuf,
    /// Read-only (erofs / slots) vs writable (scratch, data).
    pub read_only: bool,
}

/// Filename of [`SuspendMeta`] in a suspend / member directory.
pub const SUSPEND_META: &str = "fc.json";

/// Logical bytes of an exported Full snapshot in `dir` (`vmstate`,
/// `memory.bin`, [`SUSPEND_META`], `disk-*`). Suspended-node disk
/// accounting; the live path uses Diff extent sizes instead.
#[must_use]
pub fn exported_snapshot_bytes(dir: &Path) -> u64 {
    let mut n = 0u64;
    for name in ["vmstate", "memory.bin", SUSPEND_META] {
        if let Ok(md) = std::fs::metadata(dir.join(name)) {
            n = n.saturating_add(md.len());
        }
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return n;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        if name.to_string_lossy().starts_with("disk-") {
            if let Ok(md) = e.metadata() {
                n = n.saturating_add(md.len());
            }
        }
    }
    n
}

/// What [`FcVm::prepare_fork_source`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointReport {
    /// `false` when the Diff was empty and the existing point stands.
    pub wrote: bool,
    /// `true` when the point was built by applying a Diff onto an
    /// existing `base.mem` (or a seed from `load.mem`) rather than by
    /// adopting a complete image.
    pub incremental: bool,
    /// Data bytes of the Diff (guest RAM in `full` mode).
    pub diff_bytes: u64,
    /// The point's `restore-N.mem`.
    pub restore_mem: PathBuf,
}

/// Mint a daemon-unique id for a fork child.
///
/// Not derived from the label: the jailer takes the id as a path leaf
/// and a cgroup name, so it must be unique across every live FC VM of
/// this daemon and short enough to nest.
fn child_vm_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "fcf-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    )
}

/// Drive id of the `index`-th block device, i.e. the guest's
/// `/dev/vd{a+index}`.
///
/// Positional and not a name, because that is the only identity the
/// shim has: it computes `/dev/vdX` from a device's position in
/// `VmConfig.block_devices` long before the daemon has staged anything,
/// and the image-slot late fill has to be able to name the drive it
/// filled from that alone.
#[must_use]
pub fn drive_id(index: usize) -> String {
    format!("d{index}")
}

/// A re-adoption refusal ([`FcVm::readopt`]), always naming the VM.
fn readopt_err(vm_id: &str, message: impl std::fmt::Display) -> FcError {
    FcError::Config {
        message: format!("re-adopt {vm_id}: {message}"),
    }
}

/// Where a live jail's files and process are, and who did the
/// privileged half of the work on them.
///
/// The privilege-separation cut asks for: staging, spawning, `chown`ing
/// and killing move to the node broker; the VMM's HTTP API, the guest
/// agent's vsock traffic and the point bookkeeping stay here, in the
/// unprivileged half. Everything [`FcVm`] needs from the jail goes
/// through this enum, so the difference between the two halves is one
/// type and not a `is_split()` at forty call sites.
#[derive(Debug)]
enum Jail {
    /// One process: this one staged the chroot, leased the uid and will
    /// kill the VMM and remove its cgroup.
    ///
    /// Field order is teardown order: the chroot's hard links go before
    /// the uid returns to the allocator.
    Local {
        chroot: Chroot,
        cgroup_dir: PathBuf,
        uid: UidLease,
        /// Opened as the jailer returns, so it names this VMM and no
        /// later holder of its pid ([`take_vm_fd`]).
        pidfd: std::os::fd::OwnedFd,
    },
    /// Split: the node broker holds the `Chroot`, the `UidLease` and the
    /// cgroup, and sent back a pidfd and an `O_PATH` descriptor of
    /// `<vm_dir>`.
    ///
    /// Every path below is spelled `/proc/self/fd/<n>/…`, which resolves
    /// from the descriptor rather than from the name — the jail's
    /// ancestors are `0700` root and uid `k7d` could not walk to it.
    Brokered {
        vm_id: String,
        uid: u32,
        /// Polled by [`FcVm::is_running`]. Cannot kill through it: the
        /// VMM is another uid and this process has no `CAP_KILL`.
        pidfd: std::os::fd::OwnedFd,
        dir: std::os::fd::OwnedFd,
        /// `<vm_dir>` as a real path, for [`Jail::published_vm_dir`].
        vm_dir: PathBuf,
    },
}

impl Jail {
    /// uid/gid the jailed Firecracker runs as.
    fn uid(&self) -> u32 {
        match self {
            Self::Local { uid, .. } => uid.uid(),
            Self::Brokered { uid, .. } => *uid,
        }
    }

    /// `<vm_dir>`, as this process can name it.
    fn vm_dir(&self) -> PathBuf {
        match self {
            Self::Local { chroot, .. } => chroot.vm_dir().to_path_buf(),
            Self::Brokered { dir, .. } => {
                use std::os::fd::AsRawFd;
                PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            }
        }
    }

    /// What Firecracker sees as `/`.
    fn root(&self) -> PathBuf {
        self.vm_dir().join("root")
    }

    /// `<vm_dir>` as a name **another process** can resolve.
    ///
    /// Everything this process opens goes through [`Self::vm_dir`],
    /// which under the split is a magic link into its own fd table. The
    /// shim dials the guest agent's UDS itself, in a different process,
    /// so what gets published to it has to be the real path — root can
    /// walk to it even though uid `k7d` cannot (CHALLENGES #248).
    fn published_vm_dir(&self) -> PathBuf {
        match self {
            Self::Local { chroot, .. } => chroot.vm_dir().to_path_buf(),
            Self::Brokered { vm_dir, .. } => vm_dir.clone(),
        }
    }

    fn api_socket(&self) -> PathBuf {
        self.root().join(CHROOT_API_SOCKET.trim_start_matches('/'))
    }

    fn vsock_uds(&self) -> PathBuf {
        self.root().join(CHROOT_VSOCK_UDS.trim_start_matches('/'))
    }

    /// `<vm_dir>/snap` — k7d's own point bookkeeping, outside the
    /// chroot and (under the split) owned by `k7d`.
    fn own_snap(&self) -> PathBuf {
        self.vm_dir().join(SNAP_SUBDIR)
    }

    /// `<root>/snap` — what the jailed Firecracker writes into.
    fn jail_snap(&self) -> PathBuf {
        self.root().join(SNAP_SUBDIR)
    }

    fn disk_path(&self, name: &str) -> PathBuf {
        self.root().join(stage::DISK_SUBDIR).join(name)
    }

    fn img_path(&self, name: &str) -> PathBuf {
        self.root().join(stage::IMG_SUBDIR).join(name)
    }

    /// [`Self::img_path`] without symlinks or descriptors, as
    /// `vm.register_disk` needs it.
    fn real_img_path(&self, name: &str) -> Result<PathBuf, FcError> {
        let dir = self.vm_dir();
        let real = match self {
            Self::Local { .. } => std::fs::canonicalize(&dir),
            Self::Brokered { .. } => std::fs::read_link(&dir),
        }
        .map_err(|e| FcError::Stage {
            path: dir,
            message: format!("resolve jail directory: {e}"),
        })?;
        Ok(real.join("root").join(stage::IMG_SUBDIR).join(name))
    }

    /// Stage a read-only image and return the path Firecracker sees it
    /// at. Brokered jails have already had theirs staged by `fc.spawn`.
    fn declare(&self, drive: &FcDrive) -> Result<String, FcError> {
        let subdir = if drive.read_only {
            stage::IMG_SUBDIR
        } else {
            stage::DISK_SUBDIR
        };
        match self {
            Self::Local { chroot, .. } if drive.read_only => {
                chroot.link_read_only(&drive.name, &drive.host_path)
            }
            Self::Local { chroot, .. } => chroot.link_read_write(&drive.name, &drive.host_path),
            Self::Brokered { .. } => Ok(format!("/{subdir}/{}", drive.name)),
        }
    }

    /// Link `src` into `img/<name>` for a `PATCH /drives`, and unlink
    /// the link it replaces once the new one is in place.
    fn refill(&self, name: &str, src: &Path, replaces: &str) -> Result<String, FcError> {
        match self {
            Self::Local { chroot, .. } => {
                let staged = chroot.link_read_only(name, src)?;
                let stale = chroot.img_path(replaces);
                if let Err(e) = std::fs::remove_file(&stale) {
                    log::warn!("fc: remove stale drive link {}: {e}", stale.display());
                }
                Ok(staged)
            }
            Self::Brokered { vm_id, .. } => {
                let device_idx = broker_index(vm_id, src, false)?;
                broker_ok(
                    vm_id,
                    &crate::broker::Verb::FcUpdateDrive {
                        vm_id: vm_id.clone(),
                        device_idx,
                        name: name.to_string(),
                        replaces: replaces.to_string(),
                    },
                )?;
                Ok(format!("/{}/{name}", stage::IMG_SUBDIR))
            }
        }
    }

    /// Take point `n`'s raw output away from the jailed Firecracker and
    /// answer with the directory k7d reads it from.
    ///
    /// Unsplit that is a no-op: the files are in `<root>/snap/` and
    /// root renames them out itself a moment later. Under the split
    /// they are the jail uid's, inside a directory this process cannot
    /// write, and `fc.snapshot_export` is the verb that moves them —
    /// together with a reflink of every writable disk, which is the
    /// half the VM broker could not do at all (a staged disk's inode
    /// belongs to the jail uid).
    fn harvest_point(&self, n: u32) -> Result<PathBuf, FcError> {
        match self {
            Self::Local { .. } => Ok(self.jail_snap()),
            Self::Brokered { vm_id, .. } => {
                broker_ok(
                    vm_id,
                    &crate::broker::Verb::FcSnapshotExport {
                        vm_id: vm_id.clone(),
                        generation: n,
                    },
                )?;
                Ok(self.own_snap())
            }
        }
    }

    /// Take a file the VMM wrote into k7d's own bookkeeping: move it out
    /// of the jail when it is still in there, then fix owner and mode.
    fn adopt(&self, src: &Path, dst: &Path, mode: u32) -> Result<(), FcError> {
        if src != dst {
            std::fs::rename(src, dst).map_err(|e| FcError::Stage {
                path: dst.to_path_buf(),
                message: format!("adopt {}: {e}", src.display()),
            })?;
        }
        match self {
            // Root's, so the jail uid cannot rewrite a point it has
            // already been snapshotted into.
            Self::Local { .. } => stage::chown(dst, 0)?,
            // `fc.snapshot_export` already handed it to `k7d`, and this
            // process has no `CAP_CHOWN` to say so again.
            Self::Brokered { .. } => {}
        }
        stage::chmod(dst, mode)
    }

    /// Kill the jailed Firecracker and remove its cgroup. Idempotent.
    fn kill(&self, pid: u32) {
        match self {
            Self::Local {
                cgroup_dir, pidfd, ..
            } => {
                use std::os::fd::AsFd;
                kill_and_wait_pidfd(pidfd.as_fd(), pid);
                remove_cgroup(cgroup_dir);
            }
            // Neither is this process's to do: the VMM is another uid
            // (no `CAP_KILL`) and `/sys/fs/cgroup/k7d` is root-only.
            Self::Brokered { vm_id, .. } => {
                if let Err(e) = broker_ok(
                    vm_id,
                    &crate::broker::Verb::FcKill {
                        vm_id: vm_id.clone(),
                    },
                ) {
                    log::error!("fc: fc.kill({vm_id}): {e}");
                }
            }
        }
    }

    /// A copy of the jailed VMM's KVM VM fd. Unsplit this process takes
    /// it itself; under the split the node broker does (`fc.vm_fd`),
    /// because it needs `CAP_SYS_PTRACE` over the jail uid.
    fn vm_fd(&self, pid: u32) -> Result<std::os::fd::OwnedFd, FcError> {
        let taken = match self {
            Self::Local { pidfd, .. } => {
                use std::os::fd::AsFd;
                take_vm_fd(pidfd.as_fd(), pid)
            }
            Self::Brokered { vm_id, .. } => crate::broker::client::fc_vm_fd(vm_id),
        };
        taken.map_err(|e| FcError::Config {
            message: format!("KVM VM fd of firecracker pid {pid}: {e}"),
        })
    }

    /// Copies of the jailed VMM's `count` KVM vCPU fds, in index order:
    /// [`take_vcpu_fds`] here unsplit, `fc.vcpu_fds` under the split.
    fn vcpu_fds(&self, pid: u32, count: u32) -> Result<Vec<std::os::fd::OwnedFd>, FcError> {
        let taken = match self {
            Self::Local { pidfd, .. } => {
                use std::os::fd::AsFd;
                take_vcpu_fds(pidfd.as_fd(), pid, 0, count)
            }
            Self::Brokered { vm_id, .. } => crate::broker::client::fc_vcpu_fds(vm_id, count),
        };
        taken.map_err(|e| FcError::Config {
            message: format!("KVM vCPU fds of firecracker pid {pid}: {e}"),
        })
    }

    /// Whether the VMM process still exists.
    fn alive(&self) -> bool {
        match self {
            // Not `kill(pid, 0)`: a reaped VMM's pid can be reused, and
            // split, `/proc/<pid>` is another uid's and `kill` is
            // `EPERM`. The pidfd polls readable exactly when it exited.
            Self::Local { pidfd, .. } | Self::Brokered { pidfd, .. } => {
                use std::os::fd::AsFd;
                !crate::seqmsg::pidfd_exited(pidfd.as_fd(), 0).unwrap_or(false)
            }
        }
    }
}

/// Whether a read-only drive goes away with a pod: an image slot, or the
/// link to one in the jail a fork was made from.
fn is_pod_image(path: &Path) -> bool {
    crate::sandbox_snapshot::is_image_slot(path)
        || path.parent().is_some_and(|p| p.ends_with("root/img"))
}

/// `vm.register_disk` for a path the jail has to link by name.
fn broker_index(vm_id: &str, path: &Path, writable: bool) -> Result<u16, FcError> {
    crate::broker::client::fc_register_disk(vm_id, path, writable).map_err(|e| FcError::Stage {
        path: path.to_path_buf(),
        message: format!("node broker: {e}"),
    })
}

/// One `fc.*` verb whose only answer is `Ok`.
fn broker_ok(vm_id: &str, verb: &crate::broker::Verb) -> Result<(), FcError> {
    crate::broker::client::ok(verb).map_err(|e| FcError::Stage {
        path: PathBuf::from(vm_id),
        message: format!("node broker: {e}"),
    })
}

/// Guest state a jail is staged around, and where it comes from.
///
/// The distinction is the split's, not the VMM's: a live fork loads a
/// point of a jail the node broker still holds and can name for itself,
/// while a resume loads files in a tree or sandbox directory that have
/// to cross as validated paths. Unsplit, both are the same
/// [`FcVm::stage_from_point`] call and `source_vm_id` is ignored.
#[derive(Debug, Clone, Copy)]
struct Restore<'a> {
    /// Jail holding the point, when it is live.
    source_vm_id: Option<&'a str>,
    point: &'a Point,
}

/// The guest pair and every read-only drive of `config`, as
/// [`crate::broker::ImageRef`]s.
fn read_only_images(
    config: &FcConfig,
    index: &dyn Fn(&Path, bool) -> Result<u16, FcError>,
) -> Result<Vec<crate::broker::ImageRef>, FcError> {
    use crate::broker::ImageRef;
    let mut images = vec![ImageRef::Kernel {
        device_idx: index(&config.kernel, false)?,
    }];
    if let Some(initrd) = &config.initrd {
        images.push(ImageRef::Initrd {
            device_idx: index(initrd, false)?,
        });
    }
    for drive in config.drives.iter().filter(|d| d.read_only) {
        images.push(ImageRef::ReadOnly {
            device_idx: index(&drive.host_path, false)?,
            name: drive.name.clone(),
        });
    }
    Ok(images)
}

/// A live (or paused) Firecracker microVM.
///
/// Dropping it kills the jailed process, removes the chroot, removes
/// the cgroup, and releases the uid — in that order, which is why the
/// `Drop` body is explicit rather than left to field order.
#[derive(Debug)]
pub struct FcVm {
    vm_id: String,
    pid: u32,
    api: FcApi,
    /// The vsock UDS as **this** process names it — a magic link under
    /// the split. [`Self::agent_uds`] is the one other processes get.
    agent_uds: PathBuf,
    paused: bool,
    /// What this VM was created from. `config.drives` is **live**: index
    /// `i` is the guest's `/dev/vd{a+i}`, and a late fill
    /// ([`Self::update_drive`]) or a fork ([`Self::fork_batch`], which
    /// repoints a child's writable drives at its own clones) updates it
    /// in place. A child is created from a clone of its parent's.
    config: FcConfig,
    /// Per-drive counter of late fills, so each `PATCH /drives` gets a
    /// file name Firecracker has not already opened.
    fills: u32,
    /// The latest snapshot point, if one was taken.
    point: Option<Point>,
    /// Points taken so far; names the next one.
    points_taken: u32,
    /// The last point failed or was cut short. Firecracker may have cleared
    /// its dirty log for it, so a Diff would miss pages: the next point
    /// must be Full.
    needs_full: bool,
    /// The last point request found an empty diff and kept the older
    /// point, whose kvmclock is from before this VM paused.
    point_reused: bool,
    /// `load.mem` this VM was `LoadSnapshot`ed from, when it was. Its
    /// first point seeds `base.mem` from this file; a VM booted from
    /// scratch seeds it from its first Diff, which is complete.
    loaded_from: Option<PathBuf>,
    /// Dropped after the process is dead: removing a chroot out from
    /// under a running Firecracker would leave it with open fds to
    /// unlinked files and no way to see that had happened. Holds the
    /// `UidLease` too, released last of all, so a uid is never handed
    /// to a second VM while the first one's process still exists.
    jail: Jail,
    /// Dropped after the jail, so the hard links into the chroot are
    /// gone before a `ScratchDisk` unlinks the image they pointed at.
    disks: Vec<FcDisk>,
    /// The VM's TAP, deleted when this drops. k7d released the
    /// descriptor to Firecracker but still owns the device.
    tap: Option<crate::network::TapDevice>,
    /// Time dilation factor now, as last set through
    /// [`Self::set_dilation`] (or read back by [`Self::readopt`]).
    dilation: u32,
    /// Release of the Firecracker process (`v1.18.0`). Stamped on
    /// every snapshot this VM writes. A live fork is restored with it.
    firecracker_version: String,
    /// Token the guest agent is checking now. `None` while the agent
    /// is open. A fork copies it because the child's RAM still has it.
    agent_token: Option<String>,
}

impl FcVm {
    /// Stage, spawn and configure a microVM. The guest is **not**
    /// running yet — [`FcVm::start`] issues `InstanceStart`.
    ///
    /// `tap` is the device `config.net` names, taken by value because
    /// handing it to Firecracker is destructive: the VM's uid is only
    /// known here, and the TAP has to be given to that uid and released
    /// before Firecracker's `PUT /network-interfaces` opens it. From
    /// then on k7d owns the device but not its descriptor, and the
    /// [`FcVm`] holds it so a failed boot deletes it.
    pub fn create(
        config: &FcConfig,
        tap: Option<crate::network::TapDevice>,
    ) -> Result<Self, FcError> {
        let bins = versions::resolve_default()?;
        let mut vm = Self::spawn_unconfigured(config, tap, None, &bins)?;
        // From here on every failure must go through `vm`'s Drop, so
        // configuration errors tear the process and chroot down instead
        // of leaking a jailed Firecracker with no owner.
        vm.configure(config)?;
        Ok(vm)
    }

    /// Stage the chroot and start the jailed VMM with nothing configured
    /// — the state both a boot ([`Self::configure`]) and a
    /// `LoadSnapshot` ([`Self::spawn_child`]) start from.
    ///
    /// `restore` is the point the jail is staged around, when there is
    /// one. Under the split it has to be known *here* rather than in a
    /// later `stage_from_point`, because the staging is `fc.spawn`'s and
    /// a second verb per child is a round trip the fork path does not
    /// have today (`fc.*` verbs: "fork stays free of round trips").
    fn spawn_unconfigured(
        config: &FcConfig,
        tap: Option<crate::network::TapDevice>,
        restore: Option<&Restore<'_>>,
        bins: &versions::FirecrackerPair,
    ) -> Result<Self, FcError> {
        if crate::broker::client::is_split() {
            return Self::spawn_brokered(config, tap, restore, bins);
        }
        let fc_binary = &bins.firecracker;
        let jailer_binary = &bins.jailer;
        let exec_name = spawn::exec_file_name(fc_binary)?;
        let base = stage::chroot_base();
        std::fs::create_dir_all(&base).map_err(|e| FcError::Stage {
            path: base.clone(),
            message: format!("create jailer chroot base: {e}"),
        })?;

        // Drop order on an `Err` below is the whole argument for the
        // jail's integrity: `spawn`'s reaper is a local of `spawn`, so
        // it runs (kills and verifies the orphan Firecracker, removes
        // its cgroup) before `spawn` returns; only then do `chroot`
        // (declared second, dropped first — `remove_dir_all`) and `uid`
        // (dropped last — back to the allocator) unwind. Neither may be
        // released while a process still runs as `uid` in `chroot`
        // (bug-candidates #51 / #32). Declared here, before `spawn`, on
        // purpose.
        let uid = UidLease::acquire()?;
        let chroot = stage::stage(
            &base,
            &exec_name,
            &config.vm_id,
            &config.kernel,
            config.initrd.as_deref(),
            uid.uid(),
        )?;

        let spawned = spawn::spawn(
            &spawn::JailerArgs {
                vm_id: &config.vm_id,
                exec_file: fc_binary,
                jailer: jailer_binary,
                chroot_base: &base,
                uid: uid.uid(),
                memory_mb: config.memory_mb,
                cpu_quota_us: config.cpu_quota_us,
                cpu_period_us: config.cpu_period_us,
                netns: tap
                    .as_ref()
                    .and_then(crate::network::TapDevice::netns_path)
                    .as_deref(),
                pci: config.pci,
            },
            &chroot,
        )?;

        let pidfd = match crate::seqmsg::pidfd_open(spawned.pid) {
            Ok(fd) => fd,
            Err(e) => {
                kill_and_wait(spawned.pid);
                remove_cgroup(&spawned.cgroup_dir);
                return Err(FcError::Config {
                    message: format!("pidfd_open on firecracker {}: {e}", spawned.pid),
                });
            }
        };
        let jail = Jail::Local {
            chroot,
            cgroup_dir: spawned.cgroup_dir,
            uid,
            pidfd,
        };
        let mut vm = Self::from_jail(config, jail, spawned.pid, tap, &bins.version);
        if let Some(restore) = restore {
            vm.stage_from_point(restore.point)?;
        }
        Ok(vm)
    }

    fn from_jail(
        config: &FcConfig,
        jail: Jail,
        pid: u32,
        tap: Option<crate::network::TapDevice>,
        firecracker_version: &str,
    ) -> Self {
        Self {
            vm_id: config.vm_id.clone(),
            pid,
            api: FcApi::new(&jail.api_socket()),
            agent_uds: jail.vsock_uds(),
            paused: false,
            config: config.clone(),
            fills: 0,
            point: None,
            points_taken: 0,
            needs_full: false,
            point_reused: false,
            loaded_from: None,
            jail,
            disks: Vec::new(),
            tap,
            dilation: 1,
            firecracker_version: firecracker_version.to_string(),
            agent_token: None,
        }
    }

    /// Remember `token` and publish it for this VM's vsock UDS.
    ///
    /// The next [`AgentClient::connect_fc_uds`] on the published path
    /// presents it. A `/proc` magic link is not published: the daemon
    /// dials that from the in-memory copy.
    pub(crate) fn note_agent_token(&mut self, token: &str) -> Result<(), FcError> {
        crate::api::write_fc_agent_token_file(&self.agent_uds(), token).map_err(|e| {
            FcError::Config {
                message: format!("write agent token for {}: {e}", self.vm_id),
            }
        })?;
        self.agent_token = Some(token.to_string());
        Ok(())
    }

    /// Token the guest agent is checking, if it requires one.
    #[must_use]
    pub fn agent_token(&self) -> Option<&str> {
        self.agent_token.as_deref()
    }

    /// The same jail, staged by the node broker (privilege separation).
    ///
    /// One verb. Everything the jail needs to contain is named in it —
    /// the images by registered index, the point by the id of the jail
    /// that holds it — so a fork child costs exactly the round trip a
    /// boot costs and not one more.
    fn spawn_brokered(
        config: &FcConfig,
        tap: Option<crate::network::TapDevice>,
        restore: Option<&Restore<'_>>,
        bins: &versions::FirecrackerPair,
    ) -> Result<Self, FcError> {
        use crate::broker::{client, FcRestore, ImageRef, Verb};

        let vm_id = &config.vm_id;
        let brokered = |e: std::io::Error| FcError::Stage {
            path: PathBuf::from(vm_id),
            message: format!("node broker: {e}"),
        };
        let index = |path: &Path, writable: bool| -> Result<u16, FcError> {
            // A path the shim already registered has an index without a
            // round trip; the VM broker's own images take one each,
            // which only the boot and resume paths pay.
            if let Some((owner, idx)) = client::pinned_as(client::Pin::Block, path) {
                if owner == *vm_id {
                    return Ok(idx);
                }
            }
            client::fc_register_disk(vm_id, path, writable).map_err(brokered)
        };

        let (images, restore_from) = match restore {
            // A child's read-only images and guest pair are its
            // parent's by definition, and the node broker still holds
            // the parent's jail — so it links them from there and
            // nothing about them crosses.
            Some(Restore {
                source_vm_id: Some(source),
                point,
            }) => (
                Vec::new(),
                Some(FcRestore::Point {
                    source_vm_id: (*source).to_string(),
                    generation: point.index,
                    shared: config.share_load_mem,
                }),
            ),
            // Resume from an exported directory: there is no live jail
            // to inherit from, so every file is named and validated.
            Some(Restore {
                source_vm_id: None,
                point,
            }) => {
                let mut disks = Vec::with_capacity(point.disks.len());
                for (drive_idx, clone) in &point.disks {
                    let drive = config
                        .drives
                        .get(*drive_idx)
                        .ok_or_else(|| FcError::Config {
                            message: format!(
                            "point has a clone for drive {drive_idx}, which VM {vm_id} does not \
                             have"
                        ),
                        })?;
                    disks.push(crate::broker::FcRestoreDisk {
                        device_idx: index(clone, false)?,
                        name: drive.name.clone(),
                    });
                }
                (
                    read_only_images(config, &index)?,
                    Some(FcRestore::Exported {
                        vmstate_idx: index(&point.vmstate, false)?,
                        mem_idx: index(&point.restore_mem, false)?,
                        disks,
                    }),
                )
            }
            None => {
                let mut images = read_only_images(config, &index)?;
                for drive in config.drives.iter().filter(|d| !d.read_only) {
                    images.push(ImageRef::ReadWrite {
                        device_idx: index(&drive.host_path, true)?,
                        name: drive.name.clone(),
                    });
                }
                (images, None)
            }
        };

        let spawned = client::fc_spawn(&Verb::FcSpawn {
            vm_id: vm_id.clone(),
            vcpus: config.vcpus,
            memory_mb: config.memory_mb,
            cpu: match (config.cpu_quota_us, config.cpu_period_us) {
                (Some(q), Some(p)) => Some((q, p)),
                _ => None,
            },
            tap: config.net.is_some(),
            tap_of: tap.as_ref().and_then(crate::network::TapDevice::broker_ref),
            images,
            restore_from,
            pci: config.pci,
            firecracker_version: Some(bins.version.clone()),
        })
        .map_err(brokered)?;

        let jail = Jail::Brokered {
            vm_id: vm_id.clone(),
            uid: spawned.uid,
            pidfd: spawned.pidfd,
            dir: spawned.dir,
            vm_dir: spawned.vm_dir,
        };
        let mut vm = Self::from_jail(config, jail, spawned.pid, tap, &bins.version);
        if restore.is_some() {
            // What `stage_from_point` records on the local path: the
            // node broker reflinked `load.mem` into the VM broker's own
            // `snap/` and repointed the writable drives at the jail's
            // own clones.
            vm.loaded_from = Some(vm.jail.own_snap().join("load.mem"));
            for drive in vm.config.drives.iter_mut().filter(|d| !d.read_only) {
                drive.host_path = vm.jail.disk_path(&drive.name);
            }
        }
        Ok(vm)
    }

    /// Rebuild an [`FcVm`] around a jailed Firecracker a previous VM
    /// broker started and the node broker kept back (`K7D_VM_BROKER_RESTART`,
    /// §9.3). Nothing is created here; the process, the chroot, the
    /// uid lease, the TAP and the cgroup all exist and are the node
    /// broker's, exactly as after `fc.spawn`.
    ///
    /// The record says what the jail *contains*; the VMM says what it
    /// was *configured with* (`GET /vm/config`: boot args, machine
    /// config, drives in guest order) and what state it is in (`GET /`).
    /// The two are joined on the drive name and every disagreement is
    /// an error — a VM this process cannot describe exactly is one it
    /// must not hand a shim.
    ///
    /// `tap` is the mirror of the VM's TAP when the record says it has
    /// one ([`crate::network::ClusterNetwork::adopt_tap`]).
    ///
    /// What is recovered from the VM broker's own `snap/`: the point
    /// counter (from the highest `vmstate-N`), the latest point when its
    /// files are all there, the fill counter (from the drive names), and
    /// `load.mem` for a jail that was restored. What is **not**: a
    /// point whose files are incomplete — the next point starts clean
    /// from `base.mem`, which is still exactly the last Diff applied.
    pub fn readopt(
        held: crate::broker::client::HeldJail,
        tap: Option<crate::network::TapDevice>,
    ) -> Result<Self, FcError> {
        let crate::broker::client::HeldJail { record, pidfd, dir } = held;
        let vm_id = record.vm_id.clone();
        let config_err = |message: String| readopt_err(&vm_id, message);
        if record.tap != tap.is_some() {
            return Err(config_err(format!(
                "the jail {} a TAP and the caller {} one",
                if record.tap { "has" } else { "has not" },
                if tap.is_some() {
                    "brought"
                } else {
                    "brought none"
                },
            )));
        }
        let jail = Jail::Brokered {
            vm_id: vm_id.clone(),
            uid: record.uid,
            pidfd,
            dir,
            vm_dir: PathBuf::from(&record.vm_dir),
        };
        if !jail.alive() {
            return Err(config_err(format!(
                "firecracker pid {} is not running",
                record.pid
            )));
        }
        let api = FcApi::new(&jail.api_socket());
        let info = api.instance_info()?;
        let paused = match info.state.as_str() {
            "Running" => false,
            "Paused" => true,
            other => {
                return Err(config_err(format!(
                    "the VMM reports state {other:?} — nothing booted is there to adopt"
                )))
            }
        };
        let seen = api.vm_config()?;
        if seen.machine_config.vcpu_count != record.vcpus
            || seen.machine_config.mem_size_mib != record.memory_mb
        {
            return Err(config_err(format!(
                "the jail was spawned with {} vCPU / {} MiB but the VMM reports {} / {}",
                record.vcpus,
                record.memory_mb,
                seen.machine_config.vcpu_count,
                seen.machine_config.mem_size_mib
            )));
        }

        let drives = Self::readopt_drives(&record, seen.drives.unwrap_or_default(), &jail)?;
        let net = Self::readopt_net(
            &vm_id,
            tap.as_ref(),
            seen.network_interfaces.unwrap_or_default().first(),
        )?;

        // `d<i>-fill<n>`: the highest `n` is how many fills there were.
        let fills = drives
            .iter()
            .filter_map(|d| d.name.rsplit_once("-fill")?.1.parse::<u32>().ok())
            .max()
            .unwrap_or(0);

        let config = FcConfig {
            vm_id: vm_id.clone(),
            memory_mb: record.memory_mb,
            vcpus: record.vcpus,
            kernel: PathBuf::from(&record.kernel),
            initrd: record.initrd.as_ref().map(PathBuf::from),
            cmdline: seen.boot_source.boot_args,
            cpu_quota_us: record.cpu.map(|(q, _)| q),
            cpu_period_us: record.cpu.map(|(_, p)| p),
            drives,
            net,
            track_dirty_pages: seen.machine_config.track_dirty_pages,
            // Not in the jail record: a re-adopted VM's later children
            // go back to one reflink each.
            share_load_mem: false,
            pci: record.pci,
        };
        let version = Self::adopted_version(record.firecracker_version.as_ref(), record.pid)?;
        let mut vm = Self::from_jail(&config, jail, record.pid, tap, &version);
        vm.paused = paused;
        vm.fills = fills;
        vm.dilation = vm.read_dilation()?;
        vm.recover_snap(record.restored_from.is_some())?;
        log::info!(
            "fc: re-adopted {vm_id} (pid {}, uid {}, {} vCPU, {} MiB, {} drive(s), {}, {}, \
             points {}, fills {fills})",
            record.pid,
            record.uid,
            config.vcpus,
            config.memory_mb,
            config.drives.len(),
            if config.net.is_some() {
                "networked"
            } else {
                "no network"
            },
            if paused { "paused" } else { "running" },
            vm.points_taken
        );
        Ok(vm)
    }

    /// The version this jail was spawned with. A record written before
    /// the field existed falls back to hashing the live process.
    fn adopted_version(stored: Option<&String>, pid: u32) -> Result<String, FcError> {
        match stored {
            Some(v) if !v.is_empty() => Ok(v.clone()),
            _ => versions::version_of_pid(pid),
        }
    }

    /// What the previous VM broker left in this VM's own `snap/`: the
    /// `load.mem` a restored jail booted from, and the points taken.
    fn recover_snap(&mut self, restored: bool) -> Result<(), FcError> {
        let own = self.jail.own_snap();
        if restored {
            let load = own.join("load.mem");
            if !load.exists() {
                return Err(readopt_err(
                    &self.vm_id,
                    format!("the jail was restored but {} is gone", load.display()),
                ));
            }
            self.loaded_from = Some(load);
        }
        self.recover_point(&own)
    }

    /// The drive list of a re-adopted VM: guest device order is the
    /// VMM's (`GET /vm/config`), host paths are the jail's, joined on
    /// the drive name. Every disagreement is an error.
    fn readopt_drives(
        record: &crate::broker::FcJailRecord,
        seen: Vec<api::DriveView>,
        jail: &Jail,
    ) -> Result<Vec<FcDrive>, FcError> {
        let config_err = |message: String| readopt_err(&record.vm_id, message);
        let real_vm_dir = Path::new(&record.vm_dir);
        let mut drives = Vec::new();
        for (index, view) in seen.into_iter().enumerate() {
            if view.drive_id != drive_id(index) {
                return Err(config_err(format!(
                    "drive {index} is {:?}, want {:?} — the VMM's drive order is not k7d's",
                    view.drive_id,
                    drive_id(index)
                )));
            }
            let not_a_jail_file = || {
                config_err(format!(
                    "drive {index} is backed by {:?}, not a file under img/ or disk/",
                    view.path_on_host
                ))
            };
            let (subdir, name) = view
                .path_on_host
                .trim_start_matches('/')
                .split_once('/')
                .ok_or_else(not_a_jail_file)?;
            let expect_ro = match subdir {
                stage::IMG_SUBDIR => true,
                stage::DISK_SUBDIR => false,
                _ => return Err(not_a_jail_file()),
            };
            let jailed = record
                .drives
                .iter()
                .find(|d| d.name == name && d.read_only == expect_ro)
                .ok_or_else(|| {
                    config_err(format!(
                        "the VMM has drive {index} at {:?} but the jail holds no such file",
                        view.path_on_host
                    ))
                })?;
            if view.is_read_only != jailed.read_only {
                return Err(config_err(format!(
                    "drive {index} ({name}) is read_only={} to the VMM and {} in the jail",
                    view.is_read_only, jailed.read_only
                )));
            }
            let host = Path::new(&jailed.host_path);
            // A clone the jail made for a restored VM is under `<vm_dir>`,
            // which this process reaches through the descriptor only.
            let host_path = if host.starts_with(real_vm_dir) {
                jail.disk_path(name)
            } else {
                host.to_path_buf()
            };
            drives.push(FcDrive {
                name: name.to_string(),
                host_path,
                read_only: jailed.read_only,
            });
        }
        Ok(drives)
    }

    /// The network of a re-adopted VM: the TAP slot the caller rebuilt
    /// and the interface the VMM reports must name the same device.
    fn readopt_net(
        vm_id: &str,
        tap: Option<&crate::network::TapDevice>,
        seen: Option<&api::NetworkInterfaceView>,
    ) -> Result<Option<FcNet>, FcError> {
        match (tap, seen) {
            (Some(tap), Some(iface)) => {
                if iface.host_dev_name != tap.name() {
                    return Err(readopt_err(
                        vm_id,
                        format!(
                            "the VMM opened TAP {:?} but the bridge slot names {:?}",
                            iface.host_dev_name,
                            tap.name()
                        ),
                    ));
                }
                Ok(Some(FcNet {
                    host_dev_name: tap.name().to_string(),
                    guest_mac: tap.mac(),
                }))
            }
            (None, None) => Ok(None),
            (Some(_), None) => Err(readopt_err(
                vm_id,
                "the jail has a TAP but the VMM has no network interface".to_string(),
            )),
            (None, Some(iface)) => Err(readopt_err(
                vm_id,
                format!(
                    "the VMM has network interface {:?} but the jail has no TAP",
                    iface.host_dev_name
                ),
            )),
        }
    }

    /// Seed the point counter and the newest whole point from what the
    /// previous VM broker left in `snap/`, and remove the rest.
    fn recover_point(&mut self, own: &Path) -> Result<(), FcError> {
        let mut taken = Vec::new();
        for (name, _) in point_files(own)? {
            if let Some(n) = name.strip_prefix("vmstate-").and_then(|n| n.parse().ok()) {
                taken.push(n);
            }
        }
        taken.sort_unstable();
        let Some(&latest) = taken.last() else {
            return Ok(());
        };
        self.points_taken = latest;
        for n in taken.into_iter().rev() {
            self.point = self.read_point(own, n)?;
            if self.point.is_some() {
                break;
            }
        }
        let kept = self.point.as_ref().map_or(0, |p| p.index);
        if kept != latest {
            self.needs_full = true;
            log::warn!(
                "fc: {} point {latest} is incomplete in {}; keeping point {kept} (0 is none), and \
                 the next point is Full",
                self.vm_id,
                own.display()
            );
        }
        // `vmstate-<latest>` stays until the next point is whole: it is what
        // tells another restart that a Full point is due.
        remove_other_points(own, kept, latest)
    }

    /// Point `n` in `own`, or `None` when a file of it is missing.
    fn read_point(&self, own: &Path, n: u32) -> Result<Option<Point>, FcError> {
        let vmstate = own.join(format!("vmstate-{n}"));
        let restore_mem = own.join(format!("restore-{n}.mem"));
        let disks: Vec<(usize, PathBuf)> = self
            .config
            .drives
            .iter()
            .enumerate()
            .filter(|(_, d)| !d.read_only)
            .map(|(i, d)| (i, own.join(format!("disk-{n}-{}", d.name))))
            .collect();
        // Written last, so a point with this record has everything else.
        let Some(dilation) = read_point_dilation(own, n)? else {
            return Ok(None);
        };
        if !restore_mem.exists() || !disks.iter().all(|(_, p)| p.exists()) {
            return Ok(None);
        }
        let captured_unix_ns = mtime_unix_ns(&vmstate)?;
        Ok(Some(Point {
            index: n,
            vmstate,
            restore_mem,
            disks,
            diff_bytes: 0,
            dilation,
            captured_unix_ns,
        }))
    }

    /// Kernel command line the guest booted with.
    #[must_use]
    pub fn cmdline(&self) -> &str {
        &self.config.cmdline
    }

    /// `(guest device index, drive)` of every writable block device.
    pub fn writable_drives(&self) -> impl Iterator<Item = (usize, &FcDrive)> {
        self.config
            .drives
            .iter()
            .enumerate()
            .filter(|(_, d)| !d.read_only)
    }

    fn configure(&mut self, config: &FcConfig) -> Result<(), FcError> {
        if config.pci && config.cmdline.split_whitespace().any(|t| t == "pci=off") {
            return Err(FcError::Config {
                message: format!(
                    "VM {} asks for the PCI transport but its cmdline carries pci=off, which \
                     leaves the guest no bus to find its devices on: {}",
                    config.vm_id, config.cmdline
                ),
            });
        }
        self.api.put_machine_config(&api::MachineConfig {
            vcpu_count: config.vcpus,
            mem_size_mib: config.memory_mb,
            track_dirty_pages: config.track_dirty_pages,
        })?;
        self.api.put_boot_source(&api::BootSource {
            kernel_image_path: format!("/{CHROOT_KERNEL_NAME}"),
            initrd_path: config
                .initrd
                .as_ref()
                .map(|_| format!("/{CHROOT_INITRD_NAME}")),
            boot_args: config.cmdline.clone(),
        })?;
        self.api.put_vsock(&api::VsockDevice {
            guest_cid: FC_GUEST_CID,
            uds_path: CHROOT_VSOCK_UDS.to_string(),
        })?;
        // Declared in `config.drives` order, which is guest device
        // order: Firecracker hands the guest one virtio-mmio device per
        // drive in the order it received them, and the guest kernel
        // names them `/dev/vda`, `/dev/vdb`, … in that order.
        for (index, drive) in config.drives.iter().enumerate() {
            let path_on_host = self.jail.declare(drive)?;
            self.api.put_drive(&api::Drive {
                drive_id: drive_id(index),
                path_on_host,
                is_root_device: false,
                is_read_only: drive.read_only,
                cache_type: api::CACHE_TYPE_UNSAFE,
                io_engine: api::IO_ENGINE_SYNC,
            })?;
        }
        if let Some(ref net) = config.net {
            // Hand the device over before Firecracker asks for it.
            // `PUT /network-interfaces` opens the TAP immediately, as
            // the jailed uid: without TUNSETOWNER that `TUNSETIFF` is
            // EPERM (no CAP_NET_ADMIN in the jail), and with k7d still
            // holding the single-queue fd it would be EBUSY.
            let uid = self.jail.uid();
            if let Some(ref mut tap) = self.tap {
                tap.detach_for_vmm(uid).map_err(|e| FcError::Config {
                    message: format!("release TAP {} to Firecracker: {e}", tap.name()),
                })?;
            }
            self.api.put_network_interface(&api::NetworkInterface {
                iface_id: NET_IFACE_ID.to_string(),
                host_dev_name: net.host_dev_name.clone(),
                guest_mac: format_mac(net.guest_mac),
            })?;
        }
        Ok(())
    }

    /// Take ownership of the writable disks attached to this VM, so
    /// their images live exactly as long as the guest writing to them.
    pub fn adopt_disks(&mut self, disks: Vec<FcDisk>) {
        self.disks.extend(disks);
    }

    /// The VM's TAP, when it has one.
    #[must_use]
    pub fn tap(&self) -> Option<&crate::network::TapDevice> {
        self.tap.as_ref()
    }

    /// The TAP was moved into `netns`. [`Drop`] for the device deletes
    /// the persistent link there.
    pub fn note_tap_relocated(&mut self, netns: &std::path::Path) {
        if let Some(tap) = &mut self.tap {
            tap.note_relocated(netns);
        }
    }

    /// The replacement rollback VM owns this TAP's name. Dropping this
    /// VM must not delete that link or send `net.tap_destroy` for the
    /// slot the replacement now holds.
    pub fn disarm_tap(&mut self) {
        if let Some(tap) = &mut self.tap {
            tap.disarm();
        }
    }

    /// Repoint the `index`-th block device at `host_path` on the
    /// running VM (`PATCH /drives`).
    ///
    /// This is how a post-boot image reaches a Firecracker guest. The
    /// native backend fills the slot's backing file in place through
    /// the fd its block backend opened at boot; k7d cannot reach into
    /// another process's fd table, and Firecracker's answer is to
    /// re-open a path instead. Read-only by construction: the drive
    /// being repointed is an image slot, and a writable disk whose
    /// backing file changed underneath a running guest would be a
    /// corrupt filesystem, not a feature.
    pub fn update_drive(&mut self, index: usize, host_path: &Path) -> Result<(), FcError> {
        let drive = self
            .config
            .drives
            .get(index)
            .ok_or_else(|| FcError::Config {
                message: format!(
                    "no drive at index {index} on VM {} (it has {})",
                    self.vm_id,
                    self.config.drives.len()
                ),
            })?;
        if !drive.read_only {
            return Err(FcError::Config {
                message: format!(
                    "drive {} of VM {} is writable — repointing it under a running \
                     guest would leave the guest's page cache describing a filesystem \
                     that is no longer there",
                    drive_id(index),
                    self.vm_id
                ),
            });
        }
        // A fresh name every time: Firecracker still holds the previous
        // file open until the PATCH lands, and linking onto a path it
        // has open would swap the bytes under it.
        self.fills += 1;
        let name = format!("{}-fill{}", drive_id(index), self.fills);
        // The link the new one replaces goes only after the `PATCH`
        // lands: Firecracker still has the previous file open until
        // then, and the guest would be left reading a file with no name
        // if the staging had failed in between.
        let previous = self.config.drives[index].name.clone();
        let staged = self.jail.refill(&name, host_path, &previous)?;
        self.api.patch_drive(&drive_id(index), &staged)?;
        self.config.drives[index] = FcDrive {
            name,
            host_path: host_path.to_path_buf(),
            read_only: true,
        };
        Ok(())
    }

    /// Number of block devices declared on this VM.
    #[must_use]
    pub fn drive_count(&self) -> usize {
        self.config.drives.len()
    }

    /// Named persistent data disks attached to this VM, in declaration
    /// order. Scratch / docker-graph images are not included.
    #[must_use]
    pub fn data_disks(&self) -> Vec<&crate::disks::DataDisk> {
        self.disks
            .iter()
            .filter_map(|d| match d {
                FcDisk::Data(d) => Some(d),
                FcDisk::Scratch(_) => None,
            })
            .collect()
    }

    /// Console text Firecracker (and the jailer) wrote to
    /// [`spawn::STDERR_FILE`]. An empty file is a successful empty dump.
    pub fn serial_output(&self) -> Result<String, FcError> {
        // Created by whoever staged the jail, before the jailer ran, so
        // it is root-owned `0644` and the VM broker reaches it through
        // the `<vm_dir>` descriptor like everything else in there.
        let path = self.jail.root().join(spawn::STDERR_FILE);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Err(e) => Err(FcError::Stage {
                path,
                message: format!("read serial: {e}"),
            }),
        }
    }

    /// Host path currently backing the `index`-th block device.
    #[must_use]
    pub fn drive_host_path(&self, index: usize) -> Option<&Path> {
        self.config.drives.get(index).map(|d| d.host_path.as_path())
    }

    /// Boot the guest (`PUT /actions InstanceStart`).
    pub fn start(&mut self) -> Result<(), FcError> {
        self.api.instance_start()?;
        self.paused = false;
        Ok(())
    }

    /// Pause the guest (`PATCH /vm {state: Paused}`).
    pub fn pause(&mut self) -> Result<(), FcError> {
        self.api.set_vm_state("Paused")?;
        self.paused = true;
        Ok(())
    }

    /// Resume a paused guest (`PATCH /vm {state: Resumed}`).
    pub fn resume(&mut self) -> Result<(), FcError> {
        self.api.set_vm_state("Resumed")?;
        self.paused = false;
        Ok(())
    }

    /// Whether the last state change was a pause.
    #[must_use]
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Time dilation factor now: guest time runs this many times faster
    /// than wall time.
    #[must_use]
    pub fn dilation(&self) -> u32 {
        self.dilation
    }

    /// Change this **paused** VM's dilation factor in place, through a
    /// copy of the jailed VMM's VM fd ([`take_vm_fd`]) and the carried
    /// KVM patch's foreign-caller attribute. Firecracker itself is never
    /// asked: it has no clock API and does not need one.
    ///
    /// Same semantics as the native live set: the slope changes and the
    /// clock does not jump, and a runnable vCPU is the kernel's `EBUSY`.
    /// The fd is dropped before this returns, so nothing here outlives
    /// the VMM or pins the kvm module.
    pub fn set_dilation(&mut self, factor: u32) -> Result<(), FcError> {
        if !self.paused {
            return Err(FcError::Config {
                message: format!(
                    "set_dilation x{factor} on {}: pause it first — a live factor change \
                     needs every vCPU paused",
                    self.vm_id
                ),
            });
        }
        let fd = self.jail.vm_fd(self.pid)?;
        crate::vm::set_dilation_foreign(&fd, factor).map_err(|reason| FcError::Config {
            message: format!("set_dilation x{factor} on {}: {reason}", self.vm_id),
        })?;
        self.dilation = factor;
        Ok(())
    }

    /// [`Self::set_dilation`] on a running VM: pause, set, resume. The
    /// resume runs on the error path too. A fresh boot has no hook
    /// before its first vCPU entry, so this is how a Firecracker VM
    /// created with a factor gets it: the boot itself runs at x1.
    pub fn dilate_running(&mut self, factor: u32) -> Result<(), FcError> {
        self.pause()?;
        let set = self.set_dilation(factor);
        let resumed = self.resume();
        set.and(resumed)
    }

    /// Copies of the jailed VMM's KVM VM and vCPU fds, for one warp.
    /// Taking them does not need the VM paused — only using them does —
    /// so [`warp_clock_lockstep`] takes them before the pause and keeps
    /// the node broker's round trips out of the paused window.
    pub fn kvm_fds(&self) -> Result<KvmFds, FcError> {
        Ok(KvmFds {
            vm: self.jail.vm_fd(self.pid)?,
            vcpus: self.jail.vcpu_fds(self.pid, self.config.vcpus)?,
        })
    }

    /// Advance this **paused** VM's guest-visible clock by `delta`, in
    /// place: the native warp ([`crate::vm::Vm::warp_clock`]) on `fds`
    /// ([`Self::kvm_fds`], [`crate::vm::warp_clock_foreign`]).
    /// Firecracker is not asked, and its vCPU threads, devices and vsock
    /// connections are untouched — only the clock and the TSC move.
    ///
    /// A vCPU that is not paused is the kernel's `EBUSY`, so a pause that
    /// did not land is a loud failure and never a warp of a running guest.
    pub fn warp_clock(&self, fds: &KvmFds, delta: Duration) -> Result<(), FcError> {
        let failed = |message: String| FcError::Config {
            message: format!("warp_clock +{delta:?} on {}: {message}", self.vm_id),
        };
        if !self.paused {
            return Err(failed(
                "pause it first — a warp needs every vCPU paused".to_string(),
            ));
        }
        crate::vm::warp_clock_foreign(&fds.vm, &fds.vcpus, delta).map_err(|e| failed(e.to_string()))
    }

    /// Finish a dilated `clock_realtime` load, still paused: Firecracker
    /// moved kvmclock on by the host's gap since `captured_unix_ns`, but a
    /// guest at factor N spends N× that at rest — a paused dilated VM's
    /// kvmclock runs N× too, and a native restore adds `gap × N`
    /// (`fork::restore_kvmclock`). Adds the missing `(N − 1) × gap`, so a
    /// Firecracker fork lands on its source's reading as a native one
    /// does.
    fn scale_rest_gap(&self, captured_unix_ns: u64, dilation: u32) -> Result<(), FcError> {
        let failed = |message: String| FcError::Config {
            message: format!(
                "scale the at-rest gap of {} by x{dilation}: {message}",
                self.vm_id
            ),
        };
        if !self.paused {
            return Err(failed("the VM must still be paused".to_string()));
        }
        if captured_unix_ns == 0 {
            log::warn!(
                "fc: {} has no capture time; its at-rest gap stays x1 under dilation x{dilation}",
                self.vm_id
            );
            return Ok(());
        }
        let gap_ns = unix_ns().saturating_sub(captured_unix_ns);
        let extra =
            Duration::from_nanos(gap_ns.saturating_mul(u64::from(dilation.saturating_sub(1))));
        if extra.is_zero() {
            return Ok(());
        }
        let vm_fd = self.jail.vm_fd(self.pid)?;
        crate::vm::advance_kvmclock_foreign(&vm_fd, extra).map_err(|e| failed(e.to_string()))?;
        log::info!(
            "fc: {} at-rest gap {:?} scaled x{dilation} (+{extra:?} guest time)",
            self.vm_id,
            Duration::from_nanos(gap_ns)
        );
        Ok(())
    }

    /// The factor KVM holds for this VM, for a VM broker that did not
    /// set it ([`Self::readopt`]).
    fn read_dilation(&self) -> Result<u32, FcError> {
        let unreadable = |reason: String| readopt_err(&self.vm_id, format!("dilation: {reason}"));
        if !crate::vm::host_dilation_foreign().map_err(unreadable)? {
            return Ok(1);
        }
        let fd = self.jail.vm_fd(self.pid)?;
        crate::vm::dilation_foreign(&fd).map_err(unreadable)
    }

    /// Whether the VMM process is alive and reports a running instance.
    #[must_use]
    pub fn is_running(&self) -> bool {
        if !self.jail.alive() {
            return false;
        }
        self.api
            .instance_info()
            .is_ok_and(|info| info.state == "Running")
    }

    /// Kill the VMM. Idempotent.
    ///
    /// Unsplit the chroot and the uid survive until drop. Under the
    /// split they do not: `fc.kill` is one verb and the node broker's
    /// teardown order (process, cgroup, chroot, uid) is the same one
    /// `Drop for FcVm` runs, so splitting it into two verbs would buy
    /// nothing but a window where a uid is leased to a dead VM.
    pub fn stop(&mut self) {
        self.jail.kill(self.pid);
    }

    /// Guest RAM in MiB.
    #[must_use]
    pub fn memory_mb(&self) -> u64 {
        self.config.memory_mb
    }

    /// vCPU count.
    #[must_use]
    pub fn vcpu_count(&self) -> u32 {
        self.config.vcpus
    }

    /// Host pid of the jailed Firecracker process.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// VM identity.
    #[must_use]
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    /// Host path of the vsock UDS the agent is reached through, as
    /// **another** process must name it.
    ///
    /// This is what `AgentEndpoint::FcUds` publishes and the shim
    /// dials. Not the string this process uses — see
    /// [`Jail::published_vm_dir`].
    #[must_use]
    pub fn agent_uds(&self) -> PathBuf {
        self.jail
            .published_vm_dir()
            .join("root")
            .join(CHROOT_VSOCK_UDS.trim_start_matches('/'))
    }

    /// The same socket as **this** process names it — a magic link
    /// into its own fd table under the split, which no other process
    /// can use and which is the only name uid `k7d` can open.
    #[must_use]
    pub fn own_agent_uds(&self) -> &Path {
        &self.agent_uds
    }

    /// Chroot Firecracker sees as `/`, named for another process.
    #[must_use]
    pub fn chroot_root(&self) -> PathBuf {
        self.jail.published_vm_dir().join("root")
    }

    /// Unprivileged uid (and gid) the jailer dropped Firecracker to.
    #[must_use]
    pub fn uid(&self) -> u32 {
        self.jail.uid()
    }

    /// cgroup v2 directory the jailer put the process in, when this
    /// process is the one that can see it.
    ///
    /// `None` under the split: `/sys/fs/cgroup/k7d` is root-only and
    /// the node broker keeps the path, which is the point.
    #[must_use]
    pub fn cgroup_dir(&self) -> Option<&Path> {
        match &self.jail {
            Jail::Local { cgroup_dir, .. } => Some(cgroup_dir),
            Jail::Brokered { .. } => None,
        }
    }

    /// Connect to the guest agent through Firecracker's vsock UDS.
    pub fn connect_agent(&self, timeout: Duration) -> Result<AgentClient, FcError> {
        AgentClient::connect_fc_uds(&self.agent_uds, AGENT_VSOCK_PORT, timeout).map_err(|e| {
            FcError::Agent {
                path: self.agent_uds.clone(),
                message: e.to_string(),
            }
        })
    }

    /// Non-reclaimable private RAM of the VMM process, in bytes.
    ///
    /// `Private_Dirty` from `smaps_rollup` — the figure we pick
    /// for FC tree-budget accounting, since k7d has no dirty bitmap of
    /// its own on this path.
    ///
    /// `smaps_rollup` is `0400` and owned by the jail uid, so under the
    /// split this reads 0 and the tree accounting falls back to the
    /// point's Diff bytes, which it already prefers. Adding a verb for
    /// it would mean `CAP_SYS_PTRACE` on a hot accounting path for a
    /// number nothing decides on.
    #[must_use]
    pub fn private_dirty_bytes(&self) -> u64 {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{}/smaps_rollup", self.pid)) else {
            return 0;
        };
        text.lines()
            .find_map(|l| l.strip_prefix("Private_Dirty:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|kb| kb.parse::<u64>().ok())
            .map_or(0, |kb| kb * 1024)
    }

    // --- Snapshot points and forks ---

    /// Take a snapshot point in the configured [`ForkSnapshot`] mode:
    /// pause → `PUT /snapshot/create` → materialise `base.mem` →
    /// `restore-N.mem` = `FICLONE(base.mem)` → clone the writable disks
    /// → resume. What children and rollbacks load from.
    ///
    /// Idempotent in the only sense that matters: a `Diff` that turns
    /// out empty (nothing dirtied since the last point) leaves the
    /// existing point in place and reports `wrote: false`.
    pub fn prepare_fork_source(&mut self) -> Result<PointReport, FcError> {
        let mode = snapshot::fork_mode()?;
        self.take_point(mode)
    }

    /// `restore-N.mem` of the current point, if one was taken.
    #[must_use]
    pub fn restore_mem(&self) -> Option<&Path> {
        self.point.as_ref().map(|p| p.restore_mem.as_path())
    }

    /// The `load.mem` this VM was `LoadSnapshot`ed from — k7d's own
    /// reflink of it, outside the jail.
    #[must_use]
    pub fn load_mem(&self) -> Option<&Path> {
        self.loaded_from.as_deref()
    }

    /// Data bytes of the Diff behind the current point (what a point
    /// is booked at); 0 without a point.
    #[must_use]
    pub fn point_diff_bytes(&self) -> u64 {
        self.point.as_ref().map_or(0, |p| p.diff_bytes)
    }

    /// Whether this VM's memory is copy-on-write of the file it was
    /// loaded from: every allocated extent of its `load.mem` is shared
    /// (`FIEMAP_EXTENT_SHARED`) with the parent's restore point. A VM
    /// booted from scratch has no `load.mem` and reports `false`.
    pub fn fork_memory_cow(&self) -> Result<bool, FcError> {
        match &self.loaded_from {
            Some(load) => snapshot::is_cow(load),
            None => Ok(false),
        }
    }

    /// Fork `count` children from this VM's state **now**: take a point
    /// (a no-op when nothing was dirtied), then load one child per
    /// slot from it. Children are running when this returns; their
    /// agent has yet to be reached. Their clock is frozen at the point
    /// ([`Self::spawn_live_child`]).
    ///
    /// Children of a networked parent need their own TAPs
    /// (`network_overrides`); single-VM trees are unbridged, so this
    /// entry point takes none and refuses a networked parent loudly.
    ///
    /// `dilation` is the children's factor; `None` inherits the point's.
    pub fn fork_batch(
        &mut self,
        count: usize,
        dilation: Option<u32>,
    ) -> Result<(PointReport, Vec<FcVm>), FcError> {
        let report = self.prepare_fork_source()?;
        let mut children = Vec::with_capacity(count);
        for _ in 0..count {
            children.push(self.spawn_live_child(None, dilation)?);
        }
        Ok((report, children))
    }

    /// A child of the **current point** — the state as of the last
    /// [`Self::prepare_fork_source`], not as of now. The source is not
    /// paused or snapshotted; it may have diverged arbitrarily since.
    /// Takes a point first only when there is none yet.
    pub fn rollback_child(&mut self, dilation: Option<u32>) -> Result<FcVm, FcError> {
        if self.point.is_none() {
            self.prepare_fork_source()?;
        }
        self.spawn_child(None, dilation)
    }

    /// Full snapshot of this VM into `dir`: `vmstate`, `memory.bin`,
    /// writable-disk clones, and [`SUSPEND_META`] (suspend-to-disk).
    ///
    /// Goes through a **Full** point rather than a side `PUT
    /// /snapshot/create`: a Full snapshot resets Firecracker's dirty
    /// bitmap, so a later Diff would describe "since this snapshot"
    /// while `base.mem` still said "as of the last point". Making the
    /// Full dump *be* the new point keeps the two in step.
    pub fn snapshot(&mut self, dir: &Path) -> Result<(), FcError> {
        self.take_point(ForkSnapshot::Full)?;
        self.export_point(dir)
    }

    /// Path of read-only drive `index` for a snapshot in `dir`: its own,
    /// or a copy in `dir` when it goes away with the pod.
    fn export_image(&self, index: usize, drive: &FcDrive, dir: &Path) -> Result<PathBuf, FcError> {
        if !is_pod_image(&drive.host_path) {
            return Ok(drive.host_path.clone());
        }
        let jailed = self.jail.img_path(&drive.name);
        crate::sandbox_snapshot::keep_image_slot(&jailed, dir, index).map_err(|message| {
            FcError::Stage {
                path: dir.to_path_buf(),
                message,
            }
        })
    }

    /// Write the current point into `dir` without taking another
    /// snapshot. [`Self::snapshot`] calls this after a Full point;
    /// cluster fork does not — children load from the live point.
    pub fn export_point(&self, dir: &Path) -> Result<(), FcError> {
        let point = self.point.as_ref().ok_or_else(|| FcError::Config {
            message: format!("VM {} has no point to export", self.vm_id),
        })?;
        std::fs::create_dir_all(dir).map_err(|e| FcError::Stage {
            path: dir.to_path_buf(),
            message: format!("create snapshot dir: {e}"),
        })?;
        let vmstate_dst = dir.join("vmstate");
        let _ = std::fs::remove_file(&vmstate_dst);
        std::fs::copy(&point.vmstate, &vmstate_dst).map_err(|e| FcError::Stage {
            path: vmstate_dst,
            message: format!("copy vmstate: {e}"),
        })?;
        let mem = dir.join("memory.bin");
        let _ = std::fs::remove_file(&mem);
        if let Err(reflink_err) = snapshot::reflink(&point.restore_mem, &mem, 0o600) {
            // `dir` is the caller's and may be on another filesystem;
            // a suspend-to-disk is O(guest RAM) anyway on the native
            // backend, so a byte copy here is the documented cost and
            // not a fallback that hides one.
            log::warn!(
                "fc: {reflink_err}; copying {} to {} instead",
                point.restore_mem.display(),
                mem.display()
            );
            std::fs::copy(&point.restore_mem, &mem).map_err(|e| FcError::Stage {
                path: mem.clone(),
                message: format!("copy memory: {e}"),
            })?;
        }
        let mut drives = Vec::with_capacity(self.config.drives.len());
        for (index, drive) in self.config.drives.iter().enumerate() {
            if drive.read_only {
                drives.push(SuspendDrive {
                    name: drive.name.clone(),
                    host_path: self.export_image(index, drive, dir)?,
                    read_only: true,
                });
                continue;
            }
            let (_, clone) = point
                .disks
                .iter()
                .find(|(i, _)| *i == index)
                .ok_or_else(|| FcError::Config {
                    message: format!(
                        "point {} has no disk clone for writable drive {}",
                        point.index,
                        drive_id(index)
                    ),
                })?;
            let dst = dir.join(format!("disk-{}", drive.name));
            let _ = std::fs::remove_file(&dst);
            snapshot::reflink(clone, &dst, 0o600)?;
            drives.push(SuspendDrive {
                name: drive.name.clone(),
                host_path: dst,
                read_only: false,
            });
        }
        let meta = SuspendMeta {
            memory_mb: self.config.memory_mb,
            vcpus: self.config.vcpus,
            kernel: self.config.kernel.clone(),
            initrd: self.config.initrd.clone(),
            cmdline: self.config.cmdline.clone(),
            cpu_quota_us: self.config.cpu_quota_us,
            cpu_period_us: self.config.cpu_period_us,
            track_dirty_pages: true,
            drives,
            guest_mac: self.config.net.as_ref().map(|n| n.guest_mac),
            dilation: point.dilation,
            // When the vmstate was captured, not now: a point exported
            // later (or after a slow Full dump) rested since then.
            captured_unix_ms: point.captured_unix_ns / 1_000_000,
            pci: self.config.pci,
            firecracker_version: {
                if self.firecracker_version.is_empty() {
                    return Err(FcError::Config {
                        message: format!("VM {} has no Firecracker version to stamp", self.vm_id),
                    });
                }
                Some(self.firecracker_version.clone())
            },
            agent_token: self.agent_token.clone(),
        };
        let meta_path = dir.join(SUSPEND_META);
        let json = serde_json::to_vec_pretty(&meta).map_err(|e| FcError::Stage {
            path: meta_path.clone(),
            message: format!("serialize {SUSPEND_META}: {e}"),
        })?;
        std::fs::write(&meta_path, json).map_err(|e| FcError::Stage {
            path: meta_path.clone(),
            message: format!("write {SUSPEND_META}: {e}"),
        })?;
        // `agent_token` is a live credential. 0600, owned by whoever
        // the daemon is running as (the process that wrote the file).
        // `retarget_fc_drives` recreates this file and sets the mode
        // again; a publish only renames the directory.
        std::fs::set_permissions(&meta_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| FcError::Stage {
                path: meta_path,
                message: format!("chmod 0600 {SUSPEND_META}: {e}"),
            },
        )?;
        Ok(())
    }

    /// Re-stage a jail and `LoadSnapshot` from a directory produced by
    /// [`Self::snapshot`].
    ///
    /// `tap` is the VM's TAP on the (possibly recreated) bridge; the
    /// guest MAC in the snapshot is kept so L2 identity survives.
    ///
    /// `Wall` is Firecracker's `clock_realtime`: kvmclock moves on by
    /// the host's gap, which Firecracker cannot scale, so a dilated load
    /// adds the other `(dilation − 1) × gap` itself before resuming
    /// ([`Self::scale_rest_gap`]) — `gap × dilation`, as a native resume
    /// adds. `Frozen` loads
    /// kvmclock as captured. Returns the guest-time ms at rest,
    /// `(now − capture) × dilation`, whichever mode was used.
    pub fn load_exported(
        dir: &Path,
        tap: Option<crate::network::TapDevice>,
        clock: crate::fork::ClockMode,
    ) -> Result<(Self, u64), FcError> {
        let meta_path = dir.join(SUSPEND_META);
        let bytes = std::fs::read(&meta_path).map_err(|e| FcError::Stage {
            path: meta_path.clone(),
            message: format!("read {SUSPEND_META}: {e}"),
        })?;
        let meta: SuspendMeta = serde_json::from_slice(&bytes).map_err(|e| FcError::Stage {
            path: meta_path,
            message: format!("parse {SUSPEND_META}: {e}"),
        })?;
        let bins = versions::resolve_snapshot(meta.firecracker_version.as_deref())?;
        let net = match (&tap, &meta.guest_mac) {
            (Some(tap), Some(mac)) => Some(FcNet {
                host_dev_name: tap.name().to_string(),
                guest_mac: *mac,
            }),
            (Some(tap), None) => Some(FcNet {
                host_dev_name: tap.name().to_string(),
                guest_mac: tap.mac(),
            }),
            (None, Some(_)) => {
                return Err(FcError::Config {
                    message: format!(
                        "exported VM in {} had a network interface; resume needs a TAP",
                        dir.display()
                    ),
                })
            }
            (None, None) => None,
        };
        let config = FcConfig {
            vm_id: child_vm_id(),
            memory_mb: meta.memory_mb,
            vcpus: meta.vcpus,
            kernel: meta.kernel,
            initrd: meta.initrd,
            cmdline: meta.cmdline,
            cpu_quota_us: meta.cpu_quota_us,
            cpu_period_us: meta.cpu_period_us,
            drives: meta
                .drives
                .iter()
                .map(|d| FcDrive {
                    name: d.name.clone(),
                    host_path: d.host_path.clone(),
                    read_only: d.read_only,
                })
                .collect(),
            net,
            track_dirty_pages: true,
            // An exported `memory.bin` is a resume source, not a live
            // point other children load: nothing to share.
            share_load_mem: false,
            pci: meta.pci,
        };
        let mut disks = Vec::new();
        for (index, drive) in config.drives.iter().enumerate() {
            if drive.read_only {
                continue;
            }
            disks.push((index, drive.host_path.clone()));
        }
        let point = Point {
            index: 0,
            vmstate: dir.join("vmstate"),
            restore_mem: dir.join("memory.bin"),
            disks,
            diff_bytes: 0,
            dilation: meta.dilation,
            captured_unix_ns: meta.captured_unix_ms.saturating_mul(1_000_000),
        };
        let mut vm = Self::spawn_from_point(
            &Restore {
                source_vm_id: None,
                point: &point,
            },
            config,
            tap,
            0,
            meta.dilation,
            clock == crate::fork::ClockMode::Wall,
            &bins,
        )?;
        if let Some(token) = meta.agent_token {
            vm.note_agent_token(&token)?;
        }
        let at_rest_ms = match meta.captured_unix_ms {
            0 => 0,
            at => unix_ms()
                .saturating_sub(at)
                .saturating_mul(u64::from(meta.dilation)),
        };
        Ok((vm, at_rest_ms))
    }

    /// Pause, take the point, resume — resuming even when the point
    /// failed, so a broken snapshot does not leave the source hung.
    fn take_point(&mut self, mode: ForkSnapshot) -> Result<PointReport, FcError> {
        let was_paused = self.paused;
        if !was_paused {
            self.pause()?;
        }
        let mode = if self.needs_full {
            ForkSnapshot::Full
        } else {
            mode
        };
        let result = self.take_point_paused(mode);
        self.needs_full = result.is_err();
        if result.is_err() {
            // A failed Full point leaves up to guest RAM on disk.
            let kept = self.point.as_ref().map_or(0, |p| p.index);
            let own = self.jail.own_snap();
            if let Err(e) = remove_other_points(&own, kept, self.points_taken + 1) {
                log::warn!("fc: {} clean up a failed point: {e}", self.vm_id);
            }
        }
        let resumed = if was_paused { Ok(()) } else { self.resume() };
        let report = result?;
        resumed?;
        Ok(report)
    }

    #[allow(clippy::too_many_lines)]
    fn take_point_paused(&mut self, mode: ForkSnapshot) -> Result<PointReport, FcError> {
        let n = self.points_taken + 1;
        let own = self.jail.own_snap();
        let t0 = Instant::now();
        // Firecracker reads the clock pair `clock_realtime` restores from
        // inside this call; the VM is paused, so the error is the call's
        // own length.
        let captured_unix_ns = unix_ns();
        // An empty `vmstate-N` until the real one replaces it: a daemon that
        // dies inside the call leaves a point that reads as incomplete.
        let vmstate = own.join(format!("vmstate-{n}"));
        // Removed first: a failed attempt left it read-only.
        let _ = std::fs::remove_file(&vmstate);
        std::fs::write(&vmstate, b"").map_err(|e| FcError::Stage {
            path: vmstate.clone(),
            message: format!("announce the point: {e}"),
        })?;
        self.api.create_snapshot(&SnapshotCreateParams {
            snapshot_type: mode.api_name(),
            snapshot_path: format!("/{SNAP_SUBDIR}/vmstate-{n}"),
            mem_file_path: format!("/{SNAP_SUBDIR}/diff-{n}.mem"),
        })?;
        // Still paused, so the disk clones this takes are from the same
        // instant as the memory.
        let raw = self.jail.harvest_point(n)?;
        let jail_vmstate = raw.join(format!("vmstate-{n}"));
        let jail_mem = raw.join(format!("diff-{n}.mem"));
        let t_create = t0.elapsed();

        let bytes = match mode {
            ForkSnapshot::Diff => snapshot::diff_bytes(&jail_mem)?,
            ForkSnapshot::Full => self.config.memory_mb * 1024 * 1024,
        };
        if mode == ForkSnapshot::Diff && bytes == 0 {
            if let Some(point) = &self.point {
                // Nothing dirtied since the last point: it still
                // describes this VM exactly. Nothing to materialise.
                let _ = std::fs::remove_file(&jail_vmstate);
                let _ = std::fs::remove_file(&jail_mem);
                remove_other_points(&own, point.index, point.index)?;
                log::info!(
                    "fc: {} point {} unchanged (empty diff, create {t_create:?})",
                    self.vm_id,
                    point.index
                );
                self.point_reused = true;
                return Ok(PointReport {
                    wrote: false,
                    incremental: true,
                    diff_bytes: 0,
                    restore_mem: point.restore_mem.clone(),
                });
            }
        }

        self.jail.adopt(&jail_vmstate, &vmstate, 0o444)?;
        let base = own.join("base.mem");
        let incremental = match (mode, base.exists(), &self.loaded_from) {
            // A Full dump is the memory; it replaces whatever base
            // there was. (`rename` over the old base leaves every
            // `restore-N` reflink of it intact — they hold the inode.)
            (ForkSnapshot::Full, _, _) => {
                self.jail.adopt(&jail_mem, &base, 0o600)?;
                false
            }
            // First Diff of a VM booted from scratch: every page ever
            // written since boot, so it *is* the memory.
            (ForkSnapshot::Diff, false, None) => {
                self.jail.adopt(&jail_mem, &base, 0o600)?;
                false
            }
            // First Diff of a loaded VM: memory at load + the diff.
            (ForkSnapshot::Diff, false, Some(load)) => {
                snapshot::reflink(load, &base, 0o600)?;
                snapshot::apply_diff_onto_base(&jail_mem, &base)?;
                remove_loud(&jail_mem)?;
                true
            }
            (ForkSnapshot::Diff, true, _) => {
                snapshot::apply_diff_onto_base(&jail_mem, &base)?;
                remove_loud(&jail_mem)?;
                true
            }
        };
        let t_base = t0.elapsed();
        let restore = own.join(format!("restore-{n}.mem"));
        snapshot::reflink(&base, &restore, 0o444)?;

        // Disks at the same instant as the memory: the VM is still
        // paused, so a block write the guest issued just before the
        // pause is in these clones exactly when it is in the memory.
        let mut disks = Vec::new();
        for (index, drive) in self.config.drives.iter().enumerate() {
            if drive.read_only {
                continue;
            }
            let clone = own.join(format!("disk-{n}-{}", drive.name));
            match &self.jail {
                Jail::Local { .. } => snapshot::reflink(&drive.host_path, &clone, 0o400)?,
                // `harvest_point` already reflinked it, and this process
                // could not: a staged writable disk's inode is the jail
                // uid's (`Chroot::link_read_write` chowns it).
                Jail::Brokered { vm_id, .. } => {
                    if !clone.exists() {
                        return Err(FcError::Stage {
                            path: clone,
                            message: format!(
                                "fc.snapshot_export({vm_id}) did not clone writable drive {}",
                                drive.name
                            ),
                        });
                    }
                }
            }
            disks.push((index, clone));
        }

        let factor_file = point_dilation_path(&own, n);
        std::fs::write(&factor_file, self.dilation.to_string()).map_err(|e| FcError::Stage {
            path: factor_file,
            message: format!("record the point's dilation factor: {e}"),
        })?;

        // Only the latest point is kept (see `Point`). Children loaded
        // from the old one hold their own reflinks of its files.
        remove_other_points(&own, n, n)?;
        self.point = Some(Point {
            index: n,
            vmstate,
            restore_mem: restore.clone(),
            disks,
            diff_bytes: bytes,
            dilation: self.dilation,
            captured_unix_ns,
        });
        self.points_taken = n;
        self.point_reused = false;
        log::info!(
            "fc: {} point {n} ({mode:?}, {bytes} bytes, incremental={incremental}): create \
             {t_create:?}, base {:?}, total {:?}",
            self.vm_id,
            t_base - t_create,
            t0.elapsed()
        );
        Ok(PointReport {
            wrote: true,
            incremental,
            diff_bytes: bytes,
            restore_mem: restore,
        })
    }

    /// Stage a chroot, load this VM's current point into a fresh jailed
    /// Firecracker, and resume it. `tap` is the child's own TAP when
    /// the parent is networked (`network_overrides`). `dilation` is the
    /// child's factor; `None` inherits the one the point was taken at.
    ///
    /// The point may be old (a rollback), so the child's clock is
    /// [`crate::fork::ClockMode::Wall`]: it wakes at real now. A fork
    /// whose point was taken for it a moment ago is
    /// [`Self::spawn_live_child`].
    pub fn spawn_child(
        &self,
        tap: Option<crate::network::TapDevice>,
        dilation: Option<u32>,
    ) -> Result<FcVm, FcError> {
        self.spawn_child_with_clock(tap, dilation, crate::fork::ClockMode::Wall)
    }

    /// [`Self::spawn_child`] for a live fork: the caller took the point
    /// for this fork just now, so the child keeps the kvmclock reading
    /// it was captured at ([`crate::fork::ClockMode::Frozen`]) and every
    /// sibling of the point reads the same clock.
    ///
    /// A source paused since its last point has an empty diff and keeps
    /// that point, captured before the pause. Its kvmclock kept running
    /// through the pause, so the child of that point is `Wall`: frozen,
    /// it would wake behind its own source by the whole pause.
    pub fn spawn_live_child(
        &self,
        tap: Option<crate::network::TapDevice>,
        dilation: Option<u32>,
    ) -> Result<FcVm, FcError> {
        let clock = if self.point_reused {
            crate::fork::ClockMode::Wall
        } else {
            crate::fork::ClockMode::Frozen
        };
        self.spawn_child_with_clock(tap, dilation, clock)
    }

    fn spawn_child_with_clock(
        &self,
        tap: Option<crate::network::TapDevice>,
        dilation: Option<u32>,
        clock: crate::fork::ClockMode,
    ) -> Result<FcVm, FcError> {
        let point = self.point.as_ref().ok_or_else(|| FcError::Config {
            message: format!("VM {} has no snapshot point to fork from", self.vm_id),
        })?;
        let dilation = dilation.unwrap_or(point.dilation);
        let mut config = self.config.clone();
        config.vm_id = child_vm_id();
        // The pod this VM was forked from may be gone, and its image
        // slots with it. This VM's jail still holds them.
        for drive in config.drives.iter_mut().filter(|d| d.read_only) {
            if is_pod_image(&drive.host_path) && !drive.host_path.exists() {
                drive.host_path = self.jail.real_img_path(&drive.name)?;
            }
        }
        config.track_dirty_pages = true;
        let bins = versions::resolve_running(&self.firecracker_version)?;
        let mut child = Self::spawn_from_point(
            &Restore {
                source_vm_id: Some(&self.vm_id),
                point,
            },
            config,
            tap,
            self.fills,
            dilation,
            clock == crate::fork::ClockMode::Wall,
            &bins,
        )?;
        // The snapshot copied the parent's agent, including a token
        // `post_fork` already installed. The child has a new socket,
        // so the host copy has to move with it or the first connection
        // is refused with "authentication required".
        if let Some(token) = self.agent_token.clone() {
            child.note_agent_token(&token)?;
        }
        Ok(child)
    }

    /// Stage a chroot, load `point`, and resume. Shared by
    /// [`Self::spawn_child`] / [`Self::spawn_live_child`] (fork) and
    /// [`Self::load_exported`] (suspend/resume).
    ///
    /// A dilated child loads paused and gets its factor before its
    /// first instruction. The vmstate holds guest-unit TSC, kvmclock and
    /// LAPIC state but not the factor, so resuming first would run it
    /// at 1x until the set landed.
    fn spawn_from_point(
        restore: &Restore<'_>,
        mut config: FcConfig,
        tap: Option<crate::network::TapDevice>,
        fills: u32,
        dilation: u32,
        clock_realtime: bool,
        bins: &versions::FirecrackerPair,
    ) -> Result<FcVm, FcError> {
        let point = restore.point;
        config.track_dirty_pages = true;
        let network_overrides = match (&mut config.net, &tap) {
            (Some(net), Some(tap)) => {
                net.host_dev_name = tap.name().to_string();
                vec![NetworkOverride {
                    iface_id: NET_IFACE_ID.to_string(),
                    host_dev_name: net.host_dev_name.clone(),
                }]
            }
            (Some(_), None) => {
                return Err(FcError::Config {
                    message: format!(
                        "VM {} has a network interface; a fork child needs its own TAP",
                        config.vm_id
                    ),
                })
            }
            (None, Some(tap)) => {
                return Err(FcError::Config {
                    message: format!(
                        "TAP {} offered to a child of unbridged VM {}",
                        tap.name(),
                        config.vm_id
                    ),
                })
            }
            (None, None) => Vec::new(),
        };

        let t0 = Instant::now();
        let mut child = Self::spawn_unconfigured(&config, tap, Some(restore), bins)?;
        child.fills = fills;
        if let Some(ref mut tap) = child.tap {
            let uid = child.jail.uid();
            tap.detach_for_vmm(uid).map_err(|e| FcError::Config {
                message: format!("release TAP {} to Firecracker: {e}", tap.name()),
            })?;
        }
        let t_staged = t0.elapsed();
        child.api.load_snapshot(&SnapshotLoadParams {
            snapshot_path: format!("/{SNAP_SUBDIR}/vmstate"),
            mem_backend: MemoryBackend {
                backend_type: "File",
                backend_path: format!("/{SNAP_SUBDIR}/load.mem"),
            },
            track_dirty_pages: true,
            resume_vm: dilation == 1,
            clock_realtime,
            network_overrides,
        })?;
        child.paused = dilation != 1;
        if dilation != 1 {
            child.set_dilation(dilation)?;
            if clock_realtime {
                child.scale_rest_gap(point.captured_unix_ns, dilation)?;
            }
            child.resume()?;
        }
        let load = child.loaded_from.clone().ok_or_else(|| FcError::Config {
            message: format!("child {} has no load.mem after staging", child.vm_id),
        })?;
        if !snapshot::is_cow(&load)? {
            return Err(FcError::Stage {
                path: load,
                message: format!(
                    "shares no extents with {} — the child's memory is a copy, not \
                     copy-on-write; refusing to call that a fork",
                    point.restore_mem.display()
                ),
            });
        }
        if child.config.share_load_mem && restore.source_vm_id.is_some() {
            let mapped = child.jail.jail_snap().join("load.mem");
            if !snapshot::same_inode(&mapped, &point.restore_mem)? {
                return Err(FcError::Stage {
                    path: mapped,
                    message: format!(
                        "is not a hard link of {} — siblings would not share its page cache",
                        point.restore_mem.display()
                    ),
                });
            }
        }
        log::info!(
            "fc: loaded {} from {} (stage {t_staged:?}, load {:?}, total {:?})",
            child.vm_id,
            point.restore_mem.display(),
            t0.elapsed() - t_staged,
            t0.elapsed()
        );
        Ok(child)
    }

    /// Put `point`'s files where the jailed Firecracker will look for
    /// them and repoint this VM's writable drives at its own clones.
    fn stage_from_point(&mut self, point: &Point) -> Result<(), FcError> {
        let Jail::Local { chroot, .. } = &self.jail else {
            // `fc.spawn` staged it, as root, in one round trip — see
            // `spawn_brokered`.
            return Ok(());
        };
        let config = &mut self.config;
        let loaded_from = &mut self.loaded_from;
        let jail = chroot.jail_snap_dir();
        let jail_load = jail.join("load.mem");
        let own_load = chroot.snap_dir().join("load.mem");
        // Live forks reflink from a restore point already on the jail
        // filesystem. Resume from a tree-dir export can be EXDEV
        // (tests put K7D_TREE_ROOT on /tmp; the jail is on the reflink
        // XFS). Copy onto the jail FS first, then reflink load.mem so
        // `is_cow` still holds (CHALLENGES #225). Never copy *into*
        // load.mem — that file must share extents.
        let staged = if config.share_load_mem {
            std::fs::hard_link(&point.restore_mem, &jail_load).map_err(|e| FcError::Stage {
                path: jail_load.clone(),
                message: format!("hard link {}: {e}", point.restore_mem.display()),
            })
        } else {
            snapshot::reflink(&point.restore_mem, &jail_load, 0o444)
        };
        match staged {
            Ok(()) => snapshot::reflink(&point.restore_mem, &own_load, 0o400)?,
            Err(e) if config.share_load_mem => return Err(e),
            Err(e) if is_exdev(&e) => {
                let imported = chroot.snap_dir().join("imported.mem");
                log::warn!(
                    "fc: {e}; copying {} onto {} for resume, then reflinking load.mem",
                    point.restore_mem.display(),
                    imported.display()
                );
                copy_file(&point.restore_mem, &imported, 0o400)?;
                snapshot::reflink(&imported, &jail_load, 0o444)?;
                snapshot::reflink(&imported, &own_load, 0o400)?;
            }
            Err(e) => return Err(e),
        }
        *loaded_from = Some(own_load);
        let vmstate = jail.join("vmstate");
        stage_vmstate(&point.vmstate, &vmstate)?;
        for (index, drive) in config.drives.iter_mut().enumerate() {
            if drive.read_only {
                chroot.link_read_only(&drive.name, &drive.host_path)?;
                continue;
            }
            let (_, clone) = point
                .disks
                .iter()
                .find(|(i, _)| *i == index)
                .ok_or_else(|| FcError::Config {
                    message: format!(
                        "point {} has no disk clone for writable drive {}",
                        point.index,
                        drive_id(index)
                    ),
                })?;
            let dst = chroot.disk_path(&drive.name);
            clone_or_copy(clone, &dst, 0o600)?;
            stage::chown(&dst, chroot.uid())?;
            drive.host_path = dst;
        }
        Ok(())
    }
}

fn remove_loud(path: &Path) -> Result<(), FcError> {
    std::fs::remove_file(path).map_err(|e| FcError::Stage {
        path: path.to_path_buf(),
        message: format!("remove: {e}"),
    })
}

pub(crate) fn is_exdev(e: &FcError) -> bool {
    matches!(e, FcError::Stage { message, .. } if message.contains("os error 18")
        || message.contains("cross-device"))
}

pub(crate) fn copy_file(src: &Path, dst: &Path, mode: u32) -> Result<(), FcError> {
    let _ = std::fs::remove_file(dst);
    std::fs::copy(src, dst).map_err(|e| FcError::Stage {
        path: dst.to_path_buf(),
        message: format!("copy {}: {e}", src.display()),
    })?;
    std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode)).map_err(|e| {
        FcError::Stage {
            path: dst.to_path_buf(),
            message: format!("chmod {mode:o}: {e}"),
        }
    })
}

pub(crate) fn clone_or_copy(src: &Path, dst: &Path, mode: u32) -> Result<(), FcError> {
    match snapshot::reflink(src, dst, mode) {
        Ok(()) => Ok(()),
        Err(e) if is_exdev(&e) => {
            log::warn!(
                "fc: {e}; copying {} to {} (resume import, not a fork)",
                src.display(),
                dst.display()
            );
            copy_file(src, dst, mode)
        }
        Err(e) => Err(e),
    }
}

/// Stage a point's `vmstate` for a jailed Firecracker that runs as a
/// different uid than whoever wrote it. A copy, never a link: a link
/// shares the source's mode, and an imported snapshot's files are
/// `0600` to k7d (CHALLENGES #376). The file is a few KiB.
pub(crate) fn stage_vmstate(src: &Path, dst: &Path) -> Result<(), FcError> {
    copy_file(src, dst, 0o444)
}

impl Drop for FcVm {
    fn drop(&mut self) {
        // The token file is keyed by this VM's published UDS. A failed
        // create drops the VM the same way a StopVm does, so both
        // remove it. Native CID files stay: a fork source's husk is
        // dropped after the restored VM reused the CID.
        if self.agent_token.is_some() {
            if let Err(e) = crate::api::remove_fc_agent_token_file(&self.agent_uds()) {
                log::warn!("fc {}: remove agent token file: {e}", self.vm_id);
            }
        }
        // Unsplit: kill, then remove the cgroup; `chroot` and `uid`
        // drop after this body, in that order. Split: one `fc.kill`,
        // which does all four on the node broker's side of the
        // boundary and is idempotent if `stop` already sent it.
        self.jail.kill(self.pid);
    }
}

/// Resolve a pinned binary from `var`, falling back to `default`.
///
/// Returned **canonicalized**, because the jailer canonicalizes
/// `--exec-file` before taking its file name for the chroot path
/// (`<base>/<exec-name>/<id>/root`). `utils/install-firecracker.sh`
/// installs `firecracker` as a symlink to a versioned binary, so
/// resolving it here is what keeps k7d's staged kernel and the jailer's
/// chroot in the same directory instead of two that differ only by
/// version suffix (CHALLENGES #214).
///
/// Loud when the result is not an executable file: booting an FC VM
/// without Firecracker installed must say so, not fail later inside the
/// jailer with a path nobody chose.
/// Refuse a Firecracker snapshot whose stamp is missing or is not
/// `running`.
///
/// Checked before `PUT /snapshot/load`. A v1.16.2 vmstate on v1.18.0
/// would otherwise come back as HTTP 400 (`bitcode error`). The error
/// names the snapshot version and the running version, and says the
/// snapshot must be re-created. A snapshot with no stamp uses the word
/// `missing` for its version.
pub fn require_firecracker_snapshot_version(
    stamped: Option<&str>,
    running: &str,
) -> Result<(), FcError> {
    let running = running.trim();
    if running.is_empty() {
        return Err(FcError::Config {
            message: "running Firecracker version is empty".to_string(),
        });
    }
    let written = stamped
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("missing");
    if written == running {
        return Ok(());
    }
    Err(FcError::Config {
        message: format!(
            "snapshot Firecracker version {written}, running Firecracker version {running}. \
             The snapshot must be re-created."
        ),
    })
}

/// First line of `firecracker --version` (`Firecracker v1.18.0`).
pub fn parse_firecracker_version_line(stdout: &str) -> Result<String, FcError> {
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    let ver = line.strip_prefix("Firecracker ").unwrap_or(line);
    let ok = ver.len() >= 2
        && ver.starts_with('v')
        && ver[1..].chars().next().is_some_and(|c| c.is_ascii_digit());
    if !ok {
        return Err(FcError::Config {
            message: format!(
                "firecracker --version returned {line:?}, want Firecracker v<version>"
            ),
        });
    }
    Ok(ver.to_string())
}

/// Release of the pinned `firecracker` binary (`K7D_FC_BINARY`).
pub fn running_firecracker_version() -> Result<String, FcError> {
    let bin = firecracker_binary()?;
    let out = crate::spawner::command(&bin)
        .arg("--version")
        .output()
        .map_err(|e| FcError::Config {
            message: format!("run {} --version: {e}", bin.display()),
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(FcError::Config {
            message: format!(
                "{} --version failed ({}): {stderr}",
                bin.display(),
                out.status
            ),
        });
    }
    let stdout = String::from_utf8(out.stdout).map_err(|e| FcError::Config {
        message: format!("{} --version is not UTF-8: {e}", bin.display()),
    })?;
    parse_firecracker_version_line(&stdout)
}

/// The pinned `firecracker` binary (`K7D_FC_BINARY`).
pub fn firecracker_binary() -> Result<PathBuf, FcError> {
    binary_from_env("K7D_FC_BINARY", "/usr/local/bin/firecracker")
}

/// The pinned `jailer` binary (`K7D_FC_JAILER`).
pub fn jailer_binary() -> Result<PathBuf, FcError> {
    binary_from_env("K7D_FC_JAILER", "/usr/local/bin/jailer")
}

fn binary_from_env(var: &str, default: &str) -> Result<PathBuf, FcError> {
    let path = std::env::var(var).map_or_else(|_| PathBuf::from(default), PathBuf::from);
    let resolved = std::fs::canonicalize(&path).map_err(|e| FcError::Config {
        message: format!(
            "{} is not usable ({e}); set {var}, or install it with \
             utils/install-firecracker.sh",
            path.display()
        ),
    })?;
    if !resolved.is_file() {
        return Err(FcError::Config {
            message: format!(
                "{} is not a file (set {var}; install it with utils/install-firecracker.sh)",
                resolved.display()
            ),
        });
    }
    Ok(resolved)
}

/// Narrow a stored pid to a real, single-process pid.
///
/// `kill(2)` reads non-positive pids as process **groups** — `-1` is
/// "every process the caller may signal". A corrupt or truncated pid
/// file must therefore never reach `kill` unchecked; it becomes `None`
/// and the caller treats the process as gone.
fn signalable_pid(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|p| *p >= 1)
}

/// `<own snap>/dilation-N`: the factor point `N` was taken at.
fn point_dilation_path(own: &Path, n: u32) -> PathBuf {
    own.join(format!("dilation-{n}"))
}

/// Host wall clock, ms since the epoch; 0 if the host clock is before
/// it, so an at-rest gap is never negative.
fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// A point recovered from disk was captured when its vmstate was written.
fn mtime_unix_ns(path: &Path) -> Result<u64, FcError> {
    let modified = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .map_err(|e| FcError::Stage {
            path: path.to_path_buf(),
            message: format!("read the capture time: {e}"),
        })?;
    Ok(modified
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)))
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The factor point `n` was taken at. The record is the last file of a
/// point, so `None` (missing, or empty) means the point is incomplete.
fn read_point_dilation(own: &Path, n: u32) -> Result<Option<u32>, FcError> {
    let path = point_dilation_path(own, n);
    match std::fs::read_to_string(&path) {
        Ok(text) if text.is_empty() => Ok(None),
        Ok(text) => text.trim().parse().map(Some).map_err(|e| FcError::Stage {
            path,
            message: format!("{text:?} is not a dilation factor: {e}"),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FcError::Stage {
            path,
            message: format!("read the point's dilation factor: {e}"),
        }),
    }
}

/// Name and path of every file in `own`; none when there is no `snap/`.
fn point_files(own: &Path) -> Result<Vec<(String, PathBuf)>, FcError> {
    let list = || -> std::io::Result<Vec<(String, PathBuf)>> {
        std::fs::read_dir(own)?
            .map(|e| e.map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())))
            .collect()
    };
    match list() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        listed => listed.map_err(|e| FcError::Stage {
            path: own.to_path_buf(),
            message: format!("list snap/: {e}"),
        }),
    }
}

/// Remove the files of every point except `keep`, and except the vmstate
/// of `marker`. Children hold their own reflinks. A file that cannot be
/// removed is logged: the point that is kept is whole either way.
fn remove_other_points(own: &Path, keep: u32, marker: u32) -> Result<(), FcError> {
    for (name, path) in point_files(own)? {
        let Some((kind, rest)) = name.split_once('-') else {
            continue;
        };
        let digits = rest.split(|c: char| !c.is_ascii_digit()).next();
        let Some(n) = digits.and_then(|d| d.parse::<u32>().ok()) else {
            continue;
        };
        if !["vmstate", "diff", "restore", "disk", "dilation"].contains(&kind)
            || n == keep
            || (kind == "vmstate" && n == marker)
        {
            continue;
        }
        if let Err(e) = std::fs::remove_file(&path) {
            log::warn!("fc: retire point {}: {e}", path.display());
        }
    }
    Ok(())
}

/// Take a copy of a jailed Firecracker's KVM VM fd with `pidfd_getfd`.
///
/// Needs ptrace-attach rights over the VMM: root with `CAP_SYS_PTRACE`,
/// i.e. the node broker or the un-split daemon. `pidfd` must be the one
/// opened at spawn, not one opened from `pid` now: the jailer exits
/// right after `clone`, so a dead VMM is reaped by init and its pid can
/// belong to anything, another jail's VMM included. `pid` only says
/// which `/proc` directory names the descriptor; the copy is always
/// taken through `pidfd`, so a dead VMM is `ESRCH` and never another
/// process's fd. The copy keeps the VM (and the kvm module) referenced,
/// so callers hold it for one call.
///
/// # Errors
/// The process is gone, holds no VM fd or more than one, or the caller
/// lacks the rights.
pub fn take_vm_fd(
    pidfd: std::os::fd::BorrowedFd<'_>,
    pid: u32,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};
    const KVM_VM: &str = "anon_inode:kvm-vm";
    let mut found = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        if std::fs::read_link(entry.path()).is_ok_and(|t| t.as_os_str() == KVM_VM) {
            found.push(entry.file_name());
        }
    }
    let [name] = found.as_slice() else {
        return Err(std::io::Error::other(format!(
            "pid {pid} holds {} {KVM_VM} fds, want exactly one",
            found.len()
        )));
    };
    let target: i32 = name
        .to_str()
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| std::io::Error::other(format!("fd name {name:?} is not a number")))?;
    // SAFETY: pidfd_getfd takes a live pidfd, a descriptor number in that
    // process and flags (0); it returns a new CLOEXEC descriptor or -1.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), target, 0u32) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::cast_possible_truncation)]
    // SAFETY: the syscall returned a fresh descriptor this process owns.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
    let got = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    if got.as_os_str() != KVM_VM {
        return Err(std::io::Error::other(format!(
            "pid {pid} fd {target} is {} by the time it was taken, not {KVM_VM}",
            got.display()
        )));
    }
    Ok(fd)
}

/// Copies of `pid`'s KVM vCPU fds `first..first + count`, in index
/// order — [`take_vm_fd`]'s sibling, for an in-place clock warp. Each
/// one is matched by its `anon_inode:kvm-vcpu:N` name and checked again
/// after it was taken, so a descriptor number the VMM reused in between
/// is an error and not someone else's file. Same `pidfd` and holding
/// rules: the spawn-time pidfd, one call.
///
/// # Errors
/// The process is gone, lacks one of the vCPUs, or the caller lacks the
/// rights.
pub fn take_vcpu_fds(
    pidfd: std::os::fd::BorrowedFd<'_>,
    pid: u32,
    first: u32,
    count: u32,
) -> std::io::Result<Vec<std::os::fd::OwnedFd>> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = |i: u32| format!("anon_inode:kvm-vcpu:{i}");
    let mut targets = vec![None; count as usize];
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        let Ok(link) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let Some(index) = link
            .to_str()
            .and_then(|l| l.strip_prefix("anon_inode:kvm-vcpu:"))
            .and_then(|i| i.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(slot) = index
            .checked_sub(first)
            .and_then(|i| targets.get_mut(i as usize))
        {
            *slot = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok());
        }
    }
    let mut fds = Vec::with_capacity(targets.len());
    for (i, target) in (first..).zip(targets) {
        let target = target
            .ok_or_else(|| std::io::Error::other(format!("pid {pid} holds no {} fd", name(i))))?;
        // SAFETY: pidfd_getfd takes a live pidfd, a descriptor number in
        // that process and flags (0); it returns a new CLOEXEC descriptor
        // or -1.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), target, 0u32) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the syscall returned a fresh descriptor this process owns.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
        let got = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
        if got.as_os_str() != name(i).as_str() {
            return Err(std::io::Error::other(format!(
                "pid {pid} fd {target} is {} by the time it was taken, not {}",
                got.display(),
                name(i)
            )));
        }
        fds.push(fd);
    }
    Ok(fds)
}

/// Copies of one Firecracker VM's KVM fds ([`FcVm::kvm_fds`]). Each
/// keeps the VM — and the kvm module — referenced, so it lives for one
/// warp and no longer.
#[derive(Debug)]
pub struct KvmFds {
    vm: std::os::fd::OwnedFd,
    vcpus: Vec<std::os::fd::OwnedFd>,
}

/// Advance the guest clock of every VM in `vms` by the same `delta`,
/// with all of them paused for the whole write — the native
/// [`crate::vm::warp_clock_lockstep`] for Firecracker members — and hand
/// back the wall time from the first pause to the last resume.
///
/// The fds are taken before the pause and dropped before this returns.
/// Every VM is resumed on every path, and a resume that fails is an
/// error, not a log line.
pub fn warp_clock_lockstep(vms: &mut [&mut FcVm], delta: Duration) -> Result<Duration, FcError> {
    if vms.is_empty() {
        return Err(FcError::Config {
            message: "warp_clock_lockstep: no VMs to warp".to_string(),
        });
    }
    let fds = vms
        .iter()
        .map(|vm| vm.kvm_fds())
        .collect::<Result<Vec<_>, _>>()?;
    let started = Instant::now();
    let resume_failures = std::cell::RefCell::new(Vec::<String>::new());
    let mut guard = scopeguard::guard(vms, |vms| {
        for vm in vms.iter_mut().filter(|vm| vm.paused()) {
            if let Err(e) = vm.resume() {
                log::error!("fc warp_clock_lockstep: {} did not resume: {e}", vm.vm_id());
                resume_failures
                    .borrow_mut()
                    .push(format!("{} ({e})", vm.vm_id()));
            }
        }
    });
    for vm in guard.iter_mut() {
        vm.pause()?;
    }
    for (vm, fds) in guard.iter().zip(&fds) {
        vm.warp_clock(fds, delta)?;
    }
    drop(guard);
    let elapsed = started.elapsed();
    let failures = resume_failures.into_inner();
    if !failures.is_empty() {
        return Err(FcError::Config {
            message: format!(
                "warp_clock_lockstep: did not resume after the warp: {}",
                failures.join(", ")
            ),
        });
    }
    log::info!(
        "fc warp_clock_lockstep: +{}ms on {} VMs in {elapsed:?}",
        delta.as_millis(),
        fds.len()
    );
    Ok(elapsed)
}

/// Whether `pid` still exists.
#[must_use]
pub fn process_alive(pid: u32) -> bool {
    let Some(pid) = signalable_pid(pid) else {
        return false;
    };
    // SAFETY: signal 0 performs error checking only; no signal is sent,
    // and `pid` is a positive single-process pid.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Kill the jailed Firecracker process and wait for it to disappear.
///
/// `SIGKILL`, not a `SIGTERM`-then-`SIGKILL` ladder: with
/// `--new-pid-ns` the process is init(1) of its own pid namespace, and
/// the kernel delivers a signal from an ancestor namespace to such a
/// process **only if it installed a handler for it**. Firecracker
/// handles `SIGBUS`/`SIGSEGV`/`SIGSYS`/`SIGXCPU`/`SIGXFSZ`/`SIGPIPE`/
/// `SIGHUP`/`SIGILL` and not `SIGTERM`, so a `SIGTERM` here is
/// discarded by the kernel and the only thing a grace period buys is a
/// fixed stall on every single `stop_vm`. `SIGKILL` and `SIGSTOP` are
/// the two signals forcibly delivered across the boundary.
///
/// Killing the namespace's init tears down everything in it, so there
/// is nothing else to reap. k7d is not the parent (the jailer exits
/// immediately after `clone`), so this polls rather than `wait`s.
pub fn kill_and_wait(pid: u32) {
    let Some(target) = signalable_pid(pid) else {
        return;
    };
    if !process_alive(pid) {
        return;
    }
    // SAFETY: `target` is a positive single-process pid; no memory is
    // touched by `kill`.
    unsafe { libc::kill(target, libc::SIGKILL) };
    let deadline = Instant::now() + KILL_WAIT;
    while process_alive(pid) {
        if Instant::now() >= deadline {
            log::error!("fc: firecracker pid {pid} still alive {KILL_WAIT:?} after SIGKILL");
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// [`kill_and_wait`] through the spawn-time pidfd, for a caller that
/// holds one: a VMM that already died is left alone instead of whatever
/// process has its pid now.
pub fn kill_and_wait_pidfd(pidfd: std::os::fd::BorrowedFd<'_>, pid: u32) {
    use std::os::fd::AsRawFd;
    if crate::seqmsg::pidfd_exited(pidfd, 0).unwrap_or(false) {
        return;
    }
    // SAFETY: a live pidfd, a signal number, no siginfo and no flags.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ESRCH) {
            log::error!("fc: SIGKILL firecracker pid {pid}: {e}");
        }
        return;
    }
    let wait_ms = i32::try_from(KILL_WAIT.as_millis()).unwrap_or(i32::MAX);
    if !crate::seqmsg::pidfd_exited(pidfd, wait_ms).unwrap_or(false) {
        log::error!("fc: firecracker pid {pid} still alive {KILL_WAIT:?} after SIGKILL");
    }
}

/// Remove the jailer's per-VM cgroup, and its now-empty parent.
///
/// cgroup directories cannot be removed while they hold processes, so
/// this runs after [`kill_and_wait`]. Both `rmdir`s are best-effort and
/// logged: a leftover empty cgroup is a wart, not a failure that should
/// mask the reason a VM was being torn down.
pub fn remove_cgroup(dir: &Path) {
    if !dir.exists() {
        return;
    }
    if let Err(e) = std::fs::remove_dir(dir) {
        log::warn!("fc: remove cgroup {}: {e}", dir.display());
        return;
    }
    if let Some(parent) = dir.parent() {
        let _ = std::fs::remove_dir(parent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_ids_track_guest_device_order() {
        // The shim names `/dev/vd{a+i}` from a device's position in
        // `VmConfig.block_devices`; a drive id has to be derivable from
        // the same number and nothing else.
        assert_eq!(drive_id(0), "d0");
        assert_eq!(drive_id(25), "d25");
    }

    #[test]
    fn macs_render_as_firecracker_expects() {
        assert_eq!(
            format_mac([0xaa, 0xbb, 0x00, 0x00, 0x00, 0x02]),
            "aa:bb:00:00:00:02"
        );
    }

    #[test]
    fn missing_binary_is_loud() {
        let err = binary_from_env("K7D_FC_BINARY_TEST_MISSING", "/nonexistent/firecracker")
            .expect_err("must not proceed without the binary");
        assert!(err.to_string().contains("install-firecracker.sh"), "{err}");
    }

    #[test]
    fn unstamped_snapshot_is_refused() {
        let json = r#"{"memory_mb":256,"vcpus":1,"kernel":"/k","cmdline":"","track_dirty_pages":true,"drives":[]}"#;
        let meta: SuspendMeta = serde_json::from_str(json).expect("old fc.json still parses");
        assert!(meta.firecracker_version.is_none());
        let err =
            require_firecracker_snapshot_version(meta.firecracker_version.as_deref(), "v1.18.0")
                .expect_err("an unstamped snapshot must not load");
        let msg = err.to_string();
        assert!(msg.contains("missing"), "{msg}");
        assert!(msg.contains("v1.18.0"), "{msg}");
        assert!(msg.contains("re-created"), "{msg}");
    }

    #[test]
    fn mismatched_snapshot_names_both_versions() {
        let err = require_firecracker_snapshot_version(Some("v1.16.2"), "v1.18.0")
            .expect_err("a different Firecracker must not load the snapshot");
        let msg = err.to_string();
        assert!(msg.contains("v1.16.2"), "{msg}");
        assert!(msg.contains("v1.18.0"), "{msg}");
        assert!(msg.contains("re-created"), "{msg}");
        require_firecracker_snapshot_version(Some("v1.18.0"), "v1.18.0")
            .expect("the same version loads");
    }

    #[test]
    fn firecracker_version_line_is_the_release() {
        assert_eq!(
            parse_firecracker_version_line("Firecracker v1.18.0\n").expect("version"),
            "v1.18.0"
        );
        assert!(parse_firecracker_version_line("nope").is_err());
    }

    #[test]
    fn non_process_pids_are_never_signalled() {
        // `kill(2)` reads 0 as "my process group" and -1 (u32::MAX cast
        // to pid_t) as "everything I may signal". Both must be filtered
        // out before any signal is sent.
        assert_eq!(signalable_pid(0), None);
        assert_eq!(signalable_pid(u32::MAX), None);
        assert_eq!(signalable_pid(1234), Some(1234));
        assert!(!process_alive(0));
        assert!(!process_alive(u32::MAX));
        kill_and_wait(0);
        kill_and_wait(u32::MAX);
    }
}

#[cfg(test)]
mod crash_recovery_tests {
    //! Recovery after a crash inside a point. Each builds the `snap/` directory a crash
    //! leaves and calls the real recovery function: no KVM, no Firecracker
    //! process, no root.

    use super::*;

    struct CrashDir(PathBuf);

    impl CrashDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "k7d-gc-fc-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_nanos())
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(p.join("vm-1").join(SNAP_SUBDIR)).unwrap();
            Self(p)
        }

        fn snap(&self) -> PathBuf {
            self.0.join("vm-1").join(SNAP_SUBDIR)
        }
    }

    impl Drop for CrashDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// An `FcVm` whose jail is the crash directory and whose VMM does not
    /// exist. `recover_point` reads only `snap/` and `config.drives`, so
    /// nothing here is ever contacted; the jail is `Brokered` because a
    /// `Local` one needs a staged chroot and a leased uid.
    fn vm_over(dir: &CrashDir) -> FcVm {
        let vm_dir = dir.0.join("vm-1");
        let config = FcConfig {
            vm_id: "vm-1".to_string(),
            memory_mb: 8,
            vcpus: 1,
            kernel: dir.0.join("vmlinux"),
            initrd: None,
            cmdline: "console=ttyS0".to_string(),
            cpu_quota_us: None,
            cpu_period_us: None,
            drives: Vec::new(),
            net: None,
            track_dirty_pages: true,
            share_load_mem: false,
            pci: false,
        };
        let jail = Jail::Brokered {
            vm_id: "vm-1".to_string(),
            uid: 60_000,
            pidfd: crate::seqmsg::pidfd_open(std::process::id()).expect("pidfd for this process"),
            dir: std::fs::File::open(&vm_dir).expect("open vm dir").into(),
            vm_dir,
        };
        FcVm::from_jail(&config, jail, std::process::id(), None, "v1.18.0")
    }

    /// The daemon died inside the first point of a booted VM: Firecracker
    /// has written the Diff and cleared its dirty log, and `base.mem` was
    /// never made. The next point must be Full, also after a second restart,
    /// and only `vmstate-1` stays to say so.
    #[test]
    fn a_point_cut_short_makes_the_next_one_full() {
        let dir = CrashDir::new("cut-short");
        let snap = dir.snap();
        std::fs::write(snap.join("vmstate-1"), b"").unwrap();
        std::fs::write(snap.join("diff-1.mem"), b"pages").unwrap();
        std::fs::write(snap.join("disk-1-scratch"), b"disk").unwrap();
        for _ in 0..2 {
            let mut vm = vm_over(&dir);
            vm.recover_point(&snap).expect("recover_point");
            assert!(vm.point.is_none() && vm.needs_full);
            assert_eq!(vm.points_taken, 1);
            let left = point_files(&snap).unwrap();
            assert_eq!(left.len(), 1, "{left:?}");
            assert_eq!(left[0].0, "vmstate-1");
        }
    }

    /// A whole latest point needs no Full, and the previous point's files,
    /// which its retirement had not removed yet, go.
    #[test]
    fn a_whole_point_is_kept_and_the_one_before_it_goes() {
        let dir = CrashDir::new("whole");
        let snap = dir.snap();
        for n in [9, 10] {
            std::fs::write(snap.join(format!("vmstate-{n}")), b"state").unwrap();
            std::fs::write(snap.join(format!("restore-{n}.mem")), b"mem").unwrap();
            std::fs::write(snap.join(format!("dilation-{n}")), b"1").unwrap();
        }
        std::fs::write(snap.join("base.mem"), b"mem").unwrap();
        let mut vm = vm_over(&dir);
        vm.recover_point(&snap).expect("recover_point");
        assert_eq!(vm.point.as_ref().unwrap().index, 10);
        assert!(!vm.needs_full && snap.join("base.mem").exists());
        assert!(!snap.join("restore-9.mem").exists());
        assert_eq!(point_files(&snap).unwrap().len(), 4);
    }

    /// A crash inside point 2 leaves point 1 whole: recovery keeps point 1,
    /// and the next point is Full.
    #[test]
    fn a_cut_short_point_leaves_the_whole_one_before_it() {
        let dir = CrashDir::new("earlier");
        let snap = dir.snap();
        // Point 1 was completed: vmstate + restore file.
        std::fs::write(snap.join("vmstate-1"), b"state-1").unwrap();
        std::fs::write(snap.join("restore-1.mem"), b"mem-1").unwrap();
        std::fs::write(snap.join("dilation-1"), b"1").unwrap();
        // Point 2 crashed after Firecracker wrote its vmstate: no restore.
        std::fs::write(snap.join("vmstate-2"), b"state-2").unwrap();

        let mut vm = vm_over(&dir);
        vm.recover_point(&snap).expect("recover_point");

        assert!(
            vm.point.is_some(),
            "point 1 is still whole on disk and must be kept"
        );
        assert_eq!(vm.point.as_ref().unwrap().index, 1);
        assert!(vm.needs_full);
    }

    /// The dilation record is written last, so a point without one was cut
    /// short and must not come back at factor 1.
    #[test]
    fn a_point_with_no_dilation_record_is_not_whole() {
        let dir = CrashDir::new("no-dilation");
        let snap = dir.snap();
        // Every file of point 1 except the dilation record, which is
        // written last.
        std::fs::write(snap.join("vmstate-1"), b"state-1").unwrap();
        std::fs::write(snap.join("restore-1.mem"), b"mem-1").unwrap();

        let mut vm = vm_over(&dir);
        // Refusing the point is one fix; recovering it at the factor it was
        // really taken at is the other. Neither may invent factor 1.
        let recovered = vm
            .recover_point(&snap)
            .ok()
            .and_then(|()| vm.point.as_ref().map(|p| p.dilation));
        assert!(
            recovered != Some(1),
            "a point with no dilation record must not come back at factor 1"
        );
    }
}
