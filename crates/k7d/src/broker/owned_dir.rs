//! Hand the VM broker's state directories to uid `k7d` while root,
//! without trusting a path uid `k7d` can change.
//!
//! Most of these directories sit inside another one that uid `k7d`
//! owns, and a VM broker can be running while root repairs them. A
//! `chown` by path would follow a link it planted, or one it swapped in
//! after a check. Every step here is one component from a pinned
//! descriptor, with `O_NOFOLLOW`, and ownership and mode are set on the
//! descriptor.

use std::collections::VecDeque;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Links [`open_dir`] follows before it gives up on a loop.
const MAX_LINKS: u32 = 8;

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(io::Error::other)
}

fn open_at(dir: &File, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
    let c = c_name(name)?;
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `dir` is an open descriptor and `c` a valid C string, both
    // outliving the call.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` just returned this descriptor and nothing else owns it.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn mkdir_at(dir: &File, name: &OsStr) -> io::Result<()> {
    let c = c_name(name)?;
    // SAFETY: as in `open_at`. `mkdirat` does not follow a final link.
    if unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o755) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    Ok(())
}

/// The open directory as a path, for calls std has only by path.
fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

/// Only root can change the entries of `dir`.
fn root_controls(dir: &File) -> io::Result<bool> {
    let meta = dir.metadata()?;
    Ok(meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

/// Open `path` below `root` as a directory, creating what is missing.
///
/// A symlink is followed only when root alone controls every directory
/// on the way to it: setup points `/var/lib/k7d/trees` at the XFS mount
/// that way. Its target is walked by the same rule. Any other symlink is
/// refused.
pub(super) fn open_dir(root: &Path, path: &Path) -> Result<File, String> {
    let shown = root.join(path.strip_prefix("/").unwrap_or(path));
    let fail = |e: io::Error| format!("open {}: {e}", shown.display());
    let mut todo: VecDeque<OsString> = names(path)?.into();
    let mut dir = File::open(root).map_err(fail)?;
    let mut trusted = true;
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        let opened = match open_at(&dir, &name, flags) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                mkdir_at(&dir, &name).map_err(|e| format!("mkdir {}: {e}", shown.display()))?;
                open_at(&dir, &name, flags)
            }
            other => other,
        };
        let e = match opened {
            Ok(next) => {
                dir = next;
                trusted = trusted && root_controls(&dir).map_err(fail)?;
                continue;
            }
            Err(e) => e,
        };
        let Ok(target) = std::fs::read_link(fd_path(&dir).join(&name)) else {
            return Err(fail(e));
        };
        if !trusted {
            return Err(format!(
                "{}: {} is a symlink in a directory that is not only root's; \
                 refusing to hand its target to the VM broker",
                shown.display(),
                Path::new(&name).display()
            ));
        }
        links += 1;
        if links > MAX_LINKS {
            return Err(format!("{}: too many symlinks", shown.display()));
        }
        if target.is_absolute() {
            dir = File::open("/").map_err(fail)?;
        }
        for name in names(&target)?.into_iter().rev() {
            todo.push_front(name);
        }
    }
    Ok(dir)
}

fn names(path: &Path) -> Result<Vec<OsString>, String> {
    let mut out = Vec::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => out.push(name.to_os_string()),
            Component::RootDir | Component::CurDir => {}
            _ => return Err(format!("{}: `..` is refused", path.display())),
        }
    }
    Ok(out)
}

/// Set the owner of an open file or directory.
pub(super) fn give(file: &File, uid: u32, gid: u32) -> io::Result<()> {
    // `fchownat` with an empty path, not `fchown`: the un-split daemon
    // gets here after its seccomp filter, which allows only the former.
    // SAFETY: the descriptor is open and the empty C string is static.
    let rc = unsafe {
        libc::fchownat(
            file.as_raw_fd(),
            c"".as_ptr(),
            uid,
            gid,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Set the owner and then the mode of an open file or directory.
pub(super) fn give_mode(file: &File, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    give(file, uid, gid)?;
    file.set_permissions(Permissions::from_mode(mode))
}

/// Set the owner of `path`. A final symlink is changed, not followed.
pub(super) fn chown(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let fail = |e: io::Error| format!("chown {} to {uid}:{gid}: {e}", path.display());
    let c = c_name(path.as_os_str()).map_err(fail)?;
    // SAFETY: `c` is a valid C string that outlives the call.
    let rc = unsafe {
        libc::fchownat(
            libc::AT_FDCWD,
            c.as_ptr(),
            uid,
            gid,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        return Err(fail(io::Error::last_os_error()));
    }
    Ok(())
}

/// Hand an open export tree over: directories 0750, files 0640.
/// Symlinks and special files are left alone. `shown` is for messages.
pub(super) fn give_export_tree(dir: &File, shown: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let fail = |path: &Path, e: io::Error| format!("own {}: {e}", path.display());
    give_mode(dir, uid, gid, 0o750).map_err(|e| fail(shown, e))?;
    for entry in std::fs::read_dir(fd_path(dir)).map_err(|e| fail(shown, e))? {
        let entry = entry.map_err(|e| fail(shown, e))?;
        let name = entry.file_name();
        let path = shown.join(&name);
        let kind = entry.file_type().map_err(|e| fail(&path, e))?;
        if kind.is_dir() {
            let child = open_at(dir, &name, libc::O_RDONLY | libc::O_DIRECTORY)
                .map_err(|e| fail(&path, e))?;
            give_export_tree(&child, &path, uid, gid)?;
        } else if kind.is_file() {
            // `O_NONBLOCK`: an entry swapped for a FIFO must not hang the start.
            let file = open_at(dir, &name, libc::O_RDONLY | libc::O_NONBLOCK)
                .map_err(|e| fail(&path, e))?;
            let meta = file.metadata().map_err(|e| fail(&path, e))?;
            if !meta.is_file() {
                return Err(format!("{} changed while it was read", path.display()));
            }
            if meta.uid() != uid && meta.nlink() > 1 {
                return Err(format!(
                    "{} is a hard link to a file of uid {}; refusing to hand it to the VM broker",
                    path.display(),
                    meta.uid()
                ));
            }
            give_mode(&file, uid, gid, 0o640).map_err(|e| fail(&path, e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    /// A root-owned scratch root with a k7d-like uid that needs no account.
    struct Scratch(PathBuf);
    const UID: u32 = 61234;

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("k7d-owned-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
            chown(&dir, 0, 0).expect("these tests run as root");
            Self(dir)
        }
        fn dir(&self, rel: &str, uid: u32) -> PathBuf {
            let path = self.0.join(rel);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
            chown(&path, uid, uid).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn uid_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().uid()
    }

    #[test]
    fn a_root_owned_link_is_followed_and_a_missing_directory_is_made() {
        let s = Scratch::new("link");
        let real = s.dir("disks/trees", 0);
        symlink(&real, s.0.join("trees")).unwrap();
        give(&open_dir(&s.0, Path::new("/trees")).unwrap(), UID, UID).unwrap();
        assert_eq!(uid_of(&real), UID);
        assert_eq!(uid_of(&s.0.join("trees")), 0, "the link stays root's");
        open_dir(&s.0, Path::new("/a/b")).unwrap();
        assert!(s.0.join("a/b").is_dir());
    }

    #[test]
    fn a_link_in_a_broker_owned_directory_is_refused_at_every_component() {
        let s = Scratch::new("planted");
        let victim = s.dir("victim", 0);
        s.dir("victim/data", 0);
        s.dir("disks", UID);
        symlink(&victim, s.0.join("disks/last")).unwrap();
        symlink(&victim, s.0.join("disks/mid")).unwrap();
        // A root-owned directory the broker's directory holds is no
        // better: the broker can put another one in its place.
        s.dir("disks/rooted", 0);
        symlink(&victim, s.0.join("disks/rooted/in")).unwrap();
        // The walk continues by the same rule behind a link root made.
        symlink(s.0.join("disks/last"), s.0.join("trees")).unwrap();
        for path in [
            "/disks/last",
            "/disks/mid/data",
            "/disks/rooted/in",
            "/trees",
        ] {
            let err = open_dir(&s.0, Path::new(path)).expect_err(path);
            assert!(err.contains("is a symlink"), "{path}: {err}");
        }
        assert!(open_dir(&s.0, Path::new("/disks/../victim")).is_err());
    }

    #[test]
    fn a_directory_swapped_after_the_open_does_not_redirect_the_chown() {
        let s = Scratch::new("swap");
        let victim = s.dir("victim", 0);
        s.dir("disks", UID);
        let data = s.dir("disks/data", 0);
        let opened = open_dir(&s.0, Path::new("/disks/data")).unwrap();
        std::fs::rename(&data, s.0.join("disks/moved")).unwrap();
        symlink(&victim, &data).unwrap();
        give_mode(&opened, UID, UID, 0o750).unwrap();
        assert_eq!(uid_of(&victim), 0);
        assert_eq!(uid_of(&s.0.join("disks/moved")), UID);
    }

    #[test]
    fn an_export_tree_is_given_without_following_links() {
        let s = Scratch::new("export");
        let secret = s.dir("victim", 0).join("secret");
        std::fs::write(&secret, b"x").unwrap();
        let hold = s.dir("exports/snap-a", 0);
        std::fs::write(hold.join("memory.bin"), b"x").unwrap();
        symlink(&secret, hold.join("soft")).unwrap();
        symlink(s.0.join("victim"), s.0.join("exports/dirlink")).unwrap();
        let root = s.0.join("exports");
        let open = || open_dir(&s.0, Path::new("/exports")).unwrap();
        give_export_tree(&open(), &root, UID, UID).unwrap();
        assert_eq!(uid_of(&hold), UID);
        let file = std::fs::metadata(hold.join("memory.bin")).unwrap();
        assert_eq!((file.uid(), file.mode() & 0o777), (UID, 0o640));
        assert_eq!(uid_of(&secret), 0);
        assert_eq!(uid_of(&s.0.join("victim")), 0);

        std::fs::hard_link(&secret, hold.join("hard")).unwrap();
        let err = give_export_tree(&open(), &root, UID, UID).expect_err("hard link");
        assert!(err.contains("hard link"), "{err}");
        assert_eq!(uid_of(&secret), 0);
    }
}
