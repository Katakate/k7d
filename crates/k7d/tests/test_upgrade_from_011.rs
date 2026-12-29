//! Upgrade a node that is running unmodified k7d 0.11.0 to this tree
//! without losing live `k7` and `k7-fc` sandboxes.
//!
//! The old process handles the install restart and cannot be changed.
//! Exec, lookup, and rollback have to work afterwards. The script is
//! `upgrade_from_011.sh`. If the 0.11.0 tarball is not in
//! `/var/cache/k7d/`, the script fetches that public release asset and
//! checks it against the release `SHA256SUMS`.

mod common;

use std::path::PathBuf;
use std::process::Command;

#[test]
fn upgrade_from_0_11_0_keeps_live_sandboxes() {
    let _shim = common::ensure_shim_installed();
    common::ensure_firecracker_installed();
    common::ensure_k7_fc_runtime_registered();

    // A failed install can leave 0.11.0 in /usr/local/bin. Put this
    // tree's daemon back before the next test binary runs.
    struct RestoreDaemon;
    impl Drop for RestoreDaemon {
        fn drop(&mut self) {
            common::ensure_k7d_daemon_running();
        }
    }
    let _restore = RestoreDaemon;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let status = Command::new("bash")
        .arg(root.join("crates/k7d/tests/upgrade_from_011.sh"))
        .env("K7_SRC", &root)
        .env("K7_BIN", root.join("target/release/k7d"))
        .env("K7_SHIM", root.join("target/release/containerd-shim-k7-v1"))
        .status()
        .expect("run upgrade_from_011.sh");
    assert!(status.success(), "upgrade from 0.11.0 failed: {status}");
}
