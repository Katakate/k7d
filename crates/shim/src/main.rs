#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]
#![warn(clippy::pedantic)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]

mod events;
mod exec;
mod io_bridge;
mod sandbox;
mod task;
mod usage;

use task::K7Service;

#[tokio::main]
async fn main() {
    containerd_shim::asynchronous::run::<K7Service>("io.containerd.k7.v1", Some(config())).await;
}

/// The library's reaper calls `waitpid(-1)` on every `SIGCHLD`. It took the
/// exit status of helpers this program was waiting for, and a helper that
/// ended at once was gone before `pidfd_open`. Everything started here is
/// waited for, so there is nothing else to reap.
fn config() -> containerd_shim::Config {
    containerd_shim::Config {
        no_reaper: true,
        no_sub_reaper: true,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    /// `false` ends at once, and its exit status must arrive every time.
    #[test]
    fn the_library_does_not_reap_our_helpers() {
        let config = super::config();
        assert!(config.no_reaper && config.no_sub_reaper);
        for _ in 0..200 {
            let status = k7d::spawner::command("false").status().unwrap();
            assert_eq!(status.code(), Some(1));
        }
    }
}
