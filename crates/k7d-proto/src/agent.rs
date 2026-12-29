//! Guest-agent wire protocol. One definition, spoken by the in-guest
//! agent and by the host client.
//!
//! Framing is one JSON object per line, tagged with `type`. A `pong`
//! that omits `proto_version` is version 0 (agents built before the
//! handshake). This crate speaks version 2, so that pong is two behind
//! and the host refuses it. A pong at version 1 is still accepted.

use serde::{Deserialize, Serialize};

use crate::version::AGENT_PROTO_VERSION;

/// vsock port the guest agent listens on. Native and Firecracker use it.
pub const AGENT_VSOCK_PORT: u32 = 1024;

/// One supervised guest service, as `pong` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    /// Service name (`docker`).
    pub name: String,
    /// Supervisor pid, or 0 if none.
    #[serde(default)]
    pub pid: u32,
    /// Ready probe passed.
    #[serde(default)]
    pub ready: bool,
    /// Supervisor restart count.
    #[serde(default)]
    pub restarts: u32,
}

/// Agent request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Request {
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "exec")]
    Exec { id: String, args: Vec<String> },
    #[serde(rename = "write_file")]
    WriteFile { path: String, data: String },
    #[serde(rename = "read_file")]
    ReadFile { path: String },
    #[serde(rename = "container_start")]
    ContainerStart { name: String, bundle: String },
    #[serde(rename = "container_exec")]
    ContainerExec {
        name: String,
        id: String,
        args: Vec<String>,
    },
    /// Streaming exec. After the result the connection switches to
    /// [`PtyClientMsg`] / [`PtyServerMsg`]. Without `tty` the command
    /// gets three pipes, and `term`, `rows` and `cols` have no effect.
    /// A snapshot cuts every connection into the guest. Without `tty` a new
    /// connection with the same `id` then goes on with the same command:
    /// `resume` is the number of messages that the client has.
    #[serde(rename = "container_exec_pty")]
    ContainerExecPty {
        name: String,
        id: String,
        args: Vec<String>,
        term: String,
        rows: u16,
        cols: u16,
        #[serde(default = "default_tty")]
        tty: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume: Option<u64>,
    },
    #[serde(rename = "container_wait_exec")]
    ContainerWaitExec { id: String },
    #[serde(rename = "container_stop")]
    ContainerStop { name: String },
    #[serde(rename = "container_list")]
    ContainerList,
    #[serde(rename = "container_output")]
    ContainerOutput {
        name: String,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        limit: usize,
    },
    #[serde(rename = "container_wait")]
    ContainerWait { name: String },
    #[serde(rename = "container_wait_poll")]
    ContainerWaitPoll { name: String },
    #[serde(rename = "container_signal")]
    ContainerSignal { name: String, signal: i32 },
    #[serde(rename = "container_usage")]
    ContainerUsage { name: String },
    #[serde(rename = "mount_blk")]
    MountBlk {
        device: String,
        fstype: String,
        mountpoint: String,
        ro: bool,
    },
    /// First line of a connection to an agent booted with
    /// `k7d.agent_token=`. Handled by the connection loop.
    #[serde(rename = "auth")]
    Auth { token: String },
    /// Replace the token. The current connection stays authenticated;
    /// the next `accept` requires the new one. Called by the host at
    /// the end of `post_fork`, so a fork does not keep its source's token.
    #[serde(rename = "rotate_token")]
    RotateToken { token: String },
    /// Fork / restore fix-ups. Every field is optional; an omitted
    /// object asks for none of them.
    #[serde(rename = "post_fork")]
    PostFork {
        /// Base64 of host entropy to credit and re-key the CRNG from.
        /// Empty leaves the RNG alone.
        #[serde(default)]
        entropy: String,
        /// New hostname, if any.
        #[serde(default)]
        hostname: Option<String>,
        /// Write a fresh `/etc/machine-id`.
        #[serde(default)]
        machine_id: bool,
        /// Regenerate every `/etc/ssh/ssh_host_*_key` that exists.
        #[serde(default)]
        ssh_host_keys: bool,
    },
}

/// Agent response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Response {
    #[serde(rename = "pong")]
    Pong {
        version: String,
        #[serde(default)]
        services: Vec<ServiceInfo>,
        /// [`AGENT_PROTO_VERSION`] of the agent that answered. Absent on
        /// an agent built before the handshake, which deserialises as 0.
        #[serde(default)]
        proto_version: u32,
    },
    #[serde(rename = "exec_result")]
    ExecResult {
        id: String,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    #[serde(rename = "write_file_result")]
    WriteFileResult { ok: bool, error: String },
    #[serde(rename = "read_file_result")]
    ReadFileResult {
        ok: bool,
        data: String,
        error: String,
    },
    #[serde(rename = "container_start_result")]
    ContainerStartResult { ok: bool, error: String },
    #[serde(rename = "container_exec_result")]
    ContainerExecResult { ok: bool, id: String, error: String },
    #[serde(rename = "container_exec_pty_result")]
    ContainerExecPtyResult {
        ok: bool,
        error: String,
        /// The client messages that the agent has. `None`: it cannot resume.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        received: Option<u64>,
    },
    #[serde(rename = "container_wait_exec_result")]
    ContainerWaitExecResult {
        id: String,
        done: bool,
        exit_code: i32,
        stdout: String,
        stderr: String,
    },
    #[serde(rename = "container_stop_result")]
    ContainerStopResult { ok: bool, error: String },
    #[serde(rename = "container_list_result")]
    ContainerListResult { containers: Vec<String> },
    #[serde(rename = "container_output_result")]
    ContainerOutputResult {
        ok: bool,
        stdout: String,
        stderr: String,
        error: String,
    },
    #[serde(rename = "container_wait_result")]
    ContainerWaitResult {
        ok: bool,
        exit_code: i32,
        error: String,
    },
    #[serde(rename = "container_wait_poll_result")]
    ContainerWaitPollResult {
        ok: bool,
        done: bool,
        exit_code: i32,
        error: String,
    },
    #[serde(rename = "container_signal_result")]
    ContainerSignalResult { ok: bool, error: String },
    #[serde(rename = "container_usage_result")]
    ContainerUsageResult {
        ok: bool,
        used_bytes: u64,
        capacity_bytes: u64,
        dedicated: bool,
        error: String,
    },
    #[serde(rename = "mount_blk_result")]
    MountBlkResult { ok: bool, error: String },
    #[serde(rename = "auth_result")]
    AuthResult { ok: bool, error: String },
    /// What `post_fork` changed. On failure, everything up to the failed
    /// step is filled in and `error` names the step.
    #[serde(rename = "post_fork_result")]
    PostForkResult {
        ok: bool,
        error: String,
        reseeded: bool,
        hostname: String,
        machine_id: String,
        ssh_host_keys: Vec<String>,
        hooks: Vec<String>,
        /// Interfaces a gratuitous ARP went out on.
        garp: Vec<String>,
    },
    #[serde(rename = "rotate_token_result")]
    RotateTokenResult { ok: bool, error: String },
}

fn default_tty() -> bool {
    true
}

/// Client → agent messages after a streaming exec handshake. `Eof`
/// hangs a terminal up; without a terminal it closes the command's stdin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PtyClientMsg {
    #[serde(rename = "stdin")]
    Stdin { data: String },
    #[serde(rename = "winch")]
    Winch { rows: u16, cols: u16 },
    #[serde(rename = "eof")]
    Eof,
    /// The client has the exit code: the agent can forget the command.
    #[serde(rename = "done")]
    Done,
}

/// Agent → client messages after the PTY handshake result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PtyServerMsg {
    #[serde(rename = "stdout")]
    Stdout { data: String },
    /// Only without a terminal; a terminal merges stderr into stdout.
    #[serde(rename = "stderr")]
    Stderr { data: String },
    #[serde(rename = "exit")]
    Exit { code: i32 },
}

/// `proto_version` a new agent puts on `pong`.
#[must_use]
pub const fn agent_proto_version() -> u32 {
    AGENT_PROTO_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::version::{accept_version, AGENT_PROTO_VERSION};

    fn round_trip<T>(value: &T)
    where
        T: serde::Serialize + for<'de> serde::Deserialize<'de> + PartialEq + std::fmt::Debug,
    {
        let encoded = serde_json::to_string(value).expect("encode");
        let back: T = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(&back, value, "{encoded}");
    }

    fn service() -> ServiceInfo {
        ServiceInfo {
            name: "docker".into(),
            pid: 3,
            ready: true,
            restarts: 1,
        }
    }

    #[test]
    fn every_request_round_trips() {
        let samples = [
            Request::Ping,
            Request::Exec {
                id: "e".into(),
                args: vec!["echo".into(), "hi".into()],
            },
            Request::WriteFile {
                path: "/tmp/a".into(),
                data: "YQ==".into(),
            },
            Request::ReadFile {
                path: "/tmp/a".into(),
            },
            Request::ContainerStart {
                name: "c".into(),
                bundle: "/bundle".into(),
            },
            Request::ContainerExec {
                name: "c".into(),
                id: "x".into(),
                args: vec!["true".into()],
            },
            Request::ContainerExecPty {
                name: "c".into(),
                id: "x".into(),
                args: vec!["sh".into()],
                term: "xterm".into(),
                rows: 24,
                cols: 80,
                tty: false,
                resume: Some(3),
            },
            Request::ContainerWaitExec { id: "x".into() },
            Request::ContainerStop { name: "c".into() },
            Request::ContainerList,
            Request::ContainerOutput {
                name: "c".into(),
                offset: 4,
                limit: 8,
            },
            Request::ContainerWait { name: "c".into() },
            Request::ContainerWaitPoll { name: "c".into() },
            Request::ContainerSignal {
                name: "c".into(),
                signal: 15,
            },
            Request::ContainerUsage { name: "c".into() },
            Request::MountBlk {
                device: "/dev/vdb".into(),
                fstype: "ext4".into(),
                mountpoint: "/mnt".into(),
                ro: false,
            },
            Request::Auth { token: "t".into() },
            Request::RotateToken { token: "t".into() },
            Request::PostFork {
                entropy: String::new(),
                hostname: None,
                machine_id: false,
                ssh_host_keys: false,
            },
        ];
        for sample in samples {
            round_trip(&sample);
        }
    }

    #[test]
    fn every_response_round_trips() {
        let samples = [
            Response::Pong {
                version: "0.1.0".into(),
                services: vec![service()],
                proto_version: AGENT_PROTO_VERSION,
            },
            Response::ExecResult {
                id: "e".into(),
                exit_code: 0,
                stdout: "hi".into(),
                stderr: String::new(),
            },
            Response::WriteFileResult {
                ok: true,
                error: String::new(),
            },
            Response::ReadFileResult {
                ok: true,
                data: "YQ==".into(),
                error: String::new(),
            },
            Response::ContainerStartResult {
                ok: false,
                error: "no".into(),
            },
            Response::ContainerExecResult {
                ok: true,
                id: "x".into(),
                error: String::new(),
            },
            Response::ContainerExecPtyResult {
                ok: true,
                error: String::new(),
                received: Some(2),
            },
            Response::ContainerWaitExecResult {
                id: "x".into(),
                done: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
            Response::ContainerStopResult {
                ok: true,
                error: String::new(),
            },
            Response::ContainerListResult {
                containers: vec!["c".into()],
            },
            Response::ContainerOutputResult {
                ok: true,
                stdout: "o".into(),
                stderr: String::new(),
                error: String::new(),
            },
            Response::ContainerWaitResult {
                ok: true,
                exit_code: 0,
                error: String::new(),
            },
            Response::ContainerWaitPollResult {
                ok: true,
                done: false,
                exit_code: 0,
                error: String::new(),
            },
            Response::ContainerSignalResult {
                ok: true,
                error: String::new(),
            },
            Response::ContainerUsageResult {
                ok: true,
                used_bytes: 1,
                capacity_bytes: 2,
                dedicated: true,
                error: String::new(),
            },
            Response::AuthResult {
                ok: true,
                error: String::new(),
            },
            Response::PostForkResult {
                ok: true,
                error: String::new(),
                reseeded: false,
                hostname: String::new(),
                machine_id: String::new(),
                ssh_host_keys: Vec::new(),
                hooks: Vec::new(),
                garp: Vec::new(),
            },
            Response::RotateTokenResult {
                ok: true,
                error: String::new(),
            },
            Response::MountBlkResult {
                ok: true,
                error: String::new(),
            },
        ];
        for sample in samples {
            round_trip(&sample);
        }
    }

    #[test]
    fn pty_messages_round_trip() {
        round_trip(&PtyClientMsg::Stdin {
            data: "YQ==".into(),
        });
        round_trip(&PtyClientMsg::Winch { rows: 24, cols: 80 });
        round_trip(&PtyClientMsg::Eof);
        round_trip(&PtyServerMsg::Stdout {
            data: "YQ==".into(),
        });
        round_trip(&PtyServerMsg::Stderr {
            data: "YQ==".into(),
        });
        round_trip(&PtyServerMsg::Exit { code: 0 });
    }

    #[test]
    fn old_pong_without_proto_version_is_version_zero_and_refused() {
        let raw = r#"{"type":"pong","version":"0.1.0","services":[]}"#;
        let parsed: Response = serde_json::from_str(raw).unwrap();
        match parsed {
            Response::Pong { proto_version, .. } => {
                assert_eq!(proto_version, 0);
                let err = accept_version(AGENT_PROTO_VERSION, proto_version).unwrap_err();
                assert!(err.contains(&AGENT_PROTO_VERSION.to_string()), "{err}");
                assert!(err.contains(&proto_version.to_string()), "{err}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn pong_one_behind_is_accepted() {
        let raw = r#"{"type":"pong","version":"0.1.0","services":[],"proto_version":1}"#;
        let Response::Pong { proto_version, .. } = serde_json::from_str(raw).unwrap() else {
            panic!("not a pong");
        };
        assert_eq!(proto_version, AGENT_PROTO_VERSION - 1);
        accept_version(AGENT_PROTO_VERSION, proto_version).unwrap();
    }
}
