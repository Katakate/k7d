//! Protocol versions for the control socket and the guest agent.
//!
//! A peer is accepted at this side's version or one below. Anything else
//! is refused with an error that names both versions.
//!
//! The numbers change only when a wire type changes, not with every
//! release. `fixtures/wire-shape.txt` is the committed declaration of
//! those types. `cargo test -p k7d-proto` fails when a declaration
//! changes and the file was not refreshed. The plan check runs
//! `utils/check-proto-version.sh` against the last tag reachable from
//! the commit. It fails when the shape file changed since a final
//! release and both constants stayed at that tag's values. A
//! pre-release of a version that has no final tag, such as
//! `v0.12.0-rc2`, does not freeze the protocol.

/// Control-socket protocol name. `hello.proto` must be this.
pub const CONTROL_PROTO_NAME: &str = "k7d-control";

/// Control-socket protocol version this crate speaks.
///
/// Version 1 is the first handshake. Version 2 is that handshake after
/// the `capabilities` reply took k7's names. Version 4 adds
/// `sandbox_post_fork` and the `usage` op, and it is the version this
/// crate speaks. 0.12.0 is unreleased, so a wire change inside that
/// version does not bump it. A hello at version 2 is two behind and
/// is refused. Version 3 is still accepted, which is what a 0.11.0
/// client and k7 0.x send.
pub const CONTROL_PROTO_VERSION: u32 = 4;

/// Guest-agent protocol version this crate speaks.
///
/// Version 0 is an agent whose `pong` omits `proto_version` (every agent
/// built before the handshake). Version 1 is the first `pong` that
/// carries the field. Version 2 is the version this crate speaks: adding
/// the field was a wire change, so a missing field is now two behind and
/// is refused. A pong that still says version 1 is accepted.
pub const AGENT_PROTO_VERSION: u32 = 2;

/// Accept `peer` when it is `local` or `local - 1`.
///
/// # Errors
/// `peer` is anything else. The message names `peer`, `local`, and the
/// one older version this side still accepts.
pub fn accept_version(local: u32, peer: u32) -> Result<(), String> {
    let previous = local.saturating_sub(1);
    if peer == local || peer == previous {
        Ok(())
    } else {
        Err(format!(
            "protocol version {peer} refused; this side is {local} and accepts {local} or {previous}"
        ))
    }
}

/// Accept a control `hello`.
///
/// # Errors
/// `proto` is not [`CONTROL_PROTO_NAME`], or [`accept_version`] refuses
/// `peer_version`. Both versions are named.
pub fn accept_control_hello(proto: &str, peer_version: u32) -> Result<(), String> {
    if proto != CONTROL_PROTO_NAME {
        return Err(format!(
            "control protocol {proto:?} refused; this side speaks {CONTROL_PROTO_NAME} \
             version {CONTROL_PROTO_VERSION} (and {CONTROL_PROTO_VERSION} - 1)"
        ));
    }
    accept_version(CONTROL_PROTO_VERSION, peer_version).map_err(|e| format!("control hello: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_constant_accepts_itself_and_one_behind() {
        let n = CONTROL_PROTO_VERSION;
        accept_version(n, n).unwrap();
        accept_version(n, n.saturating_sub(1)).unwrap();
        let err = accept_version(n, n + 1).unwrap_err();
        assert!(err.contains(&n.to_string()), "{err}");
        assert!(err.contains(&(n + 1).to_string()), "{err}");
    }

    #[test]
    fn fixture_agent_two_behind_is_refused_and_names_both_versions() {
        let raw = include_str!("../fixtures/agent-pong-two-behind.json");
        let pong: crate::agent::Response = serde_json::from_str(raw).expect("fixture pong");
        let crate::agent::Response::Pong { proto_version, .. } = pong else {
            panic!("fixture is not a pong: {raw}");
        };
        let two_behind = AGENT_PROTO_VERSION
            .checked_sub(2)
            .expect("agent protocol version is at least 2");
        assert_eq!(
            proto_version, two_behind,
            "refresh fixtures/agent-pong-two-behind.json so its proto_version is AGENT_PROTO_VERSION - 2"
        );
        let err = accept_version(AGENT_PROTO_VERSION, proto_version).unwrap_err();
        assert!(err.contains(&AGENT_PROTO_VERSION.to_string()), "{err}");
        assert!(err.contains(&proto_version.to_string()), "{err}");
        assert!(
            err.contains(&(AGENT_PROTO_VERSION - 1).to_string()),
            "{err}"
        );
    }

    #[test]
    fn fixture_hello_two_behind_is_refused_and_names_both_versions() {
        let raw = include_str!("../fixtures/control-hello-two-behind.json");
        let hello: crate::control::Request = serde_json::from_str(raw).expect("fixture hello");
        let crate::control::Request::Hello { proto, version } = hello else {
            panic!("fixture is not a hello: {raw}");
        };
        let two_behind = CONTROL_PROTO_VERSION
            .checked_sub(2)
            .expect("control protocol version is at least 2");
        assert_eq!(proto, CONTROL_PROTO_NAME);
        assert_eq!(
            version, two_behind,
            "refresh fixtures/control-hello-two-behind.json so its version is CONTROL_PROTO_VERSION - 2"
        );
        let err = accept_control_hello(&proto, version).unwrap_err();
        assert!(err.contains(&CONTROL_PROTO_VERSION.to_string()), "{err}");
        assert!(err.contains(&version.to_string()), "{err}");
        assert!(
            err.contains(&(CONTROL_PROTO_VERSION - 1).to_string()),
            "{err}"
        );
    }

    #[test]
    fn wire_shape_is_committed_with_the_versions() {
        let shape = super::shape::declaration_shape();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/wire-shape.txt");
        let stamped =
            format!("control={CONTROL_PROTO_VERSION}\nagent={AGENT_PROTO_VERSION}\n{shape}");
        if std::env::var("K7D_UPDATE_PROTO").ok().as_deref() == Some("1") {
            std::fs::write(&path, &stamped).expect("write wire shape");
            return;
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            committed, stamped,
            "a k7d-proto wire declaration changed. A protocol version changes only when a \
             wire type changes: bump CONTROL_PROTO_VERSION or AGENT_PROTO_VERSION, then \
             refresh fixtures/wire-shape.txt with K7D_UPDATE_PROTO=1 cargo test -p k7d-proto \
             --lib version::tests::wire_shape_is_committed_with_the_versions"
        );
    }

    #[test]
    fn hello_refuses_the_wrong_protocol_name() {
        let err = accept_control_hello("other", CONTROL_PROTO_VERSION).unwrap_err();
        assert!(err.contains(CONTROL_PROTO_NAME), "{err}");
        assert!(err.contains("other"), "{err}");
    }

    #[test]
    fn hello_and_capabilities_are_non_mutating_ops() {
        let hello = crate::control::Request::Hello {
            proto: CONTROL_PROTO_NAME.to_string(),
            version: CONTROL_PROTO_VERSION,
        };
        let encoded = serde_json::to_string(&hello).expect("encode hello");
        assert!(encoded.contains("\"op\":\"hello\""), "{encoded}");
        let back: crate::control::Request = serde_json::from_str(&encoded).expect("decode hello");
        assert_eq!(back.op_name(), "hello");
        assert!(!back.is_mutating());
        let caps = crate::control::Request::Capabilities;
        assert_eq!(caps.op_name(), "capabilities");
        assert!(!caps.is_mutating());
    }
}

#[cfg(test)]
mod shape {
    /// Public declarations in `src/`. A change here is a wire-type change.
    pub(super) fn declaration_shape() -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&root)
            .expect("read k7d-proto src")
            .map(|entry| entry.expect("src entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
            .collect();
        files.sort();
        let mut out = String::new();
        for path in files {
            let name = path.file_name().expect("file name").to_string_lossy();
            let src = std::fs::read_to_string(&path).expect("read src");
            out.push_str("# ");
            out.push_str(&name);
            out.push('\n');
            out.push_str(&wire_declarations(&src));
        }
        out
    }

    fn wire_declarations(src: &str) -> String {
        let mut out = String::new();
        let mut skipping = false;
        let mut armed = false;
        let mut depth: i32 = 0;
        for line in src.lines() {
            let trimmed = line.trim();
            if !skipping && trimmed.starts_with("#[cfg(test)]") {
                armed = true;
                continue;
            }
            if !skipping && (armed || trimmed.starts_with("mod tests")) {
                armed = false;
                skipping = true;
                depth = 0;
            }
            if skipping {
                depth += i32::try_from(trimmed.matches('{').count()).unwrap_or(i32::MAX);
                depth -= i32::try_from(trimmed.matches('}').count()).unwrap_or(i32::MAX);
                if depth <= 0 && trimmed.contains('}') {
                    skipping = false;
                }
                continue;
            }
            if is_wire_decl(trimmed) {
                out.push_str(trimmed);
                out.push('\n');
            }
        }
        out
    }

    fn is_wire_decl(trimmed: &str) -> bool {
        if trimmed.starts_with("pub struct ")
            || trimmed.starts_with("pub enum ")
            || trimmed.starts_with("pub const ")
            || trimmed.starts_with("pub type ")
            || trimmed.starts_with("#[serde")
        {
            return true;
        }
        trimmed.starts_with("pub ")
            && !trimmed.starts_with("pub use ")
            && !trimmed.starts_with("pub mod ")
            && !trimmed.starts_with("pub fn ")
            && !trimmed.starts_with("pub(crate)")
    }
}
