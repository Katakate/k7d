//! HMAC-SHA256 over the config blob (RFC 2104, SHA-256).
//!
//! The MAC is the `hmac` crate's. Comparison uses `Mac::verify_slice`,
//! which compares the raw bytes in constant time.

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA256 of `message` under `key`.
///
/// # Errors
///
/// HMAC-SHA256 accepts every key length. An error here means the
/// implementation rejected the key.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; 32], String> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| format!("HMAC key: {e}"))?;
    mac.update(message);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Constant-time check of a hex HMAC against `message`.
///
/// # Errors
///
/// A bad hex string and a wrong MAC are both errors. The MAC mismatch
/// does not say which bytes differed.
pub fn verify_hmac_hex(key: &[u8], message: &[u8], hex_mac: &str) -> Result<(), String> {
    let presented = decode_hex(hex_mac)?;
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| format!("HMAC key: {e}"))?;
    mac.update(message);
    mac.verify_slice(&presented)
        .map_err(|_| "HMAC over the config does not match".to_string())
}

fn decode_hex(hex_mac: &str) -> Result<Vec<u8>, String> {
    if hex_mac.len() != 64 || !hex_mac.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return Err(format!("HMAC {hex_mac:?} is not 32 bytes of hex"));
    }
    let mut out = Vec::with_capacity(32);
    let bytes = hex_mac.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("HMAC hex has {byte:#x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::hex_bytes;

    /// RFC 4231 test case 2.
    #[test]
    fn rfc_4231_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?").unwrap();
        assert_eq!(
            hex_bytes(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        verify_hmac_hex(
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )
        .unwrap();
        let err = verify_hmac_hex(b"Jefe", b"what do ya want for nothing?", &"00".repeat(32))
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }
}
