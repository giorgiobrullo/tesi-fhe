//! Varco wire format, shared by the server and the trusted client.
//!
//! Everything that crosses the network or the file system is a sequence of little-endian
//! 64-bit words: a fixed header, the circuit binding and the ciphertext body. The circuit
//! binding is the SHA-256 of `binding/CONTRACT.json`, the document that fixes parameters,
//! encodings and layouts. Keys, probes and responses built for another contract are rejected
//! before any cryptographic work.
//!
//! - [`contract`]: protocol constants and the circuit id;
//! - [`framing`]: word framing, probe and response headers;
//! - [`codec`]: probe encoding and decoding of the three ID digits;
//! - [`envelope`]: bound key files and private atomic writes.
pub mod codec;
pub mod contract;
pub mod envelope;
pub mod framing;

pub use codec::*;
pub use contract::*;
pub use envelope::*;
pub use framing::*;

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// JSON string literal with the escapes required by RFC 8259.
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_json_strings_have_a_stable_encoding() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(json_quote("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
    }
}
