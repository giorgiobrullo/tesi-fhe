//! Bound key files and private atomic writes.
//!
//! A key file is `[magic, version, id_len, payload_len]` (little-endian u64), the circuit id and
//! the bincode payload. The id ties the key to one contract, so a key made for another circuit is
//! rejected without deserializing it.
use crate::contract::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tfhe::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
use tfhe::shortint::ClientKey;

pub use varco_core::params::PARAMETERS;

pub const KEY_ENVELOPE_FIXED_BYTES: usize = 4 * 8;

pub fn encode_bound_key(magic: u64, payload: &[u8]) -> Vec<u8> {
    let id = circuit_sha256().as_bytes();
    let mut envelope = Vec::with_capacity(KEY_ENVELOPE_FIXED_BYTES + id.len() + payload.len());
    for word in [magic, WIRE_VERSION, id.len() as u64, payload.len() as u64] {
        envelope.extend_from_slice(&word.to_le_bytes());
    }
    envelope.extend_from_slice(id);
    envelope.extend_from_slice(payload);
    envelope
}

/// Payload of a key file with the expected magic, version and circuit id.
pub fn decode_bound_key(data: &[u8], expected_magic: u64) -> Result<&[u8], String> {
    if data.len() < KEY_ENVELOPE_FIXED_BYTES {
        return Err("chiave senza envelope: formato non supportato".into());
    }
    let word = |index: usize| {
        u64::from_le_bytes(data[8 * index..8 * index + 8].try_into().expect("8 bytes"))
    };
    if word(0) != expected_magic {
        return Err("magic della chiave non valido".into());
    }
    if word(1) != WIRE_VERSION {
        return Err(format!(
            "versione dell'envelope chiave non supportata: {}",
            word(1)
        ));
    }
    let id = circuit_sha256().as_bytes();
    if word(2) != id.len() as u64 {
        return Err("binding del circuito della chiave errato".into());
    }
    let start = KEY_ENVELOPE_FIXED_BYTES + id.len();
    let end = usize::try_from(word(3))
        .ok()
        .and_then(|length| start.checked_add(length));
    if end != Some(data.len()) {
        return Err("lunghezza dell'envelope chiave incoerente".into());
    }
    if &data[KEY_ENVELOPE_FIXED_BYTES..start] != id {
        return Err("binding del circuito della chiave errato".into());
    }
    Ok(&data[start..])
}

/// True when the client key is the Standard key of the fixed parameter preset.
pub fn client_key_matches_parameters(key: &ClientKey) -> bool {
    let AtomicPatternClientKey::Standard(standard) = key.clone().atomic_pattern else {
        return false;
    };
    let (glwe, small, params, wopbs) = standard.into_raw_parts();
    let expected: tfhe::shortint::PBSParameters = PARAMETERS.into();
    params == expected
        && wopbs.is_none()
        && glwe.glwe_dimension() == PARAMETERS.glwe_dimension
        && glwe.polynomial_size() == PARAMETERS.polynomial_size
        && small.lwe_dimension() == PARAMETERS.lwe_dimension
}

/// Create the directory if needed and restrict it to the owner.
pub fn ensure_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)?;
    Ok(())
}

/// Write through a new temporary file in the same directory, then rename it into place.
pub fn atomic_write(path: &Path, data: &[u8], unix_mode: u32) -> std::io::Result<()> {
    let invalid = |message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message);
    let parent = path
        .parent()
        .ok_or_else(|| invalid("il file deve avere una directory padre"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("nome del file non valido"))?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(".{name}.tmp-{}-{nonce}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(unix_mode);
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_reject_other_magics_versions_bindings_and_lengths() {
        let payload = b"opaque-bincode";
        for (magic, other) in [
            (SERVER_KEY_MAGIC, CLIENT_KEY_MAGIC),
            (CLIENT_KEY_MAGIC, SERVER_KEY_MAGIC),
        ] {
            let envelope = encode_bound_key(magic, payload);
            assert_eq!(decode_bound_key(&envelope, magic), Ok(&payload[..]));
            assert!(decode_bound_key(&envelope, other).is_err());
            for length in 0..envelope.len() {
                assert!(
                    decode_bound_key(&envelope[..length], magic).is_err(),
                    "truncation {length}"
                );
            }
            for version in (0..WIRE_VERSION).chain([WIRE_VERSION + 1, u64::MAX]) {
                let mut wrong = envelope.clone();
                wrong[8..16].copy_from_slice(&version.to_le_bytes());
                assert!(decode_bound_key(&wrong, magic).is_err());
            }
            for word in 2..4 {
                let mut wrong = envelope.clone();
                wrong[word * 8..(word + 1) * 8].copy_from_slice(&u64::MAX.to_le_bytes());
                assert!(decode_bound_key(&wrong, magic).is_err());
            }
            for offset in KEY_ENVELOPE_FIXED_BYTES..KEY_ENVELOPE_FIXED_BYTES + 64 {
                let mut wrong = envelope.clone();
                wrong[offset] ^= 1;
                assert!(decode_bound_key(&wrong, magic).is_err());
            }
            let mut extra = envelope.clone();
            extra.push(0);
            assert!(decode_bound_key(&extra, magic).is_err());
        }
    }

    #[test]
    fn a_version_9_envelope_is_rejected() {
        // Old layout: magic VRCHD17!, version 9, four binding lengths, payload length.
        let mut old = Vec::new();
        for word in [u64::from_le_bytes(*b"VRCHD17!"), 9, 53, 64, 85, 64, 0] {
            old.extend_from_slice(&(word as u64).to_le_bytes());
        }
        assert!(decode_bound_key(&old, SERVER_KEY_MAGIC).is_err());
    }
}
