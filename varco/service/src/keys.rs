//! Upload of the bound evaluation-key bundle.
use bincode::Options;
use varco_core::{EvaluationKeys, ServerBundle};
use varco_wire::{decode_bound_key, MAX_SERVER_KEY_BODY_BYTES, SERVER_KEY_MAGIC};

pub(crate) fn deserialize_bound_server_key(data: &[u8]) -> Result<EvaluationKeys, String> {
    varco_core::validate_serialized_bundle_size(data.len())?;
    let payload = decode_bound_key(data, SERVER_KEY_MAGIC)?;
    // Native serde containers can panic on malformed geometry. Reject at upload boundary.
    std::panic::catch_unwind(|| {
        let bundle: ServerBundle = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(MAX_SERVER_KEY_BODY_BYTES as u64)
            .reject_trailing_bytes()
            .deserialize(payload)
            .map_err(|error| format!("payload bincode del bundle non valido: {error}"))?;
        EvaluationKeys::from_bundle(bundle)
    })
    .map_err(|_| "geometria interna del bundle non valida".to_string())?
}
