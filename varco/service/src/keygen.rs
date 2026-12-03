//! Generate a new bound key family and validate it before writing.
use std::path::Path;
use std::time::Instant;
use tfhe::shortint::{ClientKey, ServerKey};
use varco_core::{EvaluationKeys, ServerBundle};
use varco_wire::*;

pub(crate) fn generate(dir: &Path) {
    for name in ["client.key", "server.key"] {
        assert!(
            !dir.join(name).exists(),
            "keygen never overwrites an existing key artifact"
        );
    }
    ensure_private_directory(dir).unwrap();
    let started = Instant::now();
    let client = ClientKey::new(PARAMETERS);
    let ordinary = ServerKey::new(&client);
    let client_payload = bincode::serialize(&client).unwrap();
    let bundle = varco_core::generate_bundle(&client, ordinary).unwrap();
    let server_payload = bincode::serialize(&bundle).unwrap();
    drop(bundle);
    let roundtrip: ServerBundle =
        bincode::deserialize(&server_payload).expect("bundle roundtrip decode");
    assert_eq!(
        server_payload,
        bincode::serialize(&roundtrip).expect("bundle roundtrip encode"),
        "serialized bundle roundtrip changed bytes"
    );
    EvaluationKeys::from_bundle(roundtrip).expect("bundle validation before writing");
    let server_envelope = encode_bound_key(SERVER_KEY_MAGIC, &server_payload);
    assert!(
        server_envelope.len() <= MAX_SERVER_KEY_BODY_BYTES,
        "serialized server bundle exceeds the fixed HTTP upload limit"
    );
    let client_path = dir.join("client.key");
    let server_path = dir.join("server.key");
    atomic_write(
        &client_path,
        &encode_bound_key(CLIENT_KEY_MAGIC, &client_payload),
        0o600,
    )
    .unwrap();
    atomic_write(&server_path, &server_envelope, 0o600).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "server_envelope_sha256": sha256_hex(&server_envelope),
            "keygen_s": (started.elapsed().as_secs_f64() * 100.0).round() / 100.0,
            "client_key_b": std::fs::metadata(client_path).unwrap().len(),
            "server_key_b": std::fs::metadata(server_path).unwrap().len(),
            "params_id": PARAMS_ID,
            "circuit_sha256": circuit_sha256(),
        })
    );
}
