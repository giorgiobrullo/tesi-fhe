//! Trusted-client commands of the CLI: encrypt a probe and decrypt a response.
//! They read the client key, which never leaves the client side.
use std::time::Instant;
use tfhe::core_crypto::prelude::*;
use tfhe::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
use tfhe::shortint::ClientKey;
use varco_wire::*;

fn load_client_key(dir: &str) -> ClientKey {
    let bytes = std::fs::read(format!("{dir}/client.key")).unwrap();
    let payload = decode_bound_key(&bytes, CLIENT_KEY_MAGIC)
        .unwrap_or_else(|e| panic!("chiave client non valida: {e}"));
    let key: ClientKey =
        bincode::deserialize(payload).unwrap_or_else(|e| panic!("chiave client non valida: {e}"));
    assert!(
        client_key_matches_parameters(&key),
        "chiave client incompatibile con il profilo dei parametri"
    );
    key
}

pub(crate) fn encrypt(dir: &str, probe_path: &str, out: &str) {
    let key = load_client_key(dir);
    let AtomicPatternClientKey::Standard(standard) = key.atomic_pattern else {
        panic!("richiesta client key Standard");
    };
    let (glwe_secret, _, params, _) = standard.into_raw_parts();
    let probe: Vec<i64> = std::fs::read_to_string(probe_path)
        .unwrap()
        .split_whitespace()
        .map(|x| x.parse().unwrap())
        .collect();
    let started = Instant::now();
    let coefficients =
        encode_probe_coefficients(&probe).unwrap_or_else(|e| panic!("probe non valido: {e}"));
    let mut boxed = new_seeder();
    let seeder = boxed.as_mut();
    let mut generator =
        EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
    let mut glwe = GlweCiphertext::new(
        0u64,
        glwe_secret.glwe_dimension().to_glwe_size(),
        glwe_secret.polynomial_size(),
        CiphertextModulus::new_native(),
    );
    encrypt_glwe_ciphertext(
        &glwe_secret,
        &mut glwe,
        &PlaintextList::from_container(coefficients),
        params.glwe_noise_distribution(),
        &mut generator,
    );
    std::fs::write(out, words_to_bytes(&probe_header(), &[glwe.as_ref()])).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "query_profile": QUERY_PROFILE,
            "query_profile_id": QUERY_PROFILE_ID,
            "score_delta_log": LOG_SCORE_DELTA,
            "encrypt_ms": (started.elapsed().as_secs_f64() * 1e5).round() / 100.0,
            "probe_ct_b": std::fs::metadata(out).unwrap().len(),
            "params_id": PARAMS_ID,
            "circuit_sha256": circuit_sha256(),
        })
    );
}

pub(crate) fn decrypt(dir: &str, ct_path: &str) {
    let key = load_client_key(dir);
    let (encryption_key, _) = key.encryption_key_and_noise();
    let (header, words) = bytes_to_words(&std::fs::read(ct_path).unwrap())
        .unwrap_or_else(|e| panic!("esito cifrato non valido: {e}"));
    let snapshot =
        decode_output_header(&header).unwrap_or_else(|e| panic!("esito cifrato non valido: {e}"));
    let lanes =
        output_digit_words(&words).unwrap_or_else(|e| panic!("esito cifrato non valido: {e}"));
    assert_eq!(
        encryption_key.lwe_dimension().to_lwe_size().0,
        OUTPUT_LWE_WORDS,
        "esito cifrato non valido: lwe_size incompatibile con la chiave client"
    );
    let [low, middle, high] = lanes.map(|words| {
        let ciphertext =
            LweCiphertext::from_container(words, CiphertextModulus::<u64>::new_native());
        decode_plain_digit(decrypt_lwe_ciphertext(&encryption_key, &ciphertext).0)
            .unwrap_or_else(|e| panic!("esito cifrato non valido: {e}"))
    });
    let code = reconstruct_code(low, middle, high, snapshot.gallery_size)
        .unwrap_or_else(|e| panic!("esito cifrato non valido: {e}"));
    println!(
        "{}",
        serde_json::json!({
            "query_profile": QUERY_PROFILE,
            "query_profile_id": QUERY_PROFILE_ID,
            "autorizzato": code != 0,
            "indice": code.checked_sub(1),
            "codice": code,
            "low": low,
            "middle": middle,
            "high": high,
            "iscritti": snapshot.gallery_size,
            "galleria_epoch": snapshot.epoch,
            "galleria_revision": snapshot.revision,
            "params_id": PARAMS_ID,
            "circuit_sha256": circuit_sha256(),
        })
    );
}
