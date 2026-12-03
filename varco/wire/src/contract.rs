//! Protocol constants fixed by `binding/CONTRACT.json`, and the circuit id derived from it.
use std::sync::OnceLock;

pub use varco_core::params::{
    ID_BASE, ID_DIGITS, MAX_DOMAIN_WIDTH, MAX_GALLERY_SIZE, PARAMETER_FINGERPRINT_SHA256,
    PARAMS_ID, PROBE_DIM, PROBE_NORM2_MAX, TEMPLATE_COORDINATE_MAX,
};

/// The contract document. Its SHA-256 is the circuit id.
pub const CONTRACT_JSON: &[u8] = include_bytes!("../../binding/CONTRACT.json");

pub const WIRE_VERSION: u64 = 10;
/// The only query profile: the probe at scale 2^51, read by one sample extraction per template.
pub const QUERY_PROFILE: &str = "full51";
pub const QUERY_PROFILE_ID: u64 = 3;
pub const LOG_SCORE_DELTA: u32 = 51;
pub const LOG_DIGIT_DELTA: u32 = 59;
pub const POLYNOMIAL_SIZE: usize = 2048;
pub const GLWE_DIMENSION: usize = 1;
pub const OUTPUT_LWE_WORDS: usize = 2049;

pub const PROBE_MAGIC: u64 = u64::from_le_bytes(*b"VARCOPRB");
pub const OUTPUT_MAGIC: u64 = u64::from_le_bytes(*b"VARCOOUT");
pub const CLIENT_KEY_MAGIC: u64 = u64::from_le_bytes(*b"VARCOCLK");
pub const SERVER_KEY_MAGIC: u64 = u64::from_le_bytes(*b"VARCOSRV");
pub const PROBE_FIXED_HEADER_WORDS: usize = 7;
pub const OUTPUT_FIXED_HEADER_WORDS: usize = 10;

pub const MAX_SERVER_KEY_BODY_BYTES: usize = varco_core::MAX_BUNDLE_BYTES;
pub const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;
pub const MAX_ENROLLMENT_BODY_BYTES: usize = 8 * 1024;

/// SHA-256 of the contract document, as 64 lowercase hex digits.
pub fn circuit_sha256() -> &'static str {
    static ID: OnceLock<String> = OnceLock::new();
    ID.get_or_init(|| crate::sha256_hex(CONTRACT_JSON))
}

/// The contract fields that /stato publishes and that a client must find equal to its own.
pub fn status_contract() -> serde_json::Value {
    serde_json::json!({
        "wire_version": WIRE_VERSION,
        "circuit_sha256": circuit_sha256(),
        "params_id": PARAMS_ID,
        "params_fingerprint_sha256": PARAMETER_FINGERPRINT_SHA256,
        "query_profile": QUERY_PROFILE,
        "query_profile_id": QUERY_PROFILE_ID,
        "max_gallery_size": MAX_GALLERY_SIZE,
    })
}

pub fn validate_gallery_size(n: usize) -> Result<(), String> {
    if !(1..=MAX_GALLERY_SIZE).contains(&n) {
        return Err(format!("gallery size must be in 1..={MAX_GALLERY_SIZE}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn text(magic: u64) -> String {
        String::from_utf8(magic.to_le_bytes().to_vec()).unwrap()
    }

    #[test]
    fn compiled_constants_match_the_contract_document() {
        let contract: Value = serde_json::from_slice(CONTRACT_JSON).unwrap();
        assert_eq!(contract["wire_version"], WIRE_VERSION);
        assert_eq!(contract["parameters"]["id"], PARAMS_ID);
        assert_eq!(
            contract["parameters"]["fingerprint_sha256"],
            PARAMETER_FINGERPRINT_SHA256
        );
        assert_eq!(contract["circuit"]["core_id"], varco_core::ID_CONTRACT);
        assert_eq!(
            contract["query"],
            json!({
                "profile": QUERY_PROFILE,
                "profile_id": QUERY_PROFILE_ID,
                "dimension": PROBE_DIM,
                "coordinates": [-TEMPLATE_COORDINATE_MAX, TEMPLATE_COORDINATE_MAX],
                "maximum_norm2": PROBE_NORM2_MAX,
                "score_delta_log": LOG_SCORE_DELTA,
                "glwe_size": GLWE_DIMENSION + 1,
                "polynomial_size": POLYNOMIAL_SIZE,
                "fixed_header_words": PROBE_FIXED_HEADER_WORDS,
            })
        );
        assert_eq!(
            contract["output"],
            json!({
                "digits": ID_DIGITS,
                "base": ID_BASE,
                "digit_delta_log": LOG_DIGIT_DELTA,
                "lwe_words": OUTPUT_LWE_WORDS,
                "decode": "low + 15*middle + 225*high",
                "fixed_header_words": OUTPUT_FIXED_HEADER_WORDS,
            })
        );
        assert_eq!(
            contract["gallery"],
            json!({"minimum_size": 1, "maximum_size": MAX_GALLERY_SIZE,
                   "maximum_domain_width": MAX_DOMAIN_WIDTH})
        );
        assert_eq!(
            contract["magics"],
            json!({"client_key": text(CLIENT_KEY_MAGIC), "server_key": text(SERVER_KEY_MAGIC),
                   "probe": text(PROBE_MAGIC), "output": text(OUTPUT_MAGIC)})
        );
        assert_eq!(
            contract["http_limits_bytes"],
            json!({"key": MAX_SERVER_KEY_BODY_BYTES, "probe": MAX_PROBE_BODY_BYTES,
                   "enrollment": MAX_ENROLLMENT_BODY_BYTES})
        );
        let p = &contract["parameters"];
        use varco_core::params::*;
        assert_eq!(
            [
                &p["lwe_dimension"],
                &p["glwe_dimension"],
                &p["polynomial_size"],
                &p["ks_base_log"],
                &p["ks_level"],
                &p["pbs_base_log"],
                &p["pbs_level"],
                &p["head_base_log"],
                &p["head_level"],
                &p["pfks_base_log"],
                &p["pfks_level"]
            ]
            .map(|v| v.as_u64().unwrap() as usize),
            [
                SMALL_LWE_DIMENSION,
                GLWE_SIZE - 1,
                POLYNOMIAL_SIZE,
                KS_BASE_LOG,
                KS_LEVEL_COUNT,
                PBS_BASE_LOG,
                PBS_LEVEL_COUNT,
                HEAD_BASE_LOG,
                HEAD_LEVEL_COUNT,
                PFKS_BASE_LOG,
                PFKS_LEVEL_COUNT
            ]
        );
        assert_eq!(1u64 << LOG_SCORE_DELTA, SCORE_DELTA);
        assert_eq!(1u64 << LOG_DIGIT_DELTA, DIGIT_DELTA);
        assert_eq!(OUTPUT_LWE_WORDS, BIG_LWE_DIMENSION + 1);
        assert_eq!(circuit_sha256().len(), 64);
    }
}
