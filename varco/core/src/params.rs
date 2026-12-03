//! TFHE parameters, plaintext scales and contract identifiers of the deployed circuit.
//!
//! All ciphertexts use one TFHE-rs 1.8.1 preset: GLWE dimension 1 with N = 2048 (so extracted
//! LWE samples have dimension 2048), LWE dimension 859 after key switching, KS base 2^3 with five
//! levels and PBS base 2^23 with one level (thesis §2.5). The circuit does not use the shortint
//! message encoding: it places its own plaintexts on the torus with the scales below. Two extra
//! keys are generated from the same secrets: a finer bootstrap key (base 2^15, two levels) for the
//! Head Start digit extraction and a private functional packing key switch (base 2^22, one level)
//! that carries the selection window (§3.4). The parameter id and fingerprint are part of the wire
//! contract and bind keys, probes and responses to this preset.
use sha2::{Digest, Sha256};

pub use tfhe::shortint::parameters::v0_11::classic::gaussian::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_MESSAGE_1_CARRY_3_KS_PBS_GAUSSIAN_2M64 as PARAMETERS;

pub const POLYNOMIAL_SIZE: usize = 2048;
pub const GLWE_SIZE: usize = 2;
/// Dimension of samples extracted from a GLWE ciphertext (k * N).
pub const BIG_LWE_DIMENSION: usize = 2048;
pub const SMALL_LWE_DIMENSION: usize = 859;
pub const KS_BASE_LOG: usize = 3;
pub const KS_LEVEL_COUNT: usize = 5;
pub const PBS_BASE_LOG: usize = 23;
pub const PBS_LEVEL_COUNT: usize = 1;
pub const HEAD_BASE_LOG: usize = 15;
pub const HEAD_LEVEL_COUNT: usize = 2;
pub const PFKS_BASE_LOG: usize = 22;
pub const PFKS_LEVEL_COUNT: usize = 1;
/// log2(2N): blind rotations read their input modulo 2N = 4096.
pub const ROTATION_LOG_MODULUS: usize = 12;

pub const PROBE_DIM: usize = 512;
/// The trusted client rejects probes with a larger squared norm before encryption.
pub const PROBE_NORM2_MAX: i64 = 1024;
pub const TEMPLATE_COORDINATE_MAX: i64 = 3;
/// Scale of the packed probe coefficients, hence of the extracted scores.
pub const SCORE_DELTA: u64 = 1 << 51;
/// Scale of every nibble and ID digit after extraction: 16 values in the upper half torus.
pub const DIGIT_DELTA: u64 = 1 << 59;
/// Normalized scores are 12-bit: three nibbles.
pub const MAX_DOMAIN_WIDTH: i64 = 4096;
pub const ID_BASE: u64 = 15;
pub const ID_DIGITS: usize = 3;
/// Identity zero is the rejection code, so 15^3 - 1 identities fit in three base-15 digits.
pub const MAX_GALLERY_SIZE: usize = 15 * 15 * 15 - 1;

// Contract identifiers, recorded in binding/CONTRACT.json.
pub const PARAMS_ID: &str = "tfhe-rs-1.8.1-v0_11-m1c3-classic-ks-pbs-gaussian-2m64";
/// Canonical description of the preset, including the noise distributions and failure
/// probability that cannot be read back from a generated key.
pub const PARAMETER_CANONICAL: &str = "tfhe-rs=1.8.1;symbol=V0_11_PARAM_MESSAGE_1_CARRY_3_KS_PBS_GAUSSIAN_2M64;bootstrap=classic_ks_pbs;modulus_switch=standard;lwe_dimension=859;glwe_dimension=1;polynomial_size=2048;lwe_noise=gaussian_stddev_2.3088161607134664e-6;glwe_noise=gaussian_stddev_2.845267479601915e-15;pbs_base_log=23;pbs_level=1;ks_base_log=3;ks_level=5;message_modulus=2;carry_modulus=8;max_noise_level=15;log2_p_fail=-64.088;ciphertext_modulus=native;encryption_key_choice=Big";
pub const PARAMETER_FINGERPRINT_SHA256: &str =
    "c75ae1d55835d669d8e03000c5426577fdcafa01bcd1b47bb0e2af65aa950fda";
pub const ID_CONTRACT: &str =
    "head-pfks-refresh4-12-w127-pack4-b22-mean2-three-id-winner-threshold.v3";

pub fn parameter_fingerprint_sha256() -> String {
    format!("{:x}", Sha256::digest(PARAMETER_CANONICAL.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_matches_the_canonical_parameter_string() {
        assert_eq!(parameter_fingerprint_sha256(), PARAMETER_FINGERPRINT_SHA256);
        assert_eq!(BIG_LWE_DIMENSION, (GLWE_SIZE - 1) * POLYNOMIAL_SIZE);
        assert_eq!(1usize << ROTATION_LOG_MODULUS, 2 * POLYNOMIAL_SIZE);
        assert_eq!(
            (
                PARAMETERS.lwe_dimension.0,
                PARAMETERS.glwe_dimension.0,
                PARAMETERS.polynomial_size.0
            ),
            (SMALL_LWE_DIMENSION, GLWE_SIZE - 1, POLYNOMIAL_SIZE)
        );
        assert_eq!(
            (PARAMETERS.ks_base_log.0, PARAMETERS.ks_level.0),
            (KS_BASE_LOG, KS_LEVEL_COUNT)
        );
        assert_eq!(
            (PARAMETERS.pbs_base_log.0, PARAMETERS.pbs_level.0),
            (PBS_BASE_LOG, PBS_LEVEL_COUNT)
        );
        assert_eq!(ID_BASE.pow(ID_DIGITS as u32) - 1, MAX_GALLERY_SIZE as u64);
    }
}
