//! Small LWE/GLWE building blocks shared by the circuit stages (thesis §2.5).
//!
//! A programmable bootstrap here is always spelled out as its three parts: a key switch from
//! dimension 2048 to 859, a blind rotation of a lookup-table accumulator, and a sample
//! extraction. Keeping them separate lets later stages reuse one key switch for several
//! rotations, or one rotation for several extracted samples.
use crate::params::{BIG_LWE_DIMENSION, GLWE_SIZE, POLYNOMIAL_SIZE, SMALL_LWE_DIMENSION};
use tfhe::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_monic_monomial_mul_assign;
use tfhe::core_crypto::prelude::*;
use tfhe::shortint::server_key::ModulusSwitchConfiguration;

pub(crate) type Lwe = LweCiphertextOwned<u64>;
pub(crate) type Glwe = GlweCiphertextOwned<u64>;

/// A key switching key and the bootstrap key that consumes its output.
#[derive(Clone, Copy)]
pub(crate) struct KeyPair<'a> {
    pub ksk: &'a LweKeyswitchKeyOwned<u64>,
    pub bsk: &'a FourierLweBootstrapKeyOwned,
}

pub(crate) fn native() -> CiphertextModulus<u64> {
    CiphertextModulus::new_native()
}

/// Noiseless encryption of a public plaintext: zero mask, body equal to the plaintext.
pub(crate) fn trivial(plaintext: u64) -> Lwe {
    allocate_and_trivially_encrypt_new_lwe_ciphertext(
        LweSize(BIG_LWE_DIMENSION + 1),
        Plaintext(plaintext),
        native(),
    )
}

pub(crate) fn keyswitch(ksk: &LweKeyswitchKeyOwned<u64>, input: &Lwe) -> Lwe {
    let mut small = Lwe::new(
        0,
        LweSize(SMALL_LWE_DIMENSION + 1),
        input.ciphertext_modulus(),
    );
    keyswitch_lwe_ciphertext(ksk, input, &mut small);
    small
}

/// GLWE accumulator with a zero mask and the given body polynomial.
pub(crate) fn accumulator(body: &[u64]) -> Glwe {
    let mut accumulator = Glwe::new(
        0,
        GlweSize(GLWE_SIZE),
        PolynomialSize(POLYNOMIAL_SIZE),
        native(),
    );
    accumulator.get_mut_body().as_mut().copy_from_slice(body);
    accumulator
}

/// Blind rotation of a small LWE after the standard (rounding) switch to modulus 2N.
pub(crate) fn blind_rotate(input: &Lwe, accumulator: &mut Glwe, bsk: &FourierLweBootstrapKeyOwned) {
    let switched = ModulusSwitchConfiguration::<u64>::Standard
        .lwe_ciphertext_modulus_switch::<usize, _>(
            input,
            bsk.polynomial_size().to_blind_rotation_input_modulus_log(),
        );
    blind_rotate_assign(&switched, accumulator, bsk);
}

pub(crate) fn extract(accumulator: &Glwe, degree: usize) -> Lwe {
    let mut output = Lwe::new(
        0,
        LweSize(BIG_LWE_DIMENSION + 1),
        accumulator.ciphertext_modulus(),
    );
    extract_lwe_sample_from_glwe_ciphertext(accumulator, &mut output, MonomialDegree(degree));
    output
}

/// Multiply every polynomial of a GLWE by X^degree in Z[X]/(X^N + 1).
pub(crate) fn rotate_assign(ciphertext: &mut Glwe, degree: usize) {
    for mut polynomial in ciphertext.as_mut_polynomial_list().iter_mut() {
        polynomial_wrapping_monic_monomial_mul_assign(&mut polynomial, MonomialDegree(degree));
    }
}

pub(crate) fn scaled(input: &Lwe, multiplier: u64) -> Lwe {
    let mut output = input.clone();
    for word in output.as_mut() {
        *word = word.wrapping_mul(multiplier);
    }
    output
}

pub(crate) fn sum(left: &Lwe, right: &Lwe) -> Lwe {
    let mut output = left.clone();
    lwe_ciphertext_add_assign(&mut output, right);
    output
}
