//! Head Start digit extraction: one 12-bit score at scale 2^51 becomes three nibbles at 2^59.
//!
//! A blind rotation only reads its input modulo 2N = 4096, i.e. the top 12 bits of the torus, so
//! a nibble must be isolated before it can address a lookup table (thesis §3.4). Two rotations
//! with the finer Head bootstrap key read the top four and then five bits of the score while the
//! remaining bits are shifted upwards; two normalizer pairs then turn the low residual and the
//! middle carry into canonical nibbles. Each normalizer pair needs two outputs of the same
//! rotation index. Instead of rotating two tables, it rotates one shared "carry" table and
//! derives the low-nibble table from it with public polynomial operations, saving two blind
//! rotations per score. Every rotation here uses the Head Start corrections: a key switch whose
//! rounding error is halved and subtracted, and an exact centered modulus switch, both
//! transcribed from the Head Start patch so that the encrypted error stays centered.
use crate::params::{KS_BASE_LOG, KS_LEVEL_COUNT, ROTATION_LOG_MODULUS};
use crate::primitives::{accumulator, extract, rotate_assign, scaled, sum, Glwe, KeyPair, Lwe};
use tfhe::core_crypto::algorithms::slice_algorithms::slice_wrapping_sub_scalar_mul_assign;
use tfhe::core_crypto::prelude::*;

type Switched = LazyStandardModulusSwitchedLweCiphertext<u64, usize, Vec<u64>>;

/// Head extraction works at scale 2^58: a 5-bit lookup index occupies the top of the torus.
const HEAD_DELTA: u64 = 1 << 58;

/// Balanced base-2^3 digits of a 15-bit rounded state, least significant first: the
/// unbalanced-state decomposition of tfhe-rs, as called by the Head Start key switch.
fn balanced_digits(mut state: u64) -> [u64; KS_LEVEL_COUNT] {
    let mask = (1u64 << KS_BASE_LOG) - 1;
    std::array::from_fn(|_| {
        let residue = state & mask;
        state = ((state as i64) >> KS_BASE_LOG) as u64;
        let carry = ((residue.wrapping_sub(1) | state) & residue) >> (KS_BASE_LOG - 1);
        state = state.wrapping_add(carry);
        residue.wrapping_sub(carry << KS_BASE_LOG)
    })
}

/// Key switch that rounds each mask coefficient to its top 15 bits and subtracts half of the
/// summed rounding error from the body, so the switch adds a centered error.
fn head_start_keyswitch(ksk: &LweKeyswitchKeyOwned<u64>, input: &Lwe) -> Lwe {
    let precision = KS_BASE_LOG * KS_LEVEL_COUNT;
    let discarded = u64::BITS as usize - precision;
    let mut output = Lwe::new(
        0,
        ksk.output_key_lwe_dimension().to_lwe_size(),
        input.ciphertext_modulus(),
    );
    let mut correction = 0u64;
    for (key_block, &mask) in ksk.iter().zip(input.get_mask().as_ref()) {
        let rounded = mask.wrapping_add(1 << (discarded - 1)) & (1u64 << discarded).wrapping_neg();
        correction = correction.wrapping_add(mask.wrapping_sub(rounded));
        for (level, digit) in key_block.iter().zip(balanced_digits(rounded >> discarded)) {
            slice_wrapping_sub_scalar_mul_assign(output.as_mut(), level.as_ref(), digit);
        }
    }
    // Arithmetic halving of the wrapped sum, as in the patch.
    let half = (correction >> 1).wrapping_add(correction & (1 << 63));
    let body = *output.get_body().data;
    *output.get_mut_body().data = body.wrapping_add(*input.get_body().data).wrapping_sub(half);
    output
}

/// Exact Head Start modulus switch to 2N: the centered binary switch of tfhe-rs plus half a
/// rotation step and the tie bit that the public centered correction omits.
fn head_start_modulus_switch(small: Lwe) -> Switched {
    let log = CiphertextModulusLog(ROTATION_LOG_MODULUS);
    let shift = u64::BITS as usize - ROTATION_LOG_MODULUS;
    let mut halving_error_doubled_sum = 0i128;
    for &mask in small.get_mask().as_ref() {
        let rounded = mask.wrapping_add(1 << (shift - 1)) >> shift << shift;
        let round_error = rounded.wrapping_sub(mask) as i64;
        halving_error_doubled_sum += i128::from(2 * (round_error / 2) - round_error);
    }
    let tie_bit = u64::from(halving_error_doubled_sum < 0 && halving_error_doubled_sum % 2 != 0);
    let (small, centered_correction, raw_log) =
        lwe_ciphertext_centered_binary_modulus_switch::<u64, usize, _>(small, log).into_raw_parts();
    let correction = centered_correction
        .wrapping_add(1 << (shift - 1))
        .wrapping_add(tie_bit);
    LazyStandardModulusSwitchedLweCiphertext::from_raw_parts(small, correction, raw_log)
}

fn switch_for_rotation(input: &Lwe, ksk: &LweKeyswitchKeyOwned<u64>) -> Switched {
    head_start_modulus_switch(head_start_keyswitch(ksk, input))
}

/// Negacyclic lookup table over 32 message slots of 64 coefficients each, centered so that a
/// rotation error below 32 coefficients reads the intended slot.
fn table(values: impl Iterator<Item = u64>) -> Vec<u64> {
    let mut body: Vec<u64> = values
        .flat_map(|value| std::iter::repeat_n(value, 64))
        .collect();
    assert_eq!(body.len(), 2048);
    for value in &mut body[..32] {
        *value = value.wrapping_neg();
    }
    body.rotate_left(32);
    body
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pair {
    /// Low nibble of the residual and its carry at scale 2^58.
    Residual,
    /// Middle nibble and the carry into the top nibble.
    Carry,
}

impl Pair {
    fn carry_table(self) -> Vec<u64> {
        let delta_log = match self {
            Self::Residual => 58,
            Self::Carry => 59,
        };
        table((0..32u64).map(|r| (r / 16) << delta_log))
    }

    fn low_multiplier(self) -> u64 {
        match self {
            Self::Residual => 2,
            Self::Carry => 1,
        }
    }
}

/// Low-nibble table from the rotated carry table c: X^64 * prod_j (1 + X^(64 * 2^j)) * c
/// - 16 X^1024 * c, times two for the residual pair. Applied to every GLWE component.
fn low_from_carry(carry: &Glwe, pair: Pair) -> Glwe {
    let mut sum = carry.clone();
    for degree in [64, 128, 256, 512] {
        let mut shifted = sum.clone();
        rotate_assign(&mut shifted, degree);
        for (word, addend) in sum.as_mut().iter_mut().zip(shifted.as_ref()) {
            *word = word.wrapping_add(*addend);
        }
    }
    let mut low = sum;
    rotate_assign(&mut low, 64);
    let mut corner = carry.clone();
    rotate_assign(&mut corner, 1024);
    for (word, corner) in low.as_mut().iter_mut().zip(corner.as_ref()) {
        *word = word
            .wrapping_sub(corner.wrapping_mul(16))
            .wrapping_mul(pair.low_multiplier());
    }
    low
}

/// [low nibble, carry] of a 5-bit value with one blind rotation.
fn normalizer_pair(input: &Lwe, keys: KeyPair<'_>, pair: Pair) -> [Lwe; 2] {
    let switched = switch_for_rotation(input, keys.ksk);
    let mut carry = accumulator(&pair.carry_table());
    blind_rotate_assign(&switched, &mut carry, keys.bsk);
    let low = low_from_carry(&carry, pair);
    [extract(&low, 0), extract(&carry, 0)]
}

/// Score nibbles [top, middle, low] at scale 2^59.
pub(crate) fn extract_digits(score: &Lwe, head: KeyPair<'_>, normalizer: KeyPair<'_>) -> [Lwe; 3] {
    let mut state = score.clone();
    let mut heads = Vec::with_capacity(2);
    // Read t = 4 then t = 5 top bits; after each read the state is shifted up by 3 and 4 bits.
    for (t, multiplier) in [(4usize, 8u64), (5, 16)] {
        let mut shifted = state.clone();
        lwe_ciphertext_plaintext_sub_assign(&mut shifted, Plaintext(HEAD_DELTA));
        let switched = switch_for_rotation(&shifted, head.ksk);
        let offset = ((1u64 << t) - 1) * (HEAD_DELTA / 2);
        let mut lut =
            accumulator(&table((0u64..32).map(|m| {
                (m >> (5 - t)).wrapping_mul(HEAD_DELTA).wrapping_sub(offset)
            })));
        blind_rotate_assign(&switched, &mut lut, head.bsk);
        let mut digit = extract(&lut, 0);
        lwe_ciphertext_plaintext_add_assign(&mut digit, Plaintext(offset));
        lwe_ciphertext_sub_assign(&mut state, &scaled(&digit, 1 << (5 - t)));
        state = scaled(&state, multiplier);
        heads.push(digit);
    }
    let [low, residual_carry] = normalizer_pair(&state, normalizer, Pair::Residual);
    let [middle, top_carry] =
        normalizer_pair(&sum(&heads[1], &residual_carry), normalizer, Pair::Carry);
    let top = sum(&scaled(&heads[0], 2), &top_carry);
    [top, middle, low]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tfhe::core_crypto::prelude::CiphertextModulus;

    fn sparse_target(input: &[u64], terms: &[(usize, i64)]) -> Vec<u64> {
        let mut output = vec![0u64; input.len()];
        for &(degree, multiplier) in terms {
            for (index, word) in input.iter().enumerate() {
                let exponent = index + degree;
                let value = word.wrapping_mul(multiplier as u64);
                let target = &mut output[exponent % input.len()];
                *target = if exponent < input.len() {
                    target.wrapping_add(value)
                } else {
                    target.wrapping_sub(value)
                };
            }
        }
        output
    }

    #[test]
    fn low_table_is_a_sparse_convolution_of_every_component() {
        for pair in [Pair::Residual, Pair::Carry] {
            let mut carry = Glwe::new(
                0,
                GlweSize(2),
                PolynomialSize(2048),
                CiphertextModulus::new_native(),
            );
            for (index, word) in carry.as_mut().iter_mut().enumerate() {
                *word = (index as u64)
                    .wrapping_mul(0x9e3779b97f4a7c15)
                    .rotate_left((index % 64) as u32);
            }
            let low = low_from_carry(&carry, pair);
            let kernel: Vec<_> = (0..16)
                .map(|j| {
                    (
                        64 + 64 * j,
                        (if j == 15 { -15 } else { 1 }) * pair.low_multiplier() as i64,
                    )
                })
                .collect();
            for (input, output) in carry
                .as_ref()
                .chunks_exact(2048)
                .zip(low.as_ref().chunks_exact(2048))
            {
                assert_eq!(sparse_target(input, &kernel), output);
            }
        }
    }

    #[test]
    fn shared_carry_table_reconstructs_both_target_tables() {
        for pair in [Pair::Residual, Pair::Carry] {
            let carry = accumulator(&pair.carry_table());
            let low = low_from_carry(&carry, pair);
            let carry_delta = if pair == Pair::Residual { 58 } else { 59 };
            for (target, values) in [
                (&low, (0..32u64).map(|m| (m % 16) << 59).collect::<Vec<_>>()),
                (
                    &carry,
                    (0..32u64).map(|m| (m / 16) << carry_delta).collect(),
                ),
            ] {
                assert!(target.get_mask().as_ref().iter().all(|word| *word == 0));
                assert_eq!(
                    target.get_body().as_ref(),
                    table(values.into_iter()).as_slice()
                );
            }
        }
    }

    #[test]
    fn balanced_digits_recompose_every_rounded_state() {
        assert_eq!(balanced_digits(16_385).map(|d| d as i64), [1, 0, 0, 0, 4]);
        assert_eq!(
            balanced_digits(18_205).map(|d| d as i64),
            [-3, -4, -3, -4, -3]
        );
        // The digits recompose the rounded torus value, i.e. the state modulo 2^15.
        for state in 0u64..(1 << 15) {
            let recomposed = balanced_digits(state)
                .iter()
                .enumerate()
                .fold(0u64, |sum, (level, digit)| {
                    sum.wrapping_add(digit << (49 + 3 * level))
                });
            assert_eq!(recomposed, state << 49);
        }
    }

    #[test]
    fn modulus_switch_recovers_both_tie_classes() {
        let step = 1u64 << (64 - ROTATION_LOG_MODULUS);
        for (mask, expected) in [(step - 1, 1), (1, 0)] {
            let small = Lwe::from_container(vec![mask, 0], CiphertextModulus::new_native());
            let (_, correction, _) = head_start_modulus_switch(small).into_raw_parts();
            assert_eq!(correction, expected);
        }
    }
}
