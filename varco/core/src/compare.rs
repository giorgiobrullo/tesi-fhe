//! Encrypted comparison of two 12-bit scores given as three nibbles.
//!
//! The nibble differences d_i = left_i - right_i lie in [-15, 15] at scale 2^59, i.e. at
//! rotation offsets 128 d_i out of 4096. One programmable bootstrap per nibble maps each
//! difference to its sign in {-1, 0, 1}: the lookup table is 1 on coefficients 64..1984 and the
//! negacyclic wrap gives -1 for negative differences, while |d_i| = 0 stays within the zero band.
//! The weighted sum 4 s_top + 2 s_middle + s_low - 1/2 is then positive exactly when
//! left > right, because the most significant nonzero sign dominates (thesis §3.4, tournament
//! with three sign PBS weighted 4/2/1 minus 1/2). Its sign drives the selector: positive picks
//! the right operand, so ties keep the left one.
use crate::params::{DIGIT_DELTA, POLYNOMIAL_SIZE};
use crate::primitives::{accumulator, blind_rotate, extract, keyswitch, KeyPair, Lwe};
use rayon::prelude::*;

/// Sign lookup table at scale 2^59.
fn sign_table() -> Vec<u64> {
    (0..POLYNOMIAL_SIZE)
        .map(|i| {
            if (64..1984).contains(&i) {
                DIGIT_DELTA
            } else {
                0
            }
        })
        .collect()
}

fn sign(difference: Lwe, keys: KeyPair<'_>) -> Lwe {
    let small = keyswitch(keys.ksk, &difference);
    let mut lut = accumulator(&sign_table());
    blind_rotate(&small, &mut lut, keys.bsk);
    extract(&lut, 0)
}

/// Comparison control 4 s_0 + 2 s_1 + s_2 - 1/2 for the first three lanes of each operand.
/// The three sign bootstraps run in parallel when the caller asks for inner parallelism.
pub(crate) fn compare(left: &[Lwe], right: &[Lwe], keys: KeyPair<'_>, parallel: bool) -> Lwe {
    let stage = |lane: usize| {
        let mut difference = left[lane].clone();
        for (word, r) in difference.as_mut().iter_mut().zip(right[lane].as_ref()) {
            *word = word.wrapping_sub(*r);
        }
        sign(difference, keys)
    };
    let signs: Vec<Lwe> = if parallel {
        (0..3).into_par_iter().map(stage).collect()
    } else {
        (0..3).map(stage).collect()
    };
    let mut combined = signs[0].clone();
    for (i, word) in combined.as_mut().iter_mut().enumerate() {
        *word = signs[0].as_ref()[i]
            .wrapping_mul(4)
            .wrapping_add(signs[1].as_ref()[i].wrapping_mul(2))
            .wrapping_add(signs[2].as_ref()[i]);
    }
    *combined.get_mut_body().data = combined.get_body().data.wrapping_sub(DIGIT_DELTA / 2);
    combined
}

/// Plaintext model of the sign table at a rotation degree in 0..4096.
#[cfg(test)]
pub(crate) fn sign_model(degree: usize) -> i64 {
    let value = i64::from((64..1984).contains(&(degree % 2048)));
    if degree < 2048 {
        value
    } else {
        -value
    }
}
