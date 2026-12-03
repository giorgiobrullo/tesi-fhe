//! Encrypted selection between two tuples, driven by a comparison control.
//!
//! For every selected lane the output is left + c * (right - left) with c in {0, 1}. The
//! difference is moved into a GLWE by the PFKS window key, which also multiplies it by the
//! public window polynomial W = sum of X^d for |d - 1536| <= 127. A blind rotation by the
//! control then reads the coefficient of W at the control's rotation index: 1 when the index
//! lies within 127 of 1536 (choose right), 0 near 512 (keep left). The raw comparison control is
//! too noisy for that window, so a bootstrap first refreshes it to exactly 12 * 2^59 or
//! 4 * 2^59 (rotation index 1536 or 512); the refresh reads the control at 128 * k - 64 for an
//! integer k and so tolerates an error up to 63. The refreshed control is key switched again
//! (thesis §3.4, selector control refreshed to 512/1536 with margin 63 and window radius 127). Both key switches add a public mean correction so the rounding error is centered. Up
//! to four lanes share one rotation by sitting at offsets 0, 256, 512 and 768 of the same
//! accumulator ("pack4"); 256 > 2 * 127 keeps their windows disjoint. Lanes whose value is
//! known to both operands are not selected at all: the caller restores the public constant.
use crate::params::{DIGIT_DELTA, POLYNOMIAL_SIZE, ROTATION_LOG_MODULUS};
use crate::plan::{Merge, MAX_PAYLOADS_PER_GROUP};
use crate::primitives::{
    accumulator, blind_rotate, extract, keyswitch, rotate_assign, trivial, Glwe, KeyPair, Lwe,
};
use rayon::prelude::*;
use tfhe::core_crypto::prelude::*;

/// Offset between payloads sharing one accumulator.
pub(crate) const PAYLOAD_STRIDE: usize = 256;
/// Half-width of the window around the refreshed "choose right" index 1536.
pub(crate) const SELECTION_RADIUS: usize = 127;

/// The public PFKS window polynomial. A key generated for another window is rejected.
pub fn window_function() -> PolynomialOwned<u64> {
    let mut coefficients = vec![0u64; POLYNOMIAL_SIZE];
    coefficients[1536 - SELECTION_RADIUS..=1536 + SELECTION_RADIUS].fill(1);
    Polynomial::from_container(coefficients)
}

/// Key switch followed by the public mean correction: the centered modulus-switch correction of
/// the mask plus half a rotation step is added to the body.
fn centered_keyswitch(input: &Lwe, ksk: &LweKeyswitchKeyOwned<u64>) -> Lwe {
    let mut small = keyswitch(ksk, input);
    let (_, correction, _) = lwe_ciphertext_centered_binary_modulus_switch::<u64, usize, _>(
        small.as_view(),
        CiphertextModulusLog(ROTATION_LOG_MODULUS),
    )
    .into_raw_parts();
    let mean_correction =
        correction.wrapping_add(1 << (u64::BITS as usize - ROTATION_LOG_MODULUS - 1));
    *small.get_mut_body().data = small.get_body().data.wrapping_add(mean_correction);
    small
}

/// Small control at rotation index 1536 (left > right) or 512 (otherwise), shared by every
/// payload group of one selection: two key switches, one blind rotation and one sample.
fn prepare_control(combined: &Lwe, keys: KeyPair<'_>) -> Lwe {
    let small = centered_keyswitch(combined, keys.ksk);
    #[cfg(test)]
    crate::probe::record(crate::probe::Site::Control, &small);
    let mut lut = accumulator(&vec![4 * DIGIT_DELTA; POLYNOMIAL_SIZE]);
    blind_rotate(&small, &mut lut, keys.bsk);
    // The constant table yields +-4 * 2^59 by the negacyclic sign; adding 8 * 2^59 gives 12 or 4.
    let mut refreshed = extract(&lut, 0);
    *refreshed.get_mut_body().data = refreshed.get_body().data.wrapping_add(8 * DIGIT_DELTA);
    let control = centered_keyswitch(&refreshed, keys.ksk);
    #[cfg(test)]
    crate::probe::record(crate::probe::Site::Refreshed, &control);
    control
}

fn map<T: Send, R: Send>(
    items: Vec<T>,
    parallel: bool,
    f: impl Fn(T) -> R + Sync + Send,
) -> Vec<R> {
    if parallel {
        items.into_par_iter().map(f).collect()
    } else {
        items.into_iter().map(f).collect()
    }
}

/// Select the lanes listed in `groups` (each group shares one rotation). Lanes outside every
/// group are returned as trivial zeros. PFKS terms and group rotations run in parallel when
/// asked; the result does not depend on the schedule.
pub(crate) fn select<const N: usize>(
    left: &[Lwe],
    right: &[Lwe],
    combined: &Lwe,
    groups: &[&[usize]],
    window: &LwePrivateFunctionalPackingKeyswitchKeyOwned<u64>,
    keys: KeyPair<'_>,
    parallel: bool,
) -> [Lwe; N] {
    assert_eq!((left.len(), right.len()), (N, N));
    let mut seen = [false; N];
    for &lane in groups.iter().flat_map(|group| group.iter()) {
        assert!(
            lane < N && !seen[lane],
            "selected payload must appear exactly once"
        );
        seen[lane] = true;
    }
    assert!(groups
        .iter()
        .all(|group| (1..=MAX_PAYLOADS_PER_GROUP).contains(&group.len())));
    let control = prepare_control(combined, keys);
    let lanes: Vec<usize> = groups
        .iter()
        .flat_map(|group| group.iter().copied())
        .collect();
    let terms = map(lanes, parallel, |lane| {
        let mut difference = right[lane].clone();
        lwe_ciphertext_sub_assign(&mut difference, &left[lane]);
        let mut term = Glwe::new(
            0,
            window.output_glwe_size(),
            window.output_polynomial_size(),
            difference.ciphertext_modulus(),
        );
        private_functional_keyswitch_lwe_ciphertext_into_glwe_ciphertext(
            window,
            &mut term,
            &difference,
        );
        (lane, term)
    });
    let mut terms: [Option<Glwe>; N] = {
        let mut slots: [Option<Glwe>; N] = std::array::from_fn(|_| None);
        for (lane, term) in terms {
            slots[lane] = Some(term);
        }
        slots
    };
    let packed: Vec<Vec<(usize, Glwe)>> = groups
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|&lane| (lane, terms[lane].take().expect("selected lane")))
                .collect()
        })
        .collect();
    let selected = map(packed, parallel, |group| {
        let lanes: Vec<usize> = group.iter().map(|(lane, _)| *lane).collect();
        let mut sum: Option<Glwe> = None;
        for (position, (_, mut term)) in group.into_iter().enumerate() {
            rotate_assign(&mut term, position * PAYLOAD_STRIDE);
            match sum.as_mut() {
                Some(sum) => {
                    for (word, value) in sum.as_mut().iter_mut().zip(term.as_ref()) {
                        *word = word.wrapping_add(*value);
                    }
                }
                None => sum = Some(term),
            }
        }
        let mut sum = sum.expect("nonempty group");
        blind_rotate(&control, &mut sum, keys.bsk);
        lanes
            .into_iter()
            .enumerate()
            .map(|(position, lane)| {
                let mut output = extract(&sum, position * PAYLOAD_STRIDE);
                lwe_ciphertext_add_assign(&mut output, &left[lane]);
                #[cfg(test)]
                crate::probe::record(crate::probe::Site::Payload, &output);
                (lane, output)
            })
            .collect::<Vec<_>>()
    });
    let mut outputs: [Option<Lwe>; N] = std::array::from_fn(|_| None);
    for (lane, output) in selected.into_iter().flatten() {
        outputs[lane] = Some(output);
    }
    std::array::from_fn(|lane| outputs[lane].take().unwrap_or_else(|| trivial(0)))
}

/// Copy the public constants of a merge into the selected tuple. Both children must hold the
/// same noiseless encryption; this is a check on public bytes, never on encrypted values.
pub(crate) fn restore_constants<const N: usize>(
    merge: &Merge<N>,
    left: &[Lwe; N],
    right: &[Lwe; N],
    out: &mut [Lwe; N],
) {
    for (lane, known) in merge
        .constants
        .iter()
        .enumerate()
        .skip(crate::plan::SCORE_LANES)
    {
        if let Some(value) = known {
            for input in [&left[lane], &right[lane]] {
                assert!(input.get_mask().as_ref().iter().all(|word| *word == 0));
                assert_eq!(*input.get_body().data, value * DIGIT_DELTA);
            }
            out[lane] = left[lane].clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Window coefficient at a negacyclic degree.
    pub(crate) fn window_at(window: &[u64], degree: i64) -> i64 {
        let coefficient = window[degree.rem_euclid(2048) as usize] as i64;
        if degree.div_euclid(2048).rem_euclid(2) == 0 {
            coefficient
        } else {
            -coefficient
        }
    }

    #[test]
    fn four_packed_lanes_have_no_cross_terms_within_the_selection_radius() {
        let window = window_function();
        assert_eq!(
            window.as_ref().iter().sum::<u64>(),
            2 * SELECTION_RADIUS as u64 + 1
        );
        let offsets: Vec<i64> = (0..MAX_PAYLOADS_PER_GROUP as i64)
            .map(|i| i * PAYLOAD_STRIDE as i64)
            .collect();
        let mut checked = 0;
        for choose_right in [false, true] {
            let center = if choose_right { 1536 } else { 512 };
            for (out_index, out) in offsets.iter().enumerate() {
                for (term_index, term) in offsets.iter().enumerate() {
                    for error in -(SELECTION_RADIUS as i64)..=SELECTION_RADIUS as i64 {
                        let value = window_at(window.as_ref(), center + error + out - term);
                        assert_eq!(value, i64::from(choose_right && out_index == term_index));
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 2 * 16 * 255);
    }

    #[test]
    #[should_panic(expected = "selected payload must appear exactly once")]
    fn repeated_payload_is_rejected_before_ciphertext_work() {
        let zero: [Lwe; 6] = std::array::from_fn(|_| trivial(0));
        let window = LwePrivateFunctionalPackingKeyswitchKey::new(
            0u64,
            DecompositionBaseLog(22),
            DecompositionLevelCount(1),
            LweDimension(2048),
            GlweSize(2),
            PolynomialSize(2048),
            CiphertextModulus::new_native(),
        );
        let ksk = LweKeyswitchKey::new(
            0u64,
            DecompositionBaseLog(3),
            DecompositionLevelCount(5),
            LweDimension(2048),
            LweDimension(859),
            CiphertextModulus::new_native(),
        );
        let bsk = FourierLweBootstrapKey::new(
            LweDimension(859),
            GlweSize(2),
            PolynomialSize(2048),
            DecompositionBaseLog(23),
            DecompositionLevelCount(1),
        );
        select::<6>(
            &zero,
            &zero,
            &zero[0],
            &[&[0, 1], &[1, 2]],
            &window,
            KeyPair {
                ksk: &ksk,
                bsk: &bsk,
            },
            false,
        );
    }
}
