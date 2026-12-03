//! Encrypted scores against plaintext templates.
//!
//! The client encrypts the probe q as one GLWE whose polynomial has q_j * 2^51 at X^j. The
//! server holds each template g in the clear, so the inner product needs no key: multiplying by
//! the public polynomial with -2 g_j at X^(511-j) puts -2<g,q> at degree 511, where one sample
//! extraction reads it. Adding the public ||g||^2 - lower gives the normalized score
//! s - lower in 0..4096 at scale 2^51, with no PBS (thesis §3.4, "score with plaintext
//! references"). Templates that differ from the first one in at most sixteen coordinates reuse
//! its product and only add the differing terms, which yields the same extracted sample.
use crate::params::{PROBE_DIM, SCORE_DELTA};
use crate::plan::{ScoreDomain, TemplateView};
use crate::primitives::{extract, Glwe, Lwe};
use rayon::prelude::*;
use tfhe::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_add_mul_assign;
use tfhe::core_crypto::prelude::*;

/// Maximum number of coordinate differences handled by the anchor shortcut.
const MAX_ANCHOR_TERMS: usize = 16;

fn product(packed: &Glwe, entry: &TemplateView<'_>) -> Glwe {
    let mut polynomial = vec![0u64; packed.polynomial_size().0];
    for (coordinate, &value) in entry.template.iter().enumerate() {
        polynomial[PROBE_DIM - 1 - coordinate] = (-2 * value) as u64;
    }
    let polynomial = Polynomial::from_container(polynomial);
    let mut product = Glwe::new(
        0u64,
        packed.glwe_size(),
        packed.polynomial_size(),
        packed.ciphertext_modulus(),
    );
    for (mut output, input) in product
        .as_mut_polynomial_list()
        .iter_mut()
        .zip(packed.as_polynomial_list().iter())
    {
        polynomial_wrapping_add_mul_assign(&mut output, &input, &polynomial);
    }
    product
}

/// Degree and scalar of every coefficient where `entry` differs from `anchor`, if few enough.
fn anchor_differences(
    anchor: &TemplateView<'_>,
    entry: &TemplateView<'_>,
) -> Option<Vec<(usize, u64)>> {
    let mut terms = Vec::new();
    for (i, (&a, &b)) in anchor.template.iter().zip(entry.template).enumerate() {
        if a != b {
            terms.push((PROBE_DIM - 1 - i, (-2 * (b - a)) as u64));
            if terms.len() > MAX_ANCHOR_TERMS {
                return None;
            }
        }
    }
    Some(terms)
}

/// Add the difference terms to every mask polynomial and to body coefficient 511, the only
/// body coefficient read by the extraction.
fn from_anchor(packed: &Glwe, anchor: &Glwe, terms: &[(usize, u64)]) -> Glwe {
    let n = packed.polynomial_size().0;
    let mut product = anchor.clone();
    let mask_len = (packed.glwe_size().0 - 1) * n;
    for (source, target) in packed.as_ref()[..mask_len]
        .chunks(n)
        .zip(product.as_mut()[..mask_len].chunks_mut(n))
    {
        for &(degree, scalar) in terms {
            for (i, &word) in source.iter().enumerate() {
                let exponent = i + degree;
                let value = word.wrapping_mul(scalar);
                let slot = &mut target[exponent % n];
                *slot = if exponent < n {
                    slot.wrapping_add(value)
                } else {
                    slot.wrapping_sub(value)
                };
            }
        }
    }
    let source_body = packed.get_body();
    let mut body = product.get_mut_body();
    for &(degree, scalar) in terms {
        let word = source_body.as_ref()[PROBE_DIM - 1 - degree];
        body.as_mut()[PROBE_DIM - 1] =
            body.as_ref()[PROBE_DIM - 1].wrapping_add(word.wrapping_mul(scalar));
    }
    product
}

/// One normalized score per template, at scale 2^51.
pub(crate) fn scores(
    packed: &Glwe,
    templates: &[TemplateView<'_>],
    domain: ScoreDomain,
) -> Vec<Lwe> {
    let anchor = product(packed, &templates[0]);
    templates
        .par_iter()
        .map(|entry| {
            let product = match anchor_differences(&templates[0], entry) {
                Some(terms) => from_anchor(packed, &anchor, &terms),
                None => product(packed, entry),
            };
            let mut score = extract(&product, PROBE_DIM - 1);
            lwe_ciphertext_plaintext_add_assign(
                &mut score,
                Plaintext(((entry.norm2 - domain.lower) as u64).wrapping_mul(SCORE_DELTA)),
            );
            score
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_shortcut_preserves_the_extracted_sample_up_to_sixteen_terms() {
        for seed in 0..8usize {
            let mut packed = Glwe::new(
                0,
                GlweSize(2),
                PolynomialSize(2048),
                CiphertextModulus::new_native(),
            );
            let mut state = seed as u64 + 1;
            for word in packed.as_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *word = state;
            }
            let anchor: Vec<i64> = (0..512).map(|i| ((i * 17 + seed) % 7) as i64 - 3).collect();
            let a = TemplateView {
                template: &anchor,
                norm2: 0,
                threshold: 0,
            };
            let original = product(&packed, &a);
            for changes in [0, 1, 8, 16, 17] {
                let mut template = anchor.clone();
                for i in 0..changes {
                    let at = (i * 31 + seed) % 512;
                    template[at] = if template[at] == 3 { -3 } else { 3 };
                }
                let entry = TemplateView {
                    template: &template,
                    norm2: 0,
                    threshold: 0,
                };
                let terms = anchor_differences(&a, &entry);
                assert_eq!(terms.is_some(), changes <= MAX_ANCHOR_TERMS);
                if let Some(terms) = terms {
                    let expected = extract(&product(&packed, &entry), PROBE_DIM - 1);
                    let actual = extract(&from_anchor(&packed, &original, &terms), PROBE_DIM - 1);
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}
