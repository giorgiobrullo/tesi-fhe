//! The tournament: first minimum score, then the winner's threshold, then the encrypted ID.
//!
//! Every template becomes a leaf tuple: its three encrypted score nibbles followed by public
//! lanes, the three base-15 digits of its identity and, with per-identity thresholds, its three
//! threshold nibbles. Adjacent leaves are merged level by level as in a knockout bracket; each
//! merge compares the score nibbles and selects the right tuple only when its score is strictly
//! smaller, so ties keep the earlier identity and an odd tail is carried to the next level. Only
//! lanes that are not known to both children are selected (thesis §3.4, known digits and pack4).
//! At the root a final comparison decides acceptance: with one uniform threshold the winner is
//! compared against a public sentinel tuple whose ID is zero, with per-identity thresholds the
//! winner's score is compared against its own carried threshold, and a rejection selects the
//! zero ID. Only the ID digits are selected at the root, and only two when N <= 224. The result
//! is three LWE digits at scale 2^59, decoded by the client as low + 15 middle + 225 high.
use crate::compare::compare;
use crate::counts::{operation_counts, Counts};
use crate::digits::extract_digits;
use crate::keys::EvaluationKeys;
use crate::params::DIGIT_DELTA;
use crate::plan::{
    final_id_lanes, identity_digits, mixed_public_lanes, mixed_tournament, sentinel_nibbles,
    uniform_tournament, validate_query, ExecutionMode, ScoreDomain, TemplateView, ThresholdMode,
    TournamentPlan, MIXED_LANES, SCORE_LANES, UNIFORM_LANES,
};
use crate::primitives::{trivial, Glwe, Lwe};
use crate::score::scores;
use crate::select::{restore_constants, select};
use rayon::prelude::*;

/// Inner comparator and selector parallelism is used only while at most four merges are ready;
/// wider levels are already saturated by one task per merge.
fn inner_parallel(ready_merges: usize) -> bool {
    (1..=4).contains(&ready_merges)
}

/// Leaf tuples: encrypted score nibbles, then the public lanes as noiseless ciphertexts.
fn leaves<const N: usize>(
    keys: &EvaluationKeys,
    packed: &Glwe,
    templates: &[TemplateView<'_>],
    domain: ScoreDomain,
    public: &[[u64; N]],
) -> Vec<[Lwe; N]> {
    scores(packed, templates, domain)
        .into_par_iter()
        .enumerate()
        .map(|(index, score)| {
            let nibbles = extract_digits(&score, keys.head(), keys.ordinary());
            #[cfg(test)]
            for (lane, nibble) in nibbles.iter().enumerate() {
                crate::probe::record(crate::probe::Site::Digit(index, lane), nibble);
            }
            let mut nibbles = nibbles.into_iter();
            std::array::from_fn(|lane| {
                if lane < SCORE_LANES {
                    nibbles.next().expect("three score nibbles")
                } else {
                    trivial(public[index][lane] * DIGIT_DELTA)
                }
            })
        })
        .collect()
}

/// Reduce the leaves to the tournament winner, following the public merge plan.
fn reduce<const N: usize>(
    keys: &EvaluationKeys,
    mut current: Vec<[Lwe; N]>,
    plan: &TournamentPlan<N>,
    counts: &mut Counts,
) -> [Lwe; N] {
    for level in &plan.levels {
        assert_eq!(level.len(), current.len() / 2);
        let inner = inner_parallel(level.len());
        let merged: Vec<[Lwe; N]> = current
            .par_chunks_exact(2)
            .zip(level.par_iter())
            .map(|(pair, merge)| {
                let control = compare(
                    &pair[0][..SCORE_LANES],
                    &pair[1][..SCORE_LANES],
                    keys.ordinary(),
                    inner,
                );
                let groups: Vec<&[usize]> = merge.groups.iter().map(Vec::as_slice).collect();
                let mut selected = select::<N>(
                    &pair[0],
                    &pair[1],
                    &control,
                    &groups,
                    keys.window(),
                    keys.ordinary(),
                    inner,
                );
                restore_constants(merge, &pair[0], &pair[1], &mut selected);
                selected
            })
            .collect();
        for merge in level {
            *counts += Counts::merge(merge);
        }
        let carried = (current.len() % 2 == 1).then(|| current.pop().expect("odd tail"));
        current = merged;
        current.extend(carried);
    }
    assert_eq!(current.len(), 1);
    current.pop().expect("tournament winner")
}

/// Final selection of the ID lanes between `keep` and `reject` (the right operand).
fn select_identity(
    keys: &EvaluationKeys,
    keep: &[Lwe],
    reject: &[Lwe],
    control: &Lwe,
    n: usize,
    counts: &mut Counts,
) -> [Lwe; 3] {
    let lanes = final_id_lanes(n);
    let [_, _, _, low, middle, high] = select::<UNIFORM_LANES>(
        keep,
        reject,
        control,
        &[lanes],
        keys.window(),
        keys.ordinary(),
        true,
    );
    *counts += Counts::comparison();
    *counts += Counts::selection(lanes.len(), 1);
    [low, middle, high]
}

fn uniform(
    keys: &EvaluationKeys,
    packed: &Glwe,
    templates: &[TemplateView<'_>],
    domain: ScoreDomain,
    mode: ThresholdMode,
    counts: &mut Counts,
) -> [Lwe; 3] {
    let n = templates.len();
    if mode == ThresholdMode::AllReject {
        return std::array::from_fn(|_| trivial(0));
    }
    let public: Vec<[u64; UNIFORM_LANES]> = (1..=n)
        .map(|identity| {
            let [low, middle, high] = identity_digits(identity).expect("admitted identity");
            [0, 0, 0, low, middle, high]
        })
        .collect();
    let leaves = leaves(keys, packed, templates, domain, &public);
    for _ in 0..n {
        *counts += Counts::digit_extraction();
    }
    let winner = reduce(keys, leaves, &uniform_tournament(n), counts);
    match sentinel_nibbles(mode) {
        // The sentinel stands on the left: the winner is selected when sentinel > score,
        // i.e. score <= threshold.
        Some(nibbles) => {
            let sentinel: [Lwe; UNIFORM_LANES] = std::array::from_fn(|lane| {
                trivial(nibbles.get(lane).map_or(0, |nibble| nibble * DIGIT_DELTA))
            });
            let control = compare(
                &sentinel[..SCORE_LANES],
                &winner[..SCORE_LANES],
                keys.ordinary(),
                true,
            );
            select_identity(keys, &sentinel, &winner, &control, n, counts)
        }
        None => {
            assert_eq!(mode, ThresholdMode::AllAccept);
            let [_, _, _, low, middle, high] = winner;
            [low, middle, high]
        }
    }
}

fn mixed(
    keys: &EvaluationKeys,
    packed: &Glwe,
    templates: &[TemplateView<'_>],
    domain: ScoreDomain,
    counts: &mut Counts,
) -> Result<[Lwe; 3], String> {
    let n = templates.len();
    let public: Vec<[u64; MIXED_LANES]> = templates
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            mixed_public_lanes(index, entry.threshold, domain).map(|lanes| {
                std::array::from_fn(|lane| {
                    if lane < SCORE_LANES {
                        0
                    } else {
                        lanes[lane - SCORE_LANES]
                    }
                })
            })
        })
        .collect::<Result<_, _>>()?;
    let plan = mixed_tournament(templates, domain)?;
    let leaves = leaves(keys, packed, templates, domain, &public);
    for _ in 0..n {
        *counts += Counts::digit_extraction();
    }
    let winner = reduce(keys, leaves, &plan, counts);
    // Reject (select the zero ID) when the winner's score exceeds its own threshold.
    let control = compare(
        &winner[..SCORE_LANES],
        &winner[UNIFORM_LANES..],
        keys.ordinary(),
        true,
    );
    let zero: [Lwe; UNIFORM_LANES] = std::array::from_fn(|_| trivial(0));
    Ok(select_identity(
        keys,
        &winner[..UNIFORM_LANES],
        &zero,
        &control,
        n,
        counts,
    ))
}

impl EvaluationKeys {
    /// Evaluate one encrypted query against the gallery. Returns the ID digits
    /// (low, middle, high) and the operation ledger.
    pub fn evaluate(
        &self,
        packed: &Glwe,
        templates: &[TemplateView<'_>],
        domain: ScoreDomain,
    ) -> Result<(Lwe, Lwe, Lwe, Counts), String> {
        let plan = validate_query(packed, templates, domain)?;
        let expected = operation_counts(templates)?;
        let mut counts = Counts::default();
        let [low, middle, high] = match plan.mode {
            ExecutionMode::Uniform(mode) => {
                uniform(self, packed, templates, domain, mode, &mut counts)
            }
            ExecutionMode::MixedWinnerThreshold => {
                mixed(self, packed, templates, domain, &mut counts)?
            }
        };
        if counts != expected {
            return Err("actual operation ledger differs from the planned circuit".into());
        }
        Ok((low, middle, high, counts))
    }
}

#[cfg(test)]
mod tests {
    //! Key-free plaintext model of the tournament: the same plans, lookup tables and window as
    //! the circuit, applied to cleartext nibbles at their rotation indices.
    use super::*;
    use crate::compare::sign_model;
    use crate::plan::{mode_for_domain, nibbles, Merge};
    use crate::select::window_function;

    fn oracle(scores: &[i64], thresholds: &[i64]) -> u64 {
        let index = (0..scores.len()).min_by_key(|i| (scores[*i], *i)).unwrap();
        if scores[index] <= thresholds[index] {
            index as u64 + 1
        } else {
            0
        }
    }

    /// True when the selector picks the right operand.
    fn choose_right(left: &[u64], right: &[u64]) -> bool {
        let control: i64 = [4, 2, 1]
            .into_iter()
            .enumerate()
            .map(|(lane, weight)| {
                weight
                    * sign_model(
                        (128 * (left[lane] as i64 - right[lane] as i64)).rem_euclid(4096) as usize,
                    )
            })
            .sum();
        // Control refresh: constant table 4 with negacyclic sign, plus 8.
        let refreshed = if (128 * control - 64).rem_euclid(4096) < 2048 {
            12
        } else {
            4
        };
        let window = window_function();
        let degree = 128 * refreshed;
        let coefficient =
            window.as_ref()[degree % 2048] as i64 * if (degree / 2048) % 2 == 0 { 1 } else { -1 };
        assert!(coefficient == 0 || coefficient == 1);
        coefficient == 1
    }

    fn merge<const N: usize>(left: [u64; N], right: [u64; N], merge: &Merge<N>) -> [u64; N] {
        let right_wins = choose_right(&left[..3], &right[..3]);
        let mut out = [0; N];
        for &lane in merge.groups.iter().flatten() {
            out[lane] = if right_wins { right[lane] } else { left[lane] };
        }
        for (lane, known) in merge.constants.iter().enumerate().skip(SCORE_LANES) {
            if let Some(value) = known {
                assert_eq!((left[lane], right[lane]), (*value, *value));
                out[lane] = *value;
            }
        }
        out
    }

    fn winner<const N: usize>(mut current: Vec<[u64; N]>, plan: &TournamentPlan<N>) -> [u64; N] {
        for level in &plan.levels {
            let mut next: Vec<_> = current
                .chunks_exact(2)
                .zip(level)
                .map(|(pair, m)| merge(pair[0], pair[1], m))
                .collect();
            if current.len() % 2 == 1 {
                next.push(*current.last().unwrap());
            }
            current = next;
        }
        current[0]
    }

    fn decode(tuple: &[u64]) -> u64 {
        tuple[3] + 15 * tuple[4] + 225 * tuple[5]
    }

    fn clear_uniform(scores: &[i64], domain: ScoreDomain, mode: ThresholdMode) -> u64 {
        if mode == ThresholdMode::AllReject {
            return 0;
        }
        let leaves: Vec<[u64; UNIFORM_LANES]> = scores
            .iter()
            .enumerate()
            .map(|(index, score)| {
                let [a, b, c] = nibbles((score - domain.lower) as u64);
                let [low, middle, high] = identity_digits(index + 1).unwrap();
                [a, b, c, low, middle, high]
            })
            .collect();
        let winner = winner(leaves, &uniform_tournament(scores.len()));
        match sentinel_nibbles(mode) {
            Some([a, b, c]) if choose_right(&[a, b, c], &winner[..3]) => decode(&winner),
            Some(_) => 0,
            None => decode(&winner),
        }
    }

    fn clear_mixed(scores: &[i64], thresholds: &[i64], domain: ScoreDomain) -> u64 {
        let templates: Vec<_> = thresholds
            .iter()
            .map(|&threshold| TemplateView {
                template: &[],
                norm2: 0,
                threshold,
            })
            .collect();
        let leaves: Vec<[u64; MIXED_LANES]> = scores
            .iter()
            .zip(thresholds)
            .enumerate()
            .map(|(index, (score, threshold))| {
                let [a, b, c] = nibbles((score - domain.lower) as u64);
                let public = mixed_public_lanes(index, *threshold, domain).unwrap();
                [
                    a, b, c, public[0], public[1], public[2], public[3], public[4], public[5],
                ]
            })
            .collect();
        let winner = winner(leaves, &mixed_tournament(&templates, domain).unwrap());
        if choose_right(&winner[..3], &winner[6..9]) {
            0
        } else {
            decode(&winner)
        }
    }

    #[test]
    fn every_score_obeys_the_inclusive_uniform_threshold() {
        let domain = ScoreDomain {
            lower: -1024,
            upper: 3071,
        };
        for score in domain.lower..=domain.upper {
            for threshold in [
                i64::MIN,
                domain.lower - 1,
                domain.lower,
                score - 1,
                score,
                score + 1,
                domain.upper - 1,
                domain.upper,
                domain.upper + 1,
                i64::MAX,
            ] {
                let mode = mode_for_domain(threshold, domain).unwrap();
                assert_eq!(
                    clear_uniform(&[score], domain, mode),
                    u64::from(score <= threshold)
                );
                assert_eq!(
                    clear_mixed(&[score], &[threshold], domain),
                    u64::from(score <= threshold)
                );
            }
        }
    }

    #[test]
    fn uniform_trees_keep_first_ties_odd_tails_and_late_winners() {
        let domain = ScoreDomain {
            lower: 0,
            upper: 4095,
        };
        for n in [1, 2, 3, 15, 16, 127, 128, 129, 224, 225, 228, 1024, 3374] {
            let mut winners = vec![0, 14, 15, 223, 224, 225, n / 2, n - 1];
            winners.retain(|winner| *winner < n);
            for winner in winners {
                let mut scores = vec![4095; n];
                scores[winner] = 1210;
                for threshold in [-1, 1209, 1210, 1211, i64::MAX] {
                    let mode = mode_for_domain(threshold, domain).unwrap();
                    assert_eq!(
                        clear_uniform(&scores, domain, mode),
                        oracle(&scores, &vec![threshold; n])
                    );
                }
            }
            let mut tie = vec![4095; n];
            tie[0] = 1210;
            tie[n - 1] = 1210;
            assert_eq!(
                clear_uniform(&tie, domain, mode_for_domain(1210, domain).unwrap()),
                1
            );
        }
    }

    #[test]
    fn mixed_trees_carry_the_winners_own_threshold() {
        let domain = ScoreDomain {
            lower: -100,
            upper: 3995,
        };
        for (scores, thresholds, expected) in [
            (vec![0, 1], vec![-1, 2], 0),
            (vec![0, 0], vec![-1, 1], 0),
            (vec![0, 0], vec![0, -1], 1),
            (vec![1, 0], vec![2, 0], 2),
            (vec![-100, -99], vec![-101, i64::MAX], 0),
            (vec![-100, -100], vec![i64::MIN, i64::MAX], 0),
            (vec![3995, 3995], vec![i64::MAX, i64::MIN], 1),
        ] {
            assert_eq!(oracle(&scores, &thresholds), expected);
            assert_eq!(clear_mixed(&scores, &thresholds, domain), expected);
        }
        let domain = ScoreDomain {
            lower: 0,
            upper: 4095,
        };
        for n in [2, 3, 15, 16, 127, 128, 129, 224, 225, 226, 1024, 3374] {
            let mut positions = vec![0, 14, 15, 223, 224, 225, n - 1];
            positions.retain(|index| *index < n);
            for index in positions {
                let mut scores = vec![4095; n];
                scores[index] = 1210;
                for selected in [i64::MIN, -1, 1209, 1210, 1211, i64::MAX] {
                    let mut thresholds = vec![4095; n];
                    thresholds[index] = selected;
                    assert_eq!(
                        clear_mixed(&scores, &thresholds, domain),
                        oracle(&scores, &thresholds)
                    );
                }
            }
        }
    }
}
