//! Public planning: score domain, threshold mode and the known-digit tournament plan.
//!
//! Everything here depends only on the enrolled plaintext gallery, never on the query, so the
//! server can fix the circuit before its first FHE operation (thesis §3.4). The probe norm bound
//! and Cauchy-Schwarz give every score s = ||g||^2 - 2<g,q> a public interval; the union over the
//! gallery is the Cauchy domain, which must fit 12 bits so a normalized score s - lower is three
//! nibbles. With one threshold T shared by the gallery the decision is public whenever T lies
//! outside the domain (reject or accept everything); otherwise the final comparison is against a
//! sentinel score T - lower + 1. When T - 1023 is at or below the Cauchy lower bound and the
//! widened domain still fits 12 bits, the domain starts at T - 1023 instead, so the sentinel is
//! always 1024. With per-identity thresholds every leaf also
//! carries its normalized threshold and the winner's own threshold is compared at the root.
//! Finally, ID and threshold digits are public at the leaves: wherever both children of a merge
//! hold the same known digit the selector skips that lane, and the remaining lanes are packed
//! four to a blind rotation ("pack4").
use crate::params::*;
use crate::primitives::Glwe;

/// Tuple layout: lanes 0..3 hold the score nibbles (most significant first), lanes 3..6 the ID
/// digits (least significant first), lanes 6..9 the threshold nibbles of the mixed tournament.
pub(crate) const SCORE_LANES: usize = 3;
pub(crate) const UNIFORM_LANES: usize = 6;
pub(crate) const MIXED_LANES: usize = 9;
/// Payloads that share one selector blind rotation (offsets 0, 256, 512, 768).
pub(crate) const MAX_PAYLOADS_PER_GROUP: usize = 4;
/// The aligned domain starts 1023 below a uniform threshold, so its sentinel is 1024.
const ALIGNED_THRESHOLD_OFFSET: i64 = 1023;

#[derive(Clone, Copy, Debug)]
pub struct TemplateView<'a> {
    pub template: &'a [i64],
    pub norm2: i64,
    pub threshold: i64,
}

/// Inclusive range of integer scores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreDomain {
    pub lower: i64,
    pub upper: i64,
}

impl ScoreDomain {
    pub fn checked_width(self) -> Option<i64> {
        self.upper.checked_sub(self.lower)?.checked_add(1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdMode {
    AllReject,
    /// Compare against the normalized sentinel score in 1..=4095.
    CompareSentinel {
        score: u16,
    },
    AllAccept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionMode {
    Uniform(ThresholdMode),
    MixedWinnerThreshold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub cauchy_domain: ScoreDomain,
    pub execution_domain: ScoreDomain,
    pub aligned_fast_path: bool,
    pub threshold: Option<i64>,
    pub mode: ExecutionMode,
}

fn ceil_sqrt(value: u64) -> u64 {
    if value == 0 {
        return 0;
    }
    let mut lower = 1u64;
    let mut upper = value.min(1u64 << 32);
    while lower < upper {
        let middle = lower + (upper - lower) / 2;
        let quotient_ceiling = value / middle + u64::from(!value.is_multiple_of(middle));
        if middle >= quotient_ceiling {
            upper = middle;
        } else {
            lower = middle + 1;
        }
    }
    lower
}

/// ||g||^2 -/+ 2 ceil(sqrt(||g||^2 * PROBE_NORM2_MAX)) bounds the score of template g.
fn template_score_bounds(norm2: i64) -> Option<(i64, i64)> {
    let product = u64::try_from(norm2)
        .ok()?
        .checked_mul(PROBE_NORM2_MAX as u64)?;
    let radius = i64::try_from(ceil_sqrt(product)).ok()?.checked_mul(2)?;
    Some((norm2.checked_sub(radius)?, norm2.checked_add(radius)?))
}

fn validate_template(index: usize, entry: &TemplateView<'_>) -> Result<(), String> {
    if entry.template.len() != PROBE_DIM {
        return Err(format!(
            "template {index} has dimension {}, expected {PROBE_DIM}",
            entry.template.len()
        ));
    }
    let mut actual = 0i64;
    for (coordinate, &value) in entry.template.iter().enumerate() {
        if !(-TEMPLATE_COORDINATE_MAX..=TEMPLATE_COORDINATE_MAX).contains(&value) {
            return Err(format!(
                "template {index}, coordinate {coordinate}: value {value} outside [-3,3]"
            ));
        }
        actual += value * value;
    }
    if actual != entry.norm2 {
        return Err(format!(
            "template {index}: declared norm {} differs from {actual}",
            entry.norm2
        ));
    }
    Ok(())
}

fn validate_domain(domain: ScoreDomain) -> Result<(), String> {
    match domain.checked_width() {
        Some(width) if domain.lower <= domain.upper && width <= MAX_DOMAIN_WIDTH => Ok(()),
        Some(width) if domain.lower <= domain.upper => Err(format!(
            "score domain is {width} wide, maximum {MAX_DOMAIN_WIDTH}"
        )),
        _ => Err(format!(
            "invalid score domain [{},{}]",
            domain.lower, domain.upper
        )),
    }
}

/// Union of the per-template Cauchy bounds after admitting every template.
pub fn cauchy_domain(templates: &[TemplateView<'_>]) -> Result<ScoreDomain, String> {
    if templates.is_empty() {
        return Err("the gallery is empty".into());
    }
    if templates.len() > MAX_GALLERY_SIZE {
        return Err(format!(
            "gallery N={}, maximum supported N={MAX_GALLERY_SIZE}",
            templates.len()
        ));
    }
    let mut domain = ScoreDomain {
        lower: i64::MAX,
        upper: i64::MIN,
    };
    for (index, entry) in templates.iter().enumerate() {
        validate_template(index, entry)?;
        let (lower, upper) = template_score_bounds(entry.norm2)
            .ok_or_else(|| format!("template {index} norm overflows"))?;
        domain.lower = domain.lower.min(lower);
        domain.upper = domain.upper.max(upper);
    }
    validate_domain(domain)?;
    Ok(domain)
}

/// Public decision for a uniform threshold over a valid domain.
pub(crate) fn mode_for_domain(
    threshold: i64,
    domain: ScoreDomain,
) -> Result<ThresholdMode, String> {
    if !domain
        .checked_width()
        .is_some_and(|width| (1..=MAX_DOMAIN_WIDTH).contains(&width))
    {
        return Err("uniform domain must contain 1..4096 integer scores".into());
    }
    if threshold < domain.lower {
        return Ok(ThresholdMode::AllReject);
    }
    if threshold >= domain.upper {
        return Ok(ThresholdMode::AllAccept);
    }
    let score = u16::try_from(i128::from(threshold) - i128::from(domain.lower) + 1)
        .map_err(|_| "sentinel score conversion failed")?;
    Ok(ThresholdMode::CompareSentinel { score })
}

/// Choose the domain and the terminal operation from the enrolled templates.
pub fn plan(templates: &[TemplateView<'_>]) -> Result<ExecutionPlan, String> {
    let cauchy = cauchy_domain(templates)?;
    let threshold = templates[0].threshold;
    if templates.iter().any(|entry| entry.threshold != threshold) {
        return Ok(ExecutionPlan {
            cauchy_domain: cauchy,
            execution_domain: cauchy,
            aligned_fast_path: false,
            threshold: None,
            mode: ExecutionMode::MixedWinnerThreshold,
        });
    }
    // Extend the domain downwards only; the aligned sentinel is kept even when a public
    // accept would be possible on the narrower Cauchy domain.
    if let Some(lower) = threshold.checked_sub(ALIGNED_THRESHOLD_OFFSET) {
        let aligned = ScoreDomain {
            lower,
            upper: cauchy.upper,
        };
        if lower <= cauchy.lower
            && aligned
                .checked_width()
                .is_some_and(|width| (1..=MAX_DOMAIN_WIDTH).contains(&width))
        {
            return Ok(ExecutionPlan {
                cauchy_domain: cauchy,
                execution_domain: aligned,
                aligned_fast_path: true,
                threshold: Some(threshold),
                mode: ExecutionMode::Uniform(ThresholdMode::CompareSentinel {
                    score: ALIGNED_THRESHOLD_OFFSET as u16 + 1,
                }),
            });
        }
    }
    Ok(ExecutionPlan {
        cauchy_domain: cauchy,
        execution_domain: cauchy,
        aligned_fast_path: false,
        threshold: Some(threshold),
        mode: ExecutionMode::Uniform(mode_for_domain(threshold, cauchy)?),
    })
}

/// Admission of one query before any FHE operation.
pub(crate) fn validate_query(
    packed: &Glwe,
    templates: &[TemplateView<'_>],
    domain: ScoreDomain,
) -> Result<ExecutionPlan, String> {
    if packed.as_ref().len() != GLWE_SIZE * POLYNOMIAL_SIZE
        || packed.polynomial_size().0 != POLYNOMIAL_SIZE
        || packed.glwe_size().0 != GLWE_SIZE
        || !packed.ciphertext_modulus().is_native_modulus()
    {
        return Err("packed query geometry or modulus differs from the fixed profile".into());
    }
    let plan = plan(templates)?;
    if plan.execution_domain != domain {
        return Err("requested and planned execution domains differ".into());
    }
    Ok(plan)
}

pub(crate) fn nibbles(value: u64) -> [u64; 3] {
    [value >> 8, (value >> 4) & 15, value & 15]
}

/// Score nibbles of the uniform sentinel.
pub(crate) fn sentinel_nibbles(mode: ThresholdMode) -> Option<[u64; 3]> {
    match mode {
        ThresholdMode::CompareSentinel { score } if (1..=4095).contains(&score) => {
            Some(nibbles(u64::from(score)))
        }
        _ => None,
    }
}

/// Base-15 digits of an identity, least significant first.
pub(crate) fn identity_digits(identity: usize) -> Option<[u64; 3]> {
    if identity > MAX_GALLERY_SIZE {
        return None;
    }
    let identity = identity as u64;
    Some([identity % 15, (identity / 15) % 15, identity / 225])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ThresholdPayload {
    pub nibbles: [u64; 3],
    pub below_domain: bool,
}

/// A per-identity threshold, clamped to the domain and normalized to three nibbles.
pub(crate) fn threshold_payload(
    threshold: i64,
    domain: ScoreDomain,
) -> Result<ThresholdPayload, String> {
    if !domain
        .checked_width()
        .is_some_and(|width| (1..=MAX_DOMAIN_WIDTH).contains(&width))
    {
        return Err("mixed threshold requires a valid twelve-bit score domain".into());
    }
    let clamped = threshold.clamp(domain.lower, domain.upper);
    let normalized = u64::try_from(i128::from(clamped) - i128::from(domain.lower))
        .map_err(|_| "mixed threshold normalization failed")?;
    Ok(ThresholdPayload {
        nibbles: nibbles(normalized),
        below_domain: threshold < domain.lower,
    })
}

/// Public lanes 3..9 of a mixed leaf. A threshold below the domain can never accept, so that
/// leaf carries identity zero and its acceptance needs no further encrypted work.
pub(crate) fn mixed_public_lanes(
    index: usize,
    threshold: i64,
    domain: ScoreDomain,
) -> Result<[u64; 6], String> {
    let identity = index.checked_add(1).ok_or("mixed leaf index overflow")?;
    let mut digits =
        identity_digits(identity).ok_or("mixed leaf identity exceeds three base-15 digits")?;
    let threshold = threshold_payload(threshold, domain)?;
    if threshold.below_domain {
        digits = [0, 0, 0];
    }
    let [t0, t1, t2] = threshold.nibbles;
    Ok([digits[0], digits[1], digits[2], t0, t1, t2])
}

/// One merge of the tournament: lanes known to both children and the selected lane groups.
#[derive(Clone, Debug)]
pub(crate) struct Merge<const N: usize> {
    pub constants: [Option<u64>; N],
    pub groups: Vec<Vec<usize>>,
}

impl<const N: usize> Merge<N> {
    pub fn payloads(&self) -> usize {
        self.groups.iter().map(Vec::len).sum()
    }
}

/// Merges of the adjacent binary tournament, level by level; an odd tail is carried unmerged.
#[derive(Clone, Debug)]
pub(crate) struct TournamentPlan<const N: usize> {
    pub levels: Vec<Vec<Merge<N>>>,
}

impl<const N: usize> TournamentPlan<N> {
    /// Leaves give the public value of each lane, or None for the encrypted score lanes.
    pub fn from_leaves(mut current: Vec<[Option<u64>; N]>) -> Self {
        assert!(!current.is_empty());
        let mut levels = Vec::new();
        while current.len() > 1 {
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            let mut level = Vec::with_capacity(current.len() / 2);
            for pair in current.chunks_exact(2) {
                let constants = std::array::from_fn(|lane| match (pair[0][lane], pair[1][lane]) {
                    (Some(left), Some(right)) if left == right => Some(left),
                    _ => None,
                });
                let selected: Vec<usize> = (0..N)
                    .filter(|&lane| lane < SCORE_LANES || constants[lane].is_none())
                    .collect();
                let groups = selected
                    .chunks(MAX_PAYLOADS_PER_GROUP)
                    .map(<[usize]>::to_vec)
                    .collect();
                next.push(constants);
                level.push(Merge { constants, groups });
            }
            if current.len() % 2 == 1 {
                next.push(*current.last().unwrap());
            }
            current = next;
            levels.push(level);
        }
        Self { levels }
    }
}

pub(crate) fn uniform_tournament(n: usize) -> TournamentPlan<UNIFORM_LANES> {
    let leaves = (1..=n)
        .map(|identity| {
            let [low, middle, high] = identity_digits(identity).expect("admitted identity");
            [None, None, None, Some(low), Some(middle), Some(high)]
        })
        .collect();
    TournamentPlan::from_leaves(leaves)
}

pub(crate) fn mixed_tournament(
    templates: &[TemplateView<'_>],
    domain: ScoreDomain,
) -> Result<TournamentPlan<MIXED_LANES>, String> {
    let leaves = templates
        .iter()
        .enumerate()
        .map(|(index, template)| {
            mixed_public_lanes(index, template.threshold, domain).map(|public| {
                std::array::from_fn(|lane| {
                    (lane >= SCORE_LANES).then(|| public[lane - SCORE_LANES])
                })
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(TournamentPlan::from_leaves(leaves))
}

/// Galleries up to 224 identities have a constant zero third ID digit, so the final selection
/// moves only two digits.
pub(crate) fn final_id_lanes(n: usize) -> &'static [usize] {
    if n <= 224 {
        &[3, 4]
    } else {
        &[3, 4, 5]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tfhe::core_crypto::prelude::{CiphertextModulus, GlweSize, PolynomialSize};

    fn views<'a>(template: &'a [i64], thresholds: &[i64]) -> Vec<TemplateView<'a>> {
        let norm2 = template.iter().map(|value| value * value).sum();
        thresholds
            .iter()
            .map(|&threshold| TemplateView {
                template,
                norm2,
                threshold,
            })
            .collect()
    }

    /// 74 * 3^2 + 2^2 + 1^2 = 671, whose Cauchy domain is exactly [-987, 2329].
    fn norm_671() -> [i64; PROBE_DIM] {
        let mut template = [0i64; PROBE_DIM];
        template[..74].fill(3);
        template[74] = 2;
        template[75] = 1;
        template
    }

    #[test]
    fn integer_ceil_sqrt_is_exact_without_floating_point() {
        for value in 0u64..=100_000 {
            let root = ceil_sqrt(value);
            assert!(root * root >= value);
            assert!(root == 0 || (root - 1) * (root - 1) < value);
        }
        assert_eq!(ceil_sqrt(u64::MAX), 1u64 << 32);
    }

    #[test]
    fn cauchy_domain_is_checked_and_twelve_bit() {
        let mut first = [0i64; PROBE_DIM];
        first[0] = 1;
        let mut second = [0i64; PROBE_DIM];
        second[0] = 2;
        let templates = [views(&first, &[0])[0], views(&second, &[0])[0]];
        let domain = cauchy_domain(&templates).unwrap();
        assert_eq!(
            domain,
            ScoreDomain {
                lower: -124,
                upper: 132
            }
        );
        assert_eq!(domain.checked_width(), Some(257));
        assert!(validate_domain(ScoreDomain {
            lower: i64::MIN,
            upper: i64::MAX
        })
        .is_err());
        assert!(cauchy_domain(&views(&[3i64; PROBE_DIM], &[0])).is_err());
        assert!(cauchy_domain(&[]).is_err());
        let mut invalid = [0i64; PROBE_DIM];
        invalid[19] = 4;
        assert!(cauchy_domain(&[TemplateView {
            template: &invalid,
            norm2: 16,
            threshold: 0
        }])
        .is_err());
        let zero = [0i64; PROBE_DIM];
        assert!(cauchy_domain(&[TemplateView {
            template: &zero,
            norm2: 1,
            threshold: 0
        }])
        .is_err());
        assert!(cauchy_domain(&views(&zero[..511], &[0])).is_err());
        // Norm 1023 gives a Cauchy width of 4097.
        let mut too_wide = [0i64; PROBE_DIM];
        too_wide[..255].fill(2);
        too_wide[255..258].fill(1);
        assert!(plan(&views(&too_wide, &[i64::MIN])).is_err());
        assert!(plan(&views(&zero, &vec![0; MAX_GALLERY_SIZE + 1])).is_err());
    }

    #[test]
    fn aligned_domain_is_used_only_when_it_covers_the_cauchy_domain() {
        let template = norm_671();
        let cauchy = ScoreDomain {
            lower: -987,
            upper: 2329,
        };
        for (threshold, lower) in [(4, Some(-1019)), (36, Some(-987)), (-743, Some(-1766))] {
            let plan = plan(&views(&template, &[threshold])).unwrap();
            assert_eq!(plan.cauchy_domain, cauchy);
            assert!(plan.aligned_fast_path);
            assert_eq!(
                plan.execution_domain,
                ScoreDomain {
                    lower: lower.unwrap(),
                    upper: 2329
                }
            );
            assert_eq!(
                plan.mode,
                ExecutionMode::Uniform(ThresholdMode::CompareSentinel { score: 1024 })
            );
        }
        // T=37 would shrink the lower bound, T=-744 would exceed 4096 scores.
        for threshold in [37, -744, i64::MIN] {
            let plan = plan(&views(&template, &[threshold])).unwrap();
            assert!(!plan.aligned_fast_path);
            assert_eq!(plan.execution_domain, cauchy);
        }
        // The aligned sentinel is kept even when the narrower domain would accept publicly.
        let zero = [0i64; PROBE_DIM];
        let plan = plan(&views(&zero, &[4])).unwrap();
        assert!(plan.aligned_fast_path);
        assert_eq!(
            plan.mode,
            ExecutionMode::Uniform(ThresholdMode::CompareSentinel { score: 1024 })
        );
    }

    #[test]
    fn uniform_and_mixed_modes_follow_the_public_thresholds() {
        let template = norm_671();
        let cauchy = ScoreDomain {
            lower: -987,
            upper: 2329,
        };
        for (threshold, mode) in [
            (i64::MIN, ThresholdMode::AllReject),
            (-988, ThresholdMode::AllReject),
            (273, ThresholdMode::CompareSentinel { score: 1261 }),
            (2328, ThresholdMode::CompareSentinel { score: 3316 }),
            (2329, ThresholdMode::AllAccept),
            (i64::MAX, ThresholdMode::AllAccept),
        ] {
            let plan = plan(&views(&template, &[threshold, threshold])).unwrap();
            assert_eq!(plan.mode, ExecutionMode::Uniform(mode), "{threshold}");
            assert_eq!(plan.execution_domain, cauchy);
            assert_eq!(plan.threshold, Some(threshold));
        }
        let plan = plan(&views(&template, &[4, 273])).unwrap();
        assert_eq!(plan.mode, ExecutionMode::MixedWinnerThreshold);
        assert_eq!((plan.threshold, plan.aligned_fast_path), (None, false));
        assert_eq!(plan.execution_domain, cauchy);
    }

    #[test]
    fn signed_threshold_extremes_branch_before_arithmetic() {
        for domain in [
            ScoreDomain {
                lower: i64::MIN,
                upper: i64::MIN + 4095,
            },
            ScoreDomain {
                lower: i64::MAX - 4095,
                upper: i64::MAX,
            },
        ] {
            assert_eq!(
                mode_for_domain(domain.lower, domain),
                Ok(ThresholdMode::CompareSentinel { score: 1 })
            );
            assert_eq!(
                mode_for_domain(domain.upper - 1, domain),
                Ok(ThresholdMode::CompareSentinel { score: 4095 })
            );
            assert_eq!(
                mode_for_domain(domain.upper, domain),
                Ok(ThresholdMode::AllAccept)
            );
            for threshold in [
                i64::MIN,
                domain.lower,
                domain.upper - 1,
                domain.upper,
                i64::MAX,
            ] {
                let payload = threshold_payload(threshold, domain).unwrap();
                let expected = i128::from(threshold.clamp(domain.lower, domain.upper))
                    - i128::from(domain.lower);
                let [a, b, c] = payload.nibbles;
                assert_eq!(a * 256 + b * 16 + c, expected as u64);
                assert_eq!(payload.below_domain, threshold < domain.lower);
            }
        }
        for invalid in [
            ScoreDomain { lower: 1, upper: 0 },
            ScoreDomain {
                lower: 0,
                upper: 4096,
            },
            ScoreDomain {
                lower: i64::MIN,
                upper: i64::MAX,
            },
        ] {
            assert!(mode_for_domain(i64::MIN, invalid).is_err());
            assert!(threshold_payload(i64::MAX, invalid).is_err());
        }
        assert_eq!(
            sentinel_nibbles(ThresholdMode::CompareSentinel { score: 4095 }),
            Some([15, 15, 15])
        );
        for score in [0, 4096, u16::MAX] {
            assert_eq!(
                sentinel_nibbles(ThresholdMode::CompareSentinel { score }),
                None
            );
        }
    }

    #[test]
    fn every_identity_roundtrips_in_three_base15_digits() {
        for identity in 0..=MAX_GALLERY_SIZE {
            let digits = identity_digits(identity).unwrap();
            assert!(digits.iter().all(|digit| *digit < 15));
            assert_eq!(
                digits[0] + 15 * digits[1] + 225 * digits[2],
                identity as u64
            );
        }
        assert_eq!(identity_digits(224), Some([14, 14, 0]));
        assert_eq!(identity_digits(225), Some([0, 0, 1]));
        assert_eq!(identity_digits(MAX_GALLERY_SIZE + 1), None);
        let domain = ScoreDomain {
            lower: -937,
            upper: 1959,
        };
        assert_eq!(
            mixed_public_lanes(224, 273, domain),
            Ok([0, 0, 1, 4, 11, 10])
        );
        assert_eq!(
            mixed_public_lanes(224, -938, domain),
            Ok([0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            mixed_public_lanes(3373, i64::MAX, domain),
            Ok([14, 14, 14, 11, 5, 0])
        );
        assert!(mixed_public_lanes(MAX_GALLERY_SIZE, 0, domain).is_err());
    }

    #[test]
    fn query_admission_checks_geometry_and_domain() {
        let template = norm_671();
        let packed = Glwe::new(
            0,
            GlweSize(2),
            PolynomialSize(2048),
            CiphertextModulus::new_native(),
        );
        for thresholds in [vec![273, 273], vec![4, 273]] {
            let gallery = views(&template, &thresholds);
            let domain = plan(&gallery).unwrap().execution_domain;
            assert!(validate_query(&packed, &gallery, domain).is_ok());
            assert!(validate_query(
                &packed,
                &gallery,
                ScoreDomain {
                    lower: domain.lower - 1,
                    ..domain
                }
            )
            .is_err());
            let malformed = Glwe::new(
                0,
                GlweSize(1),
                PolynomialSize(2048),
                CiphertextModulus::new_native(),
            );
            assert!(validate_query(&malformed, &gallery, domain).is_err());
        }
    }

    #[test]
    fn a_single_variable_id_lane_shares_the_score_group() {
        let plan = uniform_tournament(2);
        assert_eq!(plan.levels[0][0].groups, vec![vec![0, 1, 2, 3]]);
        let leaves = vec![
            [
                None,
                None,
                None,
                Some(1),
                Some(0),
                Some(0),
                Some(1),
                Some(1),
                Some(0),
            ],
            [
                None,
                None,
                None,
                Some(2),
                Some(0),
                Some(0),
                Some(1),
                Some(1),
                Some(1),
            ],
        ];
        let plan = TournamentPlan::from_leaves(leaves);
        assert_eq!(plan.levels[0][0].groups, vec![vec![0, 1, 2, 3], vec![8]]);
    }

    #[test]
    fn known_id_digits_are_constant_over_every_descendant_and_odd_tails_keep_order() {
        for n in [1, 3, 15, 16, 127, 128, 129, 224, 225, 226, 1024, 3374] {
            let plan = uniform_tournament(n);
            assert_eq!(plan.levels.iter().map(Vec::len).sum::<usize>(), n - 1);
            let mut ranges: Vec<_> = (1..=n).map(|i| vec![i]).collect();
            for level in &plan.levels {
                let mut next = Vec::new();
                for (node, pair) in level.iter().zip(ranges.chunks_exact(2)) {
                    let descendants: Vec<_> = pair.iter().flatten().copied().collect();
                    for lane in 3..6 {
                        if let Some(value) = node.constants[lane] {
                            assert!(descendants
                                .iter()
                                .all(|id| identity_digits(*id).unwrap()[lane - 3] == value));
                        }
                    }
                    assert!(node
                        .groups
                        .iter()
                        .all(|group| (1..=MAX_PAYLOADS_PER_GROUP).contains(&group.len())));
                    next.push(descendants);
                }
                if ranges.len() % 2 == 1 {
                    next.push(ranges.last().unwrap().clone());
                }
                ranges = next;
            }
            assert_eq!(ranges[0], (1..=n).collect::<Vec<_>>());
        }
    }
}
