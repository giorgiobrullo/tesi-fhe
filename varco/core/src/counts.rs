//! Operation ledger reported in the X-Pbs, X-Ks, X-Pfks and X-Marginals response headers.
//!
//! The circuit is fixed by the public plan, so its cost is known before evaluation. The same
//! ledger is derived twice: once from the plan (status, enrollment and the expected value of a
//! query) and once by tallying the operations a query actually runs; a mismatch fails the query.
//! Blind rotations ("br") are the dominant cost. "marginals" counts extracted LWE samples and
//! "initial_samples" the extracted scores.
use crate::plan::{
    final_id_lanes, mixed_tournament, plan, uniform_tournament, ExecutionMode, Merge, TemplateView,
    ThresholdMode, TournamentPlan,
};
use std::ops::AddAssign;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub br: u64,
    pub ks: u64,
    pub marginals: u64,
    pub pfks: u64,
    pub initial_samples: u64,
}

impl AddAssign for Counts {
    fn add_assign(&mut self, other: Self) {
        self.br += other.br;
        self.ks += other.ks;
        self.marginals += other.marginals;
        self.pfks += other.pfks;
        self.initial_samples += other.initial_samples;
    }
}

impl Counts {
    /// One score: two Head rotations and two shared normalizer rotations, four key switches,
    /// six extracted samples, plus the score extraction itself.
    pub(crate) const fn digit_extraction() -> Self {
        Self {
            br: 4,
            ks: 4,
            marginals: 6,
            pfks: 0,
            initial_samples: 1,
        }
    }

    /// Three sign bootstraps.
    pub(crate) const fn comparison() -> Self {
        Self {
            br: 3,
            ks: 3,
            marginals: 3,
            pfks: 0,
            initial_samples: 0,
        }
    }

    /// Control refresh (two key switches, one rotation, one sample), one PFKS per payload, one
    /// rotation per group and one sample per payload.
    pub(crate) const fn selection(payloads: usize, groups: usize) -> Self {
        Self {
            br: groups as u64 + 1,
            ks: 2,
            marginals: payloads as u64 + 1,
            pfks: payloads as u64,
            initial_samples: 0,
        }
    }

    pub(crate) fn merge<const N: usize>(merge: &Merge<N>) -> Self {
        let mut counts = Self::comparison();
        counts += Self::selection(merge.payloads(), merge.groups.len());
        counts
    }

    fn tournament<const N: usize>(
        n: usize,
        plan: &TournamentPlan<N>,
        final_selection: bool,
    ) -> Self {
        let mut counts = Self::default();
        for _ in 0..n {
            counts += Self::digit_extraction();
        }
        for merge in plan.levels.iter().flatten() {
            counts += Self::merge(merge);
        }
        if final_selection {
            counts += Self::comparison();
            counts += Self::selection(final_id_lanes(n).len(), 1);
        }
        counts
    }
}

/// Ledger of the circuit planned for these templates.
///
/// The trusted client derives the same ledger with an independent formula
/// (`client/src/contract.rs`) on purpose, as a cross-check of the server; the oracle reference
/// (`tools/oracle/reference.json`) pins the values of both.
pub fn operation_counts(templates: &[TemplateView<'_>]) -> Result<Counts, String> {
    let plan = plan(templates)?;
    let n = templates.len();
    Ok(match plan.mode {
        ExecutionMode::Uniform(ThresholdMode::AllReject) => Counts::default(),
        ExecutionMode::Uniform(mode) => Counts::tournament(
            n,
            &uniform_tournament(n),
            matches!(mode, ThresholdMode::CompareSentinel { .. }),
        ),
        ExecutionMode::MixedWinnerThreshold => Counts::tournament(
            n,
            &mixed_tournament(templates, plan.execution_domain)?,
            true,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{MAX_GALLERY_SIZE, PROBE_DIM};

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

    fn tuple(counts: Counts) -> (u64, u64, u64, u64, u64) {
        (
            counts.br,
            counts.ks,
            counts.pfks,
            counts.marginals,
            counts.initial_samples,
        )
    }

    #[test]
    fn uniform_ledgers_match_the_recorded_service_headers() {
        // (X-Pbs, X-Ks, X-Pfks, X-Marginals, X-Initial-Samples) of the reference run.
        let mut template = [1i64; PROBE_DIM];
        template[511] = 0;
        for (n, expected) in [
            (4, (36, 36, 14, 54, 4)),
            (16, (147, 144, 65, 225, 16)),
            (127, (1175, 1143, 538, 1808, 127)),
            (128, (1184, 1152, 542, 1822, 128)),
        ] {
            let counts = operation_counts(&views(&template, &vec![273; n])).unwrap();
            assert_eq!(tuple(counts), expected, "N={n}");
        }
    }

    #[test]
    fn public_decisions_skip_the_final_selection_or_all_work() {
        let zero = [0i64; PROBE_DIM];
        assert_eq!(
            operation_counts(&views(&zero, &[i64::MIN, i64::MIN])),
            Ok(Counts::default())
        );
        assert_eq!(
            tuple(operation_counts(&views(&zero, &[i64::MAX])).unwrap()),
            (4, 4, 0, 6, 1)
        );
        let mut template = [1i64; PROBE_DIM];
        template[511] = 0;
        let accept = operation_counts(&views(&template, &vec![i64::MAX; 128])).unwrap();
        let compare = operation_counts(&views(&template, &vec![273; 128])).unwrap();
        assert_eq!(compare.br - accept.br, 3 + 2);
        assert_eq!(compare.pfks - accept.pfks, 2);
    }

    #[test]
    fn every_merge_counts_the_comparison_and_its_packed_groups() {
        let mut template = [1i64; PROBE_DIM];
        template[511] = 0;
        for n in [1, 2, 3, 127, 224, 225, 1024, MAX_GALLERY_SIZE] {
            let tree = uniform_tournament(n);
            let counts = operation_counts(&views(&template, &vec![273; n])).unwrap();
            let groups: usize = tree
                .levels
                .iter()
                .flatten()
                .map(|merge| merge.groups.len())
                .sum();
            let payloads: usize = tree.levels.iter().flatten().map(Merge::payloads).sum();
            let merges = (n - 1) as u64;
            let final_lanes = final_id_lanes(n).len() as u64;
            assert_eq!(counts.br, 4 * n as u64 + 4 * merges + groups as u64 + 5);
            assert_eq!(counts.ks, 4 * n as u64 + 5 * merges + 5);
            assert_eq!(counts.pfks, payloads as u64 + final_lanes);
            assert_eq!(
                counts.marginals,
                6 * n as u64 + 4 * merges + payloads as u64 + 4 + final_lanes
            );
        }
    }

    #[test]
    fn mixed_ledger_omits_thresholds_shared_by_both_children() {
        let mut template = [1i64; PROBE_DIM];
        template[511] = 0;
        let alternating: Vec<i64> = (0..16)
            .map(|i| if i % 2 == 0 { 233 } else { 313 })
            .collect();
        let shared: Vec<i64> = (0..16).map(|i| if i == 15 { 313 } else { 233 }).collect();
        let alternating = operation_counts(&views(&template, &alternating)).unwrap();
        let shared = operation_counts(&views(&template, &shared)).unwrap();
        assert_eq!(alternating.ks, shared.ks);
        assert!(shared.br < alternating.br && shared.pfks < alternating.pfks);
        assert_eq!(alternating.initial_samples, 16);
    }
}
