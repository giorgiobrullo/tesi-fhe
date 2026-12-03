//! Public JSON of /stato and /iscrivi: the gallery, its execution plan and the contract.
use serde_json::{json, Value};

use crate::gallery::{
    domain_width, gallery_execution_metadata, Galleria, GalleryExecutionMetadata,
};
use varco_core::{ExecutionMode, ScoreDomain, ThresholdMode};
use varco_wire::*;

pub(super) fn counts_json(counts: varco_core::Counts) -> Value {
    json!({
        "br": counts.br,
        "ks": counts.ks,
        "marginals": counts.marginals,
        "pfks": counts.pfks,
        "initial_samples": counts.initial_samples,
    })
}

fn mode_name(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::Uniform(ThresholdMode::CompareSentinel { .. }) => "uniform_sentinel",
        ExecutionMode::Uniform(ThresholdMode::AllAccept) => "uniform_all_accept",
        ExecutionMode::Uniform(ThresholdMode::AllReject) => "uniform_all_reject",
        ExecutionMode::MixedWinnerThreshold => "mixed_winner_threshold",
    }
}

fn sentinel_score(mode: ExecutionMode) -> Option<u16> {
    match mode {
        ExecutionMode::Uniform(ThresholdMode::CompareSentinel { score }) => Some(score),
        _ => None,
    }
}

fn domain_json(domain: ScoreDomain) -> Value {
    json!({
        "l": domain.lower,
        "u": domain.upper,
        "larghezza": domain_width(domain).expect("validated domain width"),
    })
}

fn execution_json(metadata: Option<GalleryExecutionMetadata>) -> Value {
    let Some(metadata) = metadata else {
        return json!({
            "dominio": null,
            "dominio_esecuzione": null,
            "execution_mode": null,
            "soglia_uniforme": null,
            "sentinel_score": null,
            "aligned_fast_path": false,
            "conteggi": null,
        });
    };
    let plan = metadata.plan;
    json!({
        "dominio": domain_json(plan.cauchy_domain),
        "dominio_esecuzione": domain_json(plan.execution_domain),
        "execution_mode": mode_name(plan.mode),
        "soglia_uniforme": plan.threshold,
        "sentinel_score": sentinel_score(plan.mode),
        "aligned_fast_path": plan.aligned_fast_path,
        "conteggi": counts_json(metadata.counts),
    })
}

pub(super) fn status_json(gallery: &Galleria) -> Result<Value, String> {
    let metadata = gallery_execution_metadata(&gallery.iscritti)?;
    let names: Vec<&str> = gallery
        .iscritti
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    let thresholds: Vec<i64> = gallery
        .iscritti
        .iter()
        .map(|entry| entry.threshold)
        .collect();
    let mut status = execution_json(metadata);
    status
        .as_object_mut()
        .expect("execution metadata object")
        .extend(
            json!({
                "iscritti": gallery.iscritti.len(),
                "nomi": names,
                "soglie": thresholds,
                "chiave": gallery.chiave.is_some(),
                "chiave_sha256": gallery.chiave_sha256,
                "dim": gallery.dim,
                "soglia_default": gallery.t_default,
                "epoch": gallery.epoch,
                "revision": gallery.revision,
                "contratto": status_contract(),
            })
            .as_object()
            .expect("status object")
            .clone(),
        );
    Ok(status)
}

pub(super) fn enrollment_json(
    gallery: &Galleria,
    index: usize,
    threshold: i64,
    metadata: GalleryExecutionMetadata,
) -> Value {
    let mut response = execution_json(Some(metadata));
    response
        .as_object_mut()
        .expect("execution metadata object")
        .extend(
            json!({
                "ok": true,
                "indice": index,
                "iscritti": gallery.iscritti.len(),
                "soglia": threshold,
                "galleria_epoch": gallery.epoch,
                "galleria_revision": gallery.revision,
            })
            .as_object()
            .expect("enrollment object")
            .clone(),
        );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gallery::upsert_entry;

    fn gallery() -> Galleria {
        crate::tests::initialize_runtime();
        Galleria {
            dim: PROBE_DIM,
            t_default: 4,
            iscritti: Vec::new(),
            chiave: None,
            chiave_sha256: None,
            epoch: 123,
            revision: 0,
        }
    }

    fn template() -> Vec<i64> {
        let mut template = vec![0; PROBE_DIM];
        template[..74].fill(3);
        template[74] = 2;
        template[75] = 1;
        template
    }

    #[test]
    fn empty_status_has_no_implied_execution_plan() {
        let status = status_json(&gallery()).unwrap();
        for key in [
            "dominio",
            "dominio_esecuzione",
            "execution_mode",
            "soglia_uniforme",
            "sentinel_score",
            "conteggi",
        ] {
            assert!(status[key].is_null(), "{key}");
        }
        assert_eq!(status["aligned_fast_path"], false);
        assert_eq!(status["nomi"], json!([]));
        assert_eq!(status["soglie"], json!([]));
        assert_eq!(status["contratto"], status_contract());
        assert_eq!(status["contratto"]["wire_version"], 10);
        assert_eq!(status["contratto"]["query_profile"], "full51");
        assert_eq!(status["contratto"]["circuit_sha256"], circuit_sha256());
    }

    #[test]
    fn actual_uniform_and_mixed_admission_share_one_json_schema() {
        // Independent numeric anchors for this norm-671 public fixture.
        // Tuple order: BR, KS, marginals, PFKS, initial samples.
        // Pack4 joins score and variable lanes; constants remain omitted.
        // The uniform pair fits four payloads in one group; the mixed pair uses two.
        for (thresholds, expected_mode, expected_sentinel, aligned, expected_counts) in [
            (
                vec![4],
                "uniform_sentinel",
                Some(1024),
                true,
                [9, 9, 12, 2, 1],
            ),
            (
                vec![4, 4],
                "uniform_sentinel",
                Some(1024),
                true,
                [18, 18, 26, 6, 2],
            ),
            (
                vec![273],
                "uniform_sentinel",
                Some(1261),
                false,
                [9, 9, 12, 2, 1],
            ),
            (
                vec![i64::MIN],
                "uniform_all_reject",
                None,
                false,
                [0, 0, 0, 0, 0],
            ),
            (
                vec![i64::MAX],
                "uniform_all_accept",
                None,
                false,
                [4, 4, 6, 0, 1],
            ),
            (
                vec![4, 273],
                "mixed_winner_threshold",
                None,
                false,
                [19, 18, 29, 9, 2],
            ),
        ] {
            let mut gallery = gallery();
            let mut last = None;
            for (index, threshold) in thresholds.iter().copied().enumerate() {
                last = Some(
                    upsert_entry(
                        &mut gallery,
                        format!("public_{index}"),
                        template(),
                        threshold,
                    )
                    .unwrap(),
                );
            }
            let (index, metadata) = last.unwrap();
            let status = status_json(&gallery).unwrap();
            let enrollment = enrollment_json(&gallery, index, thresholds[index], metadata);
            for key in execution_json(Some(metadata)).as_object().unwrap().keys() {
                assert_eq!(status[key], enrollment[key], "{key}");
            }
            assert_eq!(status["execution_mode"], expected_mode);
            assert_eq!(status["sentinel_score"], json!(expected_sentinel));
            assert_eq!(status["aligned_fast_path"], aligned);
            assert_eq!(
                status["dominio"],
                json!({"l": -987, "u": 2329, "larghezza": 3317})
            );
            assert_eq!(status["soglie"], json!(thresholds));
            assert_eq!(status["contratto"]["query_profile_id"], 3);
            assert_eq!(
                status["conteggi"],
                json!({
                    "br": expected_counts[0], "ks": expected_counts[1],
                    "marginals": expected_counts[2], "pfks": expected_counts[3],
                    "initial_samples": expected_counts[4],
                })
            );
            if expected_mode == "mixed_winner_threshold" {
                assert!(status["soglia_uniforme"].is_null());
            } else {
                assert_eq!(status["soglia_uniforme"], thresholds[0]);
            }
        }
    }

    #[test]
    fn quoted_names_and_signed_extremes_roundtrip_as_json() {
        let mut gallery = gallery();
        let name = "a\"b\\c\n";
        upsert_entry(&mut gallery, name.into(), template(), i64::MIN).unwrap();
        let status = status_json(&gallery).unwrap();
        let decoded: Value = serde_json::from_str(&status.to_string()).unwrap();
        assert_eq!(decoded["nomi"][0], name);
        assert_eq!(decoded["soglie"][0], i64::MIN);
        assert_eq!(decoded["soglia_uniforme"], i64::MIN);
        assert_eq!(
            decoded["conteggi"],
            json!({"br": 0, "ks": 0, "marginals": 0, "pfks": 0, "initial_samples": 0})
        );
    }
}
