//! One query: check the probe against the contract, evaluate it on the current gallery
//! snapshot and frame the three digit ciphertexts with that snapshot.
use crate::gallery::{template_views, Galleria};
use tfhe::core_crypto::prelude::*;
use varco_core::Counts;
use varco_wire::*;

pub(crate) fn varco(g: &Galleria, probe: &[u8]) -> Result<(Vec<u8>, Counts), String> {
    let keys = g.chiave.as_ref().ok_or("chiave di valutazione mancante")?;
    let (header, words) = bytes_to_words(probe)?;
    check_probe_header(&header)?;
    validate_gallery_size(g.iscritti.len())?;
    let expected_words = (GLWE_DIMENSION + 1) * POLYNOMIAL_SIZE;
    if words.len() != expected_words {
        return Err(format!(
            "corpo del probe di lunghezza errata: {} parole, attese {expected_words}",
            words.len()
        ));
    }
    let templates = template_views(&g.iscritti);
    let plan = varco_core::plan(&templates)?;
    let packed = GlweCiphertext::from_container(
        words,
        PolynomialSize(POLYNOMIAL_SIZE),
        CiphertextModulus::new_native(),
    );
    // The core compares the ledger it ran with the one derived from the plan.
    let (low, middle, high, counts) = keys.evaluate(&packed, &templates, plan.execution_domain)?;
    let snapshot = OutputHeader {
        epoch: g.epoch,
        revision: g.revision,
        gallery_size: g.iscritti.len(),
    };
    Ok((
        words_to_bytes(
            &output_header(snapshot),
            &[low.as_ref(), middle.as_ref(), high.as_ref()],
        ),
        counts,
    ))
}
