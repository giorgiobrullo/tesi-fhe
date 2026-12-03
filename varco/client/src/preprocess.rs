use crate::MobileError;
use varco_wire::{encode_probe_coefficients, PROBE_DIM, TEMPLATE_COORDINATE_MAX as Q_MAX};

/// Normalize every raw model embedding, fuse the frames, then repeat the existing client L2
/// normalization and numpy round-to-even quantization. Inputs use the model's float32 format.
/// Detection/alignment/model inference must be independently checked for mobile parity.
#[cfg_attr(feature = "bindings", uniffi::export)]
pub fn quantize_embeddings(embeddings: Vec<f32>, frame_count: u32, scale: f64) -> Result<Vec<i64>, MobileError> {
    let frames = frame_count as usize;
    if frames == 0 || frames > 32 || embeddings.len() != frames * PROBE_DIM {
        return Err(MobileError::invalid("expected 1..32 complete 512-dimensional embeddings"));
    }
    if !scale.is_finite() || scale <= 0.0 || !(scale as f32).is_normal() {
        return Err(MobileError::invalid("quantization scale must be finite and positive"));
    }
    if embeddings.iter().any(|v| !v.is_finite()) { return Err(MobileError::invalid("non-finite model embedding")); }
    // np.mean of a float32 array accumulates in float32 along axis zero.
    let mut mean = vec![0.0f32; PROBE_DIM];
    for row in embeddings.chunks_exact(PROBE_DIM) {
        let norm=row.iter().map(|v|v*v).sum::<f32>().sqrt();
        if !norm.is_finite() || norm < 1e-12 { return Err(MobileError::invalid("degenerate per-frame embedding")); }
        let divisor=norm+1e-9f32;
        for (sum, value) in mean.iter_mut().zip(row) { *sum += *value/divisor; }
    }
    for v in &mut mean { *v /= frames as f32; }
    let norm = mean.iter().map(|x| x * x).sum::<f32>().sqrt();
    if !norm.is_finite() || norm < 1e-12 { return Err(MobileError::invalid("degenerate fused embedding")); }
    let divisor = norm + 1e-9f32;
    let quantized: Vec<i64> = mean.into_iter().map(|v| {
        // NumPy uses float32 for float32-array/scalar division here. Do not use Rust round(),
        // whose tie behavior differs from np.round.
        let scaled = (v / divisor) / scale as f32;
        scaled.round_ties_even().clamp(-(Q_MAX as f32), Q_MAX as f32) as i64
    }).collect();
    encode_probe_coefficients(&quantized).map_err(MobileError::invalid)?;
    Ok(quantized)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn agrees_with_independent_numpy_numeric_fixtures() {
        let fixture:serde_json::Value=serde_json::from_str(include_str!("../../models/fixtures/numeric-fixtures.json")).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let inputs:Vec<f32>=case["raw_ort_float32"].as_array().unwrap().iter().map(|v|v.as_f64().unwrap() as f32).collect();
            let expected:Vec<i64>=case["expected_quantized"].as_array().unwrap().iter().map(|v|v.as_i64().unwrap()).collect();
            let got=quantize_embeddings(inputs,case["frame_count"].as_u64().unwrap() as u32,fixture["scale"].as_f64().unwrap()).unwrap();
            assert_eq!(got,expected,"NumPy fixture {}",case["name"]);
        }
    }
    #[test]
    fn numpy_tie_rule_and_signed_clipping() {
        assert_eq!([-2.5f32,-1.5,-0.5,0.5,1.5,2.5].map(|v|v.round_ties_even()), [-2.0,-2.0,-0.0,0.0,2.0,2.0]);
        let mut row = vec![0.0;512]; row[0]=1.0;
        assert_eq!(quantize_embeddings(row,1,0.04098006).unwrap()[0],3);
        assert!(quantize_embeddings(vec![0.0;512],1,0.04).is_err());
        assert!(quantize_embeddings(vec![f32::NAN;512],1,0.04).is_err());
    }
}
