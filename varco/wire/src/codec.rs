//! Plaintext encodings handled by the trusted client.
use crate::contract::*;

/// Probe polynomial: coordinate j at scale 2^51 on X^j, zeros elsewhere. The client checks the
/// coordinate range and the squared-norm bound that the server's score domain relies on.
pub fn encode_probe_coefficients(probe: &[i64]) -> Result<Vec<u64>, String> {
    if probe.len() != PROBE_DIM {
        return Err(format!(
            "il probe richiede esattamente {PROBE_DIM} coefficienti"
        ));
    }
    if probe
        .iter()
        .any(|x| x.unsigned_abs() > TEMPLATE_COORDINATE_MAX as u64)
    {
        return Err(format!(
            "probe fuori dal dominio dichiarato [-{TEMPLATE_COORDINATE_MAX}, {TEMPLATE_COORDINATE_MAX}]"
        ));
    }
    let norm2: i64 = probe.iter().map(|x| x * x).sum();
    if norm2 > PROBE_NORM2_MAX {
        return Err(format!(
            "norma quadratica del probe {norm2} oltre il massimo {PROBE_NORM2_MAX}"
        ));
    }
    let mut coefficients = vec![0u64; POLYNOMIAL_SIZE];
    for (coefficient, &value) in coefficients.iter_mut().zip(probe) {
        *coefficient = (value as u64).wrapping_mul(1u64 << LOG_SCORE_DELTA);
    }
    Ok(coefficients)
}

/// Round a decrypted phase to a digit at scale 2^59; values above 14 are rejected.
pub fn decode_plain_digit(plaintext: u64) -> Result<usize, String> {
    let rounded = (u128::from(plaintext) + (1u128 << (LOG_DIGIT_DELTA - 1))) >> LOG_DIGIT_DELTA;
    // Negative noise around digit 0 wraps to just below 2^64.
    let digit = if rounded == 1u128 << (64 - LOG_DIGIT_DELTA) {
        0
    } else {
        rounded as usize
    };
    if digit >= ID_BASE as usize {
        return Err(format!("cifra fuori intervallo: {digit}"));
    }
    Ok(digit)
}

/// `low + 15 middle + 225 high`; 0 is a rejection, otherwise at most the gallery size.
pub fn reconstruct_code(
    low: usize,
    middle: usize,
    high: usize,
    gallery_size: usize,
) -> Result<usize, String> {
    validate_gallery_size(gallery_size)?;
    let base = ID_BASE as usize;
    if [low, middle, high].iter().any(|&digit| digit >= base) {
        return Err(format!(
            "cifre base15 fuori intervallo: low={low}, middle={middle}, high={high}"
        ));
    }
    let code = (high * base + middle) * base + low;
    if code > gallery_size {
        return Err(format!(
            "codice ricostruito fuori intervallo: {code}, massimo {gallery_size}"
        ));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_places_the_probe_at_scale_2_51_only() {
        let mut query = vec![0; PROBE_DIM];
        query[0] = -3;
        query[1] = 1;
        query[PROBE_DIM - 1] = 2;
        let words = encode_probe_coefficients(&query).unwrap();
        assert_eq!(words.len(), POLYNOMIAL_SIZE);
        for (j, value) in query.iter().copied().enumerate() {
            assert_eq!(words[j], (value as u64).wrapping_mul(1u64 << 51));
        }
        assert!(words[PROBE_DIM..].iter().all(|&word| word == 0));
    }

    #[test]
    fn encoder_rejects_bad_plaintext_before_encryption() {
        for length in [0, 511, 513] {
            assert!(encode_probe_coefficients(&vec![0; length]).is_err());
        }
        for value in [i64::MIN, -4, 4, i64::MAX] {
            let mut query = vec![0; PROBE_DIM];
            query[0] = value;
            assert!(encode_probe_coefficients(&query).is_err());
        }
        let mut boundary = vec![0; PROBE_DIM];
        boundary[..113].fill(3); // 1017
        boundary[113] = 2; // 1021
        boundary[114..117].fill(1); // 1024
        assert!(encode_probe_coefficients(&boundary).is_ok());
        boundary[117] = 1; // 1025
        assert!(encode_probe_coefficients(&boundary)
            .unwrap_err()
            .contains("norma quadratica"));
    }

    #[test]
    fn every_digit_and_identity_roundtrips() {
        let delta = 1u64 << LOG_DIGIT_DELTA;
        let half = delta >> 1;
        for digit in 0..15 {
            assert_eq!(decode_plain_digit(digit * delta), Ok(digit as usize));
        }
        assert_eq!(decode_plain_digit(half - 1), Ok(0));
        assert_eq!(decode_plain_digit(half), Ok(1));
        assert_eq!(decode_plain_digit(0u64.wrapping_sub(half)), Ok(0));
        assert_eq!(decode_plain_digit(u64::MAX), Ok(0));
        assert!(decode_plain_digit(0u64.wrapping_sub(half + 1)).is_err());
        for digit in 15..32 {
            assert!(decode_plain_digit(digit * delta).is_err());
        }
        for code in 0..=MAX_GALLERY_SIZE {
            let (low, middle, high) = (code % 15, (code / 15) % 15, code / 225);
            assert_eq!(
                reconstruct_code(low, middle, high, MAX_GALLERY_SIZE),
                Ok(code)
            );
            if code > 1 {
                assert!(reconstruct_code(low, middle, high, code - 1).is_err());
            }
        }
        for [low, middle, high] in [[15, 0, 0], [0, 15, 0], [0, 0, 15]] {
            assert!(reconstruct_code(low, middle, high, MAX_GALLERY_SIZE).is_err());
        }
        for n in [0, MAX_GALLERY_SIZE + 1] {
            assert!(reconstruct_code(0, 0, 0, n).is_err());
        }
    }
}
