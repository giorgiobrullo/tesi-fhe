//! Word framing of probes and responses.
//!
//! A message is `[n, header[0..n], body...]` in little-endian u64 words. Every header ends with
//! the circuit binding: the length of the circuit id followed by its bytes packed into words.
use crate::contract::*;

pub fn words_to_bytes(header: &[u64], body: &[&[u64]]) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(8 * (1 + header.len() + body.iter().map(|b| b.len()).sum::<usize>()));
    bytes.extend_from_slice(&(header.len() as u64).to_le_bytes());
    for word in header.iter().chain(body.iter().flat_map(|b| b.iter())) {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Split a message into its header and body words.
pub fn bytes_to_words(bytes: &[u8]) -> Result<(Vec<u64>, Vec<u64>), String> {
    if bytes.len() < 8 || !bytes.len().is_multiple_of(8) {
        return Err("formato cifrato troncato: la lunghezza non e' un multiplo di 8".into());
    }
    let words: Vec<u64> = bytes
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().expect("chunks of 8 bytes")))
        .collect();
    let header_words = words[0] as usize;
    if header_words > words.len() - 1 {
        return Err(format!(
            "header cifrato troncato: dichiarate {header_words} parole"
        ));
    }
    Ok((
        words[1..1 + header_words].to_vec(),
        words[1 + header_words..].to_vec(),
    ))
}

fn text_words(value: &str) -> impl Iterator<Item = u64> + '_ {
    value.as_bytes().chunks(8).map(|chunk| {
        let mut padded = [0u8; 8];
        padded[..chunk.len()].copy_from_slice(chunk);
        u64::from_le_bytes(padded)
    })
}

fn append_binding(header: &mut Vec<u64>) {
    header.push(circuit_sha256().len() as u64);
    header.extend(text_words(circuit_sha256()));
}

fn check_binding(header: &[u64], fixed_words: usize) -> Result<(), String> {
    let mut expected = vec![0u64; fixed_words];
    append_binding(&mut expected);
    if header.len() != expected.len() {
        return Err(format!(
            "header di {} parole, attese {}; altri wire non supportati",
            header.len(),
            expected.len()
        ));
    }
    if header[fixed_words..] != expected[fixed_words..] {
        return Err("binding del circuito errato".into());
    }
    Ok(())
}

fn word(header: &[u64], index: usize, expected: u64, what: &str) -> Result<(), String> {
    if header[index] != expected {
        return Err(format!("{what} non supportato: {}", header[index]));
    }
    Ok(())
}

pub fn probe_header() -> Vec<u64> {
    let mut header = vec![
        PROBE_MAGIC,
        WIRE_VERSION,
        POLYNOMIAL_SIZE as u64,
        GLWE_DIMENSION as u64,
        PROBE_DIM as u64,
        u64::from(LOG_SCORE_DELTA),
        QUERY_PROFILE_ID,
    ];
    append_binding(&mut header);
    header
}

/// Accept only the probe header of this contract.
pub fn check_probe_header(header: &[u64]) -> Result<(), String> {
    check_binding(header, PROBE_FIXED_HEADER_WORDS)?;
    word(header, 0, PROBE_MAGIC, "magic del probe")?;
    word(header, 1, WIRE_VERSION, "versione del probe")?;
    word(
        header,
        2,
        POLYNOMIAL_SIZE as u64,
        "polynomial_size del probe",
    )?;
    word(header, 3, GLWE_DIMENSION as u64, "glwe_dimension del probe")?;
    word(header, 4, PROBE_DIM as u64, "dimensione del probe")?;
    word(header, 5, u64::from(LOG_SCORE_DELTA), "scala del probe")?;
    word(header, 6, QUERY_PROFILE_ID, "profilo del probe")
}

/// Gallery snapshot that a response belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputHeader {
    pub epoch: u64,
    pub revision: u64,
    pub gallery_size: usize,
}

pub fn output_header(snapshot: OutputHeader) -> Vec<u64> {
    let mut header = vec![
        OUTPUT_MAGIC,
        WIRE_VERSION,
        snapshot.epoch,
        snapshot.revision,
        snapshot.gallery_size as u64,
        OUTPUT_LWE_WORDS as u64,
        u64::from(LOG_DIGIT_DELTA),
        ID_DIGITS as u64,
        ID_BASE,
        QUERY_PROFILE_ID,
    ];
    append_binding(&mut header);
    header
}

pub fn decode_output_header(header: &[u64]) -> Result<OutputHeader, String> {
    check_binding(header, OUTPUT_FIXED_HEADER_WORDS)?;
    word(header, 0, OUTPUT_MAGIC, "magic dell'esito")?;
    word(header, 1, WIRE_VERSION, "versione dell'esito")?;
    word(header, 5, OUTPUT_LWE_WORDS as u64, "lwe_size dell'esito")?;
    word(header, 6, u64::from(LOG_DIGIT_DELTA), "scala delle cifre")?;
    word(header, 7, ID_DIGITS as u64, "numero di LWE dell'esito")?;
    word(header, 8, ID_BASE, "base delle cifre")?;
    word(header, 9, QUERY_PROFILE_ID, "profilo dell'esito")?;
    let gallery_size = usize::try_from(header[4])
        .map_err(|_| "dimensione della galleria non rappresentabile".to_string())?;
    validate_gallery_size(gallery_size)?;
    Ok(OutputHeader {
        epoch: header[2],
        revision: header[3],
        gallery_size,
    })
}

/// The three digit ciphertexts (low, middle, high) of a response body.
pub fn output_digit_words(words: &[u64]) -> Result<[&[u64]; 3], String> {
    if words.len() != ID_DIGITS * OUTPUT_LWE_WORDS {
        return Err(format!(
            "corpo dell'esito di {} parole, attese {} per tre LWE",
            words.len(),
            ID_DIGITS * OUTPUT_LWE_WORDS
        ));
    }
    let (low, rest) = words.split_at(OUTPUT_LWE_WORDS);
    let (middle, high) = rest.split_at(OUTPUT_LWE_WORDS);
    Ok([low, middle, high])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected_versions() -> Vec<u64> {
        (0..WIRE_VERSION)
            .chain([WIRE_VERSION + 1, u64::MAX])
            .collect()
    }

    #[test]
    fn word_framing_rejects_truncation_and_extra_header_claims() {
        for bytes in [
            vec![],
            vec![0; 7],
            vec![0; 9],
            u64::MAX.to_le_bytes().to_vec(),
        ] {
            assert!(bytes_to_words(&bytes).is_err());
        }
        let bytes = words_to_bytes(&[11, 22], &[&[33, 44], &[55]]);
        assert_eq!(
            bytes_to_words(&bytes).unwrap(),
            (vec![11, 22], vec![33, 44, 55])
        );
    }

    #[test]
    fn probe_header_rejects_every_other_word_and_binding() {
        let header = probe_header();
        assert!(check_probe_header(&header).is_ok());
        for (index, values) in [
            (0, vec![0, u64::from_le_bytes(*b"VRCOPR17")]),
            (1, rejected_versions()),
            (2, vec![0, 1024, 4096]),
            (3, vec![0, 2]),
            (4, vec![0, 511, 513]),
            (5, vec![0, 52, 60]),
            (6, vec![0, 1, 2, 4]),
        ] {
            for value in values {
                let mut wrong = header.clone();
                wrong[index] = value;
                assert!(
                    check_probe_header(&wrong).is_err(),
                    "word {index} value {value}"
                );
            }
        }
        for length in 0..header.len() {
            assert!(check_probe_header(&header[..length]).is_err());
        }
        for index in PROBE_FIXED_HEADER_WORDS..header.len() {
            let mut wrong = header.clone();
            wrong[index] ^= 1;
            assert!(check_probe_header(&wrong).is_err());
        }
        let mut extra = header.clone();
        extra.push(0);
        assert!(check_probe_header(&extra).is_err());
    }

    #[test]
    fn output_header_binds_the_gallery_snapshot() {
        let snapshot = OutputHeader {
            epoch: 123,
            revision: 7,
            gallery_size: 225,
        };
        let header = output_header(snapshot);
        assert_eq!(
            &header[..OUTPUT_FIXED_HEADER_WORDS],
            &[OUTPUT_MAGIC, 10, 123, 7, 225, 2049, 59, 3, 15, 3]
        );
        assert_eq!(decode_output_header(&header), Ok(snapshot));
        for (index, values) in [
            (0, vec![0, u64::from_le_bytes(*b"VRCOUT17")]),
            (1, rejected_versions()),
            (4, vec![0, 3375, u64::MAX]),
            (5, vec![0, 2048, 2050]),
            (6, vec![0, 51, 60]),
            (7, vec![0, 2, 4]),
            (8, vec![0, 14, 16]),
            (9, vec![0, 2, 4]),
        ] {
            for value in values {
                let mut wrong = header.clone();
                wrong[index] = value;
                assert!(
                    decode_output_header(&wrong).is_err(),
                    "word {index} value {value}"
                );
            }
        }
        for length in 0..header.len() {
            assert!(decode_output_header(&header[..length]).is_err());
        }
        for index in OUTPUT_FIXED_HEADER_WORDS..header.len() {
            let mut wrong = header.clone();
            wrong[index] ^= 1;
            assert!(decode_output_header(&wrong).is_err());
        }
        let words = vec![0u64; 3 * OUTPUT_LWE_WORDS];
        assert!(output_digit_words(&words).is_ok());
        for length in [0, 2049, 4098, 6146, 6148] {
            assert!(output_digit_words(&vec![0; length]).is_err());
        }
    }
}
