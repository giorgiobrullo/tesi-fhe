//! Noise measurement for the thesis (chapter 5, "Rumore"): real keys, real queries, and the
//! test-only trace of intermediate ciphertexts read back with the secret keys.
//!
//! Run alone: `VARCO_NOISE_DATA=path cargo test --release -p varco_core noise -- --ignored
//! --nocapture --test-threads=1`. The data file holds the gallery (threshold, norm2, 512
//! coordinates per row) and the queries (expected code, 512 coordinates per row).
//!
//! Measured, in units U = 2^52 (one rotation position out of 4096):
//! - every score nibble after extraction, against its nearest encoding k * 2^59, with the
//!   decoded scores checked against the plaintext scores up to the public offset;
//! - every selected payload, against its nearest encoding;
//! - every comparison control as read by the refresh: rotation index after the standard
//!   modulus switch, against the nominal 128 k - 64, and its distance to the sign boundary;
//! - every refreshed control as read by the selection, against 512 or 1536 (window radius 127);
//! - the rounding of the modulus switch itself on the controls, against sqrt(1/12 + n/48);
//! - the three identity digits of the answer, and the decoded code against the oracle.
use crate::probe::{self, Site};
use crate::{generate_bundle, plan, EvaluationKeys, TemplateView};
use tfhe::core_crypto::fft_impl::fft64::math::fft::{setup_custom_fft_plan, FftAlgo, Method, Plan};
use tfhe::core_crypto::prelude::*;
use tfhe::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
use tfhe::shortint::parameters::v0_11::classic::gaussian::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_MESSAGE_1_CARRY_3_KS_PBS_GAUSSIAN_2M64;

const U: f64 = (1u64 << 52) as f64;
const DIGIT: u64 = 1 << 59;

fn signed(value: u64) -> i64 {
    value as i64
}

/// Error of a phase against its nearest multiple of 2^59, in U, and the decoded value mod 32.
fn nearest(phase: u64) -> (f64, u64) {
    let k = (phase.wrapping_add(DIGIT / 2) >> 59) & 31;
    (signed(phase.wrapping_sub(k * DIGIT)) as f64 / U, k)
}

/// Rotation index of a small LWE after the standard rounding switch to modulus 4096, as the
/// blind rotation reads it, and the position of its phase before the public mean correction
/// that `centered_keyswitch` added to the body (recomputed here from the mask, as it depends
/// only on the mask).
fn rotation_index(ct: &LweCiphertextOwned<u64>, key: &LweSecretKeyOwned<u64>) -> (i64, f64) {
    let switch = |x: u64| ((x >> 51).wrapping_add(1) >> 1) & 4095;
    let mut index = switch(*ct.get_body().data) as i64;
    for (a, s) in ct.get_mask().as_ref().iter().zip(key.as_ref()) {
        index -= (switch(*a) * *s) as i64;
    }
    let (_, correction, _) = lwe_ciphertext_centered_binary_modulus_switch::<u64, usize, _>(
        ct.as_view(),
        CiphertextModulusLog(12),
    )
    .into_raw_parts();
    let mean_correction = correction.wrapping_add(1 << 51);
    let before = signed(decrypt_lwe_ciphertext(key, ct).0.wrapping_sub(mean_correction)) as f64 / U;
    (index.rem_euclid(4096), before)
}

fn wrap(value: f64) -> f64 {
    (value + 2048.0).rem_euclid(4096.0) - 2048.0
}

#[derive(Default)]
struct Stat {
    count: usize,
    max: f64,
    sum2: f64,
}

impl Stat {
    fn add(&mut self, error: f64) {
        self.count += 1;
        self.max = self.max.max(error.abs());
        self.sum2 += error * error;
    }
    fn rms(&self) -> f64 {
        (self.sum2 / self.count.max(1) as f64).sqrt()
    }
}

#[test]
#[ignore = "fresh noisy FHE keys and traced intermediate values; run alone with VARCO_NOISE_DATA"]
fn noise_of_every_traced_value_stays_within_its_margin() {
    let path = std::env::var("VARCO_NOISE_DATA").expect("VARCO_NOISE_DATA");
    let text = std::fs::read_to_string(path).expect("noise data");
    let mut lines = text.lines();
    let parse = |line: &str| -> Vec<i64> { line.split_whitespace().map(|x| x.parse().unwrap()).collect() };
    let gallery: Vec<Vec<i64>> = (0..lines.next().unwrap().parse::<usize>().unwrap())
        .map(|_| parse(lines.next().unwrap()))
        .collect();
    let queries: Vec<Vec<i64>> = (0..lines.next().unwrap().parse::<usize>().unwrap())
        .map(|_| parse(lines.next().unwrap()))
        .collect();
    let families: usize = std::env::var("VARCO_NOISE_FAMILIES").ok().and_then(|v| v.parse().ok()).unwrap_or(2);

    setup_custom_fft_plan(Plan::new(1024, Method::UserProvided { base_algo: FftAlgo::Dif4, base_n: 1024 }));
    let pool = rayon::ThreadPoolBuilder::new().num_threads(16).build().expect("pool");
    pool.install(|| {
        let mut digits = Stat::default();
        let mut payloads = Stat::default();
        let mut ids = Stat::default();
        let mut controls = Stat::default();
        let mut refreshed = Stat::default();
        let mut switch_rounding = Stat::default();
        let mut switch_mean = 0.0f64;
        let mut control_boundary = i64::MAX;
        let mut refreshed_window = i64::MAX;
        for family in 0..families {
            let client = tfhe::shortint::ClientKey::new(V0_11_PARAM_MESSAGE_1_CARRY_3_KS_PBS_GAUSSIAN_2M64);
            let ordinary = tfhe::shortint::ServerKey::new(&client);
            let bundle = generate_bundle(&client, ordinary).expect("bundle");
            let evaluation = EvaluationKeys::from_bundle(bundle).expect("keys");
            let (glwe_secret, small_secret, parameters, _) = match client.atomic_pattern {
                AtomicPatternClientKey::Standard(key) => key.into_raw_parts(),
                _ => panic!("Standard keys"),
            };
            let big = glwe_secret.as_lwe_secret_key();
            let rows: Vec<(i64, i64, Vec<i64>)> =
                gallery.iter().map(|r| (r[0], r[1], r[2..].to_vec())).collect();
            let templates: Vec<TemplateView<'_>> = rows
                .iter()
                .map(|(threshold, norm2, vector)| TemplateView { template: vector, norm2: *norm2, threshold: *threshold })
                .collect();
            let execution = plan(&templates).expect("admitted gallery");
            for query in &queries {
                let (expected, q) = (query[0] as u64, &query[1..]);
                let mut coefficients = vec![0u64; glwe_secret.polynomial_size().0];
                for (c, &v) in coefficients.iter_mut().zip(q) {
                    *c = (v as u64).wrapping_mul(1u64 << 51);
                }
                let mut packed = GlweCiphertext::new(
                    0u64,
                    glwe_secret.glwe_dimension().to_glwe_size(),
                    glwe_secret.polynomial_size(),
                    CiphertextModulus::new_native(),
                );
                let mut seeder = new_seeder();
                let mut generator =
                    EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder.as_mut());
                encrypt_glwe_ciphertext(
                    &glwe_secret,
                    &mut packed,
                    &PlaintextList::from_container(coefficients),
                    parameters.glwe_noise_distribution(),
                    &mut generator,
                );
                probe::take();
                let (low, middle, high, _) = evaluation
                    .evaluate(&packed, &templates, execution.execution_domain)
                    .expect("evaluation");
                let trace = probe::take();

                // Score nibbles: errors, and decoded scores equal to the plaintext ones up to the offset.
                let mut decoded = vec![[0u64; 3]; templates.len()];
                let mut counts = (0usize, 0usize, 0usize, 0usize);
                for (site, ct) in &trace {
                    match site {
                        Site::Digit(index, lane) => {
                            let (error, k) = nearest(decrypt_lwe_ciphertext(&big, ct).0);
                            digits.add(error);
                            decoded[*index][*lane] = k;
                            counts.0 += 1;
                        }
                        Site::Payload => {
                            payloads.add(nearest(decrypt_lwe_ciphertext(&big, ct).0).0);
                            counts.1 += 1;
                        }
                        Site::Control => {
                            let (index, exact) = rotation_index(ct, &small_secret);
                            let nominal = ((index as f64 + 64.0) / 128.0).round() * 128.0 - 64.0;
                            controls.add(wrap(index as f64 - nominal));
                            switch_rounding.add(wrap(index as f64 - exact));
                            switch_mean += wrap(index as f64 - exact);
                            let to_boundary = (index % 2048).min(2048 - index % 2048);
                            control_boundary = control_boundary.min(to_boundary);
                            counts.2 += 1;
                        }
                        Site::Refreshed => {
                            let (index, exact) = rotation_index(ct, &small_secret);
                            let target = if (index - 1536).abs() < (index - 512).abs() { 1536 } else { 512 };
                            refreshed.add((index - target) as f64);
                            switch_rounding.add(wrap(index as f64 - exact));
                            switch_mean += wrap(index as f64 - exact);
                            refreshed_window = refreshed_window.min(127 - (index - target).abs());
                            counts.3 += 1;
                        }
                    }
                }
                let offsets: Vec<i64> = decoded
                    .iter()
                    .zip(&rows)
                    .map(|(d, (_, norm2, g))| {
                        let value = (256 * d[0] + 16 * d[1] + d[2]) as i64;
                        let score = norm2 - 2 * g.iter().zip(q).map(|(a, b)| a * b).sum::<i64>();
                        value - score
                    })
                    .collect();
                assert!(offsets.iter().all(|o| *o == offsets[0]), "decoded scores differ from the plaintext");
                let code: Vec<u64> = [&low, &middle, &high]
                    .iter()
                    .map(|ct| {
                        let (error, k) = nearest(decrypt_lwe_ciphertext(&big, ct).0);
                        ids.add(error);
                        k
                    })
                    .collect();
                let code = code[0] + 15 * code[1] + 225 * code[2];
                assert_eq!(code, expected, "decoded code");
                println!(
                    "family {family} query code {code}: digits {} payloads {} controls {} refreshed {} (offset {})",
                    counts.0, counts.1, counts.2, counts.3, offsets[0]
                );
            }
        }
        let model = (1.0 / 12.0 + 859.0 / 48.0f64).sqrt();
        println!("RESULT digits n={} max={:.2} U rms={:.2} U", digits.count, digits.max, digits.rms());
        println!("RESULT payloads n={} max={:.2} U rms={:.2} U", payloads.count, payloads.max, payloads.rms());
        println!("RESULT id-digits n={} max={:.2} U", ids.count, ids.max);
        println!("RESULT controls n={} max-error={:.0} positions (tolerance 63), min distance to boundary {}", controls.count, controls.max, control_boundary);
        println!("RESULT refreshed n={} max-error={:.0} positions (window 127), min margin {}", refreshed.count, refreshed.max, refreshed_window);
        println!("RESULT switch-rounding n={} rms={:.2} U mean={:.2} U (model {:.2} U)", switch_rounding.count, switch_rounding.rms(), switch_mean / switch_rounding.count as f64, model);
    });
}
