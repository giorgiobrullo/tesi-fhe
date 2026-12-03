use std::{env, fs, path::Path, time::Instant};
use tfhe::core_crypto::fft_impl::fft64::math::fft::{setup_custom_fft_plan, FftAlgo, Method, Plan};
use tfhe::core_crypto::prelude::*;
use tfhe::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
use tfhe::shortint::parameters::v0_11::classic::gaussian::p_fail_2_minus_64::ks_pbs::V0_11_PARAM_MESSAGE_1_CARRY_3_KS_PBS_GAUSSIAN_2M64 as PARAM;
use varco_core::{generate_bundle, plan, EvaluationKeys, TemplateView};

struct Arm {
    dimension: usize,
    gallery: Vec<Vec<i64>>,
    probes: Vec<Vec<i64>>,
}
fn read_arm(folder: &Path, name: &str, dimension: usize) -> Arm {
    let input = fs::read_to_string(folder.join(format!("{name}-{dimension}.txt"))).unwrap();
    let mut lines = input.lines();
    assert_eq!(lines.next(), Some("128"));
    let values = |line: &str| {
        line.split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<i64>>()
    };
    let gallery = (0..128)
        .map(|_| values(lines.next().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(lines.next(), Some("2"));
    let probes = lines.map(values).collect::<Vec<_>>();
    assert_eq!(probes.len(), 2);
    for row in &gallery {
        assert_eq!(row.len(), 514);
        assert!(row[2 + dimension..].iter().all(|v| *v == 0));
    }
    for row in &probes {
        assert_eq!(row.len(), 513);
        assert!(row[1 + dimension..].iter().all(|v| *v == 0));
    }
    Arm {
        dimension,
        gallery,
        probes,
    }
}
fn run() {
    let folder = env::args().nth(1).unwrap();
    let path = Path::new(&folder);
    let arms = [
        read_arm(path, "unprojected", 512),
        read_arm(path, "projected", 128),
        read_arm(path, "projected", 64),
    ];
    let permutations = [
        [0, 1, 2],
        [2, 1, 0],
        [1, 2, 0],
        [0, 2, 1],
        [2, 0, 1],
        [1, 0, 2],
    ];
    println!("family,block,position,dimension,query,expected,decoded,br,ks,pfks,elapsed_ns");
    for family in 0..2 {
        let client = tfhe::shortint::ClientKey::new(PARAM);
        let bundle = generate_bundle(&client, tfhe::shortint::ServerKey::new(&client)).unwrap();
        let evaluation = EvaluationKeys::from_bundle(bundle).unwrap();
        let AtomicPatternClientKey::Standard(key) = client.atomic_pattern else {
            panic!("standard keys")
        };
        let (secret, _, params, _) = key.into_raw_parts();
        let lwe = secret.as_lwe_secret_key();
        let mut seeder = new_seeder();
        let mut rng = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(
            seeder.seed(),
            seeder.as_mut(),
        );
        let prepared = arms
            .iter()
            .map(|arm| {
                let templates = arm
                    .gallery
                    .iter()
                    .map(|r| TemplateView {
                        threshold: r[0],
                        norm2: r[1],
                        template: &r[2..],
                    })
                    .collect::<Vec<_>>();
                let domain = plan(&templates).unwrap().execution_domain;
                let encrypted = arm
                    .probes
                    .iter()
                    .map(|q| {
                        let input = varco_wire::encode_probe_coefficients(&q[1..]).unwrap();
                        let mut ct = GlweCiphertext::new(
                            0u64,
                            secret.glwe_dimension().to_glwe_size(),
                            secret.polynomial_size(),
                            CiphertextModulus::new_native(),
                        );
                        encrypt_glwe_ciphertext(
                            &secret,
                            &mut ct,
                            &PlaintextList::from_container(input),
                            params.glwe_noise_distribution(),
                            &mut rng,
                        );
                        ct
                    })
                    .collect::<Vec<_>>();
                (templates, domain, encrypted)
            })
            .collect::<Vec<_>>();
        for block in 0..=6 {
            let order = if block == 0 {
                [2, 1, 0]
            } else {
                permutations[(block - 1 + 3 * family) % 6]
            };
            let query = if block == 0 { 0 } else { (block - 1) % 2 };
            for (position, i) in order.into_iter().enumerate() {
                let (templates, domain, encrypted) = &prepared[i];
                let start = Instant::now();
                let (low, mid, high, c) = evaluation
                    .evaluate(&encrypted[query], templates, *domain)
                    .unwrap();
                let elapsed = start.elapsed().as_nanos();
                let digits = [low, mid, high].map(|ct| {
                    let phase = decrypt_lwe_ciphertext(&lwe, &ct).0;
                    let digit = phase.wrapping_add(1 << 58) >> 59;
                    assert!(digit < 15);
                    digit
                });
                let decoded = digits[0] + 15 * digits[1] + 225 * digits[2];
                let expected = arms[i].probes[query][0] as u64;
                assert_eq!(decoded, expected);
                assert_eq!((c.br, c.ks, c.pfks), (1184, 1152, 542));
                println!("{family},{block},{position},{},{query},{expected},{decoded},{},{},{},{elapsed}",arms[i].dimension,c.br,c.ks,c.pfks);
            }
        }
    }
}
fn main() {
    setup_custom_fft_plan(Plan::new(
        1024,
        Method::UserProvided {
            base_algo: FftAlgo::Dif4,
            base_n: 1024,
        },
    ));
    rayon::ThreadPoolBuilder::new()
        .num_threads(16)
        .build()
        .unwrap()
        .install(run);
}
