//! Process-wide numerical policy: fixed FFT plan and the qualified 16-thread Rayon pool.
use tfhe::core_crypto::fft_impl::fft64::math::fft::{setup_custom_fft_plan, FftAlgo, Method, Plan};

pub(crate) const FFT_PLAN_POLICY: &str = "user-provided-dif4-polynomial2048-base1024-v1";

fn install_fixed_fft_plan() -> String {
    assert_eq!(varco_wire::PARAMETERS.polynomial_size.0, 2048);
    let plan = Plan::new(
        1024,
        Method::UserProvided {
            base_algo: FftAlgo::Dif4,
            base_n: 1024,
        },
    );
    let description = format!("{plan:?}");
    setup_custom_fft_plan(plan);
    description
}

pub(crate) fn initialize_process() -> Result<(), String> {
    // Install the qualified numerical policy before any key generation or loading.
    let fft_plan = install_fixed_fft_plan();
    let threads = std::env::var("RAYON_NUM_THREADS")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| "RAYON_NUM_THREADS must be an integer".to_string())
        })
        .unwrap_or(Ok(16))?;
    if threads != 16 {
        return Err("this service is qualified for exactly 16 Rayon threads".into());
    }
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global()
        .map_err(|error| format!("initialize the service thread pool: {error}"))?;
    eprintln!("runtime: threads={threads} fft_policy={FFT_PLAN_POLICY} fft_plan={fft_plan}");
    Ok(())
}
