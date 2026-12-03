//! Varco: encrypted 1:N face identification with TFHE.
//!
//! The client encrypts one face embedding; the server, holding a plaintext gallery of templates
//! with public thresholds, returns an encrypted 0 (reject) or the 1-based identity of the first
//! template with the minimum squared distance, accepted only if that distance is within the
//! template's own threshold. The answer is three LWE ciphertexts carrying base-15 digits.
//!
//! Modules follow the order of the computation:
//! - [`params`]: TFHE parameters, plaintext scales and contract identifiers;
//! - [`keys`]: the evaluation-key bundle and its validation;
//! - [`plan`](mod@plan): public score domain, threshold mode and known-digit tournament plan;
//! - `primitives`: key switch, blind rotation and sample extraction helpers;
//! - `score`: encrypted scores against plaintext templates;
//! - `digits`: Head Start extraction of three score nibbles with shared normalizers;
//! - `compare`: three sign bootstraps weighted 4/2/1;
//! - `select`: refreshed selector control, PFKS selection and pack4 grouping;
//! - `tournament`: the minimum tournament and the final threshold comparison;
//! - [`counts`]: the operation ledger reported to the client.
pub mod counts;
pub mod keys;
pub mod params;
pub mod plan;

mod compare;
mod digits;
mod primitives;
mod score;
mod select;
mod tournament;

pub use counts::{operation_counts, Counts};
pub use keys::{
    generate_bundle, validate_serialized_bundle_size, EvaluationKeys, ServerBundle,
    HEAD_FOURIER_PAYLOAD_BYTES, MAX_BUNDLE_BYTES, WINDOW_PAYLOAD_BYTES,
};
pub use params::{ID_BASE, ID_CONTRACT, ID_DIGITS, MAX_GALLERY_SIZE};
pub use plan::{plan, ExecutionMode, ExecutionPlan, ScoreDomain, TemplateView, ThresholdMode};

// Real FHE regression with fresh keys; ignored by default.
#[cfg(test)]
mod service_smoke_tests;
// Test-only trace of intermediate ciphertexts and the noise measurement that reads it.
#[cfg(test)]
mod noise_diagnostics;
#[cfg(test)]
pub(crate) mod probe;
