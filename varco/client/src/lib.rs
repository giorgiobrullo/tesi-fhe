//! Varco trusted client: key generation, probe encryption and response checks.
//! It shares the wire format with the server through `varco-wire`. Network transport,
//! camera permissions and protected file storage belong to the native app.

mod client;
mod contract;
mod preprocess;
mod strict_json;

pub use client::{generate_keypair, AccessResult, KeyInfo, MobileClient, PreparedRequest};
pub use preprocess::quantize_embeddings;

#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "bindings", derive(uniffi::Error))]
// The field is `detail`, not `message`: in Kotlin a `message` field clashes with Throwable.message.
pub enum MobileError {
    #[error("Invalid input: {detail}")]
    InvalidInput { detail: String },
    #[error("Protocol rejected: {detail}")]
    Protocol { detail: String },
    #[error("Cryptographic operation failed: {detail}")]
    Crypto { detail: String },
    #[error("Local storage: {detail}")]
    Storage { detail: String },
    #[error("Client state: {detail}")]
    State { detail: String },
}

impl From<std::io::Error> for MobileError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage { detail: error.to_string() }
    }
}
impl MobileError {
    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol { detail: message.into() }
    }
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidInput { detail: message.into() }
    }
    pub(crate) fn crypto(message: impl Into<String>) -> Self {
        Self::Crypto { detail: message.into() }
    }
}

/// The local configuration (quantization and calibration) with the compiled contract under
/// "contratto"; the app cannot replace its circuit binding with remote JSON.
#[cfg_attr(feature = "bindings", uniffi::export)]
pub fn protocol_info_json() -> String {
    let mut config: serde_json::Value =
        serde_json::from_str(include_str!("../../binding/config.json")).expect("bundled client configuration");
    let mut contract = varco_wire::status_contract();
    contract["small_lwe_dimension"] = varco_core::params::SMALL_LWE_DIMENSION.into();
    contract["output_lwes"] = varco_wire::ID_DIGITS.into();
    config["contratto"] = contract;
    config.to_string()
}

#[cfg(feature = "bindings")]
uniffi::setup_scaffolding!();
