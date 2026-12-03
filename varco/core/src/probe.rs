//! Test-only trace of intermediate ciphertexts, read back with the secret keys by the noise
//! diagnostics. Compiled only under `cfg(test)`: the production circuit records nothing.
use crate::primitives::Lwe;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Site {
    /// Score nibble after Head Start extraction (big key): template index and lane 0..3.
    Digit(usize, usize),
    /// Comparison control after the centered key switch, as read by the refresh (small key).
    Control,
    /// Refreshed control after the second centered key switch, as read by the selection (small key).
    Refreshed,
    /// A selected payload after the selector (big key).
    Payload,
}

pub(crate) static TRACE: Mutex<Vec<(Site, Lwe)>> = Mutex::new(Vec::new());

pub(crate) fn record(site: Site, ciphertext: &Lwe) {
    TRACE.lock().expect("trace lock").push((site, ciphertext.clone()));
}

pub(crate) fn take() -> Vec<(Site, Lwe)> {
    std::mem::take(&mut *TRACE.lock().expect("trace lock"))
}
