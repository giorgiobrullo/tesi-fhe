use crate::http::body_limit;
use crate::keys::deserialize_bound_server_key;
use varco_wire::{encode_bound_key, SERVER_KEY_MAGIC};

// The core has no process-global controls left; fixtures only need this hook.
pub(super) fn initialize_runtime() {}

#[test]
fn http_body_limits_are_route_specific_and_bounded() {
    assert_eq!(body_limit("POST", "/chiave"), Some(335_544_320));
    assert_eq!(body_limit("POST", "/varco"), Some(65_536));
    assert_eq!(body_limit("POST", "/iscrivi"), Some(8_192));
    assert_eq!(body_limit("POST", "/reset"), Some(0));
    assert_eq!(body_limit("GET", "/stato"), Some(0));
    assert_eq!(body_limit("POST", "/stato"), None);
    assert_eq!(body_limit("POST", "/g4-key"), None);
    assert_eq!(body_limit("POST", "/sconosciuto"), None);
}

#[test]
fn a_correct_envelope_never_admits_a_malformed_bundle() {
    let payload = b"opaque-bincode";
    assert!(deserialize_bound_server_key(payload).is_err());
    assert!(deserialize_bound_server_key(&encode_bound_key(SERVER_KEY_MAGIC, &[])).is_err());
    assert!(deserialize_bound_server_key(&encode_bound_key(SERVER_KEY_MAGIC, payload)).is_err());
}
