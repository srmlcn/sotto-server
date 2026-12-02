//! Login signature checks. Device certificates are checked in `sotto-kt-log`, which
//! logs them. The only cryptography on the server: verifying, never decrypting.
//!
//! The byte layouts here are frozen formats shared with `sotto-identity` in sotto-core.
//! They are re-implemented rather than imported so the server never links the client's
//! key-handling code.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Domain separator for the device's answer to a login challenge.
pub const AUTH_CONTEXT: &[u8] = b"sotto/delivery-auth/v1";

fn base32(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD
        .encode(bytes)
        .to_ascii_lowercase()
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    data_encoding::BASE32_NOPAD
        .decode(s.trim().to_ascii_uppercase().as_bytes())
        .ok()
}

/// A device's mailbox ID: base32 of the first 10 bytes of SHA-256 of its SEC1
/// compressed public key. Matches `DevicePublicKey::id` on clients.
pub fn device_id(device_key: &[u8]) -> String {
    base32(&Sha256::digest(device_key)[..10])
}

/// The account ID for a root public key: lowercase base32.
pub fn account_id(root_key: &[u8]) -> String {
    base32(root_key)
}

/// Checks a device's DER-encoded P-256 signature over `AUTH_CONTEXT || challenge`.
pub fn verify_challenge(device_key: &[u8], challenge: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_sec1_bytes(device_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_der(signature) else {
        return false;
    };
    let mut msg = AUTH_CONTEXT.to_vec();
    msg.extend_from_slice(challenge);
    key.verify(&msg, &sig).is_ok()
}
