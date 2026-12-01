//! Signature checks. The only cryptography on the server: verifying, never decrypting.
//!
//! The byte layouts here are frozen formats shared with `sotto-identity` in sotto-core.
//! They are re-implemented rather than imported so the server never links the client's
//! key-handling code.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Domain separator for the device's answer to a login challenge.
pub const AUTH_CONTEXT: &[u8] = b"sotto/delivery-auth/v1";
/// Domain separator for device certificates (see `sotto-identity`).
const CERT_CONTEXT: &[u8] = b"sotto/device-certificate/v1";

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

/// Checks the root key's Ed25519 signature on "device key D belongs to account A".
pub fn verify_certificate(
    account_key: &[u8],
    device_key: &[u8],
    issued_at_ms: u64,
    signature: &[u8],
) -> bool {
    let Ok(account): Result<[u8; 32], _> = account_key.try_into() else {
        return false;
    };
    let Ok(vk) = EdKey::from_bytes(&account) else {
        return false;
    };
    let Ok(sig) = EdSignature::from_slice(signature) else {
        return false;
    };
    let Ok(len) = u8::try_from(device_key.len()) else {
        return false;
    };
    let mut msg = Vec::with_capacity(CERT_CONTEXT.len() + 32 + 1 + device_key.len() + 8);
    msg.extend_from_slice(CERT_CONTEXT);
    msg.extend_from_slice(&account);
    msg.push(len);
    msg.extend_from_slice(device_key);
    msg.extend_from_slice(&issued_at_ms.to_be_bytes());
    vk.verify_strict(&msg, &sig).is_ok()
}
