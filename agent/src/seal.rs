//! Sealed transport for the asset push.
//!
//! The dashboard runs behind a reverse proxy the customer controls, but the
//! agent's snapshot is the most sensitive payload the product produces (full
//! software inventory, accounts, services). This module adds a second,
//! application-level layer that holds even if TLS is terminated early or the
//! hop in the middle is not trusted:
//!
//! * X25519 ECDH against a static dashboard key, ephemeral per message, so the
//!   same snapshot sealed twice looks unrelated on the wire;
//! * HKDF-SHA256 with the ephemeral and recipient public keys as salt and a
//!   protocol label as info, so a key from another protocol cannot be reused;
//! * AES-256-GCM AEAD, so tampering is detected rather than decrypted (GCM rather
//!   than ChaCha20-Poly1305 because Bun's bundled OpenSSL does not expose the
//!   latter through `node:crypto`, and the dashboard is the reader).
//!
//! The bearer token travels *inside* the sealed payload, so a passive observer
//! on a plain-HTTP hop learns neither the credential nor the inventory.
//! `dashboard/server/seal.ts` implements the reading side; the shared test
//! vector in `seal_vector()` keeps the two implementations bit-identical.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

/// Concrete 96-bit nonce type: `aes-gcm`'s `Nonce` is generic over the size, so
/// the alias keeps the call sites readable.
type Nonce96 = Nonce<U12>;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use sha2::Sha256;

/// Label mixed into the KDF and the AEAD's associated data.
pub const PROTOCOL: &[u8] = b"hbs-agent/1";
/// Algorithm identifier carried in the envelope so a new scheme can be added
/// without guessing which one produced a payload.
pub const ALG: &str = "x25519-hkdf-sha256-aes256gcm";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Wire form: `{"sealed":1,"alg":…,"epk":…,"nonce":…,"ct":…}`.
pub fn derived_key(
    shared: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient: &[u8; 32],
) -> [u8; KEY_LEN] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral_public);
    salt[32..].copy_from_slice(recipient);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut out = [0u8; KEY_LEN];
    hk.expand(PROTOCOL, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Parse a 32-byte key from base64 (standard or URL, padded or not) or hex.
pub fn parse_key(text: &str) -> Result<[u8; 32], String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("key is empty".into());
    }
    let hex_candidate = trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    let bytes = if hex_candidate {
        (0..32)
            .map(|i| u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|e| format!("key is not valid hex: {e}"))?
    } else {
        let normalized = trimmed.trim_end_matches('=');
        URL_SAFE_NO_PAD
            .decode(normalized)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(normalized))
            .map_err(|_| "key is neither base64 nor hex".to_string())?
    };
    if bytes.len() != 32 {
        return Err(format!("key must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Base64url (no padding) rendering of a raw key, used for the CLI output and
/// the dashboard's `HBS_SEAL_KEY`.
pub fn parse_key_b64(raw: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// Public half of a raw secret (X25519 base multiplication).
pub fn public_of(secret: &[u8; 32]) -> [u8; 32] {
    use x25519_dalek::{PublicKey, StaticSecret};
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Generate a dashboard keypair. The secret stays on the dashboard; the public
/// half is what each agent is configured with.
pub fn generate_keypair() -> Result<([u8; 32], [u8; 32]), String> {
    use x25519_dalek::{PublicKey, StaticSecret};
    let mut secret_bytes = [0u8; 32];
    getrandom::getrandom(&mut secret_bytes).map_err(|e| format!("no randomness: {e}"))?;
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    Ok((secret.to_bytes(), public.to_bytes()))
}

/// Seal `plaintext` to a dashboard public key.
pub fn seal(recipient: &[u8; 32], plaintext: &[u8]) -> Result<String, String> {
    let mut ephemeral_bytes = [0u8; 32];
    getrandom::getrandom(&mut ephemeral_bytes).map_err(|e| format!("no randomness: {e}"))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| format!("no randomness: {e}"))?;
    seal_with(recipient, plaintext, &ephemeral_bytes, &nonce_bytes)
}

/// Deterministic core, so the cross-language vector is reproducible.
pub fn seal_with(
    recipient: &[u8; 32],
    plaintext: &[u8],
    ephemeral_secret: &[u8; 32],
    nonce_bytes: &[u8; NONCE_LEN],
) -> Result<String, String> {
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::from(*ephemeral_secret);
    let ephemeral_public = PublicKey::from(&secret);
    let shared = secret.diffie_hellman(&PublicKey::from(*recipient));
    let key = derived_key(shared.as_bytes(), ephemeral_public.as_bytes(), recipient);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "invalid key length".to_string())?;
    let ciphertext = cipher
        .encrypt(
            Nonce96::from_slice(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: PROTOCOL,
            },
        )
        .map_err(|_| "sealing failed".to_string())?;
    Ok(serde_json::json!({
        "sealed": 1,
        "alg": ALG,
        "epk": URL_SAFE_NO_PAD.encode(ephemeral_public.as_bytes()),
        "nonce": URL_SAFE_NO_PAD.encode(nonce_bytes),
        "ct": URL_SAFE_NO_PAD.encode(&ciphertext),
    })
    .to_string())
}

/// Open an envelope with the dashboard secret. Used by the responder side and
/// by the tests that keep `seal.ts` honest.
pub fn open(recipient_secret: &[u8; 32], envelope_json: &str) -> Result<Vec<u8>, String> {
    use x25519_dalek::{PublicKey, StaticSecret};
    let value: serde_json::Value =
        serde_json::from_str(envelope_json).map_err(|e| format!("envelope is not JSON: {e}"))?;
    if value["sealed"].as_u64() != Some(1) {
        return Err("not a sealed envelope".into());
    }
    if value["alg"].as_str() != Some(ALG) {
        return Err(format!("unsupported algorithm {}", value["alg"]));
    }
    let decode = |key: &str, expect: usize| -> Result<Vec<u8>, String> {
        let raw = value[key]
            .as_str()
            .ok_or_else(|| format!("envelope is missing {key}"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| format!("{key} is not base64url"))?;
        if bytes.len() != expect && !(key == "ct" && bytes.len() > expect) {
            return Err(format!("{key} has the wrong length ({})", bytes.len()));
        }
        Ok(bytes)
    };
    let ephemeral: [u8; 32] = decode("epk", 32)?
        .try_into()
        .map_err(|_| "epk has the wrong length".to_string())?;
    let nonce = decode("nonce", NONCE_LEN)?;
    let ciphertext = decode("ct", TAG_LEN)?;

    let secret = StaticSecret::from(*recipient_secret);
    let recipient_public = PublicKey::from(&secret);
    let shared = secret.diffie_hellman(&PublicKey::from(ephemeral));
    let key = derived_key(shared.as_bytes(), &ephemeral, recipient_public.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "invalid key length".to_string())?;
    let nonce_array: [u8; NONCE_LEN] = nonce
        .as_slice()
        .try_into()
        .map_err(|_| "nonce has the wrong length".to_string())?;
    cipher
        .decrypt(
            Nonce96::from_slice(&nonce_array),
            Payload {
                msg: &ciphertext,
                aad: PROTOCOL,
            },
        )
        .map_err(|_| "envelope failed authentication".to_string())
}

/// Shared test vector: dashboard secret, agent ephemeral, nonce, plaintext and
/// the resulting ciphertext. `dashboard/server/seal.test.ts` asserts the same
/// numbers, which is what makes two independent implementations safe to pair.
pub fn seal_vector() -> SealVector {
    let recipient_secret = [7u8; 32];
    let ephemeral_secret = [9u8; 32];
    let nonce = [3u8; NONCE_LEN];
    let plaintext = br#"{"token":"hbs_pat_vector","snapshot":{"agent":{"host":"vector-host","seq":1},"assets":{"version":1}}}"#;
    let recipient_public = {
        use x25519_dalek::{PublicKey, StaticSecret};
        PublicKey::from(&StaticSecret::from(recipient_secret)).to_bytes()
    };
    let envelope =
        seal_with(&recipient_public, plaintext, &ephemeral_secret, &nonce).expect("vector seals");
    let parsed: serde_json::Value = serde_json::from_str(&envelope).expect("vector is JSON");
    SealVector {
        recipient_secret,
        recipient_public,
        ephemeral_public: {
            use x25519_dalek::{PublicKey, StaticSecret};
            PublicKey::from(&StaticSecret::from(ephemeral_secret)).to_bytes()
        },
        nonce,
        plaintext: String::from_utf8_lossy(plaintext).to_string(),
        ciphertext: URL_SAFE_NO_PAD
            .decode(parsed["ct"].as_str().unwrap())
            .expect("ct decodes"),
    }
}

pub struct SealVector {
    pub recipient_secret: [u8; 32],
    pub recipient_public: [u8; 32],
    pub ephemeral_public: [u8; 32],
    pub nonce: [u8; NONCE_LEN],
    pub plaintext: String,
    pub ciphertext: Vec<u8>,
}

impl SealVector {
    pub fn secret_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.recipient_secret)
    }

    pub fn public_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.recipient_public)
    }

    pub fn ciphertext_hex(&self) -> String {
        self.ciphertext
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_a_generated_keypair() {
        let (secret, public) = generate_keypair().unwrap();
        let envelope = seal(&public, b"hello dashboard").unwrap();
        assert!(envelope.contains("\"sealed\":1"));
        let opened = open(&secret, &envelope).unwrap();
        assert_eq!(opened, b"hello dashboard");
    }

    #[test]
    fn two_seals_of_the_same_plaintext_differ() {
        let (_, public) = generate_keypair().unwrap();
        let a = seal(&public, b"same").unwrap();
        let b = seal(&public, b"same").unwrap();
        assert_ne!(a, b, "ephemeral key and nonce must make each seal unique");
    }

    #[test]
    fn tampering_is_rejected() {
        let (secret, public) = generate_keypair().unwrap();
        let envelope = seal(&public, b"inventory").unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let mut bytes = URL_SAFE_NO_PAD
            .decode(value["ct"].as_str().unwrap())
            .unwrap();
        bytes[0] ^= 0x01;
        value["ct"] = serde_json::json!(URL_SAFE_NO_PAD.encode(&bytes));
        let error = open(&secret, &value.to_string()).unwrap_err();
        assert!(error.contains("failed authentication"), "{error}");
    }

    #[test]
    fn a_different_recipient_cannot_open() {
        let (_, public) = generate_keypair().unwrap();
        let envelope = seal(&public, b"inventory").unwrap();
        let (other, _) = generate_keypair().unwrap();
        assert!(open(&other, &envelope).is_err());
    }

    #[test]
    fn rejects_foreign_or_malformed_envelopes() {
        let (secret, _) = generate_keypair().unwrap();
        assert!(open(&secret, "not json").is_err());
        assert!(open(&secret, r#"{"sealed":2}"#).is_err());
        assert!(open(&secret, r#"{"sealed":1,"alg":"other"}"#).is_err());
        assert!(open(
            &secret,
            r#"{"sealed":1,"alg":"x25519-hkdf-sha256-chacha20poly1305"}"#
        )
        .is_err());
    }

    #[test]
    fn keys_parse_from_base64_and_hex() {
        let raw = [42u8; 32];
        let b64 = URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(parse_key(&b64).unwrap(), raw);
        assert_eq!(parse_key(&format!("{b64}=")).unwrap(), raw);
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parse_key(&hex).unwrap(), raw);
        assert!(parse_key("short").is_err());
        assert_eq!(
            parse_key(&base64::engine::general_purpose::STANDARD.encode(raw)).unwrap(),
            raw
        );
    }

    #[test]
    fn the_shared_vector_round_trips_and_is_stable() {
        let vector = seal_vector();
        let envelope = seal_with(
            &vector.recipient_public,
            vector.plaintext.as_bytes(),
            &[9u8; 32],
            &vector.nonce,
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let produced = URL_SAFE_NO_PAD
            .decode(parsed["ct"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            produced, vector.ciphertext,
            "the vector changed - update dashboard/server/seal.test.ts to match"
        );
        let opened = open(&vector.recipient_secret, &envelope).unwrap();
        assert_eq!(String::from_utf8(opened).unwrap(), vector.plaintext);
        // Printed so the Bun-side test can be regenerated if the vector moves.
        println!(
            "vector secret={} public={} nonce={} epk={} ct={}",
            vector.secret_b64(),
            vector.public_b64(),
            URL_SAFE_NO_PAD.encode(vector.nonce),
            URL_SAFE_NO_PAD.encode(vector.ephemeral_public),
            vector.ciphertext_hex()
        );
    }
}
