// Cargo.toml: aes-gcm = "0.10", pbkdf2 = "0.12", sha2 = "0.10",
//             base64 = "0.22", rand = "0.8"
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;

const AAD: &[u8] = b"vena-tools-v1";

fn key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, 600_000, &mut out);
    out
}

pub fn encrypt(password: &str, plaintext: &str) -> String {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new(&key(password, &salt).into());
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext.as_bytes(), aad: AAD })
        .expect("encrypt");
    STANDARD.encode([&salt[..], &nonce[..], &sealed[..]].concat())
}

pub fn decrypt(password: &str, payload_b64: &str) -> Result<String, Box<dyn std::error::Error>> {
    let payload = STANDARD.decode(payload_b64)?;
    if payload.len() < 16 + 12 + 16 {
        return Err("payload too short".into());
    }
    let (salt, rest) = payload.split_at(16);
    let (nonce, sealed) = rest.split_at(12);
    let cipher = Aes256Gcm::new(&key(password, salt).into());
    let plain = cipher.decrypt(
        Nonce::from_slice(nonce),
        Payload { msg: sealed, aad: AAD },
    ).map_err(|e| e.to_string())?;
    Ok(String::from_utf8(plain)?)
}
