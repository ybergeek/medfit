//! Encryption of gym passwords at rest (AES-256-GCM, random nonce per value).
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng},
};
use base64::{Engine, engine::general_purpose::STANDARD};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("encryption key must be 32 bytes, base64 encoded")]
    BadKey,
    #[error("ciphertext is invalid or was encrypted with another key")]
    BadCiphertext,
}

const NONCE_LEN: usize = 12;

#[derive(Clone)]
pub struct Cipher(Aes256Gcm);

impl Cipher {
    pub fn from_base64(key: &str) -> Result<Self, CryptoError> {
        let bytes = STANDARD
            .decode(key.trim())
            .map_err(|_| CryptoError::BadKey)?;
        Aes256Gcm::new_from_slice(&bytes)
            .map(Self)
            .map_err(|_| CryptoError::BadKey)
    }

    /// Returns `nonce || ciphertext`.
    pub fn encrypt(&self, plaintext: &str) -> Vec<u8> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let mut out = nonce.to_vec();
        out.extend(
            self.0
                .encrypt(&nonce, plaintext.as_bytes())
                .expect("AES-GCM encrypt"),
        );
        out
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<String, CryptoError> {
        if data.len() <= NONCE_LEN {
            return Err(CryptoError::BadCiphertext);
        }
        let (nonce, ct) = data.split_at(NONCE_LEN);
        let plain = self
            .0
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| CryptoError::BadCiphertext)?;
        String::from_utf8(plain).map_err(|_| CryptoError::BadCiphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    #[test]
    fn round_trip() {
        let c = Cipher::from_base64(&key(1)).unwrap();
        let enc = c.encrypt("hemligt lösenord");
        assert_eq!(c.decrypt(&enc).unwrap(), "hemligt lösenord");
    }

    #[test]
    fn nonce_is_random_per_value() {
        let c = Cipher::from_base64(&key(1)).unwrap();
        assert_ne!(c.encrypt("x"), c.encrypt("x"));
    }

    #[test]
    fn wrong_key_or_tampering_fails() {
        let a = Cipher::from_base64(&key(1)).unwrap();
        let b = Cipher::from_base64(&key(2)).unwrap();
        let mut enc = a.encrypt("x");
        assert!(b.decrypt(&enc).is_err());
        *enc.last_mut().unwrap() ^= 1;
        assert!(a.decrypt(&enc).is_err());
        assert!(a.decrypt(&[0; 5]).is_err());
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(Cipher::from_base64("not base64!").is_err());
        assert!(Cipher::from_base64(&STANDARD.encode([0u8; 16])).is_err());
    }
}
