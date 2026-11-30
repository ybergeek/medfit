//! Password hashing, random tokens and login rate limiting. No I/O.
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use aes_gcm::aead::{OsRng, rand_core::RngCore};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng as SaltRng},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

pub const MIN_PASSWORD_LEN: usize = 12;

/// Hash a password with Argon2id (default parameters).
pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut SaltRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hashing")
        .to_string()
}

/// True if `password` matches the stored hash. A malformed hash never matches.
pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
        .unwrap_or(false)
}

/// A hash to verify against when the user does not exist, so that unknown
/// emails take as long to reject as wrong passwords.
pub fn dummy_hash() -> &'static str {
    use std::sync::OnceLock;
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("not-a-real-password"))
}

pub fn check_new_password(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        Err("The password must be at least 12 characters.")
    } else {
        Ok(())
    }
}

/// 32 random bytes, URL-safe base64 (43 characters).
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// What is stored in the database for a session or invite token.
pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Compare two strings without stopping at the first difference.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Counts failed attempts per key in a sliding window.
pub struct RateLimiter {
    max: usize,
    window: Duration,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

impl RateLimiter {
    pub fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// True while the key has fewer than `max` failures inside the window.
    pub fn allowed(&self, key: &str) -> bool {
        let mut map = self.failures.lock().unwrap();
        let Some(list) = map.get_mut(key) else {
            return true;
        };
        list.retain(|t| t.elapsed() < self.window);
        let ok = list.len() < self.max;
        if list.is_empty() {
            map.remove(key);
        }
        ok
    }

    pub fn record_failure(&self, key: &str) {
        self.failures
            .lock()
            .unwrap()
            .entry(key.to_owned())
            .or_default()
            .push(Instant::now());
    }

    pub fn clear(&self, key: &str) {
        self.failures.lock().unwrap().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_round_trip() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong horse battery", &h));
        assert!(!verify_password("x", "not a hash"));
    }

    #[test]
    fn same_password_gets_different_hashes() {
        assert_ne!(
            hash_password("same password!!"),
            hash_password("same password!!")
        );
    }

    #[test]
    fn minimum_length_counts_characters() {
        assert!(check_new_password("short").is_err());
        assert!(check_new_password("exactly12chr").is_ok());
        assert!(check_new_password("åäöåäöåäöåäö").is_ok());
    }

    #[test]
    fn tokens_are_random_and_hashing_is_stable() {
        let (a, b) = (random_token(), random_token());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert_eq!(hash_token(&a), hash_token(&a));
        assert_ne!(hash_token(&a), hash_token(&b));
        assert_eq!(hash_token(&a).len(), 32);
    }

    #[test]
    fn constant_time_eq_matches_normal_equality() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
    }

    #[test]
    fn limiter_blocks_after_max_failures_and_clears() {
        let l = RateLimiter::new(3, Duration::from_secs(60));
        for _ in 0..3 {
            assert!(l.allowed("a"));
            l.record_failure("a");
        }
        assert!(!l.allowed("a"));
        assert!(l.allowed("b"));
        l.clear("a");
        assert!(l.allowed("a"));
    }

    #[test]
    fn limiter_forgets_old_failures() {
        let l = RateLimiter::new(1, Duration::from_millis(30));
        l.record_failure("a");
        assert!(!l.allowed("a"));
        std::thread::sleep(Duration::from_millis(50));
        assert!(l.allowed("a"));
    }
}
