use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;

use super::error::GymError;

/// An authenticated gym session. The token is a JWT; customer id and expiry
/// are read from its claims.
#[derive(Clone)]
pub struct Session {
    pub token: String,
    pub customer_id: i64,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("token", &"<redacted>")
            .field("customer_id", &self.customer_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: i64,
}

impl Session {
    /// Build a session from a raw JWT without verifying its signature
    /// (the gym verifies it on every request).
    pub fn from_jwt(token: &str) -> Result<Self, GymError> {
        let payload = token
            .split('.')
            .nth(1)
            .ok_or_else(|| GymError::BadToken("not a JWT".into()))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|e| GymError::BadToken(e.to_string()))?;
        let claims: Claims =
            serde_json::from_slice(&bytes).map_err(|e| GymError::BadToken(e.to_string()))?;
        let customer_id = claims
            .sub
            .parse()
            .map_err(|_| GymError::BadToken("sub is not a number".into()))?;
        let expires_at = DateTime::from_timestamp(claims.exp, 0)
            .ok_or_else(|| GymError::BadToken("exp out of range".into()))?;
        Ok(Self {
            token: token.to_owned(),
            customer_id,
            expires_at,
        })
    }

    /// True if the token is still valid for at least `margin` more time.
    pub fn valid_for(&self, now: DateTime<Utc>, margin: chrono::Duration) -> bool {
        self.expires_at - now > margin
    }
}

/// The login response shape was not captured, so find the first string
/// anywhere in the JSON that looks like a JWT.
pub fn find_jwt(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if s.starts_with("eyJ") && s.matches('.').count() == 2 => Some(s.clone()),
        Value::Array(a) => a.iter().find_map(find_jwt),
        Value::Object(o) => o.values().find_map(find_jwt),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) fn test_jwt(sub: &str, exp: i64) -> String {
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#);
    let p = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#));
    format!("{h}.{p}.sig")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_customer_and_expiry() {
        let s = Session::from_jwt(&test_jwt("14090", 1_796_472_340)).unwrap();
        assert_eq!(s.customer_id, 14090);
        assert_eq!(s.expires_at.timestamp(), 1_796_472_340);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Session::from_jwt("nope").is_err());
        assert!(Session::from_jwt(&test_jwt("abc", 1)).is_err());
    }

    #[test]
    fn debug_does_not_leak_token() {
        let s = Session::from_jwt(&test_jwt("1", 1_796_472_340)).unwrap();
        assert!(!format!("{s:?}").contains("eyJ"));
    }

    #[test]
    fn valid_for_respects_margin() {
        let s = Session::from_jwt(&test_jwt("1", 1_000)).unwrap();
        let now = DateTime::from_timestamp(400, 0).unwrap();
        assert!(s.valid_for(now, chrono::Duration::seconds(500)));
        assert!(!s.valid_for(now, chrono::Duration::seconds(700)));
    }

    #[test]
    fn finds_jwt_anywhere() {
        let t = test_jwt("1", 1);
        assert_eq!(find_jwt(&json!({"token": t})), Some(t.clone()));
        assert_eq!(find_jwt(&json!({"a": {"b": [t]}})), Some(t));
        assert_eq!(find_jwt(&json!({"a": "plain"})), None);
    }
}
