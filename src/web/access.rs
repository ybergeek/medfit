//! Verifies the Cloudflare Access token that reaches the app with every request.
//!
//! Cloudflare Access authenticates people before the tunnel forwards their
//! request and adds a signed token in the `Cf-Access-Jwt-Assertion` header.
//! Checking it here means a request that bypasses Access (for example from
//! another pod in the cluster) is refused.
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;

use super::AppState;
use crate::scheduler::GymApi;

pub const TOKEN_HEADER: &str = "cf-access-jwt-assertion";

/// How far past its expiry a token is still accepted, for clock drift.
const CLOCK_TOLERANCE_SECS: u64 = 5;

/// Keys are fetched again after this long.
const KEY_MAX_AGE: Duration = Duration::from_secs(3600);
/// Never fetch keys more often than this, so forged key ids cannot make the
/// app hammer Cloudflare.
const KEY_MIN_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct AccessConfig {
    /// For example `stuvsta.cloudflareaccess.com`.
    pub team_domain: String,
    /// The audience tag of the Access application.
    pub aud: String,
    /// Where the signing keys are published. Defaults to the team's
    /// `/cdn-cgi/access/certs`; tests point it at a fake server.
    pub certs_url: Option<String>,
}

impl AccessConfig {
    /// Accepts `stuvsta.cloudflareaccess.com`, with or without `https://`
    /// and a trailing slash.
    pub fn new(team_domain: &str, aud: &str) -> Self {
        let team = team_domain
            .trim()
            .trim_start_matches("https://")
            .trim_end_matches('/');
        Self {
            team_domain: team.to_string(),
            aud: aud.trim().to_string(),
            certs_url: None,
        }
    }
}

/// Who Cloudflare Access says is making the request.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessIdentity {
    /// Lowercase email address.
    pub email: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error("invalid Access token: {0}")]
    Invalid(String),
    #[error("could not fetch Cloudflare's signing keys: {0}")]
    Keys(String),
}

#[derive(Deserialize)]
struct Claims {
    email: Option<String>,
}

#[derive(Default)]
struct KeyCache {
    set: Option<JwkSet>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
}

pub struct AccessVerifier {
    issuer: String,
    aud: String,
    certs_url: String,
    http: reqwest::Client,
    cache: Mutex<KeyCache>,
}

impl AccessVerifier {
    pub fn new(cfg: &AccessConfig) -> Self {
        Self {
            issuer: format!("https://{}", cfg.team_domain),
            aud: cfg.aud.clone(),
            certs_url: cfg
                .certs_url
                .clone()
                .unwrap_or_else(|| format!("https://{}/cdn-cgi/access/certs", cfg.team_domain)),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("http client"),
            cache: Mutex::new(KeyCache::default()),
        }
    }

    fn cached_key(&self, kid: &str) -> Option<DecodingKey> {
        let cache = self.cache.lock().unwrap();
        let fresh = cache.fetched_at.is_some_and(|t| t.elapsed() < KEY_MAX_AGE);
        let jwk = cache.set.as_ref().filter(|_| fresh)?.find(kid)?;
        DecodingKey::from_jwk(jwk).ok()
    }

    async fn refresh_keys(&self) -> Result<(), AccessError> {
        {
            let mut cache = self.cache.lock().unwrap();
            if cache
                .last_attempt
                .is_some_and(|t| t.elapsed() < KEY_MIN_INTERVAL)
            {
                return Ok(());
            }
            cache.last_attempt = Some(Instant::now());
        }
        let keys_error = |e: reqwest::Error| AccessError::Keys(e.to_string());
        let set: JwkSet = self
            .http
            .get(&self.certs_url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(keys_error)?
            .json()
            .await
            .map_err(keys_error)?;
        let mut cache = self.cache.lock().unwrap();
        cache.set = Some(set);
        cache.fetched_at = Some(Instant::now());
        Ok(())
    }

    async fn key_for(&self, kid: &str) -> Result<DecodingKey, AccessError> {
        if let Some(key) = self.cached_key(kid) {
            return Ok(key);
        }
        self.refresh_keys().await?;
        self.cached_key(kid)
            .ok_or_else(|| AccessError::Invalid("unknown signing key".into()))
    }

    /// Check signature, issuer, audience and expiry, and return the person.
    pub async fn verify(&self, token: &str) -> Result<AccessIdentity, AccessError> {
        let invalid = |e: jsonwebtoken::errors::Error| AccessError::Invalid(e.to_string());
        let header = decode_header(token).map_err(invalid)?;
        let kid = header
            .kid
            .ok_or_else(|| AccessError::Invalid("token has no key id".into()))?;
        let key = self.key_for(&kid).await?;

        // Only RS256: this also rules out `none` and HMAC "algorithm confusion".
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[&self.aud]);
        validation.set_issuer(&[&self.issuer]);
        validation.set_required_spec_claims(&["exp", "aud", "iss"]);
        // The library default is 60 seconds of clock tolerance; 5 is plenty.
        validation.leeway = CLOCK_TOLERANCE_SECS;
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(invalid)?
            .claims;

        let email = claims
            .email
            .map(|e| e.trim().to_lowercase())
            .filter(|e| !e.is_empty());
        email.map(|email| AccessIdentity { email }).ok_or_else(|| {
            AccessError::Invalid("token has no email (service tokens are not accepted)".into())
        })
    }
}

fn refuse(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        message,
    )
        .into_response()
}

/// Requires a valid Access token on every request except `/healthz`, and
/// makes the person available to the handlers. Does nothing when Access
/// checking is not configured.
pub async fn guard<G: GymApi>(
    State(st): State<Arc<AppState<G>>>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(verifier) = &st.access else {
        return next.run(req).await;
    };
    if req.uri().path() == "/healthz" {
        return next.run(req).await;
    }
    let Some(token) = req
        .headers()
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
    else {
        return refuse(
            StatusCode::FORBIDDEN,
            "Sign in through Cloudflare Access to use this site.",
        );
    };
    match verifier.verify(token).await {
        Ok(identity) => {
            req.extensions_mut().insert(identity);
            next.run(req).await
        }
        Err(AccessError::Keys(e)) => {
            tracing::error!("Access check failed: {e}");
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not check your Cloudflare Access login. Try again in a minute.",
            )
        }
        Err(e) => {
            tracing::warn!("refused request: {e}");
            refuse(
                StatusCode::FORBIDDEN,
                "Sign in through Cloudflare Access to use this site.",
            )
        }
    }
}

/// Tokens and a fake key server for tests, signed with a throwaway key.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    pub const TEAM: &str = "stuvsta.cloudflareaccess.com";
    pub const AUD: &str = "test-audience-tag";
    pub const KID: &str = "test-key-1";
    const PRIMARY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDGdKbWf9fTcU/x
xsN0nUJrCWi6MwU/IyhThBip8hCvNOdR4eEOpOIPiB35lDztnhi3vc6MgvRIt8u7
zzhzRx98BNi2KuFtwjkXtle/1Eb8v8WzC8xvamhGM2MdNjpsDqbn1rOA8eOd1J8N
fIyYC8BNQITm0nPYZ+oLVIw3x9v0YiRY8W18hXyEsktmo5XKevsY7IXzau7kNuHl
TqfzRdlimN8w/Ql5zZGybNhvfUXIlemFWI4ZxrmvkpwTzsN2ooZOeMz31wg8PRhm
F5x6RcI7h7H1AvtDR9ZfdXsstywXdzRYdYaW6ojkebQ7fSj2rWwkI4zqZjQABNzL
IFXkNOuVAgMBAAECggEBAIP//SS5Pg4G1XzkjwcWvqHBTWZkHz5CnUUHnPwU5SIU
lzPwgSijZTWdfQqPngMS4C/+0M7HH8LqdVnDWDHdAcUU2Cw601yVDjKGd1FB2cGt
sMsJsv38kcT30xoQAsXy7PNR7G189r/5N53Z1Q4g6tS3cG6zVph/bb4Bi45iohum
qs9XggWN4TqSZrAdcKXGaQ3K44ugTTQ4KqpmK9YHrA2TwZX/oe7Jt974bwAlKqNC
vQWlj2NU9V+xD47d7zCAerjUpzfy2otN6pmIn4BtwV20SL+BaVRSIJRpb7ZZXnTv
fWdlD6CgzEoZGl9BRkWNOWANpt+jQl0lwJH7h1ObW3UCgYEA9Q5Xu/Y+e+nuYrPd
s2o6gJ2rlnofUxh/OLsYEuRpjxplJCPbHdoCAbXC0iKs/qfXIErSGOXMbH+DBJN/
ADn1DYqLGqkytw0hDhDiJVqDK+vzNinv2CJLHKQllrmyL8juxOOZpQQCvMISo2hA
eikqEZXJb8/YwrwcIznw2CQwdbsCgYEAz1GKRPjKhjygfR+tSl6o9kE7IxSpEaE/
zdfIsIeaCffFC6sUVMqUkmKIDoG87yg7F+XjqJQkcLzYqAuU2wBmxKPF2vd7z0oE
D/lT+WNBHgKjEyLFnJpT5spRIXx8ZFRS5a6S42nyPVstohSG11HvcUm1/N3KwpJH
0YYS2pAD5u8CgYAYgMOjBr8+sqhkdCmx2+hXnexfUny5WVS3PnXsxawMZA5C69bo
CDl1JFCDpHX5zJyFHRYe6TNkkedu2LS1OBZZsUWxd8ObbBOnDWcfZwqApMof21eh
G+S4y2z6wjyf7I57X2qohlsjtqAYeL8ht+X99iU7KeQ5rId/ujZr1kqGKwKBgQCJ
wkj6o8cPg+GwwwfHTzc+ywGcwfHGQTvAcA5vHuwAi59nrXqJDUPEMazu1s7QrA74
Rk4MisPcFeBxaaC0FYQ0Tg7+/UxL5YblhmuCX625X081O/nLodD2nqFievG9STr8
XBBHBPNuSdP8y17+XPeac7x2FnrQ55rJYynMCb5OCQKBgQCl5EfBh8h9rRdqbVxU
9n0GmNkNth4jniRcANv0HCvpA2BsVqNjjdZw6cvtsJNryHe+3+fRYxLw361wbsGX
P1Z5yPj/bEGt6FuOTQHbrUKbKvkGmXZcTWkKuiKOw0rENQ2KwNcgMma47V9diqWr
HwaveVy49b196JOj6p5nOBF8Xw==
-----END PRIVATE KEY-----"#;
    const OTHER_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC/afdQFhbdT6h5
QlJM2uK39kRqOZ80AUJVc1412EUtXWI6SJ3ZDk4Eu8xDDCn7udBSDnHSm+gRU3kV
jRE3vXgjZclmwkkRCPz3Sh4OnJEQzSqa53srIMJTmV61T4MUmZI/NyL0yjERraPB
yonFPGadplPKyxH2oUl6snkvQ4rafXmxwMBL8u3dbnjAFa8Tu9BxjaOuH8Jt6dvp
Hu7IFtSGkS2cyizbYaf8C4sx+cHef6wfycnH/XKROcAeIR9h+sf5QwZXb0/BE9iS
I6cfMeID6VS9LUMxkymHgqKB2ST1ymJv85H2GTaeiU23grsHFYDp7rw5/arg7CeO
CuaUJJENAgMBAAECggEAChIRKO2AlnQycO7EVbbOZs9WGiCd96Z5TvWa50pRmWlo
WZiodVsDT8xxmrVxIAVOqIKKCoKZWxABNtkNJtmZEIOybO2b2oGWjYwguLQUDcY9
j5jOKh63Gp7fFLryMotB3oGQHUDmBAAWtYNqbC4ZWAIANpMohslFjGcHaS0siQIp
r7fLnRkarpkPAP137cpLDZ4eWKkfKPwb5MkQGnQe4b5HaluMs2YMhBumck6KATuf
lR7teLdVGd/ZvqhfSm32V1YPGuVWh68PcxEmOdEbUECqge5+0A5X+oL3c61awPz0
DQuB6En3fN1VKHbN4dyu5FdTEi67bvz4BETY2mr5AQKBgQDjdcAT1hd9YUy6R899
KmoiF6AqG4pHhq38k8+QLsFYTaHITaTY1GmQVCspySVVc+vLg45pDVeoZ6NPhoDs
MD8nRRr5r6MpCvv1TbTQymX19enxvdOORFNA+JhDeDTczmQhdHo2M6X8/IZreYuE
hG3Lye0Sijx9qlz3X+3lp7cp2QKBgQDXbmE+NovdM/vofUmwx0xF0dJzuTs12Lxm
sQHKcKFp9888RzQ/UQLKR6QzO1FuNxQdI8RkUcCuKAg2foWfrquIjTjL15Q2YCWd
BW2NpaAuemXwKzrD4izmHm/eP1X+n/8fkl/lRzYQJFODXu8FKV6X8c84IHl7yT1L
aSYgdVmMVQKBgQDZ37U/iufvIh8zo4tc0h7dTxIMo1qdzqSjdhXwfsiWQ64+xhir
1TLUm7rIiLJpGuN2iioD+FLJrZPhne2pz0D+5ZPELPe1XZ8gRfF3uRdXNNmExBZ7
hHjWmAiJQAAqrMt+vCo/9tL89AnxsnfwVEUzWdTq2Fy+5kusbEfcnfy1aQKBgC1m
KoIE1ra4BMc61/O0HEO+cv5GM88mLJXriXgTAkElovuN+dm6Bb+BF35gasmyO7/k
ULffbp6E+y4YvaooEigFsslqVeabnnGXuj2WgMoqqx7QzWKIYHPiSCrq6AFv0EDk
BOd5eVAvh5XwxKguzqtwnv2yAkfu4cbpkspWUJe9AoGBAKEE8HcTi6ub5mjUuhAy
N+Zd3mri8p18qkIQxwgVUS34OS2uX8FQUD9DAI+O3rSH0beefpnFMUVabWAaKnIT
efAw1FA6+g+4ZoaRul2Rq3/wFGGm6sk1oQfaAOgU1r96Y4Tkb517CPUqCJssa3eI
vAXY/0B0gzm5cH0QjdbugWZD
-----END PRIVATE KEY-----"#;
    const PRIMARY_N: &str = "xnSm1n_X03FP8cbDdJ1CawloujMFPyMoU4QYqfIQrzTnUeHhDqTiD4gd-ZQ87Z4Yt73OjIL0SLfLu884c0cffATYtirhbcI5F7ZXv9RG_L_FswvMb2poRjNjHTY6bA6m59azgPHjndSfDXyMmAvATUCE5tJz2GfqC1SMN8fb9GIkWPFtfIV8hLJLZqOVynr7GOyF82ru5Dbh5U6n80XZYpjfMP0Jec2RsmzYb31FyJXphViOGca5r5KcE87DdqKGTnjM99cIPD0YZhecekXCO4ex9QL7Q0fWX3V7LLcsF3c0WHWGluqI5Hm0O30o9q1sJCOM6mY0AATcyyBV5DTrlQ";
    const PRIMARY_E: &str = "AQAB";

    pub struct Opts {
        pub email: Option<&'static str>,
        pub aud: &'static str,
        pub issuer: String,
        /// Seconds from now; negative for an expired token.
        pub expires_in: i64,
        pub kid: &'static str,
        /// Sign with a different key than the one the server publishes.
        pub wrong_key: bool,
    }

    impl Default for Opts {
        fn default() -> Self {
            Self {
                email: Some("alf@example.com"),
                aud: AUD,
                issuer: format!("https://{TEAM}"),
                expires_in: 300,
                kid: KID,
                wrong_key: false,
            }
        }
    }

    pub fn token(o: &Opts) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({ "aud": [o.aud], "iss": o.issuer, "sub": "user-id", "iat": now, "exp": now + o.expires_in });
        if let Some(email) = o.email {
            claims["email"] = json!(email);
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(o.kid.to_string());
        let pem = if o.wrong_key { OTHER_PEM } else { PRIMARY_PEM };
        jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    /// A token for `email` that this app should accept.
    pub fn token_for(email: &'static str) -> String {
        token(&Opts {
            email: Some(email),
            ..Opts::default()
        })
    }

    pub fn jwks() -> serde_json::Value {
        json!({ "keys": [{ "kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256", "n": PRIMARY_N, "e": PRIMARY_E }] })
    }

    /// A server publishing the test key at `/certs`.
    pub async fn key_server() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/certs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks()))
            .mount(&server)
            .await;
        server
    }

    pub fn config(server: &MockServer) -> AccessConfig {
        AccessConfig {
            certs_url: Some(format!("{}/certs", server.uri())),
            ..AccessConfig::new(TEAM, AUD)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};

    async fn verifier() -> (AccessVerifier, wiremock::MockServer) {
        let server = key_server().await;
        (AccessVerifier::new(&config(&server)), server)
    }

    #[tokio::test]
    async fn accepts_a_valid_token_and_lowercases_the_email() {
        let (v, _s) = verifier().await;
        let id = v
            .verify(&token(&Opts {
                email: Some(" Alf@Example.COM "),
                ..Opts::default()
            }))
            .await
            .unwrap();
        assert_eq!(id.email, "alf@example.com");
    }

    #[tokio::test]
    async fn rejects_wrong_audience_issuer_and_expired_tokens() {
        let (v, _s) = verifier().await;
        for (name, opts) in [
            (
                "audience",
                Opts {
                    aud: "someone-else",
                    ..Opts::default()
                },
            ),
            (
                "issuer",
                Opts {
                    issuer: "https://evil.cloudflareaccess.com".into(),
                    ..Opts::default()
                },
            ),
            (
                "expired",
                Opts {
                    expires_in: -3600,
                    ..Opts::default()
                },
            ),
            (
                "expired 30 seconds ago",
                Opts {
                    expires_in: -30,
                    ..Opts::default()
                },
            ),
        ] {
            assert!(
                matches!(v.verify(&token(&opts)).await, Err(AccessError::Invalid(_))),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_tokens_signed_with_another_key_or_tampered_with() {
        let (v, _s) = verifier().await;
        assert!(
            v.verify(&token(&Opts {
                wrong_key: true,
                ..Opts::default()
            }))
            .await
            .is_err()
        );

        let good = token(&Opts::default());
        let mut parts: Vec<String> = good.split('.').map(String::from).collect();
        parts[1] = {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
            let mut claims: serde_json::Value =
                serde_json::from_slice(&B64.decode(&parts[1]).unwrap()).unwrap();
            claims["email"] = "attacker@example.com".into();
            B64.encode(serde_json::to_vec(&claims).unwrap())
        };
        assert!(
            v.verify(&parts.join(".")).await.is_err(),
            "payload changed after signing"
        );
    }

    #[tokio::test]
    async fn rejects_tokens_without_email_or_with_garbage() {
        let (v, _s) = verifier().await;
        assert!(
            v.verify(&token(&Opts {
                email: None,
                ..Opts::default()
            }))
            .await
            .is_err()
        );
        assert!(v.verify("").await.is_err());
        assert!(v.verify("not.a.jwt").await.is_err());
    }

    #[tokio::test]
    async fn rejects_hmac_tokens_signed_with_the_public_key_material() {
        // "Algorithm confusion": an HS256 token must never be accepted.
        let (v, _s) = verifier().await;
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(KID.into());
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({ "aud": [AUD], "iss": format!("https://{TEAM}"), "email": "a@example.com", "exp": now + 300 });
        let forged = jsonwebtoken::encode(
            &header,
            &claims,
            &EncodingKey::from_secret(b"anything").unwrap(),
        )
        .unwrap();
        assert!(v.verify(&forged).await.is_err());
    }

    #[tokio::test]
    async fn unknown_key_ids_trigger_at_most_one_refetch_per_interval() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(jwks()))
            .expect(1)
            .mount(&server)
            .await;
        let v = AccessVerifier::new(&config(&server));
        for _ in 0..5 {
            assert!(
                v.verify(&token(&Opts {
                    kid: "forged",
                    ..Opts::default()
                }))
                .await
                .is_err()
            );
        }
        // The known key is served from the cache fetched above.
        assert!(v.verify(&token(&Opts::default())).await.is_ok());
    }

    #[tokio::test]
    async fn keys_are_cached_between_verifications() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(jwks()))
            .expect(1)
            .mount(&server)
            .await;
        let v = AccessVerifier::new(&config(&server));
        for _ in 0..3 {
            v.verify(&token(&Opts::default())).await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_unreachable_key_server_is_a_key_error_not_a_login() {
        let mut cfg = AccessConfig::new(TEAM, AUD);
        cfg.certs_url = Some("http://127.0.0.1:1/certs".into());
        let v = AccessVerifier::new(&cfg);
        assert!(matches!(
            v.verify(&token(&Opts::default())).await,
            Err(AccessError::Keys(_))
        ));
    }

    /// Needs internet: Cloudflare's real key format must load. Run with
    /// `cargo test --lib real_cloudflare_keys -- --ignored`.
    #[tokio::test]
    #[ignore = "needs internet"]
    async fn real_cloudflare_keys_load() {
        let http = reqwest::Client::new();
        let url = "https://stuvsta.cloudflareaccess.com/cdn-cgi/access/certs";
        let set: JwkSet = http.get(url).send().await.unwrap().json().await.unwrap();
        assert!(!set.keys.is_empty());
        for jwk in &set.keys {
            assert!(
                DecodingKey::from_jwk(jwk).is_ok(),
                "key {:?} must be usable",
                jwk.common.key_id
            );
        }
    }

    #[test]
    fn team_domain_is_normalised() {
        for input in [
            "stuvsta.cloudflareaccess.com",
            "https://stuvsta.cloudflareaccess.com/",
            " stuvsta.cloudflareaccess.com ",
        ] {
            assert_eq!(
                AccessConfig::new(input, " tag ").team_domain,
                "stuvsta.cloudflareaccess.com"
            );
        }
        assert_eq!(AccessConfig::new("x", " tag ").aud, "tag");
    }
}
