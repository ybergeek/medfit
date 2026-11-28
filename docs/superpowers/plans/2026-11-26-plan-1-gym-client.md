# Medfit Plan 1: Gym Client and CLI

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A tested Rust client for the Medfit (BRP Systems) API plus a small CLI that lists classes, checks a login, lists bookings and books a class, so the unknown login and booking responses can be captured.

**Architecture:** A `gym` module in the `medfit` library crate wraps the JSON API with `reqwest`. It has no database or web dependencies. The binary is a thin CLI over the library. Tests use `wiremock` and a fixture captured from the real public class list.

**Tech Stack:** Rust 2024, tokio, reqwest 0.13 (rustls), serde, chrono, thiserror, base64, wiremock.

**Spec:** `docs/superpowers/specs/2026-11-26-medfit-design.md`. This is plan 1 of 4. Later plans: (2) database and scheduler, (3) web interface and auth, (4) container image and Flux deployment. Plan 2 is written after Task 6 here, because it depends on the captured responses.

**Already in the repo:** `tests/fixtures/groupactivities.json`, four real classes from the public list (one with 0 spots left). Do not edit it.

---

## File structure

| File | Responsibility |
|---|---|
| `Cargo.toml` | Dependencies |
| `src/lib.rs` | Exposes the `gym` module |
| `src/gym/mod.rs` | Re-exports |
| `src/gym/error.rs` | `GymError` |
| `src/gym/model.rs` | `GroupActivity` and related types (public class list) |
| `src/gym/token.rs` | `Session` (JWT claims), `find_jwt` |
| `src/gym/client.rs` | `GymClient`: `list_classes`, `login`, `my_bookings`, `book` |
| `src/main.rs` | CLI |
| `tests/fixtures/groupactivities.json` | Real class-list sample |

---

### Task 1: Dependencies and module skeleton

**Files:**
- Modify: `Cargo.toml`
- Create: `src/lib.rs`, `src/gym/mod.rs`

- [ ] **Step 1: Replace `Cargo.toml`**

```toml
[package]
name = "medfit"
version = "0.1.0"
edition = "2024"

[dependencies]
base64 = "0.22"
chrono = { version = "0.4", features = ["serde"] }
reqwest = { version = "0.13", default-features = false, features = ["json", "gzip", "rustls", "query"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }

[dev-dependencies]
wiremock = "0.6"
```

- [ ] **Step 2: Create `src/lib.rs`**

```rust
pub mod gym;
```

- [ ] **Step 3: Create `src/gym/mod.rs`** (the final version; the submodule files are added in the next tasks, so the build stays broken until Task 4)

```rust
//! Client for the BRP Systems API behind medfit.goactivebooking.com.
pub mod client;
pub mod error;
pub mod model;
pub mod token;

pub use client::{GymClient, GymConfig};
pub use error::GymError;
pub use model::GroupActivity;
pub use token::Session;
```

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml src/lib.rs src/gym/mod.rs tests/fixtures/groupactivities.json
git commit -m "chore: add dependencies, gym module skeleton and class-list fixture"
```

---

### Task 2: Error and class model

**Files:**
- Create: `src/gym/error.rs`, `src/gym/model.rs`
- Test: inline `#[cfg(test)]` in `model.rs`, using `tests/fixtures/groupactivities.json`

- [ ] **Step 1: Create `src/gym/error.rs`**

```rust
/// Errors from talking to the gym (BRP) API.
#[derive(Debug, thiserror::Error)]
pub enum GymError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("gym API returned {status}: {body}")]
    Api { status: u16, body: String },
    #[error("login response contained no token")]
    NoToken,
    #[error("invalid token: {0}")]
    BadToken(String),
}
```

- [ ] **Step 2: Create `src/gym/model.rs`** (includes the tests)

```rust
use chrono::{DateTime, Utc};
use serde::Deserialize;

/// One scheduled group class, as returned by the public class list.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupActivity {
    pub id: i64,
    pub name: String,
    pub cancelled: bool,
    pub duration: TimeSpan,
    pub bookable_earliest: Option<DateTime<Utc>>,
    pub bookable_latest: Option<DateTime<Utc>>,
    #[serde(default)]
    pub instructors: Vec<Instructor>,
    pub slots: Slots,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TimeSpan {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Instructor {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Slots {
    pub left_to_book: i64,
    pub total: i64,
    pub has_waiting_list: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/groupactivities.json");

    #[test]
    fn parses_real_class_list() {
        let classes: Vec<GroupActivity> = serde_json::from_str(FIXTURE).unwrap();
        assert_eq!(classes.len(), 4);
        let first = &classes[0];
        assert!(!first.name.is_empty());
        assert!(first.bookable_earliest.unwrap() < first.duration.start);
        assert!(first.duration.start < first.duration.end);
    }

    #[test]
    fn fixture_contains_a_full_class() {
        let classes: Vec<GroupActivity> = serde_json::from_str(FIXTURE).unwrap();
        assert!(classes.iter().any(|c| c.slots.left_to_book == 0));
    }
}
```

- [ ] **Step 3: Commit** (tests run in Task 4, once every module exists)

```bash
git add src/gym/error.rs src/gym/model.rs
git commit -m "feat(gym): add GymError and GroupActivity model"
```

---

### Task 3: Session token

`Session` reads the customer id and expiry from the JWT claims, so nothing depends on the login response layout (which has not been captured). `find_jwt` takes the first JWT-shaped string anywhere in the response.

**Files:**
- Create: `src/gym/token.rs`

- [ ] **Step 1: Create `src/gym/token.rs`** (includes the tests)

```rust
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
        Ok(Self { token: token.to_owned(), customer_id, expires_at })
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
        Value::String(s) if s.starts_with("eyJ") && s.matches('.').count() == 2 => {
            Some(s.clone())
        }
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
```

- [ ] **Step 2: Commit**

```bash
git add src/gym/token.rs
git commit -m "feat(gym): add Session with JWT claims and find_jwt"
```

---

### Task 4: Gym client

**Files:**
- Create: `src/gym/client.rs`

The `x-request-source: mobilityweb` header is mandatory (the API answers 403 without it). `my_bookings` and `book` return raw JSON because their response shapes are not yet known. Non-2xx answers become `GymError::Api { status, body }` with the body cut to 500 characters.

- [ ] **Step 1: Create `src/gym/client.rs`** (includes the tests)

```rust
use chrono::{DateTime, Utc};
use reqwest::{
    Response,
    header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, ORIGIN, REFERER, USER_AGENT},
};
use serde_json::{Value, json};
use std::time::Duration;

use super::{
    error::GymError,
    model::GroupActivity,
    token::{Session, find_jwt},
};

#[derive(Debug, Clone)]
pub struct GymConfig {
    /// API root, without a trailing slash.
    pub base_url: String,
    pub app_id: u32,
    pub business_unit: u32,
    pub web_category: u32,
}

impl Default for GymConfig {
    fn default() -> Self {
        Self {
            base_url: "https://medfit.brpsystems.com/brponline".into(),
            app_id: 126,
            business_unit: 26,
            web_category: 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GymClient {
    http: reqwest::Client,
    cfg: GymConfig,
}

fn iso(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

async fn check(resp: Response) -> Result<Response, GymError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let mut body = resp.text().await.unwrap_or_default();
    body.truncate(500);
    Err(GymError::Api { status: status.as_u16(), body })
}

impl GymClient {
    pub fn new(cfg: GymConfig) -> Result<Self, GymError> {
        let mut h = HeaderMap::new();
        h.insert("x-request-source", HeaderValue::from_static("mobilityweb"));
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        h.insert(ORIGIN, HeaderValue::from_static("https://medfit.goactivebooking.com"));
        h.insert(REFERER, HeaderValue::from_static("https://medfit.goactivebooking.com/"));
        h.insert(USER_AGENT, HeaderValue::from_static("medfit/0.1"));
        let http = reqwest::Client::builder()
            .default_headers(h)
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self { http, cfg })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/ver3{}", self.cfg.base_url, path)
    }

    /// Public class list for the configured business unit. No login needed.
    pub async fn list_classes(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<GroupActivity>, GymError> {
        let url = self.url(&format!("/apps/{}/groupactivities", self.cfg.app_id));
        let resp = self
            .http
            .get(url)
            .query(&[
                ("businessUnit", self.cfg.business_unit.to_string()),
                ("webCategory", self.cfg.web_category.to_string()),
                ("groupActivitiesFor", "web".to_string()),
                ("period.start", iso(start)),
                ("period.end", iso(end)),
            ])
            .send()
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<Session, GymError> {
        let resp = self
            .http
            .post(self.url("/auth/login"))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await?;
        let body: Value = check(resp).await?.json().await?;
        let token = find_jwt(&body).ok_or(GymError::NoToken)?;
        Session::from_jwt(&token)
    }

    /// The customer's group-class bookings from `from` onwards. Returned as raw
    /// JSON until the response shape has been captured and typed.
    pub async fn my_bookings(
        &self,
        session: &Session,
        from: DateTime<Utc>,
    ) -> Result<Value, GymError> {
        let url = self.url(&format!(
            "/customers/{}/bookings/groupactivities",
            session.customer_id
        ));
        let resp = self
            .http
            .get(url)
            .header(AUTHORIZATION, format!("Bearer {}", session.token))
            .query(&[("startTimePoint", iso(from))])
            .send()
            .await?;
        Ok(check(resp).await?.json().await?)
    }

    /// Book a class. Returns the raw JSON response until its shape is known.
    pub async fn book(
        &self,
        session: &Session,
        class_id: i64,
        allow_waiting_list: bool,
    ) -> Result<Value, GymError> {
        let url = self.url(&format!(
            "/customers/{}/bookings/groupactivities",
            session.customer_id
        ));
        let resp = self
            .http
            .post(url)
            .header(AUTHORIZATION, format!("Bearer {}", session.token))
            .json(&json!({ "groupActivity": class_id, "allowWaitingList": allow_waiting_list }))
            .send()
            .await?;
        let resp = check(resp).await?;
        let text = resp.text().await?;
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gym::token::test_jwt;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path, query_param},
    };

    const FIXTURE: &str = include_str!("../../tests/fixtures/groupactivities.json");

    async fn client(server: &MockServer) -> GymClient {
        GymClient::new(GymConfig { base_url: server.uri(), ..GymConfig::default() }).unwrap()
    }

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn list_classes_sends_required_header_and_parses() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/ver3/apps/126/groupactivities"))
            .and(header("x-request-source", "mobilityweb"))
            .and(query_param("businessUnit", "26"))
            .and(query_param("period.start", "2026-12-02T23:00:00.000Z"))
            .respond_with(ResponseTemplate::new(200).set_body_string(FIXTURE))
            .expect(1)
            .mount(&server)
            .await;
        let classes = client(&server)
            .await
            .list_classes(t("2026-12-02T23:00:00Z"), t("2026-12-09T22:59:59Z"))
            .await
            .unwrap();
        assert_eq!(classes.len(), 4);
    }

    #[tokio::test]
    async fn login_returns_session() {
        let server = MockServer::start().await;
        let jwt = test_jwt("14090", 1_796_472_340);
        Mock::given(method("POST"))
            .and(path("/api/ver3/auth/login"))
            .and(body_json(json!({"username": "u", "password": "p"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "token": jwt })))
            .expect(1)
            .mount(&server)
            .await;
        let s = client(&server).await.login("u", "p").await.unwrap();
        assert_eq!(s.customer_id, 14090);
    }

    #[tokio::test]
    async fn login_failure_is_api_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401).set_body_string("bad credentials"))
            .mount(&server)
            .await;
        let err = client(&server).await.login("u", "wrong").await.unwrap_err();
        assert!(matches!(err, GymError::Api { status: 401, .. }));
    }

    #[tokio::test]
    async fn login_without_token_is_no_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .mount(&server)
            .await;
        let err = client(&server).await.login("u", "p").await.unwrap_err();
        assert!(matches!(err, GymError::NoToken));
    }

    #[tokio::test]
    async fn book_posts_expected_body_with_bearer() {
        let server = MockServer::start().await;
        let jwt = test_jwt("14090", 1_796_472_340);
        let session = Session::from_jwt(&jwt).unwrap();
        Mock::given(method("POST"))
            .and(path("/api/ver3/customers/14090/bookings/groupactivities"))
            .and(header("authorization", format!("Bearer {jwt}").as_str()))
            .and(body_json(json!({"groupActivity": 935402, "allowWaitingList": false})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 1})))
            .expect(1)
            .mount(&server)
            .await;
        let out = client(&server).await.book(&session, 935402, false).await.unwrap();
        assert_eq!(out["id"], 1);
    }

    #[tokio::test]
    async fn book_rejection_keeps_status_and_body() {
        let server = MockServer::start().await;
        let session = Session::from_jwt(&test_jwt("14090", 1_796_472_340)).unwrap();
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(409).set_body_string("class is full"))
            .mount(&server)
            .await;
        let err = client(&server).await.book(&session, 1, false).await.unwrap_err();
        match err {
            GymError::Api { status, body } => {
                assert_eq!(status, 409);
                assert_eq!(body, "class is full");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn my_bookings_sends_start_time_point() {
        let server = MockServer::start().await;
        let session = Session::from_jwt(&test_jwt("14090", 1_796_472_340)).unwrap();
        Mock::given(method("GET"))
            .and(path("/api/ver3/customers/14090/bookings/groupactivities"))
            .and(query_param("startTimePoint", "2026-11-27T23:00:00.000Z"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .expect(1)
            .mount(&server)
            .await;
        let out = client(&server)
            .await
            .my_bookings(&session, t("2026-11-27T23:00:00Z"))
            .await
            .unwrap();
        assert_eq!(out, json!([]));
    }
}
```

- [ ] **Step 2: Run the whole test suite**

Run: `cargo test`
Expected: `test result: ok. 14 passed; 0 failed`

- [ ] **Step 3: Run clippy**

Run: `cargo clippy --all-targets`
Expected: no warnings.

- [ ] **Step 4: Commit**

```bash
git add src/gym/client.rs
git commit -m "feat(gym): add GymClient (list classes, login, bookings, book)"
```

---

### Task 5: CLI

Credentials come from the environment variables `MEDFIT_USER` and `MEDFIT_PASS`, never from arguments, so they stay out of shell history.

**Files:**
- Modify: `src/main.rs`

- [ ] **Step 1: Replace `src/main.rs`**

```rust
//! Small command-line tool for exercising the gym client.
//!
//! Credentials come from MEDFIT_USER and MEDFIT_PASS (never from arguments,
//! so they stay out of shell history).
//!
//!   medfit classes [days]          list upcoming classes (default 8 days)
//!   medfit login                   check that the credentials work
//!   medfit bookings                show your bookings as raw JSON
//!   medfit book <class-id> [--waiting-list]   book one class, print raw reply

use chrono::{Duration, Utc};
use medfit::gym::{GymClient, GymConfig, GymError};
use std::process::ExitCode;

fn credentials() -> Result<(String, String), String> {
    let user = std::env::var("MEDFIT_USER").map_err(|_| "MEDFIT_USER is not set")?;
    let pass = std::env::var("MEDFIT_PASS").map_err(|_| "MEDFIT_PASS is not set")?;
    Ok((user, pass))
}

async fn run(args: Vec<String>) -> Result<(), String> {
    let gym = GymClient::new(GymConfig::default()).map_err(|e| e.to_string())?;
    let err = |e: GymError| e.to_string();
    match args.first().map(String::as_str) {
        Some("classes") => {
            let days: i64 = args.get(1).map_or(Ok(8), |d| d.parse()).map_err(|_| "days must be a number")?;
            let now = Utc::now();
            for c in gym.list_classes(now, now + Duration::days(days)).await.map_err(err)? {
                let opens = c.bookable_earliest.map_or("-".into(), |t| t.to_rfc3339());
                println!(
                    "{:>7}  {}  {:<28} {:>2}/{:<2} left  opens {}{}",
                    c.id,
                    c.duration.start.format("%a %d %b %H:%MZ"),
                    c.name,
                    c.slots.left_to_book,
                    c.slots.total,
                    opens,
                    if c.cancelled { "  CANCELLED" } else { "" },
                );
            }
        }
        Some("login") => {
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(err)?;
            println!("ok: customer {} token valid until {}", s.customer_id, s.expires_at);
        }
        Some("bookings") => {
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(err)?;
            let v = gym.my_bookings(&s, Utc::now()).await.map_err(err)?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("book") => {
            let id: i64 = args.get(1).ok_or("usage: book <class-id>")?.parse().map_err(|_| "class id must be a number")?;
            let waiting = args.iter().any(|a| a == "--waiting-list");
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(err)?;
            match gym.book(&s, id, waiting).await {
                Ok(v) => println!("booked: {v}"),
                Err(GymError::Api { status, body }) => println!("rejected: HTTP {status}: {body}"),
                Err(e) => return Err(e.to_string()),
            }
        }
        _ => return Err("usage: medfit classes [days] | login | bookings | book <class-id> [--waiting-list]".into()),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
```

- [ ] **Step 2: Build and run clippy**

Run: `cargo build && cargo clippy --all-targets`
Expected: builds, no warnings.

- [ ] **Step 3: Smoke test against the live public list**

Run: `cargo run -q -- classes 3`
Expected: lines like `935212  Sun 29 Nov 09:00Z  Step Up*   4/29 left  opens 2026-11-22T05:00:00+00:00`.

Run: `cargo run -q -- login`
Expected: `error: MEDFIT_USER is not set` and exit code 1.

- [ ] **Step 4: Commit**

```bash
git add src/main.rs
git commit -m "feat: add CLI for classes, login, bookings and book"
```

---

### Task 6: Capture the unknown responses (manual, needs the owner's gym account)

This task fills the gaps listed in the spec. Do not paste real tokens or passwords anywhere that is committed or shared.

- [ ] **Step 1: Check the login**

```bash
read -rs MEDFIT_PASS && export MEDFIT_PASS
export MEDFIT_USER='<gym email>'
cargo run -q -- login
```
Expected: `ok: customer <id> token valid until <date ~7 days ahead>`. If this fails with `NoToken`, the login response has no JWT-shaped string. Capture the response with `curl` (redact it) and adjust `find_jwt`.

- [ ] **Step 2: Capture the bookings response**

Run: `cargo run -q -- bookings`
Save the output with names and ids you consider private redacted to `tests/fixtures/my_bookings.json`.

- [ ] **Step 3: Capture a successful booking**

Pick a class you actually want and that is open now (`cargo run -q -- classes 8` shows `opens` times in the past). Run: `cargo run -q -- book <class-id>`
Save the printed reply to `tests/fixtures/book_ok.json`.

- [ ] **Step 4: Capture the rejections**

Run `book` for each case and save the `rejected: HTTP ...` output to `tests/fixtures/book_full.txt`, `book_not_open.txt` and `book_already.txt`:
- a class with 0 spots left (use `--waiting-list` only if you want to test that path too);
- a class whose `opens` time is still in the future;
- the class from step 3 again.

- [ ] **Step 5: Commit the redacted fixtures**

```bash
git add tests/fixtures
git commit -m "test: add captured gym API responses"
```

- [ ] **Step 6: Report back**

Plan 2 (database and scheduler) will type the bookings response and classify the booking outcomes (booked, full, not yet open, already booked, auth failed) from these files.
