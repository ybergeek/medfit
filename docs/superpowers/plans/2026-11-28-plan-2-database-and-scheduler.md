# Medfit Plan 2: Database and Scheduler

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A scheduler that books classes for every user at the moment booking opens, driven by rules and picks stored in Postgres, plus CLI commands to set it up and run it.

**Architecture:** Pure planning logic (`planner`) decides what to book. A `db` module holds all SQL. The `scheduler` ties them to a `GymApi` trait (real `GymClient`, fake in tests), spawns one task per planned booking and records each attempt before it fires. Gym passwords are encrypted with AES-256-GCM. A Postgres advisory lock allows one scheduler at a time.

**Tech Stack:** Rust 2024, sqlx 0.8 (Postgres, runtime queries, migrations), chrono-tz, aes-gcm, tracing, plus the Plan 1 crates.

**Spec:** `docs/superpowers/specs/2026-11-26-medfit-design.md`. This is plan 2 of 4. Plan 1 (gym client) is done. Later: (3) web interface and auth, (4) container image and Flux deployment.

**What Plan 1's captured responses changed** (already reflected in the spec):
- Booking rejections are HTTP 403 with an `errorCode`. "Full" and "already booked" look identical, so the scheduler checks `my_bookings`.
- The class list refuses periods of 14 days or more, so `GymClient::list_classes` fetches in 7-day chunks.
- The gym has two business units (26 Flemingsberg, 165 Farsta). Rules and picks carry a business unit.
- Wrong gym credentials give HTTP 401.

---

## File structure

| File | Responsibility |
|---|---|
| `Cargo.toml` | Dependencies |
| `migrations/0001_init.sql` | Schema: users, gym_accounts, rules, picks, bookings |
| `src/gym/model.rs` | Class and booking types (adds `BusinessUnit`, `MyBooking`) |
| `src/gym/outcome.rs` | `BookOutcome` and mapping of 403 rejections |
| `src/gym/client.rs` | `GymClient` (now typed, per business unit, chunked ranges) |
| `src/gym/token.rs` | Unchanged except formatting |
| `src/crypto.rs` | `Cipher`: encrypt and decrypt gym passwords |
| `src/planner.rs` | Pure logic: which classes to book, and when they open |
| `src/db.rs` | All SQL, one place |
| `src/scheduler.rs` | Sync loop, per-booking tasks, `GymApi` trait |
| `src/main.rs` | CLI: gym commands, setup commands, `run` |

Run `cargo fmt` before every commit.

---

### Task 1: Test database, dependencies, schema

**Files:**
- Modify: `Cargo.toml`
- Create: `migrations/0001_init.sql`

- [ ] **Step 1: Start a throwaway Postgres for tests**

```bash
docker run -d --name medfit-test-pg -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:16
export DATABASE_URL=postgres://postgres:test@localhost:55432/postgres
docker exec medfit-test-pg pg_isready -U postgres
```
Expected: `accepting connections`. Database tests (`#[sqlx::test]`) create and drop their own databases from this server. Export `DATABASE_URL` in every shell that runs `cargo test`; without it the database tests fail.

- [ ] **Step 2: Replace `Cargo.toml`**

```toml
[package]
name = "medfit"
version = "0.1.0"
edition = "2024"

[dependencies]
aes-gcm = "0.10"
base64 = "0.22"
chrono = { version = "0.4", features = ["serde"] }
chrono-tz = "0.10"
reqwest = { version = "0.13", default-features = false, features = ["json", "gzip", "rustls", "query"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sqlx = { version = "0.8", default-features = false, features = ["runtime-tokio", "postgres", "chrono", "migrate", "macros"] }
thiserror = "2"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time", "sync", "signal"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }

[dev-dependencies]
wiremock = "0.6"
```

- [ ] **Step 3: Create `migrations/0001_init.sql`**

```sql
CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    password_hash TEXT,
    active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE gym_accounts (
    user_id        BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    gym_username   TEXT NOT NULL,
    password_enc   BYTEA NOT NULL,
    status         TEXT NOT NULL DEFAULT 'ok' CHECK (status IN ('ok', 'needs_attention')),
    status_message TEXT,
    last_login_at  TIMESTAMPTZ
);

CREATE TABLE rules (
    id                 BIGSERIAL PRIMARY KEY,
    user_id            BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    business_unit      BIGINT NOT NULL,
    weekday            SMALLINT NOT NULL CHECK (weekday BETWEEN 1 AND 7), -- ISO, Monday = 1
    start_time         TIME NOT NULL,                                     -- local time, Europe/Stockholm
    name_match         TEXT NOT NULL,
    allow_waiting_list BOOLEAN NOT NULL DEFAULT FALSE,
    enabled            BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE picks (
    id                 BIGSERIAL PRIMARY KEY,
    user_id            BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    business_unit      BIGINT NOT NULL,
    gym_class_id       BIGINT NOT NULL,
    class_name         TEXT NOT NULL,
    class_start        TIMESTAMPTZ NOT NULL,
    allow_waiting_list BOOLEAN NOT NULL DEFAULT FALSE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, gym_class_id)
);

CREATE TABLE bookings (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    gym_class_id  BIGINT NOT NULL,
    business_unit BIGINT NOT NULL,
    class_name    TEXT NOT NULL,
    class_start   TIMESTAMPTZ NOT NULL,
    source        TEXT NOT NULL CHECK (source IN ('rule', 'pick')),
    status        TEXT NOT NULL CHECK (status IN ('attempting', 'booked', 'already_booked', 'full', 'failed')),
    message       TEXT,
    attempted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, gym_class_id)
);
```

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml migrations
git commit -m "chore: add database dependencies and initial schema"
```

---

### Task 2: Gym client: typed bookings, outcomes, business units

**Files:**
- Modify: `src/gym/model.rs`, `src/gym/token.rs`, `src/gym/mod.rs`, `src/gym/client.rs`
- Create: `src/gym/outcome.rs`
- Test: inline tests, using `tests/fixtures/*.json` from Plan 1

`book` now returns `Ok(BookOutcome)` for the known rejections and `Err(GymError::Api)` for everything else (401, 500, unknown codes). `list_classes` takes a business unit and splits long ranges.

- [ ] **Step 1: Replace `src/gym/model.rs`**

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
    pub business_unit: BusinessUnit,
    pub bookable_earliest: Option<DateTime<Utc>>,
    pub bookable_latest: Option<DateTime<Utc>>,
    #[serde(default)]
    pub instructors: Vec<Instructor>,
    pub slots: Slots,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct BusinessUnit {
    pub id: i64,
    pub name: String,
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

/// One of the customer's group-class bookings.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyBooking {
    pub group_activity: ActivityRef,
    pub duration: TimeSpan,
    pub business_unit: BusinessUnit,
}

/// The class a booking refers to. `id` equals `GroupActivity::id`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ActivityRef {
    pub id: i64,
    pub name: String,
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
    fn parses_real_my_bookings() {
        let raw = include_str!("../../tests/fixtures/my_bookings.json");
        let bookings: Vec<MyBooking> = serde_json::from_str(raw).unwrap();
        assert_eq!(bookings.len(), 4);
        assert!(bookings.iter().any(|b| b.business_unit.id == 165));
    }

    #[test]
    fn fixture_contains_a_full_class() {
        let classes: Vec<GroupActivity> = serde_json::from_str(FIXTURE).unwrap();
        assert!(classes.iter().any(|c| c.slots.left_to_book == 0));
    }
}
```

- [ ] **Step 2: Create `src/gym/outcome.rs`**

```rust
use chrono::{DateTime, Utc};
use serde_json::Value;

/// What the gym answered to a booking request.
#[derive(Debug, Clone, PartialEq)]
pub enum BookOutcome {
    /// The booking was created (or the customer was put on the waiting list
    /// when that was allowed).
    Booked,
    /// HTTP 403 `NO_FREE_SLOTS_AVAILABLE`. The gym gives the same answer when
    /// the customer already holds a booking, so callers must check
    /// `my_bookings` to tell the two apart.
    NoFreeSlots,
    /// HTTP 403 `TOO_EARLY_TO_BOOK`. `earliest` is when booking opens.
    TooEarly { earliest: Option<DateTime<Utc>> },
}

/// Map a rejected booking response to an outcome. Returns `None` for any
/// answer that is not one of the known rejections.
pub fn classify_rejection(status: u16, body: &str) -> Option<BookOutcome> {
    if status != 403 {
        return None;
    }
    let v: Value = serde_json::from_str(body).ok()?;
    match v.get("errorCode")?.as_str()? {
        "NO_FREE_SLOTS_AVAILABLE" => Some(BookOutcome::NoFreeSlots),
        "TOO_EARLY_TO_BOOK" => Some(BookOutcome::TooEarly {
            earliest: v
                .get("earliestTimepoint")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok()),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_captured_rejections() {
        let full = include_str!("../../tests/fixtures/book_full_403.json");
        let early = include_str!("../../tests/fixtures/book_not_open_403.json");
        let already = include_str!("../../tests/fixtures/book_already_403.json");
        assert_eq!(
            classify_rejection(403, full),
            Some(BookOutcome::NoFreeSlots)
        );
        assert_eq!(
            classify_rejection(403, already),
            Some(BookOutcome::NoFreeSlots)
        );
        assert_eq!(
            classify_rejection(403, early),
            Some(BookOutcome::TooEarly {
                earliest: Some("2026-11-29T05:00:00Z".parse().unwrap())
            })
        );
    }

    #[test]
    fn unknown_answers_are_not_classified() {
        assert_eq!(
            classify_rejection(403, r#"{"errorCode":"SOMETHING_NEW"}"#),
            None
        );
        assert_eq!(classify_rejection(403, "not json"), None);
        assert_eq!(
            classify_rejection(401, r#"{"errorCode":"NO_FREE_SLOTS_AVAILABLE"}"#),
            None
        );
    }
}
```

- [ ] **Step 3: Replace `src/gym/token.rs`** (only formatting differs from Plan 1)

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
```

- [ ] **Step 4: Replace `src/gym/mod.rs`**

```rust
//! Client for the BRP Systems API behind medfit.goactivebooking.com.
pub mod client;
pub mod error;
pub mod model;
pub mod outcome;
pub mod token;

pub use client::{GymClient, GymConfig};
pub use error::GymError;
pub use model::{GroupActivity, MyBooking};
pub use outcome::BookOutcome;
pub use token::Session;
```

- [ ] **Step 5: Replace `src/gym/client.rs`**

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
    model::{GroupActivity, MyBooking},
    outcome::{BookOutcome, classify_rejection},
    token::{Session, find_jwt},
};

#[derive(Debug, Clone)]
pub struct GymConfig {
    /// API root, without a trailing slash.
    pub base_url: String,
    pub app_id: u32,
    pub web_category: u32,
}

impl Default for GymConfig {
    fn default() -> Self {
        Self {
            base_url: "https://medfit.brpsystems.com/brponline".into(),
            app_id: 126,
            web_category: 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GymClient {
    http: reqwest::Client,
    cfg: GymConfig,
}

/// Longest period requested from the gym in one call (its limit is 14 days).
const MAX_PERIOD: chrono::Duration = chrono::Duration::days(7);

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
    Err(GymError::Api {
        status: status.as_u16(),
        body,
    })
}

impl GymClient {
    pub fn new(cfg: GymConfig) -> Result<Self, GymError> {
        let mut h = HeaderMap::new();
        h.insert("x-request-source", HeaderValue::from_static("mobilityweb"));
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        h.insert(
            ORIGIN,
            HeaderValue::from_static("https://medfit.goactivebooking.com"),
        );
        h.insert(
            REFERER,
            HeaderValue::from_static("https://medfit.goactivebooking.com/"),
        );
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

    /// Public class list for one business unit. No login needed.
    ///
    /// The API refuses periods of 14 days or more, so longer ranges are
    /// fetched in chunks. The result is sorted by start time, without
    /// duplicates.
    pub async fn list_classes(
        &self,
        business_unit: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<GroupActivity>, GymError> {
        let mut all: Vec<GroupActivity> = Vec::new();
        let mut from = start;
        while from < end {
            let to = (from + MAX_PERIOD).min(end);
            all.extend(self.list_period(business_unit, from, to).await?);
            from = to;
        }
        all.sort_by_key(|c| (c.duration.start, c.id));
        all.dedup_by_key(|c| c.id);
        Ok(all)
    }

    async fn list_period(
        &self,
        business_unit: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<Vec<GroupActivity>, GymError> {
        let url = self.url(&format!("/apps/{}/groupactivities", self.cfg.app_id));
        let resp = self
            .http
            .get(url)
            .query(&[
                ("businessUnit", business_unit.to_string()),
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

    /// The customer's group-class bookings that start at or after `from`,
    /// across all business units.
    pub async fn my_bookings(
        &self,
        session: &Session,
        from: DateTime<Utc>,
    ) -> Result<Vec<MyBooking>, GymError> {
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

    /// Book a class. Known rejections (full, too early) come back as
    /// `Ok(outcome)`. Anything else that is not a 2xx is `GymError::Api`.
    pub async fn book(
        &self,
        session: &Session,
        class_id: i64,
        allow_waiting_list: bool,
    ) -> Result<BookOutcome, GymError> {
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
        match check(resp).await {
            Ok(_) => Ok(BookOutcome::Booked),
            Err(GymError::Api { status, body }) => {
                classify_rejection(status, &body).ok_or(GymError::Api { status, body })
            }
            Err(e) => Err(e),
        }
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

    const CLASSES: &str = include_str!("../../tests/fixtures/groupactivities.json");
    const MY_BOOKINGS: &str = include_str!("../../tests/fixtures/my_bookings.json");
    const BOOK_OK: &str = include_str!("../../tests/fixtures/book_ok.json");
    const BOOK_FULL: &str = include_str!("../../tests/fixtures/book_full_403.json");
    const BOOK_EARLY: &str = include_str!("../../tests/fixtures/book_not_open_403.json");

    async fn client(server: &MockServer) -> GymClient {
        GymClient::new(GymConfig {
            base_url: server.uri(),
            ..GymConfig::default()
        })
        .unwrap()
    }

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn session() -> Session {
        Session::from_jwt(&test_jwt("14090", 1_796_472_340)).unwrap()
    }

    #[tokio::test]
    async fn list_classes_sends_required_header_and_parses() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/ver3/apps/126/groupactivities"))
            .and(header("x-request-source", "mobilityweb"))
            .and(query_param("businessUnit", "165"))
            .and(query_param("period.start", "2026-12-02T23:00:00.000Z"))
            .respond_with(ResponseTemplate::new(200).set_body_string(CLASSES))
            .expect(1)
            .mount(&server)
            .await;
        let classes = client(&server)
            .await
            .list_classes(165, t("2026-12-02T23:00:00Z"), t("2026-12-09T22:59:59Z"))
            .await
            .unwrap();
        assert_eq!(classes.len(), 4);
    }

    #[tokio::test]
    async fn long_ranges_are_fetched_in_chunks_without_duplicates() {
        let server = MockServer::start().await;
        // Every chunk returns the same four classes; they must not repeat.
        Mock::given(method("GET"))
            .and(path("/api/ver3/apps/126/groupactivities"))
            .respond_with(ResponseTemplate::new(200).set_body_string(CLASSES))
            .expect(3)
            .mount(&server)
            .await;
        let classes = client(&server)
            .await
            .list_classes(26, t("2026-12-01T00:00:00Z"), t("2026-12-16T00:00:00Z"))
            .await
            .unwrap();
        assert_eq!(classes.len(), 4);
        assert!(
            classes
                .windows(2)
                .all(|w| w[0].duration.start <= w[1].duration.start)
        );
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

    async fn book_with(status: u16, body: &str) -> Result<BookOutcome, GymError> {
        let server = MockServer::start().await;
        let s = session();
        Mock::given(method("POST"))
            .and(path("/api/ver3/customers/14090/bookings/groupactivities"))
            .and(header(
                "authorization",
                format!("Bearer {}", s.token).as_str(),
            ))
            .and(body_json(
                json!({"groupActivity": 935402, "allowWaitingList": false}),
            ))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .expect(1)
            .mount(&server)
            .await;
        client(&server).await.book(&s, 935402, false).await
    }

    #[tokio::test]
    async fn book_success() {
        assert_eq!(book_with(200, BOOK_OK).await.unwrap(), BookOutcome::Booked);
    }

    #[tokio::test]
    async fn book_full() {
        assert_eq!(
            book_with(403, BOOK_FULL).await.unwrap(),
            BookOutcome::NoFreeSlots
        );
    }

    #[tokio::test]
    async fn book_too_early() {
        assert_eq!(
            book_with(403, BOOK_EARLY).await.unwrap(),
            BookOutcome::TooEarly {
                earliest: Some(t("2026-11-29T05:00:00Z"))
            }
        );
    }

    #[tokio::test]
    async fn book_unknown_rejection_is_api_error() {
        let err = book_with(500, "boom").await.unwrap_err();
        assert!(matches!(err, GymError::Api { status: 500, .. }));
        let err = book_with(401, "expired").await.unwrap_err();
        assert!(matches!(err, GymError::Api { status: 401, .. }));
    }

    #[tokio::test]
    async fn my_bookings_sends_start_time_point_and_parses() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/ver3/customers/14090/bookings/groupactivities"))
            .and(query_param("startTimePoint", "2026-11-27T23:00:00.000Z"))
            .respond_with(ResponseTemplate::new(200).set_body_string(MY_BOOKINGS))
            .expect(1)
            .mount(&server)
            .await;
        let out = client(&server)
            .await
            .my_bookings(&session(), t("2026-11-27T23:00:00Z"))
            .await
            .unwrap();
        assert_eq!(out.len(), 4);
    }
}
```

- [ ] **Step 6: Run the gym tests**

Run: `cargo test --lib gym`
Expected: `test result: ok. 20 passed; 0 failed`. (`cargo test` without `--lib` fails to build until Task 7 replaces `src/main.rs`.)

- [ ] **Step 7: Commit**

```bash
git add src/gym
git commit -m "feat(gym): typed bookings, booking outcomes, business units, chunked class lists"
```

---

### Task 3: Password encryption

**Files:**
- Create: `src/crypto.rs`
- Modify: `src/lib.rs`

- [ ] **Step 1: Create `src/crypto.rs`** (includes the tests)

```rust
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
```

- [ ] **Step 2: Replace `src/lib.rs`** with the line for this task (later tasks add the other modules):

```rust
pub mod crypto;
pub mod gym;
```

- [ ] **Step 3: Run the tests**

Run: `cargo test --lib crypto`
Expected: `4 passed`.

- [ ] **Step 4: Commit**

```bash
git add src/crypto.rs src/lib.rs
git commit -m "feat: encrypt gym passwords with AES-256-GCM"
```

---

### Task 4: Planner

Pure logic with no I/O. Class start times are compared in `Europe/Stockholm`, so rules stay correct across daylight saving changes. A class that is already open is planned with a past opening time, so it is booked straight away.

**Files:**
- Create: `src/planner.rs`
- Modify: `src/lib.rs`

- [ ] **Step 1: Create `src/planner.rs`** (includes the tests)

```rust
//! Decides which classes a user's rules and picks want booked. Pure logic:
//! no I/O, the current time is passed in.
use std::collections::HashSet;

use chrono::{DateTime, Datelike, NaiveTime, Timelike, Utc, Weekday};
use chrono_tz::Europe::Stockholm;

use crate::gym::GroupActivity;

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: i64,
    pub business_unit: i64,
    pub weekday: Weekday,
    /// Local time in Europe/Stockholm.
    pub start_time: NaiveTime,
    /// Case-insensitive substring of the class name.
    pub name_match: String,
    pub allow_waiting_list: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pick {
    pub id: i64,
    pub business_unit: i64,
    pub gym_class_id: i64,
    pub allow_waiting_list: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Rule,
    Pick,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Rule => "rule",
            Source::Pick => "pick",
        }
    }
}

/// A class that should be booked, and when booking opens.
#[derive(Debug, Clone, PartialEq)]
pub struct Planned {
    pub class_id: i64,
    pub class_name: String,
    pub business_unit: i64,
    pub starts_at: DateTime<Utc>,
    pub opens_at: DateTime<Utc>,
    pub allow_waiting_list: bool,
    pub source: Source,
}

impl Rule {
    fn matches(&self, c: &GroupActivity) -> bool {
        if c.business_unit.id != self.business_unit {
            return false;
        }
        let local = c.duration.start.with_timezone(&Stockholm);
        local.weekday() == self.weekday
            && local.hour() == self.start_time.hour()
            && local.minute() == self.start_time.minute()
            && c.name
                .to_lowercase()
                .contains(&self.name_match.to_lowercase())
    }
}

/// `skip` holds class ids that must not be planned: classes already booked at
/// the gym and classes already attempted. Picks win over rules for the same
/// class. The result is sorted by opening time.
pub fn plan(
    rules: &[Rule],
    picks: &[Pick],
    classes: &[GroupActivity],
    skip: &HashSet<i64>,
    now: DateTime<Utc>,
) -> Vec<Planned> {
    let mut seen: HashSet<i64> = HashSet::new();
    let mut out = Vec::new();
    let mut consider = |c: &GroupActivity, waiting: bool, source: Source| {
        let Some(opens_at) = c.bookable_earliest else {
            return;
        };
        let window_closed = c.bookable_latest.is_some_and(|l| l < now);
        if c.cancelled || c.duration.start <= now || window_closed || skip.contains(&c.id) {
            return;
        }
        if !seen.insert(c.id) {
            return;
        }
        out.push(Planned {
            class_id: c.id,
            class_name: c.name.clone(),
            business_unit: c.business_unit.id,
            starts_at: c.duration.start,
            opens_at,
            allow_waiting_list: waiting,
            source,
        });
    };
    for pick in picks {
        if let Some(c) = classes
            .iter()
            .find(|c| c.id == pick.gym_class_id && c.business_unit.id == pick.business_unit)
        {
            consider(c, pick.allow_waiting_list, Source::Pick);
        }
    }
    for rule in rules {
        for c in classes.iter().filter(|c| rule.matches(c)) {
            consider(c, rule.allow_waiting_list, Source::Rule);
        }
    }
    out.sort_by_key(|p| (p.opens_at, p.class_id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gym::model::{BusinessUnit, Slots, TimeSpan};

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn class(id: i64, name: &str, start: &str, bu: i64) -> GroupActivity {
        let start = t(start);
        GroupActivity {
            id,
            name: name.into(),
            cancelled: false,
            duration: TimeSpan {
                start,
                end: start + chrono::Duration::hours(1),
            },
            business_unit: BusinessUnit {
                id: bu,
                name: "x".into(),
            },
            bookable_earliest: Some(start - chrono::Duration::days(7)),
            bookable_latest: Some(start - chrono::Duration::minutes(5)),
            instructors: vec![],
            slots: Slots {
                left_to_book: 5,
                total: 10,
                has_waiting_list: false,
            },
        }
    }

    fn rule(weekday: Weekday, hh: u32, mm: u32, name: &str) -> Rule {
        Rule {
            id: 1,
            business_unit: 26,
            weekday,
            start_time: NaiveTime::from_hms_opt(hh, mm, 0).unwrap(),
            name_match: name.into(),
            allow_waiting_list: false,
        }
    }

    const NOW: &str = "2026-11-26T12:00:00Z";

    #[test]
    fn rule_matches_local_weekday_time_and_name() {
        // 2026-12-03 is a Thursday; 07:30Z is 08:30 in Stockholm (UTC+1).
        let c = class(1, "Träning MedWeight Plus", "2026-12-03T07:30:00Z", 26);
        let got = plan(
            &[rule(Weekday::Thu, 8, 30, "medweight")],
            &[],
            &[c],
            &HashSet::new(),
            t(NOW),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].source, Source::Rule);
        assert_eq!(got[0].opens_at, t("2026-11-26T07:30:00Z"));
    }

    #[test]
    fn local_time_follows_daylight_saving() {
        // 2027-07-01 is a Thursday; 07:30Z is 09:30 in Stockholm (UTC+2).
        let c = class(1, "Zumba", "2027-07-01T07:30:00Z", 26);
        let now = t("2027-06-25T00:00:00Z");
        assert_eq!(
            plan(
                &[rule(Weekday::Thu, 9, 30, "zumba")],
                &[],
                std::slice::from_ref(&c),
                &HashSet::new(),
                now
            )
            .len(),
            1
        );
        assert!(
            plan(
                &[rule(Weekday::Thu, 8, 30, "zumba")],
                &[],
                &[c],
                &HashSet::new(),
                now
            )
            .is_empty()
        );
    }

    #[test]
    fn rule_does_not_match_other_weekday_time_name_or_unit() {
        let c = class(1, "Zumba", "2026-12-03T07:30:00Z", 26);
        let skip = HashSet::new();
        for r in [
            rule(Weekday::Fri, 8, 30, "zumba"),
            rule(Weekday::Thu, 9, 30, "zumba"),
            rule(Weekday::Thu, 8, 30, "yoga"),
            Rule {
                business_unit: 165,
                ..rule(Weekday::Thu, 8, 30, "zumba")
            },
        ] {
            assert!(plan(&[r], &[], std::slice::from_ref(&c), &skip, t(NOW)).is_empty());
        }
    }

    #[test]
    fn skips_cancelled_started_closed_and_skipped_classes() {
        let mut cancelled = class(1, "Zumba", "2026-12-03T07:30:00Z", 26);
        cancelled.cancelled = true;
        let started = class(2, "Zumba", "2026-11-26T11:00:00Z", 26);
        let mut closed = class(3, "Zumba", "2026-11-26T12:30:00Z", 26);
        closed.bookable_latest = Some(t("2026-11-26T11:00:00Z"));
        let skipped = class(4, "Zumba", "2026-12-10T07:30:00Z", 26);
        let mut no_window = class(5, "Zumba", "2026-12-17T07:30:00Z", 26);
        no_window.bookable_earliest = None;
        let picks: Vec<Pick> = [1, 2, 3, 4, 5]
            .iter()
            .map(|&id| Pick {
                id,
                business_unit: 26,
                gym_class_id: id,
                allow_waiting_list: false,
            })
            .collect();
        let skip = HashSet::from([4]);
        let got = plan(
            &[],
            &picks,
            &[cancelled, started, closed, skipped, no_window],
            &skip,
            t(NOW),
        );
        assert!(got.is_empty());
    }

    #[test]
    fn already_open_classes_are_planned_with_past_open_time() {
        let c = class(1, "Zumba", "2026-11-28T07:30:00Z", 26);
        let p = Pick {
            id: 1,
            business_unit: 26,
            gym_class_id: 1,
            allow_waiting_list: true,
        };
        let got = plan(&[], &[p], &[c], &HashSet::new(), t(NOW));
        assert_eq!(got.len(), 1);
        assert!(got[0].opens_at < t(NOW));
        assert!(got[0].allow_waiting_list);
    }

    #[test]
    fn pick_wins_over_rule_and_class_is_planned_once() {
        let c = class(1, "Zumba", "2026-12-03T07:30:00Z", 26);
        let p = Pick {
            id: 9,
            business_unit: 26,
            gym_class_id: 1,
            allow_waiting_list: true,
        };
        let got = plan(
            &[rule(Weekday::Thu, 8, 30, "zumba")],
            &[p],
            &[c],
            &HashSet::new(),
            t(NOW),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].source, Source::Pick);
        assert!(got[0].allow_waiting_list);
    }

    #[test]
    fn results_are_sorted_by_opening_time() {
        let a = class(1, "Zumba", "2026-12-10T07:30:00Z", 26); // opens 12-03
        let b = class(2, "Zumba", "2026-12-03T07:30:00Z", 26); // opens 11-26
        let got = plan(
            &[rule(Weekday::Thu, 8, 30, "zumba")],
            &[],
            &[a, b],
            &HashSet::new(),
            t(NOW),
        );
        assert_eq!(
            got.iter().map(|p| p.class_id).collect::<Vec<_>>(),
            vec![2, 1]
        );
    }
}
```

- [ ] **Step 2: Replace `src/lib.rs`**

```rust
pub mod crypto;
pub mod gym;
pub mod planner;
```

- [ ] **Step 3: Run the tests**

Run: `cargo test --lib planner`
Expected: `7 passed`.

- [ ] **Step 4: Commit**

```bash
git add src/planner.rs src/lib.rs
git commit -m "feat: add planner that matches rules and picks to classes"
```

---

### Task 5: Database layer

All SQL lives here. `claim_attempt` inserts the booking row before the gym is called and reports whether it won, so the same class is never attempted twice for a user, even across restarts. `try_scheduler_lock` takes a Postgres advisory lock that is held for as long as the returned connection lives.

**Files:**
- Create: `src/db.rs`
- Modify: `src/lib.rs`

- [ ] **Step 1: Create `src/db.rs`** (includes the tests)

```rust
//! Postgres access. Every function takes the user it acts for, so a caller
//! can only reach that user's rows.
use std::collections::HashSet;

use chrono::{DateTime, NaiveTime, Utc, Weekday};
use sqlx::{PgPool, Postgres, Row, pool::PoolConnection, postgres::PgPoolOptions};

use crate::planner::{Pick, Planned, Rule};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Arbitrary constant identifying the scheduler's advisory lock.
const SCHEDULER_LOCK_KEY: i64 = 0x6d65_6466_6974; // "medfit"

pub async fn connect(url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new().max_connections(5).connect(url).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookingStatus {
    Attempting,
    Booked,
    AlreadyBooked,
    Full,
    Failed,
}

impl BookingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BookingStatus::Attempting => "attempting",
            BookingStatus::Booked => "booked",
            BookingStatus::AlreadyBooked => "already_booked",
            BookingStatus::Full => "full",
            BookingStatus::Failed => "failed",
        }
    }
}

/// A user whose gym login the scheduler may use.
#[derive(Debug, Clone)]
pub struct UserAccount {
    pub user_id: i64,
    pub gym_username: String,
    pub password_enc: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NewRule {
    pub business_unit: i64,
    pub weekday: Weekday,
    pub start_time: NaiveTime,
    pub name_match: String,
    pub allow_waiting_list: bool,
}

#[derive(Debug, Clone)]
pub struct NewPick {
    pub business_unit: i64,
    pub gym_class_id: i64,
    pub class_name: String,
    pub class_start: DateTime<Utc>,
    pub allow_waiting_list: bool,
}

pub async fn insert_user(
    pool: &PgPool,
    email: &str,
    display_name: &str,
    role: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO users (email, display_name, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(email)
    .bind(display_name)
    .bind(role)
    .fetch_one(pool)
    .await
}

pub async fn user_id_by_email(pool: &PgPool, email: &str) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
}

/// Store or replace the user's gym login. Resets the status to `ok`.
pub async fn upsert_gym_account(
    pool: &PgPool,
    user_id: i64,
    gym_username: &str,
    password_enc: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO gym_accounts (user_id, gym_username, password_enc) VALUES ($1, $2, $3)
         ON CONFLICT (user_id) DO UPDATE
         SET gym_username = $2, password_enc = $3, status = 'ok', status_message = NULL",
    )
    .bind(user_id)
    .bind(gym_username)
    .bind(password_enc)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn insert_rule(pool: &PgPool, user_id: i64, r: &NewRule) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO rules (user_id, business_unit, weekday, start_time, name_match, allow_waiting_list)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
    )
    .bind(user_id)
    .bind(r.business_unit)
    .bind(r.weekday.number_from_monday() as i16)
    .bind(r.start_time)
    .bind(&r.name_match)
    .bind(r.allow_waiting_list)
    .fetch_one(pool)
    .await
}

pub async fn insert_pick(pool: &PgPool, user_id: i64, p: &NewPick) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO picks (user_id, business_unit, gym_class_id, class_name, class_start, allow_waiting_list)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id, gym_class_id) DO UPDATE SET allow_waiting_list = $6
         RETURNING id",
    )
    .bind(user_id)
    .bind(p.business_unit)
    .bind(p.gym_class_id)
    .bind(&p.class_name)
    .bind(p.class_start)
    .bind(p.allow_waiting_list)
    .fetch_one(pool)
    .await
}

/// Active users with a gym login that is not flagged as broken.
pub async fn active_accounts(pool: &PgPool) -> Result<Vec<UserAccount>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT u.id, g.gym_username, g.password_enc
         FROM users u JOIN gym_accounts g ON g.user_id = u.id
         WHERE u.active AND g.status = 'ok'
         ORDER BY u.id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| UserAccount {
            user_id: r.get("id"),
            gym_username: r.get("gym_username"),
            password_enc: r.get("password_enc"),
        })
        .collect())
}

pub async fn rules_for(pool: &PgPool, user_id: i64) -> Result<Vec<Rule>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, business_unit, weekday, start_time, name_match, allow_waiting_list
         FROM rules WHERE user_id = $1 AND enabled ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let n: i16 = r.get("weekday");
            let weekday = Weekday::try_from((n - 1) as u8)
                .map_err(|_| sqlx::Error::Decode(format!("bad weekday {n}").into()))?;
            Ok(Rule {
                id: r.get("id"),
                business_unit: r.get("business_unit"),
                weekday,
                start_time: r.get("start_time"),
                name_match: r.get("name_match"),
                allow_waiting_list: r.get("allow_waiting_list"),
            })
        })
        .collect()
}

pub async fn picks_for(pool: &PgPool, user_id: i64) -> Result<Vec<Pick>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, business_unit, gym_class_id, allow_waiting_list
         FROM picks WHERE user_id = $1 AND class_start > now() ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Pick {
            id: r.get("id"),
            business_unit: r.get("business_unit"),
            gym_class_id: r.get("gym_class_id"),
            allow_waiting_list: r.get("allow_waiting_list"),
        })
        .collect())
}

/// Class ids the user already has a booking row for, whatever its status.
pub async fn attempted_class_ids(pool: &PgPool, user_id: i64) -> Result<HashSet<i64>, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar("SELECT gym_class_id FROM bookings WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(pool)
        .await?;
    Ok(ids.into_iter().collect())
}

/// Record that an attempt is starting. Returns `false` when the user already
/// has a row for this class, in which case the caller must not book.
pub async fn claim_attempt(pool: &PgPool, user_id: i64, p: &Planned) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO bookings (user_id, gym_class_id, business_unit, class_name, class_start, source, status)
         VALUES ($1, $2, $3, $4, $5, $6, 'attempting')
         ON CONFLICT (user_id, gym_class_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(p.class_id)
    .bind(p.business_unit)
    .bind(&p.class_name)
    .bind(p.starts_at)
    .bind(p.source.as_str())
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn finish_attempt(
    pool: &PgPool,
    user_id: i64,
    class_id: i64,
    status: BookingStatus,
    message: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE bookings SET status = $3, message = $4, attempted_at = now()
         WHERE user_id = $1 AND gym_class_id = $2",
    )
    .bind(user_id)
    .bind(class_id)
    .bind(status.as_str())
    .bind(message)
    .execute(pool)
    .await?;
    Ok(())
}

/// Call once at startup, before the scheduler runs: an `attempting` row that
/// survived a restart can no longer be completed.
pub async fn fail_interrupted_attempts(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE bookings SET status = 'failed', message = 'interrupted by restart'
         WHERE status = 'attempting'",
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

pub async fn mark_needs_attention(
    pool: &PgPool,
    user_id: i64,
    message: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE gym_accounts SET status = 'needs_attention', status_message = $2 WHERE user_id = $1")
        .bind(user_id)
        .bind(message)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn mark_login_ok(pool: &PgPool, user_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE gym_accounts SET last_login_at = now() WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Try to become the one scheduler. The lock lives as long as the returned
/// connection, so keep it for the whole process lifetime.
pub async fn try_scheduler_lock(
    pool: &PgPool,
) -> Result<Option<PoolConnection<Postgres>>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(SCHEDULER_LOCK_KEY)
        .fetch_one(&mut *conn)
        .await?;
    Ok(got.then_some(conn))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner::Source;

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn planned(class_id: i64) -> Planned {
        Planned {
            class_id,
            class_name: "Zumba".into(),
            business_unit: 26,
            starts_at: t("2030-01-01T10:00:00Z"),
            opens_at: t("2029-12-25T05:00:00Z"),
            allow_waiting_list: false,
            source: Source::Rule,
        }
    }

    async fn user(pool: &PgPool, email: &str) -> i64 {
        insert_user(pool, email, "Test", "user").await.unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn rules_round_trip_and_are_per_user(pool: PgPool) {
        let a = user(&pool, "a@example.com").await;
        let b = user(&pool, "b@example.com").await;
        let new = NewRule {
            business_unit: 26,
            weekday: Weekday::Sun,
            start_time: NaiveTime::from_hms_opt(9, 0, 0).unwrap(),
            name_match: "step up".into(),
            allow_waiting_list: true,
        };
        insert_rule(&pool, a, &new).await.unwrap();
        let rules = rules_for(&pool, a).await.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].weekday, Weekday::Sun);
        assert_eq!(rules[0].start_time, new.start_time);
        assert!(rules[0].allow_waiting_list);
        assert!(rules_for(&pool, b).await.unwrap().is_empty());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn disabled_rules_and_past_picks_are_ignored(pool: PgPool) {
        let a = user(&pool, "a@example.com").await;
        sqlx::query("INSERT INTO rules (user_id, business_unit, weekday, start_time, name_match, enabled) VALUES ($1, 26, 1, '10:00', 'x', FALSE)")
            .bind(a)
            .execute(&pool)
            .await
            .unwrap();
        let mut pick = NewPick {
            business_unit: 26,
            gym_class_id: 7,
            class_name: "Old".into(),
            class_start: t("2020-01-01T10:00:00Z"),
            allow_waiting_list: false,
        };
        insert_pick(&pool, a, &pick).await.unwrap();
        pick.gym_class_id = 8;
        pick.class_start = t("2999-01-01T10:00:00Z");
        insert_pick(&pool, a, &pick).await.unwrap();
        assert!(rules_for(&pool, a).await.unwrap().is_empty());
        let picks = picks_for(&pool, a).await.unwrap();
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].gym_class_id, 8);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn claim_attempt_succeeds_once_per_user_and_class(pool: PgPool) {
        let a = user(&pool, "a@example.com").await;
        let b = user(&pool, "b@example.com").await;
        assert!(claim_attempt(&pool, a, &planned(1)).await.unwrap());
        assert!(!claim_attempt(&pool, a, &planned(1)).await.unwrap());
        assert!(claim_attempt(&pool, b, &planned(1)).await.unwrap());
        assert!(claim_attempt(&pool, a, &planned(2)).await.unwrap());
        assert_eq!(
            attempted_class_ids(&pool, a).await.unwrap(),
            HashSet::from([1, 2])
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn finish_attempt_updates_status(pool: PgPool) {
        let a = user(&pool, "a@example.com").await;
        claim_attempt(&pool, a, &planned(1)).await.unwrap();
        finish_attempt(&pool, a, 1, BookingStatus::Full, Some("no spots"))
            .await
            .unwrap();
        let (status, msg): (String, Option<String>) =
            sqlx::query_as("SELECT status, message FROM bookings WHERE user_id = $1")
                .bind(a)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "full");
        assert_eq!(msg.as_deref(), Some("no spots"));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn interrupted_attempts_are_failed_at_startup(pool: PgPool) {
        let a = user(&pool, "a@example.com").await;
        claim_attempt(&pool, a, &planned(1)).await.unwrap();
        claim_attempt(&pool, a, &planned(2)).await.unwrap();
        finish_attempt(&pool, a, 2, BookingStatus::Booked, None)
            .await
            .unwrap();
        assert_eq!(fail_interrupted_attempts(&pool).await.unwrap(), 1);
        let status: String =
            sqlx::query_scalar("SELECT status FROM bookings WHERE gym_class_id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "failed");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn active_accounts_skip_inactive_users_and_broken_logins(pool: PgPool) {
        let ok = user(&pool, "ok@example.com").await;
        let broken = user(&pool, "broken@example.com").await;
        let off = user(&pool, "off@example.com").await;
        for id in [ok, broken, off] {
            upsert_gym_account(&pool, id, "gym", b"enc").await.unwrap();
        }
        mark_needs_attention(&pool, broken, "bad password")
            .await
            .unwrap();
        sqlx::query("UPDATE users SET active = FALSE WHERE id = $1")
            .bind(off)
            .execute(&pool)
            .await
            .unwrap();
        let accounts = active_accounts(&pool).await.unwrap();
        assert_eq!(
            accounts.iter().map(|a| a.user_id).collect::<Vec<_>>(),
            vec![ok]
        );
        // Saving a new password clears the flag again.
        upsert_gym_account(&pool, broken, "gym", b"new")
            .await
            .unwrap();
        assert_eq!(active_accounts(&pool).await.unwrap().len(), 2);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn only_one_scheduler_lock_holder(pool: PgPool) {
        let first = try_scheduler_lock(&pool).await.unwrap();
        assert!(first.is_some());
        assert!(try_scheduler_lock(&pool).await.unwrap().is_none());
        drop(first);
    }
}
```

- [ ] **Step 2: Replace `src/lib.rs`**

```rust
pub mod crypto;
pub mod db;
pub mod gym;
pub mod planner;
```

- [ ] **Step 3: Run the tests** (needs the Postgres from Task 1 and `DATABASE_URL` exported)

Run: `cargo test --lib db::`
Expected: `7 passed`.

- [ ] **Step 4: Commit**

```bash
git add src/db.rs src/lib.rs
git commit -m "feat: add database layer"
```

---

### Task 6: Scheduler

The sync loop runs every 5 minutes. For each user with rules or picks it logs in (reusing a cached token), lists the user's bookings, plans, and starts one task per class. Each task sleeps until a minute before the class opens, refreshes the token, sleeps until the opening instant, claims the attempt in the database and books. While the gym answers "too early" it retries every 200 ms for up to 10 seconds. The tests use a fake gym and short real timeouts (a paused tokio clock can fire database timeouts while waiting on I/O, so it is not used).

**Files:**
- Create: `src/scheduler.rs`
- Modify: `src/lib.rs`

- [ ] **Step 1: Create `src/scheduler.rs`** (includes the tests)

```rust
//! Plans bookings for every active user and fires each one the moment the
//! gym opens it.
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::{task::JoinHandle, time::Instant};
use tracing::{error, info, warn};

use crate::{
    crypto::Cipher,
    db::{self, BookingStatus, UserAccount},
    gym::{BookOutcome, GroupActivity, GymClient, GymError, MyBooking, Session},
    planner::{self, Planned},
};

/// The gym operations the scheduler needs. `GymClient` is the real
/// implementation; tests use a fake.
pub trait GymApi: Send + Sync + 'static {
    fn list_classes(
        &self,
        business_unit: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> impl Future<Output = Result<Vec<GroupActivity>, GymError>> + Send;
    fn login(
        &self,
        username: &str,
        password: &str,
    ) -> impl Future<Output = Result<Session, GymError>> + Send;
    fn my_bookings(
        &self,
        session: &Session,
        from: DateTime<Utc>,
    ) -> impl Future<Output = Result<Vec<MyBooking>, GymError>> + Send;
    fn book(
        &self,
        session: &Session,
        class_id: i64,
        allow_waiting_list: bool,
    ) -> impl Future<Output = Result<BookOutcome, GymError>> + Send;
}

impl GymApi for GymClient {
    fn list_classes(
        &self,
        business_unit: i64,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> impl Future<Output = Result<Vec<GroupActivity>, GymError>> + Send {
        GymClient::list_classes(self, business_unit, start, end)
    }
    fn login(
        &self,
        username: &str,
        password: &str,
    ) -> impl Future<Output = Result<Session, GymError>> + Send {
        GymClient::login(self, username, password)
    }
    fn my_bookings(
        &self,
        session: &Session,
        from: DateTime<Utc>,
    ) -> impl Future<Output = Result<Vec<MyBooking>, GymError>> + Send {
        GymClient::my_bookings(self, session, from)
    }
    fn book(
        &self,
        session: &Session,
        class_id: i64,
        allow_waiting_list: bool,
    ) -> impl Future<Output = Result<BookOutcome, GymError>> + Send {
        GymClient::book(self, session, class_id, allow_waiting_list)
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    /// How far ahead to look for classes.
    pub horizon: chrono::Duration,
    pub sync_every: Duration,
    /// Log in again this long before a booking opens, so the token is fresh.
    pub prewarm: Duration,
    /// Pause between booking retries while the gym says "too early".
    pub retry_every: Duration,
    /// How long to keep retrying after the opening time.
    pub retry_for: Duration,
    /// A cached token with less than this left is replaced.
    pub relogin_margin: chrono::Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            horizon: chrono::Duration::days(15),
            sync_every: Duration::from_secs(300),
            prewarm: Duration::from_secs(60),
            retry_every: Duration::from_millis(200),
            retry_for: Duration::from_secs(10),
            relogin_margin: chrono::Duration::minutes(10),
        }
    }
}

enum SessionError {
    /// The gym refused the credentials. The account has been flagged.
    Rejected,
    /// Anything else (network, decryption). Worth trying again later.
    Other,
}

pub struct Scheduler<G: GymApi> {
    pool: PgPool,
    gym: Arc<G>,
    cipher: Cipher,
    settings: Settings,
    sessions: Mutex<HashMap<i64, Session>>,
    /// (user id, class id) pairs that already have a task, to avoid duplicates
    /// between sync cycles.
    scheduled: Mutex<HashSet<(i64, i64)>>,
}

async fn sleep_until(t: DateTime<Utc>) {
    // Sleep in short chunks so wall-clock changes cannot make us late.
    loop {
        let Ok(remaining) = (t - Utc::now()).to_std() else {
            return;
        };
        tokio::time::sleep(remaining.min(Duration::from_secs(60))).await;
    }
}

impl<G: GymApi> Scheduler<G> {
    pub fn new(pool: PgPool, gym: Arc<G>, cipher: Cipher, settings: Settings) -> Arc<Self> {
        Arc::new(Self {
            pool,
            gym,
            cipher,
            settings,
            sessions: Mutex::new(HashMap::new()),
            scheduled: Mutex::new(HashSet::new()),
        })
    }

    /// Sync forever. The caller must hold the scheduler lock.
    pub async fn run(self: Arc<Self>) {
        loop {
            if let Err(e) = self.sync_once().await {
                error!("sync failed: {e}");
            }
            tokio::time::sleep(self.settings.sync_every).await;
        }
    }

    /// A valid token for the user: the cached one, or a fresh login.
    async fn session_for(&self, acct: &UserAccount) -> Result<Session, SessionError> {
        let cached = self.sessions.lock().unwrap().get(&acct.user_id).cloned();
        if let Some(s) = cached.filter(|s| s.valid_for(Utc::now(), self.settings.relogin_margin)) {
            return Ok(s);
        }
        let password = self.cipher.decrypt(&acct.password_enc).map_err(|e| {
            error!(user_id = acct.user_id, "cannot decrypt gym password: {e}");
            SessionError::Other
        })?;
        match self.gym.login(&acct.gym_username, &password).await {
            Ok(s) => {
                self.sessions
                    .lock()
                    .unwrap()
                    .insert(acct.user_id, s.clone());
                if let Err(e) = db::mark_login_ok(&self.pool, acct.user_id).await {
                    warn!(user_id = acct.user_id, "could not record login: {e}");
                }
                Ok(s)
            }
            // Wrong credentials give HTTP 401. Any 4xx counts, and the account
            // is not retried until the user saves a new password, so a bad
            // password cannot get the gym account locked.
            Err(GymError::Api { status, .. }) if (400..500).contains(&status) => {
                warn!(user_id = acct.user_id, status, "gym rejected the login");
                let msg = format!("gym rejected the login (HTTP {status})");
                if let Err(e) = db::mark_needs_attention(&self.pool, acct.user_id, &msg).await {
                    error!(user_id = acct.user_id, "could not flag account: {e}");
                }
                Err(SessionError::Rejected)
            }
            Err(e) => {
                warn!(user_id = acct.user_id, "login failed: {e}");
                Err(SessionError::Other)
            }
        }
    }

    /// One planning cycle. Returns the booking tasks it started.
    pub async fn sync_once(self: &Arc<Self>) -> Result<Vec<JoinHandle<()>>, sqlx::Error> {
        let now = Utc::now();
        let accounts = db::active_accounts(&self.pool).await?;

        struct Wanted {
            acct: UserAccount,
            rules: Vec<planner::Rule>,
            picks: Vec<planner::Pick>,
        }
        let mut wanted = Vec::new();
        let mut units = HashSet::new();
        for acct in accounts {
            let rules = db::rules_for(&self.pool, acct.user_id).await?;
            let picks = db::picks_for(&self.pool, acct.user_id).await?;
            units.extend(rules.iter().map(|r| r.business_unit));
            units.extend(picks.iter().map(|p| p.business_unit));
            if !rules.is_empty() || !picks.is_empty() {
                wanted.push(Wanted { acct, rules, picks });
            }
        }

        // One class list per business unit, shared by all users.
        let mut classes: HashMap<i64, Vec<GroupActivity>> = HashMap::new();
        for unit in units {
            match self
                .gym
                .list_classes(unit, now, now + self.settings.horizon)
                .await
            {
                Ok(list) => {
                    classes.insert(unit, list);
                }
                Err(e) => warn!(business_unit = unit, "could not list classes: {e}"),
            }
        }

        let mut handles = Vec::new();
        for w in wanted {
            let uid = w.acct.user_id;
            let Ok(session) = self.session_for(&w.acct).await else {
                continue;
            };
            let booked: HashSet<i64> = match self.gym.my_bookings(&session, now).await {
                Ok(list) => list.iter().map(|b| b.group_activity.id).collect(),
                Err(e) => {
                    warn!(user_id = uid, "could not list bookings: {e}");
                    continue;
                }
            };
            let mut skip = db::attempted_class_ids(&self.pool, uid).await?;
            skip.extend(booked);
            let own: Vec<GroupActivity> = w
                .rules
                .iter()
                .map(|r| r.business_unit)
                .chain(w.picks.iter().map(|p| p.business_unit))
                .collect::<HashSet<_>>()
                .into_iter()
                .filter_map(|u| classes.get(&u))
                .flatten()
                .cloned()
                .collect();
            for p in planner::plan(&w.rules, &w.picks, &own, &skip, now) {
                if !self.scheduled.lock().unwrap().insert((uid, p.class_id)) {
                    continue;
                }
                info!(user_id = uid, class_id = p.class_id, opens_at = %p.opens_at, "planned booking");
                let this = Arc::clone(self);
                let acct = w.acct.clone();
                handles.push(tokio::spawn(async move {
                    this.run_booking(&acct, &p).await;
                    this.scheduled
                        .lock()
                        .unwrap()
                        .remove(&(acct.user_id, p.class_id));
                }));
            }
        }
        Ok(handles)
    }

    /// Wait for the opening time, then book and record the result.
    pub async fn run_booking(&self, acct: &UserAccount, p: &Planned) {
        let uid = acct.user_id;
        let prewarm = chrono::Duration::from_std(self.settings.prewarm).unwrap_or_default();
        sleep_until(p.opens_at - prewarm).await;
        let Ok(session) = self.session_for(acct).await else {
            // Nothing was claimed, so the next sync cycle tries again.
            return;
        };
        sleep_until(p.opens_at).await;

        match db::claim_attempt(&self.pool, uid, p).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                error!(
                    user_id = uid,
                    class_id = p.class_id,
                    "cannot record attempt: {e}"
                );
                return;
            }
        }
        let (status, message) = self.fire(&session, p).await;
        info!(
            user_id = uid,
            class_id = p.class_id,
            status = status.as_str(),
            "booking attempt finished"
        );
        if let Err(e) =
            db::finish_attempt(&self.pool, uid, p.class_id, status, Some(&message)).await
        {
            error!(
                user_id = uid,
                class_id = p.class_id,
                "cannot record result: {e}"
            );
        }
    }

    async fn fire(&self, session: &Session, p: &Planned) -> (BookingStatus, String) {
        let deadline = Instant::now() + self.settings.retry_for;
        loop {
            let retry = match self
                .gym
                .book(session, p.class_id, p.allow_waiting_list)
                .await
            {
                Ok(BookOutcome::Booked) => return (BookingStatus::Booked, "booked".into()),
                Ok(BookOutcome::TooEarly { earliest }) => {
                    format!("gym says too early (opens {earliest:?})")
                }
                Ok(BookOutcome::NoFreeSlots) => {
                    return self.explain_no_free_slots(session, p).await;
                }
                Err(GymError::Http(e)) => format!("network error: {e}"),
                Err(e) => return (BookingStatus::Failed, e.to_string()),
            };
            if Instant::now() >= deadline {
                return (BookingStatus::Failed, format!("gave up: {retry}"));
            }
            tokio::time::sleep(self.settings.retry_every).await;
        }
    }

    /// The gym answers "no free slots" both when a class is full and when the
    /// customer already holds a booking, so look at the bookings.
    async fn explain_no_free_slots(
        &self,
        session: &Session,
        p: &Planned,
    ) -> (BookingStatus, String) {
        let from = p.starts_at - chrono::Duration::hours(1);
        match self.gym.my_bookings(session, from).await {
            Ok(list) if list.iter().any(|b| b.group_activity.id == p.class_id) => {
                (BookingStatus::AlreadyBooked, "already booked".into())
            }
            Ok(_) => (BookingStatus::Full, "class is full".into()),
            Err(e) => (
                BookingStatus::Failed,
                format!("full or booked, could not check: {e}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::{NewPick, NewRule},
        gym::{
            model::{ActivityRef, BusinessUnit, Slots, TimeSpan},
            token::test_jwt,
        },
        planner::Source,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use chrono::{NaiveTime, Weekday};
    use std::collections::VecDeque;

    #[derive(Clone)]
    enum Script {
        Outcome(BookOutcome),
        Network,
        Status(u16),
    }

    #[derive(Default)]
    struct FakeGym {
        classes: Mutex<HashMap<i64, Vec<GroupActivity>>>,
        bookings: Mutex<Vec<i64>>,
        script: Mutex<VecDeque<Script>>,
        book_calls: Mutex<u32>,
        login_calls: Mutex<u32>,
        login_status: Mutex<Option<u16>>,
        listed_units: Mutex<Vec<i64>>,
    }

    impl GymApi for FakeGym {
        async fn list_classes(
            &self,
            bu: i64,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> Result<Vec<GroupActivity>, GymError> {
            self.listed_units.lock().unwrap().push(bu);
            Ok(self
                .classes
                .lock()
                .unwrap()
                .get(&bu)
                .cloned()
                .unwrap_or_default())
        }
        async fn login(&self, _: &str, _: &str) -> Result<Session, GymError> {
            *self.login_calls.lock().unwrap() += 1;
            if let Some(status) = *self.login_status.lock().unwrap() {
                return Err(GymError::Api {
                    status,
                    body: "no".into(),
                });
            }
            Ok(Session::from_jwt(&test_jwt("14090", 4_102_444_800)).unwrap())
        }
        async fn my_bookings(
            &self,
            _: &Session,
            _: DateTime<Utc>,
        ) -> Result<Vec<MyBooking>, GymError> {
            Ok(self
                .bookings
                .lock()
                .unwrap()
                .iter()
                .map(|&id| MyBooking {
                    group_activity: ActivityRef {
                        id,
                        name: "x".into(),
                    },
                    duration: span(),
                    business_unit: BusinessUnit {
                        id: 26,
                        name: "x".into(),
                    },
                })
                .collect())
        }
        async fn book(&self, _: &Session, _: i64, _: bool) -> Result<BookOutcome, GymError> {
            *self.book_calls.lock().unwrap() += 1;
            let next = self.script.lock().unwrap().pop_front();
            match next {
                Some(Script::Outcome(o)) => Ok(o),
                Some(Script::Status(status)) => Err(GymError::Api {
                    status,
                    body: "x".into(),
                }),
                // A real network failure needs a real reqwest error.
                Some(Script::Network) => Err(GymError::Http(
                    reqwest::Client::new()
                        .get("http://127.0.0.1:1")
                        .send()
                        .await
                        .unwrap_err(),
                )),
                None => Ok(BookOutcome::Booked),
            }
        }
    }

    fn span() -> TimeSpan {
        let start = Utc::now() + chrono::Duration::days(3);
        TimeSpan {
            start,
            end: start + chrono::Duration::hours(1),
        }
    }

    fn test_settings() -> Settings {
        Settings {
            prewarm: Duration::ZERO,
            retry_every: Duration::from_millis(5),
            retry_for: Duration::from_millis(200),
            ..Settings::default()
        }
    }

    fn cipher() -> Cipher {
        Cipher::from_base64(&STANDARD.encode([7u8; 32])).unwrap()
    }

    fn open_class(id: i64, name: &str, bu: i64, start: DateTime<Utc>) -> GroupActivity {
        GroupActivity {
            id,
            name: name.into(),
            cancelled: false,
            duration: TimeSpan {
                start,
                end: start + chrono::Duration::hours(1),
            },
            business_unit: BusinessUnit {
                id: bu,
                name: "x".into(),
            },
            bookable_earliest: Some(Utc::now() - chrono::Duration::days(1)),
            bookable_latest: Some(start - chrono::Duration::minutes(5)),
            instructors: vec![],
            slots: Slots {
                left_to_book: 3,
                total: 10,
                has_waiting_list: false,
            },
        }
    }

    fn planned(class_id: i64) -> Planned {
        Planned {
            class_id,
            class_name: "Zumba".into(),
            business_unit: 26,
            starts_at: Utc::now() + chrono::Duration::days(3),
            opens_at: Utc::now() - chrono::Duration::seconds(1),
            allow_waiting_list: false,
            source: Source::Rule,
        }
    }

    struct Fixture {
        sched: Arc<Scheduler<FakeGym>>,
        gym: Arc<FakeGym>,
        acct: UserAccount,
        pool: PgPool,
    }

    async fn fixture(pool: PgPool) -> Fixture {
        let user_id = db::insert_user(&pool, "a@example.com", "A", "user")
            .await
            .unwrap();
        db::upsert_gym_account(&pool, user_id, "gym@example.com", &cipher().encrypt("pw"))
            .await
            .unwrap();
        let acct = db::active_accounts(&pool).await.unwrap().remove(0);
        let gym = Arc::new(FakeGym::default());
        let sched = Scheduler::new(pool.clone(), gym.clone(), cipher(), test_settings());
        Fixture {
            sched,
            gym,
            acct,
            pool,
        }
    }

    async fn status_of(pool: &PgPool, class_id: i64) -> Option<String> {
        sqlx::query_scalar("SELECT status FROM bookings WHERE gym_class_id = $1")
            .bind(class_id)
            .fetch_optional(pool)
            .await
            .unwrap()
    }

    fn script(f: &Fixture, items: Vec<Script>) {
        *f.gym.script.lock().unwrap() = items.into();
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn books_an_open_class(pool: PgPool) {
        let f = fixture(pool).await;
        f.sched.run_booking(&f.acct, &planned(1)).await;
        assert_eq!(status_of(&f.pool, 1).await.as_deref(), Some("booked"));
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn retries_while_too_early_then_books(pool: PgPool) {
        let f = fixture(pool).await;
        let early = Script::Outcome(BookOutcome::TooEarly { earliest: None });
        script(&f, vec![early.clone(), early, Script::Network]);
        f.sched.run_booking(&f.acct, &planned(1)).await;
        assert_eq!(status_of(&f.pool, 1).await.as_deref(), Some("booked"));
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 4);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn gives_up_when_still_too_early_at_deadline(pool: PgPool) {
        let f = fixture(pool).await;
        script(
            &f,
            vec![Script::Outcome(BookOutcome::TooEarly { earliest: None }); 1000],
        );
        f.sched.run_booking(&f.acct, &planned(1)).await;
        assert_eq!(status_of(&f.pool, 1).await.as_deref(), Some("failed"));
        assert!(*f.gym.book_calls.lock().unwrap() > 3);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn no_free_slots_is_full_or_already_booked(pool: PgPool) {
        let f = fixture(pool).await;
        script(&f, vec![Script::Outcome(BookOutcome::NoFreeSlots); 2]);
        f.gym.bookings.lock().unwrap().push(2);
        f.sched.run_booking(&f.acct, &planned(1)).await;
        f.sched.run_booking(&f.acct, &planned(2)).await;
        assert_eq!(status_of(&f.pool, 1).await.as_deref(), Some("full"));
        assert_eq!(
            status_of(&f.pool, 2).await.as_deref(),
            Some("already_booked")
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn other_errors_fail_without_retrying(pool: PgPool) {
        let f = fixture(pool).await;
        script(&f, vec![Script::Status(500)]);
        f.sched.run_booking(&f.acct, &planned(1)).await;
        assert_eq!(status_of(&f.pool, 1).await.as_deref(), Some("failed"));
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn never_books_the_same_class_twice(pool: PgPool) {
        let f = fixture(pool).await;
        f.sched.run_booking(&f.acct, &planned(1)).await;
        f.sched.run_booking(&f.acct, &planned(1)).await;
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn rejected_login_flags_account_and_books_nothing(pool: PgPool) {
        let f = fixture(pool).await;
        *f.gym.login_status.lock().unwrap() = Some(401);
        f.sched.run_booking(&f.acct, &planned(1)).await;
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 0);
        assert!(status_of(&f.pool, 1).await.is_none());
        let status: String = sqlx::query_scalar("SELECT status FROM gym_accounts")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(status, "needs_attention");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn server_error_on_login_does_not_flag_account(pool: PgPool) {
        let f = fixture(pool).await;
        *f.gym.login_status.lock().unwrap() = Some(503);
        f.sched.run_booking(&f.acct, &planned(1)).await;
        let status: String = sqlx::query_scalar("SELECT status FROM gym_accounts")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(status, "ok");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn sync_books_rule_and_pick_matches_across_units(pool: PgPool) {
        let f = fixture(pool).await;
        let uid = f.acct.user_id;
        // 2030-01-03 is a Thursday; 07:30Z is 08:30 in Stockholm.
        let start: DateTime<Utc> = "2030-01-03T07:30:00Z".parse().unwrap();
        f.gym
            .classes
            .lock()
            .unwrap()
            .insert(26, vec![open_class(10, "Zumba", 26, start)]);
        f.gym
            .classes
            .lock()
            .unwrap()
            .insert(165, vec![open_class(20, "Yoga", 165, start)]);
        db::insert_rule(
            &f.pool,
            uid,
            &NewRule {
                business_unit: 26,
                weekday: Weekday::Thu,
                start_time: NaiveTime::from_hms_opt(8, 30, 0).unwrap(),
                name_match: "zumba".into(),
                allow_waiting_list: false,
            },
        )
        .await
        .unwrap();
        db::insert_pick(
            &f.pool,
            uid,
            &NewPick {
                business_unit: 165,
                gym_class_id: 20,
                class_name: "Yoga".into(),
                class_start: start,
                allow_waiting_list: false,
            },
        )
        .await
        .unwrap();

        for h in f.sched.sync_once().await.unwrap() {
            h.await.unwrap();
        }
        assert_eq!(status_of(&f.pool, 10).await.as_deref(), Some("booked"));
        assert_eq!(status_of(&f.pool, 20).await.as_deref(), Some("booked"));
        let mut units = f.gym.listed_units.lock().unwrap().clone();
        units.sort();
        assert_eq!(units, vec![26, 165]);

        // A second cycle finds nothing left to do and does not log in again.
        assert!(f.sched.sync_once().await.unwrap().is_empty());
        assert_eq!(*f.gym.login_calls.lock().unwrap(), 1);
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 2);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn sync_skips_classes_already_booked_at_the_gym(pool: PgPool) {
        let f = fixture(pool).await;
        let start: DateTime<Utc> = "2030-01-03T07:30:00Z".parse().unwrap();
        f.gym
            .classes
            .lock()
            .unwrap()
            .insert(26, vec![open_class(10, "Zumba", 26, start)]);
        f.gym.bookings.lock().unwrap().push(10);
        db::insert_pick(
            &f.pool,
            f.acct.user_id,
            &NewPick {
                business_unit: 26,
                gym_class_id: 10,
                class_name: "Zumba".into(),
                class_start: start,
                allow_waiting_list: false,
            },
        )
        .await
        .unwrap();
        assert!(f.sched.sync_once().await.unwrap().is_empty());
        assert_eq!(*f.gym.book_calls.lock().unwrap(), 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn sync_without_rules_or_picks_does_nothing(pool: PgPool) {
        let f = fixture(pool).await;
        assert!(f.sched.sync_once().await.unwrap().is_empty());
        assert_eq!(*f.gym.login_calls.lock().unwrap(), 0);
        assert!(f.gym.listed_units.lock().unwrap().is_empty());
    }
}
```

- [ ] **Step 2: Replace `src/lib.rs`** with the final version

```rust
pub mod crypto;
pub mod db;
pub mod gym;
pub mod planner;
pub mod scheduler;
```

- [ ] **Step 3: Run the tests**

Run: `cargo test --lib scheduler::`
Expected: `11 passed`.

- [ ] **Step 4: Commit**

```bash
git add src/scheduler.rs src/lib.rs
git commit -m "feat: add scheduler"
```

---

### Task 7: CLI

New commands set up users, gym accounts, rules and picks, and start the scheduler. Passwords come only from `MEDFIT_USER` and `MEDFIT_PASS`. `MEDFIT_ENCRYPTION_KEY` comes from `medfit genkey`.

**Files:**
- Modify: `src/main.rs`

- [ ] **Step 1: Replace `src/main.rs`**

```rust
//! Command-line tool for the Medfit auto-booker.
//!
//! Environment:
//!   DATABASE_URL           Postgres connection string (database commands)
//!   MEDFIT_ENCRYPTION_KEY  base64 of 32 bytes, see `genkey`
//!   MEDFIT_USER, MEDFIT_PASS  gym login (login, bookings, book, account set)
//!
//! Credentials are read from the environment, never from arguments, so they
//! stay out of shell history.

use std::{process::ExitCode, sync::Arc};

use aes_gcm::{Aes256Gcm, KeyInit, aead::OsRng};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, NaiveTime, Utc, Weekday};
use medfit::{
    crypto::Cipher,
    db::{self, NewPick, NewRule},
    gym::{GymClient, GymConfig},
    scheduler::{Scheduler, Settings},
};

const USAGE: &str = "usage:
  medfit classes <business-unit> [days]
  medfit login | bookings
  medfit book <class-id> [--waiting-list]
  medfit genkey
  medfit migrate
  medfit user add <email> <name> [--admin]
  medfit account set <email>
  medfit rule add <email> <business-unit> <weekday> <HH:MM> <name-match> [--waiting-list]
  medfit pick add <email> <business-unit> <class-id> [--waiting-list]
  medfit run";

type Res<T> = Result<T, String>;

fn env(name: &str) -> Res<String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn credentials() -> Res<(String, String)> {
    Ok((env("MEDFIT_USER")?, env("MEDFIT_PASS")?))
}

fn cipher() -> Res<Cipher> {
    Cipher::from_base64(&env("MEDFIT_ENCRYPTION_KEY")?).map_err(|e| e.to_string())
}

async fn pool() -> Res<sqlx::PgPool> {
    db::connect(&env("DATABASE_URL")?)
        .await
        .map_err(|e| e.to_string())
}

fn arg<'a>(args: &'a [String], i: usize, what: &str) -> Res<&'a str> {
    args.get(i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing {what}\n{USAGE}"))
}

fn num(s: &str, what: &str) -> Res<i64> {
    s.parse().map_err(|_| format!("{what} must be a number"))
}

async fn user_id(pool: &sqlx::PgPool, email: &str) -> Res<i64> {
    db::user_id_by_email(pool, email)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no user with email {email}"))
}

async fn run(args: Vec<String>) -> Res<()> {
    let flag = |name: &str| args.iter().any(|a| a == name);
    let gym = GymClient::new(GymConfig::default()).map_err(|e| e.to_string())?;
    let words: Vec<&str> = args.iter().take(2).map(String::as_str).collect();
    match words.as_slice() {
        ["classes", ..] => {
            let unit = num(arg(&args, 1, "business unit")?, "business unit")?;
            let days = args.get(2).map_or(Ok(8), |d| num(d, "days"))?;
            let now = Utc::now();
            let list = gym
                .list_classes(unit, now, now + Duration::days(days))
                .await
                .map_err(|e| e.to_string())?;
            for c in list {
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
        ["login"] => {
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(|e| e.to_string())?;
            println!(
                "ok: customer {} token valid until {}",
                s.customer_id, s.expires_at
            );
        }
        ["bookings"] => {
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(|e| e.to_string())?;
            for b in gym
                .my_bookings(&s, Utc::now())
                .await
                .map_err(|e| e.to_string())?
            {
                println!(
                    "{:>7}  {}  {}  ({})",
                    b.group_activity.id,
                    b.duration.start.format("%a %d %b %H:%MZ"),
                    b.group_activity.name,
                    b.business_unit.name
                );
            }
        }
        ["book", _] => {
            let id = num(arg(&args, 1, "class id")?, "class id")?;
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(|e| e.to_string())?;
            let out = gym
                .book(&s, id, flag("--waiting-list"))
                .await
                .map_err(|e| e.to_string())?;
            println!("{out:?}");
        }
        ["genkey"] => println!("{}", STANDARD.encode(Aes256Gcm::generate_key(OsRng))),
        ["migrate"] => {
            db::MIGRATOR
                .run(&pool().await?)
                .await
                .map_err(|e| e.to_string())?;
            println!("migrations applied");
        }
        ["user", "add"] => {
            let (email, name) = (arg(&args, 2, "email")?, arg(&args, 3, "name")?);
            let role = if flag("--admin") { "admin" } else { "user" };
            let id = db::insert_user(&pool().await?, email, name, role)
                .await
                .map_err(|e| e.to_string())?;
            println!("created user {id}");
        }
        ["account", "set"] => {
            let pool = pool().await?;
            let uid = user_id(&pool, arg(&args, 2, "email")?).await?;
            let (u, p) = credentials()?;
            db::upsert_gym_account(&pool, uid, &u, &cipher()?.encrypt(&p))
                .await
                .map_err(|e| e.to_string())?;
            println!("gym account saved");
        }
        ["rule", "add"] => {
            let pool = pool().await?;
            let uid = user_id(&pool, arg(&args, 2, "email")?).await?;
            let rule = NewRule {
                business_unit: num(arg(&args, 3, "business unit")?, "business unit")?,
                weekday: arg(&args, 4, "weekday")?
                    .parse::<Weekday>()
                    .map_err(|_| "weekday must be like mon, tue, ...")?,
                start_time: NaiveTime::parse_from_str(arg(&args, 5, "time")?, "%H:%M")
                    .map_err(|_| "time must be HH:MM")?,
                name_match: arg(&args, 6, "name match")?.to_string(),
                allow_waiting_list: flag("--waiting-list"),
            };
            let id = db::insert_rule(&pool, uid, &rule)
                .await
                .map_err(|e| e.to_string())?;
            println!("created rule {id}");
        }
        ["pick", "add"] => {
            let pool = pool().await?;
            let uid = user_id(&pool, arg(&args, 2, "email")?).await?;
            let unit = num(arg(&args, 3, "business unit")?, "business unit")?;
            let class_id = num(arg(&args, 4, "class id")?, "class id")?;
            let now = Utc::now();
            let classes = gym
                .list_classes(unit, now, now + Duration::days(30))
                .await
                .map_err(|e| e.to_string())?;
            let class = classes
                .iter()
                .find(|c| c.id == class_id)
                .ok_or("class not found in the next 30 days")?;
            let pick = NewPick {
                business_unit: unit,
                gym_class_id: class_id,
                class_name: class.name.clone(),
                class_start: class.duration.start,
                allow_waiting_list: flag("--waiting-list"),
            };
            let id = db::insert_pick(&pool, uid, &pick)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "created pick {id}: {} at {}",
                class.name, class.duration.start
            );
        }
        ["run"] => {
            let pool = pool().await?;
            db::MIGRATOR.run(&pool).await.map_err(|e| e.to_string())?;
            let _lock = db::try_scheduler_lock(&pool)
                .await
                .map_err(|e| e.to_string())?
                .ok_or("another scheduler already holds the lock")?;
            let failed = db::fail_interrupted_attempts(&pool)
                .await
                .map_err(|e| e.to_string())?;
            if failed > 0 {
                tracing::warn!("{failed} attempt(s) were interrupted by the last restart");
            }
            let scheduler = Scheduler::new(pool, Arc::new(gym), cipher()?, Settings::default());
            tracing::info!("scheduler started");
            tokio::select! {
                _ = scheduler.run() => {}
                _ = tokio::signal::ctrl_c() => tracing::info!("shutting down"),
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    match run(std::env::args().skip(1).collect()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
```

- [ ] **Step 2: Format, lint and run everything**

```bash
cargo fmt
cargo clippy --all-targets
cargo test
```
Expected: clippy prints no warnings. Tests: `test result: ok. 49 passed; 0 failed`.

- [ ] **Step 3: Smoke test against a throwaway database** (no real gym login needed)

```bash
cargo build
B=./target/debug/medfit
docker exec medfit-test-pg psql -U postgres -c 'DROP DATABASE IF EXISTS smoke' -c 'CREATE DATABASE smoke'
export DATABASE_URL=postgres://postgres:test@localhost:55432/smoke
export MEDFIT_ENCRYPTION_KEY=$($B genkey)
$B migrate
$B user add me@example.com Me --admin
$B rule add me@example.com 26 thu 08:30 medweight
CID=$($B classes 26 20 | awk 'END{print $1}')
$B pick add me@example.com 26 $CID
MEDFIT_USER=fake@example.com MEDFIT_PASS=wrong $B account set me@example.com
$B run &
sleep 6; kill -INT $!
docker exec medfit-test-pg psql -U postgres -d smoke -tc "select status, status_message from gym_accounts"
```
Expected: the log shows `scheduler started` and `gym rejected the login ... status=401`, and the query prints `needs_attention | gym rejected the login (HTTP 401)`.

- [ ] **Step 4: Commit**

```bash
git add src/main.rs
git commit -m "feat: CLI for setup and running the scheduler"
```

---

### Task 8: Live run with your own account (manual)

This books real classes for your gym account. Use a class you actually want.

- [ ] **Step 1: Prepare** (use the throwaway database; the production database comes in Plan 4)

```bash
export DATABASE_URL=postgres://postgres:test@localhost:55432/live
docker exec medfit-test-pg psql -U postgres -c 'CREATE DATABASE live'
export MEDFIT_ENCRYPTION_KEY=$(cargo run -q -- genkey)
cargo run -q -- migrate
cargo run -q -- user add you@example.com You --admin
export MEDFIT_USER='your gym email'; read -rs MEDFIT_PASS && export MEDFIT_PASS
cargo run -q -- account set you@example.com
unset MEDFIT_PASS
```

- [ ] **Step 2: Test the "already open" path**

Pick a class that is open now and that you want: `cargo run -q -- classes 26 14` (the `opens` column is in the past). Then:

```bash
cargo run -q -- pick add you@example.com 26 <class-id>
RUST_LOG=info cargo run -q -- run
```
Expected: within a few seconds the log shows `booking attempt finished ... status="booked"`. Stop with Ctrl-C. Check with `cargo run -q -- bookings` (needs `MEDFIT_USER` and `MEDFIT_PASS`). Cancel the booking on the gym's own site if you do not want it.

- [ ] **Step 3: Test the "opens later" path**

Pick a class whose `opens` time is a few hours away (check `classes`). Add the pick, start `run` and leave it going. At the opening instant (05:00 UTC) the log should show the attempt finishing as `booked`, and the booking should appear in `bookings`. Compare the time of the attempt with the opening time in the log.

- [ ] **Step 4: Clean up**

```bash
docker rm -f medfit-test-pg
```

- [ ] **Step 5: Report back**

Tell the owner how the live run went (what booked, and the time the attempt ran versus the opening time). Plan 3 (web interface and auth) builds on this.
