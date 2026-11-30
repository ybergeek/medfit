# Medfit Plan 3: Web Interface and Login

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A mobile-friendly web interface where family members sign in, see upcoming classes, manage recurring rules and picks, read their booking history, and keep their gym login. It runs in the same process as the scheduler.

**Architecture:** An axum router with server-rendered askama templates and plain HTML forms (no JavaScript). `web::store` holds the SQL, `web::views` turns data into display rows, `web::pages` holds handlers and templates, and `auth` holds password hashing, tokens and the login rate limiter. The web code uses the same `GymApi` trait as the scheduler, so tests run against the same fake gym. Sessions and invites live in Postgres; only token hashes are stored.

**Tech Stack:** axum 0.8, askama 0.16, argon2 0.5 (Argon2id), sha2 0.10, plus the Plan 2 crates. Dev: tower, http-body-util.

**Spec:** `docs/superpowers/specs/2026-11-26-medfit-design.md` (sections "Web interface" and "Security"). This is plan 3 of 4. Plan 4: the Cloudflare tunnel, Cloudflare Access and the public hostname. Until then the interface is reachable only inside the cluster (`kubectl port-forward`).

**Decisions made while building** (already in the spec):
- No htmx and no JavaScript. Every action is a form post and a redirect, which allows a strict Content-Security-Policy.
- Invites come from the CLI (`medfit invite`). An admin page can be added later.
- Saving a gym login first tries it against the gym, so a typo is refused instead of flagging the account later.
- Emails are stored in lowercase and matched case-insensitively.

---

## File structure

| File | Responsibility |
|---|---|
| `Cargo.toml` | New dependencies; optimized dependencies in dev (Argon2 is too slow otherwise) |
| `migrations/0002_web.sql` | `sessions` and `invites` tables |
| `src/auth.rs` | Argon2id hashing, random tokens, token hashing, constant-time compare, `RateLimiter` |
| `src/db.rs` | Small change: emails lowercase and case-insensitive |
| `src/planner.rs` | Small change: `Rule::matches` becomes public |
| `src/web/store.rs` | SQL for sessions, invites, rules, picks, history, gym account info |
| `src/web/cache.rs` | One-minute cache of class lists per location |
| `src/web/views.rs` | Turns classes and statuses into display rows |
| `src/web/mod.rs` | `AppState`, router, session extractor, security headers, `serve` |
| `src/web/pages.rs` | Handlers, page structs, error type |
| `src/web/tests.rs` | Router tests with a real Postgres and a fake gym |
| `templates/*.html` | askama templates |
| `static/app.css` | The stylesheet |
| `src/main.rs` | `medfit invite`; `medfit run` starts the web server too |

Run `cargo fmt` before every commit. Database tests need the Postgres container from Plan 2 Task 1, so start it if it is not running:

```bash
docker start medfit-test-pg 2>/dev/null || docker run -d --name medfit-test-pg -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:16
export DATABASE_URL=postgres://postgres:test@localhost:55432/postgres
```

---

### Task 1: Dependencies, migration and auth helpers

**Files:**
- Modify: `Cargo.toml`, `src/lib.rs`
- Create: `migrations/0002_web.sql`, `src/auth.rs`

- [ ] **Step 1: Replace `Cargo.toml`**

```toml
[package]
name = "medfit"
version = "0.1.0"
edition = "2024"

[dependencies]
aes-gcm = "0.10"
argon2 = "0.5"
askama = "0.16"
axum = "0.8"
base64 = "0.22"
chrono = { version = "0.4", features = ["serde"] }
chrono-tz = "0.10"
reqwest = { version = "0.13", default-features = false, features = ["json", "gzip", "rustls", "query"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = "0.10"
sqlx = { version = "0.8", default-features = false, features = ["runtime-tokio", "postgres", "chrono", "migrate", "macros"] }
thiserror = "2"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "time", "sync", "signal"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }

[dev-dependencies]
http-body-util = "0.1"
tower = { version = "0.5", features = ["util"] }
wiremock = "0.6"

# Argon2 is far too slow unoptimized; the web tests hash passwords repeatedly.
[profile.dev.package."*"]
opt-level = 3
```

- [ ] **Step 2: Create `migrations/0002_web.sql`**

```sql
CREATE TABLE sessions (
    token_hash  BYTEA PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_user_id_idx ON sessions (user_id);

CREATE TABLE invites (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash  BYTEA NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);
```

- [ ] **Step 3: Create `src/auth.rs`** (includes the tests)

```rust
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
```

- [ ] **Step 4: Replace `src/lib.rs`**

```rust
pub mod auth;
pub mod crypto;
pub mod db;
pub mod gym;
pub mod planner;
pub mod scheduler;
```

- [ ] **Step 5: Run the tests**

Run: `cargo test --lib auth::`
Expected: `test result: ok. 7 passed; 0 failed`.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock migrations/0002_web.sql src/auth.rs src/lib.rs
git commit -m "feat(web): add auth helpers, session and invite tables"
```

---

### Task 2: Small changes to existing code

Two existing files change. `Rule::matches` becomes public so the Classes page can show "By rule". Emails become case-insensitive, so `Alf@x` and `alf@x` cannot become two accounts (the web login already compares case-insensitively).

**Files:**
- Modify: `src/planner.rs`, `src/db.rs`

- [ ] **Step 1: Make `Rule::matches` public.** In `src/planner.rs`, replace

```rust
impl Rule {
    fn matches(&self, c: &GroupActivity) -> bool {
```
with
```rust
impl Rule {
    /// True if this rule wants the class: same location, local weekday and
    /// start time, and the class name contains the rule's text.
    pub fn matches(&self, c: &GroupActivity) -> bool {
```

- [ ] **Step 2: Lowercase emails on insert.** In `src/db.rs`, in `insert_user`, replace `.bind(email)` with:

```rust
    .bind(email.trim().to_lowercase())
```

- [ ] **Step 3: Case-insensitive lookup.** In `src/db.rs`, replace the whole `user_id_by_email` function with:

```rust
pub async fn user_id_by_email(pool: &PgPool, email: &str) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM users WHERE email = lower($1)")
        .bind(email.trim())
        .fetch_optional(pool)
        .await
}
```

- [ ] **Step 4: Add a test.** In the `tests` module of `src/db.rs`, immediately above `async fn rules_round_trip_and_are_per_user` (and its `#[sqlx::test(...)]` line), add:

```rust
    #[sqlx::test(migrations = "./migrations")]
    async fn emails_are_stored_lowercase_and_found_in_any_case(pool: PgPool) {
        let id = insert_user(&pool, " Alf@Example.COM ", "Alf", "user")
            .await
            .unwrap();
        assert_eq!(
            user_id_by_email(&pool, "ALF@example.com").await.unwrap(),
            Some(id)
        );
        let stored: String = sqlx::query_scalar("SELECT email FROM users")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, "alf@example.com");
        assert!(
            insert_user(&pool, "alf@example.com", "Dup", "user")
                .await
                .is_err()
        );
    }

```

- [ ] **Step 5: Run the tests**

Run: `cargo test --lib db:: planner::`
Expected: db `8 passed`, planner `7 passed`. (If the filter form is rejected, run `cargo test --lib db::` and `cargo test --lib planner::` separately.)

- [ ] **Step 6: Commit**

```bash
git add src/planner.rs src/db.rs
git commit -m "refactor: public Rule::matches, case-insensitive emails"
```

---

### Task 3: Web storage layer

Every query that touches user data takes the user id and filters on it. `accept_invite` marks the invite used and sets the password in one transaction, so a link works exactly once.

**Files:**
- Create: `src/web/store.rs`, `src/web/mod.rs` (temporary)
- Modify: `src/lib.rs`

- [ ] **Step 1: Create `src/web/store.rs`** (includes the tests)

```rust
//! SQL for the web interface. Every query that touches user data takes the
//! user id and filters on it.
use std::collections::HashMap;

use chrono::{DateTime, NaiveTime, Utc};
use sqlx::{PgPool, Row};

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub user_id: i64,
    pub email: String,
    pub display_name: String,
    pub is_admin: bool,
    pub csrf_token: String,
}

pub async fn create_session(
    pool: &PgPool,
    user_id: i64,
    token_hash: &[u8],
    csrf_token: &str,
    expires_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES ($1, $2, $3, $4)")
        .bind(token_hash)
        .bind(user_id)
        .bind(csrf_token)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

/// The user behind a session token, if the session is unexpired and the user
/// is still active.
pub async fn session_user(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<SessionUser>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT u.id, u.email, u.display_name, u.role, s.csrf_token
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.expires_at > now() AND u.active",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| SessionUser {
        user_id: r.get("id"),
        email: r.get("email"),
        display_name: r.get("display_name"),
        is_admin: r.get::<String, _>("role") == "admin",
        csrf_token: r.get("csrf_token"),
    }))
}

pub async fn delete_session(pool: &PgPool, token_hash: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// Sign out everywhere except the current session.
pub async fn delete_other_sessions(
    pool: &PgPool,
    user_id: i64,
    keep: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user_id)
        .bind(keep)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_expired_sessions(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM sessions WHERE expires_at <= now()")
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// User id and password hash for an active user who has a password.
pub async fn login_row(pool: &PgPool, email: &str) -> Result<Option<(i64, String)>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, password_hash FROM users
         WHERE lower(email) = lower($1) AND active AND password_hash IS NOT NULL",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| (r.get("id"), r.get("password_hash"))))
}

pub async fn password_hash(pool: &PgPool, user_id: i64) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
}

pub async fn set_password(pool: &PgPool, user_id: i64, hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(user_id)
        .bind(hash)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn create_invite(
    pool: &PgPool,
    user_id: i64,
    token_hash: &[u8],
    expires_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO invites (user_id, token_hash, expires_at) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(token_hash)
        .bind(expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

/// Display name of the person an unused, unexpired invite is for.
pub async fn invite_display_name(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT u.display_name FROM invites i JOIN users u ON u.id = i.user_id
         WHERE i.token_hash = $1 AND i.used_at IS NULL AND i.expires_at > now() AND u.active",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
}

/// Use an invite: set the password and mark the invite used, in one
/// transaction. Returns the user id, or `None` if the invite is invalid, used
/// or expired.
pub async fn accept_invite(
    pool: &PgPool,
    token_hash: &[u8],
    password_hash: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let user_id: Option<i64> = sqlx::query_scalar(
        "UPDATE invites SET used_at = now()
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
           AND EXISTS (SELECT 1 FROM users WHERE id = invites.user_id AND active)
         RETURNING user_id",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user_id) = user_id else {
        return Ok(None);
    };
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(user_id)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(user_id))
}

#[derive(Debug, Clone)]
pub struct RuleRow {
    pub id: i64,
    pub business_unit: i64,
    pub weekday: i16,
    pub start_time: NaiveTime,
    pub name_match: String,
    pub allow_waiting_list: bool,
    pub enabled: bool,
}

pub async fn list_rules(pool: &PgPool, user_id: i64) -> Result<Vec<RuleRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, business_unit, weekday, start_time, name_match, allow_waiting_list, enabled
         FROM rules WHERE user_id = $1 ORDER BY weekday, start_time, id",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| RuleRow {
            id: r.get("id"),
            business_unit: r.get("business_unit"),
            weekday: r.get("weekday"),
            start_time: r.get("start_time"),
            name_match: r.get("name_match"),
            allow_waiting_list: r.get("allow_waiting_list"),
            enabled: r.get("enabled"),
        })
        .collect())
}

pub async fn set_rule_enabled(
    pool: &PgPool,
    user_id: i64,
    rule_id: i64,
    enabled: bool,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("UPDATE rules SET enabled = $3 WHERE id = $2 AND user_id = $1")
        .bind(user_id)
        .bind(rule_id)
        .bind(enabled)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn delete_rule(pool: &PgPool, user_id: i64, rule_id: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM rules WHERE id = $2 AND user_id = $1")
        .bind(user_id)
        .bind(rule_id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Remove a pick, unless the scheduler has already attempted that class.
pub async fn delete_pick(pool: &PgPool, user_id: i64, class_id: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM picks p WHERE p.user_id = $1 AND p.gym_class_id = $2
           AND NOT EXISTS (SELECT 1 FROM bookings b WHERE b.user_id = p.user_id AND b.gym_class_id = p.gym_class_id)",
    )
    .bind(user_id)
    .bind(class_id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

#[derive(Debug, Clone)]
pub struct HistoryRow {
    pub class_name: String,
    pub class_start: DateTime<Utc>,
    pub business_unit: i64,
    pub source: String,
    pub status: String,
    pub message: Option<String>,
    pub attempted_at: DateTime<Utc>,
}

pub async fn history(
    pool: &PgPool,
    user_id: i64,
    limit: i64,
) -> Result<Vec<HistoryRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT class_name, class_start, business_unit, source, status, message, attempted_at
         FROM bookings WHERE user_id = $1 ORDER BY attempted_at DESC, id DESC LIMIT $2",
    )
    .bind(user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| HistoryRow {
            class_name: r.get("class_name"),
            class_start: r.get("class_start"),
            business_unit: r.get("business_unit"),
            source: r.get("source"),
            status: r.get("status"),
            message: r.get("message"),
            attempted_at: r.get("attempted_at"),
        })
        .collect())
}

/// Status of every attempt for classes starting at or after `from`, by class id.
pub async fn attempt_statuses(
    pool: &PgPool,
    user_id: i64,
    from: DateTime<Utc>,
) -> Result<HashMap<i64, String>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT gym_class_id, status FROM bookings WHERE user_id = $1 AND class_start >= $2",
    )
    .bind(user_id)
    .bind(from)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get("gym_class_id"), r.get("status")))
        .collect())
}

#[derive(Debug, Clone)]
pub struct GymAccountInfo {
    pub gym_username: String,
    pub needs_attention: bool,
    pub status_message: Option<String>,
    pub last_login_at: Option<DateTime<Utc>>,
}

pub async fn gym_account(
    pool: &PgPool,
    user_id: i64,
) -> Result<Option<GymAccountInfo>, sqlx::Error> {
    let row = sqlx::query("SELECT gym_username, status, status_message, last_login_at FROM gym_accounts WHERE user_id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| GymAccountInfo {
        gym_username: r.get("gym_username"),
        needs_attention: r.get::<String, _>("status") != "ok",
        status_message: r.get("status_message"),
        last_login_at: r.get("last_login_at"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::{self, BookingStatus, NewPick, NewRule},
        planner::{Planned, Source},
    };
    use chrono::{Duration, Weekday};

    async fn user(pool: &PgPool, email: &str) -> i64 {
        db::insert_user(pool, email, "Test", "user").await.unwrap()
    }

    fn rule(name: &str) -> NewRule {
        NewRule {
            business_unit: 26,
            weekday: Weekday::Tue,
            start_time: NaiveTime::from_hms_opt(11, 0, 0).unwrap(),
            name_match: name.into(),
            allow_waiting_list: false,
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn session_lifecycle(pool: PgPool) {
        let uid = user(&pool, "a@example.com").await;
        let hash = b"hash-1".to_vec();
        create_session(&pool, uid, &hash, "csrf", Utc::now() + Duration::days(1))
            .await
            .unwrap();
        let u = session_user(&pool, &hash).await.unwrap().unwrap();
        assert_eq!(
            (u.user_id, u.csrf_token.as_str(), u.is_admin),
            (uid, "csrf", false)
        );
        assert!(session_user(&pool, b"other").await.unwrap().is_none());

        delete_session(&pool, &hash).await.unwrap();
        assert!(session_user(&pool, &hash).await.unwrap().is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn expired_sessions_and_inactive_users_do_not_authenticate(pool: PgPool) {
        let uid = user(&pool, "a@example.com").await;
        create_session(&pool, uid, b"old", "c", Utc::now() - Duration::seconds(1))
            .await
            .unwrap();
        assert!(session_user(&pool, b"old").await.unwrap().is_none());
        assert_eq!(delete_expired_sessions(&pool).await.unwrap(), 1);

        create_session(&pool, uid, b"live", "c", Utc::now() + Duration::days(1))
            .await
            .unwrap();
        sqlx::query("UPDATE users SET active = FALSE")
            .execute(&pool)
            .await
            .unwrap();
        assert!(session_user(&pool, b"live").await.unwrap().is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn delete_other_sessions_keeps_the_current_one(pool: PgPool) {
        let uid = user(&pool, "a@example.com").await;
        let later = Utc::now() + Duration::days(1);
        for h in [b"keep".as_slice(), b"drop1", b"drop2"] {
            create_session(&pool, uid, h, "c", later).await.unwrap();
        }
        delete_other_sessions(&pool, uid, b"keep").await.unwrap();
        assert!(session_user(&pool, b"keep").await.unwrap().is_some());
        assert!(session_user(&pool, b"drop1").await.unwrap().is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn login_row_needs_an_active_user_with_a_password(pool: PgPool) {
        let uid = user(&pool, "Alf@Example.com").await;
        assert!(
            login_row(&pool, "alf@example.com").await.unwrap().is_none(),
            "no password yet"
        );
        set_password(&pool, uid, "hash").await.unwrap();
        assert_eq!(
            login_row(&pool, "ALF@example.COM").await.unwrap(),
            Some((uid, "hash".into()))
        );
        sqlx::query("UPDATE users SET active = FALSE")
            .execute(&pool)
            .await
            .unwrap();
        assert!(login_row(&pool, "alf@example.com").await.unwrap().is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn invite_works_once(pool: PgPool) {
        let uid = user(&pool, "a@example.com").await;
        create_invite(&pool, uid, b"tok", Utc::now() + Duration::days(7))
            .await
            .unwrap();
        assert_eq!(
            invite_display_name(&pool, b"tok").await.unwrap().as_deref(),
            Some("Test")
        );
        assert_eq!(
            accept_invite(&pool, b"tok", "pw-hash").await.unwrap(),
            Some(uid)
        );
        assert_eq!(
            password_hash(&pool, uid).await.unwrap().as_deref(),
            Some("pw-hash")
        );
        assert_eq!(
            accept_invite(&pool, b"tok", "other").await.unwrap(),
            None,
            "second use"
        );
        assert!(invite_display_name(&pool, b"tok").await.unwrap().is_none());
        assert_eq!(
            password_hash(&pool, uid).await.unwrap().as_deref(),
            Some("pw-hash")
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn expired_or_unknown_invites_are_rejected(pool: PgPool) {
        let uid = user(&pool, "a@example.com").await;
        create_invite(&pool, uid, b"old", Utc::now() - Duration::seconds(1))
            .await
            .unwrap();
        assert_eq!(accept_invite(&pool, b"old", "h").await.unwrap(), None);
        assert_eq!(accept_invite(&pool, b"nope", "h").await.unwrap(), None);
        assert!(password_hash(&pool, uid).await.unwrap().is_none());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn rules_are_scoped_to_their_owner(pool: PgPool) {
        let (a, b) = (
            user(&pool, "a@example.com").await,
            user(&pool, "b@example.com").await,
        );
        let id = db::insert_rule(&pool, a, &rule("styrka")).await.unwrap();
        assert_eq!(list_rules(&pool, a).await.unwrap().len(), 1);
        assert!(list_rules(&pool, b).await.unwrap().is_empty());

        assert!(
            !set_rule_enabled(&pool, b, id, false).await.unwrap(),
            "other user cannot toggle"
        );
        assert!(
            !delete_rule(&pool, b, id).await.unwrap(),
            "other user cannot delete"
        );
        assert!(list_rules(&pool, a).await.unwrap()[0].enabled);

        assert!(set_rule_enabled(&pool, a, id, false).await.unwrap());
        assert!(!list_rules(&pool, a).await.unwrap()[0].enabled);
        assert!(delete_rule(&pool, a, id).await.unwrap());
        assert!(list_rules(&pool, a).await.unwrap().is_empty());
    }

    fn planned(class_id: i64) -> Planned {
        Planned {
            class_id,
            class_name: "Styrka".into(),
            business_unit: 26,
            starts_at: Utc::now() + Duration::days(2),
            opens_at: Utc::now() - Duration::days(1),
            allow_waiting_list: false,
            source: Source::Pick,
        }
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn pick_can_be_removed_until_it_has_been_attempted(pool: PgPool) {
        let (a, b) = (
            user(&pool, "a@example.com").await,
            user(&pool, "b@example.com").await,
        );
        let pick = |id| NewPick {
            business_unit: 26,
            gym_class_id: id,
            class_name: "Styrka".into(),
            class_start: Utc::now() + Duration::days(2),
            allow_waiting_list: false,
        };
        db::insert_pick(&pool, a, &pick(1)).await.unwrap();
        db::insert_pick(&pool, a, &pick(2)).await.unwrap();
        assert!(!delete_pick(&pool, b, 1).await.unwrap(), "other user");
        assert!(delete_pick(&pool, a, 1).await.unwrap());
        assert!(!delete_pick(&pool, a, 1).await.unwrap(), "already gone");

        db::claim_attempt(&pool, a, &planned(2)).await.unwrap();
        assert!(
            !delete_pick(&pool, a, 2).await.unwrap(),
            "already attempted"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn history_and_statuses_are_per_user_and_newest_first(pool: PgPool) {
        let (a, b) = (
            user(&pool, "a@example.com").await,
            user(&pool, "b@example.com").await,
        );
        for id in [1, 2] {
            db::claim_attempt(&pool, a, &planned(id)).await.unwrap();
            db::finish_attempt(&pool, a, id, BookingStatus::Booked, Some("booked"))
                .await
                .unwrap();
        }
        db::claim_attempt(&pool, b, &planned(3)).await.unwrap();

        let h = history(&pool, a, 10).await.unwrap();
        assert_eq!(h.len(), 2);
        assert!(h[0].attempted_at >= h[1].attempted_at);
        assert_eq!(history(&pool, a, 1).await.unwrap().len(), 1);

        let st = attempt_statuses(&pool, a, Utc::now()).await.unwrap();
        assert_eq!(st.get(&1).map(String::as_str), Some("booked"));
        assert!(!st.contains_key(&3));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn gym_account_info_reflects_flag(pool: PgPool) {
        let uid = user(&pool, "a@example.com").await;
        assert!(gym_account(&pool, uid).await.unwrap().is_none());
        db::upsert_gym_account(&pool, uid, "gym@example.com", b"enc")
            .await
            .unwrap();
        assert!(
            !gym_account(&pool, uid)
                .await
                .unwrap()
                .unwrap()
                .needs_attention
        );
        db::mark_needs_attention(&pool, uid, "bad password")
            .await
            .unwrap();
        let info = gym_account(&pool, uid).await.unwrap().unwrap();
        assert!(info.needs_attention);
        assert_eq!(info.status_message.as_deref(), Some("bad password"));
    }
}
```

- [ ] **Step 2: Create `src/web/mod.rs`** with this temporary content (Task 5 replaces it):

```rust
pub mod store;
```

- [ ] **Step 3: Replace `src/lib.rs`**

```rust
pub mod auth;
pub mod crypto;
pub mod db;
pub mod gym;
pub mod planner;
pub mod scheduler;
pub mod web;
```

- [ ] **Step 4: Run the tests**

Run: `cargo test --lib web::store`
Expected: `10 passed`.

- [ ] **Step 5: Commit**

```bash
git add src/web src/lib.rs
git commit -m "feat(web): add storage layer for sessions, invites, rules and history"
```

---

### Task 4: Class cache and view models

`views::build_days` is pure: it groups classes by Stockholm day and works out each class's status badge and which buttons to show.

**Files:**
- Create: `src/web/cache.rs`, `src/web/views.rs`
- Modify: `src/web/mod.rs`

- [ ] **Step 1: Create `src/web/cache.rs`**

```rust
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;

use crate::{
    gym::{GroupActivity, GymError},
    scheduler::GymApi,
};

const MAX_AGE: Duration = Duration::from_secs(60);
const HORIZON_DAYS: i64 = 15;

type Entry = (Instant, Arc<Vec<GroupActivity>>);

/// Class lists per location, kept for a minute and shared by all users.
#[derive(Default)]
pub struct ClassCache {
    entries: Mutex<HashMap<i64, Entry>>,
}

impl ClassCache {
    pub async fn get<G: GymApi>(
        &self,
        gym: &G,
        business_unit: i64,
    ) -> Result<Arc<Vec<GroupActivity>>, GymError> {
        if let Some((_, list)) = self
            .entries
            .lock()
            .unwrap()
            .get(&business_unit)
            .filter(|(at, _)| at.elapsed() < MAX_AGE)
        {
            return Ok(Arc::clone(list));
        }
        let now = Utc::now();
        let list = Arc::new(
            gym.list_classes(
                business_unit,
                now,
                now + chrono::Duration::days(HORIZON_DAYS),
            )
            .await?,
        );
        self.entries
            .lock()
            .unwrap()
            .insert(business_unit, (Instant::now(), Arc::clone(&list)));
        Ok(list)
    }
}
```

- [ ] **Step 2: Create `src/web/views.rs`** (includes the tests)

```rust
//! Turns database rows and class lists into what the templates show.
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::Europe::Stockholm;

use crate::{gym::GroupActivity, planner::Rule};

pub const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

#[derive(Debug, Clone, PartialEq)]
pub struct ClassRow {
    pub id: i64,
    pub time: String,
    pub name: String,
    pub instructor: String,
    pub spots: String,
    pub opens: String,
    pub status_label: &'static str,
    pub status_class: &'static str,
    pub can_pick: bool,
    pub can_unpick: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DayGroup {
    pub label: String,
    pub classes: Vec<ClassRow>,
}

fn attempt_badge(status: &str) -> (&'static str, &'static str) {
    match status {
        "booked" => ("Booked", "ok"),
        "already_booked" => ("Already booked", "ok"),
        "full" => ("Full", "bad"),
        "attempting" => ("Booking now", "wait"),
        _ => ("Failed", "bad"),
    }
}

fn opens_text(opens: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    match opens {
        None => "-".into(),
        Some(t) if t <= now => "Open now".into(),
        Some(t) => format!(
            "Opens {}",
            t.with_timezone(&Stockholm).format("%a %-d %b %H:%M")
        ),
    }
}

/// Classes starting within `days` days, grouped by local (Stockholm) day.
pub fn build_days(
    classes: &[GroupActivity],
    now: DateTime<Utc>,
    days: i64,
    picks: &HashSet<i64>,
    attempts: &HashMap<i64, String>,
    rules: &[Rule],
) -> Vec<DayGroup> {
    let limit = now + chrono::Duration::days(days);
    let mut sorted: Vec<&GroupActivity> = classes
        .iter()
        .filter(|c| c.duration.start > now && c.duration.start <= limit)
        .collect();
    sorted.sort_by_key(|c| (c.duration.start, c.id));

    let mut by_day: BTreeMap<NaiveDate, Vec<ClassRow>> = BTreeMap::new();
    for c in sorted {
        let local = c.duration.start.with_timezone(&Stockholm);
        let attempt = attempts.get(&c.id);
        let picked = picks.contains(&c.id);
        let by_rule = rules.iter().any(|r| r.matches(c));
        let (status_label, status_class) = match attempt {
            Some(s) => attempt_badge(s),
            None if c.cancelled => ("Cancelled", "bad"),
            None if picked => ("Picked", "plan"),
            None if by_rule => ("By rule", "plan"),
            None => ("", ""),
        };
        by_day
            .entry(local.date_naive())
            .or_default()
            .push(ClassRow {
                id: c.id,
                time: format!(
                    "{}-{}",
                    local.format("%H:%M"),
                    c.duration.end.with_timezone(&Stockholm).format("%H:%M")
                ),
                name: c.name.clone(),
                instructor: c
                    .instructors
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                spots: format!("{}/{}", c.slots.left_to_book, c.slots.total),
                opens: opens_text(c.bookable_earliest, now),
                status_label,
                status_class,
                can_pick: attempt.is_none() && !picked && !by_rule && !c.cancelled,
                can_unpick: attempt.is_none() && picked,
            });
    }
    by_day
        .into_iter()
        .map(|(date, classes)| DayGroup {
            label: date.format("%A %-d %B").to_string(),
            classes,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gym::model::{BusinessUnit, Instructor, Slots, TimeSpan};
    use chrono::{NaiveTime, Weekday};

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn class(id: i64, name: &str, start: &str) -> GroupActivity {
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
                id: 26,
                name: "x".into(),
            },
            bookable_earliest: Some(start - chrono::Duration::days(7)),
            bookable_latest: None,
            instructors: vec![
                Instructor {
                    name: "Anna".into(),
                },
                Instructor { name: "Bo".into() },
            ],
            slots: Slots {
                left_to_book: 2,
                total: 12,
                has_waiting_list: false,
            },
        }
    }

    const NOW: &str = "2026-11-30T12:00:00Z";

    fn days(
        classes: &[GroupActivity],
        picks: &[i64],
        attempts: &[(i64, &str)],
        rules: &[Rule],
    ) -> Vec<DayGroup> {
        build_days(
            classes,
            t(NOW),
            14,
            &picks.iter().copied().collect(),
            &attempts.iter().map(|(i, s)| (*i, s.to_string())).collect(),
            rules,
        )
    }

    #[test]
    fn groups_by_local_day_and_formats_times_in_stockholm() {
        // 23:30Z on 1 Dec is 00:30 on 2 Dec in Stockholm.
        let cs = [
            class(1, "Late", "2026-12-01T23:30:00Z"),
            class(2, "Early", "2026-12-01T07:30:00Z"),
        ];
        let d = days(&cs, &[], &[], &[]);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].label, "Tuesday 1 December");
        assert_eq!(d[0].classes[0].time, "08:30-09:30");
        assert_eq!(d[1].label, "Wednesday 2 December");
        assert_eq!(d[1].classes[0].time, "00:30-01:30");
        assert_eq!(d[0].classes[0].instructor, "Anna, Bo");
        assert_eq!(d[0].classes[0].spots, "2/12");
    }

    #[test]
    fn hides_past_classes_and_classes_beyond_the_range() {
        let cs = [
            class(1, "Past", "2026-11-30T11:00:00Z"),
            class(2, "Soon", "2026-12-01T10:00:00Z"),
            class(3, "Far", "2026-12-20T10:00:00Z"),
        ];
        let d = days(&cs, &[], &[], &[]);
        assert_eq!(
            d.iter()
                .flat_map(|g| &g.classes)
                .map(|c| c.id)
                .collect::<Vec<_>>(),
            vec![2]
        );
    }

    #[test]
    fn opens_text_says_open_now_or_gives_the_local_time() {
        let open = class(1, "A", "2026-12-03T10:00:00Z"); // opened 26 Nov
        let later = class(2, "B", "2026-12-14T10:00:00Z"); // opens 7 Dec 10:00Z = 11:00 local
        let d = days(&[open, later], &[], &[], &[]);
        assert_eq!(d[0].classes[0].opens, "Open now");
        assert_eq!(d[1].classes[0].opens, "Opens Mon 7 Dec 11:00");
    }

    #[test]
    fn status_precedence_and_buttons() {
        let rule = Rule {
            id: 1,
            business_unit: 26,
            weekday: Weekday::Wed,
            start_time: NaiveTime::from_hms_opt(11, 0, 0).unwrap(),
            name_match: "styrka".into(),
            allow_waiting_list: false,
        };
        let mut cancelled = class(5, "Zumba", "2026-12-04T10:00:00Z");
        cancelled.cancelled = true;
        let cs = [
            class(1, "Zumba", "2026-12-01T10:00:00Z"),  // nothing
            class(2, "Zumba", "2026-12-01T11:00:00Z"),  // picked
            class(3, "Styrka", "2026-12-02T10:00:00Z"), // by rule (Wed 11:00 local)
            class(4, "Zumba", "2026-12-03T10:00:00Z"),  // booked
            cancelled,
        ];
        let d = days(&cs, &[2], &[(4, "booked")], &[rule]);
        let row = |id| {
            d.iter()
                .flat_map(|g| &g.classes)
                .find(|c| c.id == id)
                .unwrap()
                .clone()
        };

        assert_eq!(
            (row(1).status_label, row(1).can_pick, row(1).can_unpick),
            ("", true, false)
        );
        assert_eq!(
            (row(2).status_label, row(2).can_pick, row(2).can_unpick),
            ("Picked", false, true)
        );
        assert_eq!(
            (row(3).status_label, row(3).can_pick, row(3).can_unpick),
            ("By rule", false, false)
        );
        assert_eq!(
            (row(4).status_label, row(4).can_pick, row(4).can_unpick),
            ("Booked", false, false)
        );
        assert_eq!((row(5).status_label, row(5).can_pick), ("Cancelled", false));
    }

    #[test]
    fn attempted_picks_cannot_be_removed() {
        let cs = [class(1, "Zumba", "2026-12-01T10:00:00Z")];
        let r = &days(&cs, &[1], &[(1, "full")], &[])[0].classes[0];
        assert_eq!(
            (r.status_label, r.status_class, r.can_unpick),
            ("Full", "bad", false)
        );
    }
}
```

- [ ] **Step 3: Replace `src/web/mod.rs`** (temporary again)

```rust
mod cache;
pub mod store;
mod views;
```

- [ ] **Step 4: Run the tests**

Run: `cargo test --lib views::`
Expected: `5 passed`. The build prints "never used" warnings until Task 5. That is expected.

- [ ] **Step 5: Commit**

```bash
git add src/web
git commit -m "feat(web): add class cache and view models"
```

---

### Task 5: Router, handlers, templates and tests

This is the largest task. The templates are plain HTML with askama's `{{ }}` and `{% %}` syntax. The stylesheet uses no inline styles, so the Content-Security-Policy can stay strict.

**Files:**
- Create: `src/web/pages.rs`, `src/web/tests.rs`, `templates/base.html`, `templates/error.html`, `templates/login.html`, `templates/invite.html`, `templates/classes.html`, `templates/rules.html`, `templates/history.html`, `templates/settings.html`, `static/app.css`
- Modify: `src/web/mod.rs`

- [ ] **Step 1: Create the templates**

`templates/base.html`:

```html
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}Medfit{% endblock %}</title>
<link rel="stylesheet" href="/static/app.css">
</head>
<body>
{% if let Some(s) = shell %}
<header>
  <nav>
    <a href="/" class="{% if s.active == "classes" %}on{% endif %}">Classes</a>
    <a href="/rules" class="{% if s.active == "rules" %}on{% endif %}">Rules</a>
    <a href="/history" class="{% if s.active == "history" %}on{% endif %}">History</a>
    <a href="/settings" class="{% if s.active == "settings" %}on{% endif %}">Settings</a>
  </nav>
  <form method="post" action="/logout" class="signout">
    <input type="hidden" name="csrf" value="{{ s.csrf }}">
    <span class="muted">{{ s.name }}</span>
    <button class="secondary">Sign out</button>
  </form>
</header>
{% endif %}
<main>
{% block content %}{% endblock %}
</main>
</body>
</html>
```

`templates/error.html`:

```html
{% extends "base.html" %}
{% block title %}{{ title }}{% endblock %}
{% block content %}
<h1>{{ title }}</h1>
<p>{{ message }}</p>
<p><a href="/">Back to the start</a></p>
{% endblock %}
```

`templates/login.html`:

```html
{% extends "base.html" %}
{% block title %}Sign in - Medfit{% endblock %}
{% block content %}
<h1>Medfit</h1>
{% if let Some(e) = error %}<p class="error">{{ e }}</p>{% endif %}
<form method="post" action="/login" class="card">
  <label>Email <input type="email" name="email" autocomplete="username" required autofocus></label>
  <label>Password <input type="password" name="password" autocomplete="current-password" required></label>
  <button>Sign in</button>
</form>
{% endblock %}
```

`templates/invite.html`:

```html
{% extends "base.html" %}
{% block title %}Welcome - Medfit{% endblock %}
{% block content %}
<h1>Welcome, {{ name }}</h1>
<p>Choose a password for your Medfit account. Use at least 12 characters.</p>
{% if let Some(e) = error %}<p class="error">{{ e }}</p>{% endif %}
<form method="post" action="/invite/{{ token }}" class="card">
  <label>Password <input type="password" name="password" autocomplete="new-password" minlength="12" required autofocus></label>
  <label>Repeat password <input type="password" name="confirm" autocomplete="new-password" minlength="12" required></label>
  <button>Save password</button>
</form>
{% endblock %}
```

`templates/classes.html`:

```html
{% extends "base.html" %}
{% block title %}Classes - Medfit{% endblock %}
{% block content %}
<h1>Classes</h1>
<div class="tabs">
{% for l in locations %}<a href="/?bu={{ l.value }}" class="{% if l.selected %}on{% endif %}">{{ l.label }}</a>{% endfor %}
</div>
{% if let Some(n) = notice %}<p class="notice">{{ n }}</p>{% endif %}
{% if let Some(e) = error %}<p class="error">{{ e }}</p>{% endif %}
{% for day in days %}
<h2>{{ day.label }}</h2>
<ul class="list">
{% for c in day.classes %}
  <li>
    <div class="row">
      <span class="time">{{ c.time }}</span>
      <strong>{{ c.name }}</strong>
      {% if !c.instructor.is_empty() %}<span class="muted">{{ c.instructor }}</span>{% endif %}
    </div>
    <div class="row meta">
      <span>{{ c.spots }} spots left</span>
      <span>{{ c.opens }}</span>
      {% if !c.status_label.is_empty() %}<span class="badge {{ c.status_class }}">{{ c.status_label }}</span>{% endif %}
    </div>
    {% if c.can_pick %}
    <form method="post" action="/picks" class="inline">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <input type="hidden" name="class_id" value="{{ c.id }}">
      <input type="hidden" name="business_unit" value="{{ bu }}">
      <label class="check"><input type="checkbox" name="waiting_list" value="1"> waiting list</label>
      <button>Book automatically</button>
    </form>
    {% endif %}
    {% if c.can_unpick %}
    <form method="post" action="/picks/{{ c.id }}/delete" class="inline">
      <input type="hidden" name="csrf" value="{{ csrf }}">
      <input type="hidden" name="business_unit" value="{{ bu }}">
      <button class="secondary">Remove</button>
    </form>
    {% endif %}
  </li>
{% endfor %}
</ul>
{% else %}
<p class="muted">No classes found.</p>
{% endfor %}
{% endblock %}
```

`templates/rules.html`:

```html
{% extends "base.html" %}
{% block title %}Rules - Medfit{% endblock %}
{% block content %}
<h1>Rules</h1>
<p class="muted">A rule books every matching class as soon as booking opens.</p>
{% if let Some(n) = notice %}<p class="notice">{{ n }}</p>{% endif %}
{% if let Some(e) = error %}<p class="error">{{ e }}</p>{% endif %}
<ul class="list">
{% for r in rules %}
  <li>
    <div class="row">
      <strong>{{ r.weekday }} {{ r.time }}</strong>
      <span>{{ r.location }}</span>
      <span>name contains "{{ r.name_match }}"</span>
      {% if r.waiting_list %}<span class="badge plan">waiting list</span>{% endif %}
      {% if !r.enabled %}<span class="badge bad">paused</span>{% endif %}
    </div>
    <div class="row">
      <form method="post" action="/rules/{{ r.id }}/toggle" class="inline">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <input type="hidden" name="enabled" value="{% if r.enabled %}false{% else %}true{% endif %}">
        <button class="secondary">{% if r.enabled %}Pause{% else %}Resume{% endif %}</button>
      </form>
      <form method="post" action="/rules/{{ r.id }}/delete" class="inline">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <button class="secondary">Delete</button>
      </form>
    </div>
  </li>
{% else %}
  <li class="muted">No rules yet.</li>
{% endfor %}
</ul>
<h2>Add a rule</h2>
<form method="post" action="/rules" class="card">
  <input type="hidden" name="csrf" value="{{ csrf }}">
  <label>Location
    <select name="business_unit">{% for l in locations %}<option value="{{ l.value }}">{{ l.label }}</option>{% endfor %}</select>
  </label>
  <label>Weekday
    <select name="weekday">{% for d in weekdays %}<option value="{{ d.value }}">{{ d.label }}</option>{% endfor %}</select>
  </label>
  <label>Start time (Stockholm time) <input type="time" name="time" required></label>
  <label>Class name contains <input type="text" name="name_match" maxlength="60" required></label>
  <label class="check"><input type="checkbox" name="waiting_list" value="1"> Use the waiting list if the class is full</label>
  <button>Add rule</button>
</form>
{% endblock %}
```

`templates/history.html`:

```html
{% extends "base.html" %}
{% block title %}History - Medfit{% endblock %}
{% block content %}
<h1>History</h1>
<ul class="list">
{% for r in rows %}
  <li>
    <div class="row">
      <strong>{{ r.class_name }}</strong>
      <span>{{ r.class_time }}</span>
      <span class="muted">{{ r.location }}</span>
    </div>
    <div class="row meta">
      <span class="badge {{ r.status_class }}">{{ r.status }}</span>
      <span>via {{ r.source }}</span>
      <span>tried {{ r.attempted }}</span>
    </div>
    {% if !r.message.is_empty() %}<div class="muted">{{ r.message }}</div>{% endif %}
  </li>
{% else %}
  <li class="muted">Nothing has been booked yet.</li>
{% endfor %}
</ul>
{% endblock %}
```

`templates/settings.html`:

```html
{% extends "base.html" %}
{% block title %}Settings - Medfit{% endblock %}
{% block content %}
<h1>Settings</h1>
{% if let Some(n) = notice %}<p class="notice">{{ n }}</p>{% endif %}
{% if let Some(e) = error %}<p class="error">{{ e }}</p>{% endif %}

<h2>Gym login</h2>
{% if let Some(g) = gym %}
  <p>Saved login: <strong>{{ g.username }}</strong>. Last used: {{ g.last_login }}.</p>
  {% if g.needs_attention %}<p class="error">The gym rejected this login ({{ g.message }}). Bookings are paused until you save a working one.</p>{% endif %}
{% else %}
  <p class="error">No gym login saved yet. Nothing can be booked until you add one.</p>
{% endif %}
<form method="post" action="/settings/gym" class="card">
  <input type="hidden" name="csrf" value="{{ csrf }}">
  <label>Gym email <input type="email" name="gym_username" autocomplete="off" required></label>
  <label>Gym password <input type="password" name="gym_password" autocomplete="off" required></label>
  <button>Check and save</button>
</form>

<h2>App password</h2>
<p class="muted">Signed in as {{ email }}.</p>
<form method="post" action="/settings/password" class="card">
  <input type="hidden" name="csrf" value="{{ csrf }}">
  <label>Current password <input type="password" name="current" autocomplete="current-password" required></label>
  <label>New password <input type="password" name="new" autocomplete="new-password" minlength="12" required></label>
  <label>Repeat new password <input type="password" name="confirm" autocomplete="new-password" minlength="12" required></label>
  <button>Change password</button>
</form>
{% endblock %}
```

- [ ] **Step 2: Create `static/app.css`**

```css
:root { color-scheme: light dark; --bg: #fff; --fg: #1b1b1f; --muted: #6b6b76; --line: #e2e2e8; --accent: #0b6bcb; --ok: #1a7f37; --bad: #c0362c; --plan: #8a5a00; }
@media (prefers-color-scheme: dark) { :root { --bg: #16161a; --fg: #ececf1; --muted: #9a9aa6; --line: #2b2b33; --accent: #4c9aff; --ok: #4cc269; --bad: #ff7b72; --plan: #e3b341; } }
* { box-sizing: border-box; }
body { margin: 0; font: 16px/1.45 system-ui, sans-serif; background: var(--bg); color: var(--fg); }
main { max-width: 42rem; margin: 0 auto; padding: 1rem; }
h1 { font-size: 1.5rem; margin: .5rem 0 1rem; }
h2 { font-size: 1.05rem; margin: 1.5rem 0 .5rem; }
a { color: var(--accent); }
header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .5rem; padding: .5rem 1rem; border-bottom: 1px solid var(--line); }
nav { display: flex; gap: .25rem; }
nav a, .tabs a { padding: .4rem .7rem; border-radius: .5rem; text-decoration: none; color: var(--fg); }
nav a.on, .tabs a.on { background: var(--accent); color: #fff; }
.tabs { display: flex; gap: .25rem; margin-bottom: 1rem; }
.signout { display: flex; align-items: center; gap: .5rem; margin: 0; }
.muted { color: var(--muted); }
.notice, .error { padding: .6rem .8rem; border-radius: .5rem; margin: .5rem 0; }
.notice { background: color-mix(in srgb, var(--ok) 15%, transparent); }
.error { background: color-mix(in srgb, var(--bad) 15%, transparent); }
.list { list-style: none; margin: 0; padding: 0; }
.list li { padding: .7rem 0; border-bottom: 1px solid var(--line); }
.row { display: flex; flex-wrap: wrap; align-items: baseline; gap: .2rem .8rem; }
.meta { color: var(--muted); font-size: .9rem; }
.time { font-variant-numeric: tabular-nums; color: var(--muted); }
.badge { padding: .05rem .5rem; border-radius: 1rem; font-size: .8rem; border: 1px solid currentColor; }
.badge.ok { color: var(--ok); } .badge.bad { color: var(--bad); } .badge.plan, .badge.wait { color: var(--plan); }
form.inline { display: inline-flex; align-items: center; gap: .6rem; margin: .4rem .6rem 0 0; }
.card { display: grid; gap: .8rem; padding: 1rem; border: 1px solid var(--line); border-radius: .75rem; max-width: 26rem; }
label { display: grid; gap: .25rem; font-size: .9rem; }
label.check { display: flex; align-items: center; gap: .4rem; }
input, select, button { font: inherit; padding: .5rem .6rem; border-radius: .5rem; border: 1px solid var(--line); background: var(--bg); color: var(--fg); }
input[type=checkbox] { padding: 0; }
button { background: var(--accent); color: #fff; border-color: var(--accent); cursor: pointer; }
button.secondary { background: transparent; color: var(--fg); border-color: var(--line); }
```

- [ ] **Step 3: Create `src/web/pages.rs`**

```rust
//! Request handlers and the page templates they fill in.
use std::{collections::HashSet, sync::Arc};

use askama::Template;
use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
};
use chrono::{NaiveTime, Utc};
use chrono_tz::Europe::Stockholm;
use serde::Deserialize;

use super::{
    AppState, AuthUser, LOCATIONS, client_ip, session_cookie, store,
    views::{self, DayGroup, WEEKDAYS},
};
use crate::{
    auth,
    db::{self, NewPick, NewRule},
    gym::GymError,
    scheduler::GymApi,
};

type St<G> = State<Arc<AppState<G>>>;

const MAX_RULES_PER_USER: usize = 50;

// ---------------------------------------------------------------- templates

pub struct Shell {
    pub name: String,
    pub csrf: String,
    pub active: &'static str,
}

pub struct Opt {
    pub value: i64,
    pub label: &'static str,
    pub selected: bool,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage {
    shell: Option<Shell>,
    title: &'static str,
    message: String,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    shell: Option<Shell>,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "invite.html")]
struct InvitePage {
    shell: Option<Shell>,
    name: String,
    token: String,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "classes.html")]
struct ClassesPage {
    shell: Option<Shell>,
    csrf: String,
    bu: i64,
    locations: Vec<Opt>,
    days: Vec<DayGroup>,
    notice: Option<&'static str>,
    error: Option<String>,
}

pub struct RuleView {
    pub id: i64,
    pub location: &'static str,
    pub weekday: &'static str,
    pub time: String,
    pub name_match: String,
    pub waiting_list: bool,
    pub enabled: bool,
}

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesPage {
    shell: Option<Shell>,
    csrf: String,
    rules: Vec<RuleView>,
    locations: Vec<Opt>,
    weekdays: Vec<Opt>,
    notice: Option<&'static str>,
    error: Option<String>,
}

pub struct HistoryView {
    pub class_name: String,
    pub class_time: String,
    pub location: &'static str,
    pub source: String,
    pub status: String,
    pub status_class: &'static str,
    pub message: String,
    pub attempted: String,
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryPage {
    shell: Option<Shell>,
    rows: Vec<HistoryView>,
}

pub struct GymView {
    pub username: String,
    pub needs_attention: bool,
    pub message: String,
    pub last_login: String,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    shell: Option<Shell>,
    csrf: String,
    email: String,
    gym: Option<GymView>,
    notice: Option<&'static str>,
    error: Option<String>,
}

// ------------------------------------------------------------------- errors

pub enum AppError {
    Internal,
    GymUnavailable,
    Forbidden,
    TooManyAttempts,
    NotFound(&'static str),
    BadRequest(String),
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        tracing::error!("database error: {e}");
        AppError::Internal
    }
}

impl From<GymError> for AppError {
    fn from(e: GymError) -> Self {
        tracing::warn!("gym error: {e}");
        AppError::GymUnavailable
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, title, message) = match self {
            AppError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong",
                "Please try again.".to_string(),
            ),
            AppError::GymUnavailable => (
                StatusCode::BAD_GATEWAY,
                "The gym is not answering",
                "Could not reach the gym. Please try again in a minute.".to_string(),
            ),
            AppError::Forbidden => (
                StatusCode::FORBIDDEN,
                "Not allowed",
                "The form has expired. Go back, reload the page and try again.".to_string(),
            ),
            AppError::TooManyAttempts => (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts",
                "Too many failed logins. Wait 15 minutes and try again.".to_string(),
            ),
            AppError::NotFound(m) => (StatusCode::NOT_FOUND, "Not found", m.to_string()),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "Can't do that", m),
        };
        render_status(
            status,
            ErrorPage {
                shell: None,
                title,
                message,
            },
        )
    }
}

fn render_status<T: Template>(status: StatusCode, page: T) -> Response {
    match page.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(e) => {
            tracing::error!("template error: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response()
        }
    }
}

fn render<T: Template>(page: T) -> Response {
    render_status(StatusCode::OK, page)
}

// ------------------------------------------------------------------ helpers

fn shell(auth: &AuthUser, active: &'static str) -> Option<Shell> {
    Some(Shell {
        name: auth.user.display_name.clone(),
        csrf: auth.user.csrf_token.clone(),
        active,
    })
}

fn check_csrf(auth: &AuthUser, token: &str) -> Result<(), AppError> {
    if auth::constant_time_eq(&auth.user.csrf_token, token) {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

fn location_name(id: i64) -> &'static str {
    LOCATIONS
        .iter()
        .find(|(i, _)| *i == id)
        .map_or("Unknown", |(_, n)| n)
}

fn valid_location(id: i64) -> bool {
    LOCATIONS.iter().any(|(i, _)| *i == id)
}

fn location_options(selected: i64) -> Vec<Opt> {
    LOCATIONS
        .iter()
        .map(|&(value, label)| Opt {
            value,
            label,
            selected: value == selected,
        })
        .collect()
}

fn notice_text(code: Option<&str>) -> Option<&'static str> {
    Some(match code? {
        "picked" => "Added. It will be booked as soon as booking opens.",
        "unpicked" => "Removed.",
        "added" => "Rule added.",
        "updated" => "Rule updated.",
        "removed" => "Rule removed.",
        "password" => "Password changed.",
        "gym" => "Gym login saved.",
        "welcome" => "Welcome! Enter your gym login below so bookings can be made.",
        _ => return None,
    })
}

async fn hash_blocking(password: String) -> String {
    tokio::task::spawn_blocking(move || auth::hash_password(&password))
        .await
        .expect("hash task")
}

async fn verify_blocking(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || auth::verify_password(&password, &hash))
        .await
        .expect("verify task")
}

/// Create a session and return the `Set-Cookie` header value for it.
async fn start_session<G: GymApi>(st: &AppState<G>, user_id: i64) -> Result<String, sqlx::Error> {
    let token = auth::random_token();
    let csrf = auth::random_token();
    store::create_session(
        &st.pool,
        user_id,
        &auth::hash_token(&token),
        &csrf,
        Utc::now() + st.cfg.session_ttl,
    )
    .await?;
    // Housekeeping: expired sessions are removed whenever someone signs in.
    store::delete_expired_sessions(&st.pool).await?;
    Ok(session_cookie(
        &token,
        st.cfg.session_ttl.num_seconds(),
        st.cfg.cookie_secure,
    ))
}

fn redirect_with_cookie(to: &str, cookie: String) -> Response {
    (
        AppendHeaders([(header::SET_COOKIE, cookie)]),
        Redirect::to(to),
    )
        .into_response()
}

// ------------------------------------------------------------ public routes

pub async fn healthz<G: GymApi>(State(st): St<G>) -> Response {
    match sqlx::query("SELECT 1").execute(&st.pool).await {
        Ok(_) => (StatusCode::OK, "ok").into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response(),
    }
}

pub async fn stylesheet() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        include_str!("../../static/app.css"),
    )
}

pub async fn login_page() -> Response {
    render(LoginPage {
        shell: None,
        error: None,
    })
}

#[derive(Deserialize)]
pub struct LoginForm {
    email: String,
    password: String,
}

pub async fn login<G: GymApi>(
    State(st): St<G>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Result<Response, AppError> {
    let email = f.email.trim().to_lowercase();
    let ip_key = format!("ip:{}", client_ip(&headers));
    let email_key = format!("email:{email}");
    if !st.limiter.allowed(&ip_key) || !st.limiter.allowed(&email_key) {
        return Err(AppError::TooManyAttempts);
    }

    let row = store::login_row(&st.pool, &email).await?;
    // Unknown emails are checked against a dummy hash so they take as long as wrong passwords.
    let (user_id, hash) = match row {
        Some((id, hash)) => (Some(id), hash),
        None => (None, auth::dummy_hash().to_owned()),
    };
    let password_ok = verify_blocking(f.password, hash).await;
    match user_id {
        Some(id) if password_ok => {
            st.limiter.clear(&email_key);
            let cookie = start_session(&st, id).await?;
            Ok(redirect_with_cookie("/", cookie))
        }
        _ => {
            st.limiter.record_failure(&ip_key);
            st.limiter.record_failure(&email_key);
            Ok(render_status(
                StatusCode::UNAUTHORIZED,
                LoginPage {
                    shell: None,
                    error: Some("Wrong email or password.".into()),
                },
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

pub async fn logout<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    store::delete_session(&st.pool, &auth.token_hash).await?;
    Ok(redirect_with_cookie(
        "/login",
        session_cookie("", 0, st.cfg.cookie_secure),
    ))
}

pub async fn invite_page<G: GymApi>(
    State(st): St<G>,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let name = store::invite_display_name(&st.pool, &auth::hash_token(&token))
        .await?
        .ok_or(AppError::NotFound(
            "This invite link is not valid or has expired.",
        ))?;
    Ok(render(InvitePage {
        shell: None,
        name,
        token,
        error: None,
    }))
}

#[derive(Deserialize)]
pub struct InviteForm {
    password: String,
    confirm: String,
}

pub async fn accept_invite<G: GymApi>(
    State(st): St<G>,
    Path(token): Path<String>,
    Form(f): Form<InviteForm>,
) -> Result<Response, AppError> {
    let token_hash = auth::hash_token(&token);
    let name = store::invite_display_name(&st.pool, &token_hash)
        .await?
        .ok_or(AppError::NotFound(
            "This invite link is not valid or has expired.",
        ))?;
    let problem = if f.password != f.confirm {
        Some("The two passwords are not the same.".to_string())
    } else {
        auth::check_new_password(&f.password)
            .err()
            .map(str::to_string)
    };
    if let Some(error) = problem {
        return Ok(render_status(
            StatusCode::BAD_REQUEST,
            InvitePage {
                shell: None,
                name,
                token,
                error: Some(error),
            },
        ));
    }
    let hash = hash_blocking(f.password).await;
    let user_id = store::accept_invite(&st.pool, &token_hash, &hash)
        .await?
        .ok_or(AppError::NotFound(
            "This invite link is not valid or has expired.",
        ))?;
    let cookie = start_session(&st, user_id).await?;
    Ok(redirect_with_cookie("/settings?notice=welcome", cookie))
}

// ------------------------------------------------------------------ classes

#[derive(Deserialize)]
pub struct ClassesQuery {
    bu: Option<i64>,
    notice: Option<String>,
}

pub async fn classes<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Query(q): Query<ClassesQuery>,
) -> Result<Response, AppError> {
    let bu =
        q.bu.filter(|b| valid_location(*b))
            .unwrap_or(LOCATIONS[0].0);
    let uid = auth.user.user_id;
    let now = Utc::now();

    let (list, error) = match st.classes.get(&*st.gym, bu).await {
        Ok(list) => (list, None),
        Err(e) => {
            tracing::warn!("could not load classes: {e}");
            (
                Arc::new(Vec::new()),
                Some("Could not load classes from the gym. Try again in a minute.".to_string()),
            )
        }
    };
    let picks: HashSet<i64> = db::picks_for(&st.pool, uid)
        .await?
        .into_iter()
        .filter(|p| p.business_unit == bu)
        .map(|p| p.gym_class_id)
        .collect();
    let attempts = store::attempt_statuses(&st.pool, uid, now - chrono::Duration::days(1)).await?;
    let rules = db::rules_for(&st.pool, uid).await?;

    Ok(render(ClassesPage {
        shell: shell(&auth, "classes"),
        csrf: auth.user.csrf_token.clone(),
        bu,
        locations: location_options(bu),
        days: views::build_days(&list, now, 14, &picks, &attempts, &rules),
        notice: notice_text(q.notice.as_deref()),
        error,
    }))
}

#[derive(Deserialize)]
pub struct PickForm {
    csrf: String,
    class_id: i64,
    business_unit: i64,
    waiting_list: Option<String>,
}

pub async fn add_pick<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<PickForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    if !valid_location(f.business_unit) {
        return Err(AppError::BadRequest("Unknown location.".into()));
    }
    // Name and start time come from the gym's own list, never from the form.
    let list = st.classes.get(&*st.gym, f.business_unit).await?;
    let class = list
        .iter()
        .find(|c| c.id == f.class_id)
        .filter(|c| !c.cancelled && c.duration.start > Utc::now())
        .ok_or_else(|| AppError::BadRequest("That class can't be booked.".into()))?;
    db::insert_pick(
        &st.pool,
        auth.user.user_id,
        &NewPick {
            business_unit: f.business_unit,
            gym_class_id: class.id,
            class_name: class.name.clone(),
            class_start: class.duration.start,
            allow_waiting_list: f.waiting_list.is_some(),
        },
    )
    .await?;
    Ok(Redirect::to(&format!("/?bu={}&notice=picked", f.business_unit)).into_response())
}

#[derive(Deserialize)]
pub struct UnpickForm {
    csrf: String,
    business_unit: i64,
}

pub async fn remove_pick<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Path(class_id): Path<i64>,
    Form(f): Form<UnpickForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    store::delete_pick(&st.pool, auth.user.user_id, class_id).await?;
    Ok(Redirect::to(&format!("/?bu={}&notice=unpicked", f.business_unit)).into_response())
}

// -------------------------------------------------------------------- rules

async fn rules_page<G: GymApi>(
    st: &AppState<G>,
    auth: &AuthUser,
    status: StatusCode,
    notice: Option<&'static str>,
    error: Option<String>,
) -> Result<Response, AppError> {
    let rules = store::list_rules(&st.pool, auth.user.user_id)
        .await?
        .into_iter()
        .map(|r| RuleView {
            id: r.id,
            location: location_name(r.business_unit),
            weekday: WEEKDAYS
                .get((r.weekday - 1) as usize)
                .copied()
                .unwrap_or("?"),
            time: r.start_time.format("%H:%M").to_string(),
            name_match: r.name_match,
            waiting_list: r.allow_waiting_list,
            enabled: r.enabled,
        })
        .collect();
    let weekdays = WEEKDAYS
        .iter()
        .enumerate()
        .map(|(i, label)| Opt {
            value: i as i64 + 1,
            label,
            selected: false,
        })
        .collect();
    Ok(render_status(
        status,
        RulesPage {
            shell: shell(auth, "rules"),
            csrf: auth.user.csrf_token.clone(),
            rules,
            locations: location_options(0),
            weekdays,
            notice,
            error,
        },
    ))
}

#[derive(Deserialize)]
pub struct NoticeQuery {
    notice: Option<String>,
}

pub async fn rules<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Query(q): Query<NoticeQuery>,
) -> Result<Response, AppError> {
    rules_page(
        &st,
        &auth,
        StatusCode::OK,
        notice_text(q.notice.as_deref()),
        None,
    )
    .await
}

#[derive(Deserialize)]
pub struct RuleForm {
    csrf: String,
    business_unit: i64,
    weekday: i64,
    time: String,
    name_match: String,
    waiting_list: Option<String>,
}

pub async fn add_rule<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<RuleForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    let uid = auth.user.user_id;
    let name_match = f.name_match.trim().to_string();
    let invalid = |msg: &str| {
        rules_page(
            &st,
            &auth,
            StatusCode::BAD_REQUEST,
            None,
            Some(msg.to_string()),
        )
    };

    if !valid_location(f.business_unit) {
        return invalid("Choose a location.").await;
    }
    let Some(weekday) = u8::try_from(f.weekday - 1)
        .ok()
        .and_then(|n| chrono::Weekday::try_from(n).ok())
    else {
        return invalid("Choose a weekday.").await;
    };
    let Ok(start_time) = NaiveTime::parse_from_str(f.time.trim(), "%H:%M") else {
        return invalid("Enter the start time as HH:MM, for example 11:00.").await;
    };
    if name_match.is_empty() || name_match.chars().count() > 60 {
        return invalid("Enter part of the class name (1-60 characters).").await;
    }
    if store::list_rules(&st.pool, uid).await?.len() >= MAX_RULES_PER_USER {
        return invalid("You have reached the limit of 50 rules.").await;
    }
    db::insert_rule(
        &st.pool,
        uid,
        &NewRule {
            business_unit: f.business_unit,
            weekday,
            start_time,
            name_match,
            allow_waiting_list: f.waiting_list.is_some(),
        },
    )
    .await?;
    Ok(Redirect::to("/rules?notice=added").into_response())
}

#[derive(Deserialize)]
pub struct ToggleForm {
    csrf: String,
    enabled: bool,
}

pub async fn toggle_rule<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Form(f): Form<ToggleForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    if !store::set_rule_enabled(&st.pool, auth.user.user_id, id, f.enabled).await? {
        return Err(AppError::NotFound("No such rule."));
    }
    Ok(Redirect::to("/rules?notice=updated").into_response())
}

pub async fn delete_rule<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    if !store::delete_rule(&st.pool, auth.user.user_id, id).await? {
        return Err(AppError::NotFound("No such rule."));
    }
    Ok(Redirect::to("/rules?notice=removed").into_response())
}

// ------------------------------------------------------------------ history

pub async fn history<G: GymApi>(State(st): St<G>, auth: AuthUser) -> Result<Response, AppError> {
    let local = |t: chrono::DateTime<Utc>| {
        t.with_timezone(&Stockholm)
            .format("%a %-d %b %H:%M")
            .to_string()
    };
    let rows = store::history(&st.pool, auth.user.user_id, 100)
        .await?
        .into_iter()
        .map(|r| HistoryView {
            class_time: local(r.class_start),
            location: location_name(r.business_unit),
            status_class: match r.status.as_str() {
                "booked" | "already_booked" => "ok",
                "attempting" => "wait",
                _ => "bad",
            },
            status: r.status.replace('_', " "),
            source: r.source,
            message: r.message.unwrap_or_default(),
            attempted: local(r.attempted_at),
            class_name: r.class_name,
        })
        .collect();
    Ok(render(HistoryPage {
        shell: shell(&auth, "history"),
        rows,
    }))
}

// ----------------------------------------------------------------- settings

async fn settings_page<G: GymApi>(
    st: &AppState<G>,
    auth: &AuthUser,
    status: StatusCode,
    notice: Option<&'static str>,
    error: Option<String>,
) -> Result<Response, AppError> {
    let gym = store::gym_account(&st.pool, auth.user.user_id)
        .await?
        .map(|g| GymView {
            username: g.gym_username,
            needs_attention: g.needs_attention,
            message: g.status_message.unwrap_or_default(),
            last_login: g.last_login_at.map_or("never".into(), |t| {
                t.with_timezone(&Stockholm)
                    .format("%a %-d %b %H:%M")
                    .to_string()
            }),
        });
    Ok(render_status(
        status,
        SettingsPage {
            shell: shell(auth, "settings"),
            csrf: auth.user.csrf_token.clone(),
            email: auth.user.email.clone(),
            gym,
            notice,
            error,
        },
    ))
}

pub async fn settings<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Query(q): Query<NoticeQuery>,
) -> Result<Response, AppError> {
    settings_page(
        &st,
        &auth,
        StatusCode::OK,
        notice_text(q.notice.as_deref()),
        None,
    )
    .await
}

#[derive(Deserialize)]
pub struct PasswordForm {
    csrf: String,
    current: String,
    new: String,
    confirm: String,
}

pub async fn change_password<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<PasswordForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    let uid = auth.user.user_id;
    let stored = store::password_hash(&st.pool, uid)
        .await?
        .unwrap_or_default();
    let problem = if !verify_blocking(f.current, stored).await {
        Some("The current password is wrong.".to_string())
    } else if f.new != f.confirm {
        Some("The two new passwords are not the same.".to_string())
    } else {
        auth::check_new_password(&f.new).err().map(str::to_string)
    };
    if let Some(error) = problem {
        return settings_page(&st, &auth, StatusCode::BAD_REQUEST, None, Some(error)).await;
    }
    store::set_password(&st.pool, uid, &hash_blocking(f.new).await).await?;
    // Anyone holding an older session is signed out.
    store::delete_other_sessions(&st.pool, uid, &auth.token_hash).await?;
    Ok(Redirect::to("/settings?notice=password").into_response())
}

#[derive(Deserialize)]
pub struct GymLoginForm {
    csrf: String,
    gym_username: String,
    gym_password: String,
}

pub async fn save_gym_login<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<GymLoginForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    let username = f.gym_username.trim().to_string();
    if username.is_empty() || f.gym_password.is_empty() {
        return settings_page(
            &st,
            &auth,
            StatusCode::BAD_REQUEST,
            None,
            Some("Enter both the gym email and password.".into()),
        )
        .await;
    }
    // Try the login once, so a typo is caught here and does not flag the account later.
    match st.gym.login(&username, &f.gym_password).await {
        Ok(_) => {}
        Err(GymError::Api { status, .. }) if (400..500).contains(&status) => {
            return settings_page(
                &st,
                &auth,
                StatusCode::BAD_REQUEST,
                None,
                Some("The gym did not accept that login. Nothing was saved.".into()),
            )
            .await;
        }
        Err(e) => return Err(e.into()),
    }
    db::upsert_gym_account(
        &st.pool,
        auth.user.user_id,
        &username,
        &st.cipher.encrypt(&f.gym_password),
    )
    .await?;
    Ok(Redirect::to("/settings?notice=gym").into_response())
}
```

- [ ] **Step 4: Replace `src/web/mod.rs`** with the final version

```rust
//! Web interface: server-rendered pages where users manage their rules and
//! picks and see what the scheduler did.
mod cache;
mod pages;
pub mod store;
mod views;

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::FromRequestParts,
    http::{HeaderMap, HeaderValue, header, request::Parts},
    middleware,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use sqlx::PgPool;

use crate::{auth::RateLimiter, crypto::Cipher, scheduler::GymApi};
use store::SessionUser;

/// The gym locations users can book at: (business unit id, name).
pub const LOCATIONS: [(i64, &str); 2] = [(26, "Flemingsberg"), (165, "Farsta")];
pub const SESSION_COOKIE: &str = "medfit_session";

#[derive(Debug, Clone)]
pub struct WebConfig {
    /// Mark the session cookie `Secure`. Turn off only for plain-HTTP testing.
    pub cookie_secure: bool,
    pub session_ttl: chrono::Duration,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            cookie_secure: true,
            session_ttl: chrono::Duration::days(14),
        }
    }
}

pub struct AppState<G: GymApi> {
    pub pool: PgPool,
    pub gym: Arc<G>,
    pub cipher: Cipher,
    pub cfg: WebConfig,
    pub(crate) limiter: RateLimiter,
    pub(crate) classes: cache::ClassCache,
}

impl<G: GymApi> AppState<G> {
    pub fn new(pool: PgPool, gym: Arc<G>, cipher: Cipher, cfg: WebConfig) -> Arc<Self> {
        // Prepare the hash used for unknown emails now, so the first failed login is not slower.
        let _ = crate::auth::dummy_hash();
        Arc::new(Self {
            pool,
            gym,
            cipher,
            cfg,
            limiter: RateLimiter::new(5, Duration::from_secs(15 * 60)),
            classes: cache::ClassCache::default(),
        })
    }
}

/// `Set-Cookie` value for a session (or, with `max_age` 0, to clear it).
pub(crate) fn session_cookie(value: &str, max_age_secs: i64, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}{}",
        if secure { "; Secure" } else { "" }
    )
}

pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// The caller's address as reported by the proxy in front of the app.
pub(crate) fn client_ip(headers: &HeaderMap) -> String {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    };
    get("cf-connecting-ip")
        .or_else(|| {
            get("x-forwarded-for")
                .and_then(|v| v.split(',').next())
                .map(str::trim)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_owned()
}

/// A signed-in user, found from the session cookie. Requests without a valid
/// session are redirected to the login page.
pub struct AuthUser {
    pub user: SessionUser,
    pub token_hash: Vec<u8>,
}

impl<G: GymApi> FromRequestParts<Arc<AppState<G>>> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState<G>>,
    ) -> Result<Self, Self::Rejection> {
        let login = || Redirect::to("/login").into_response();
        let token = cookie_value(&parts.headers, SESSION_COOKIE).ok_or_else(login)?;
        let token_hash = crate::auth::hash_token(token);
        match store::session_user(&state.pool, &token_hash).await {
            Ok(Some(user)) => Ok(AuthUser { user, token_hash }),
            Ok(None) => Err(login()),
            Err(e) => {
                tracing::error!("session lookup failed: {e}");
                Err(pages::AppError::Internal.into_response())
            }
        }
    }
}

async fn security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    let is_html = h
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    for (name, value) in [
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "same-origin"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    if is_html {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

pub fn router<G: GymApi>(state: Arc<AppState<G>>) -> Router {
    Router::new()
        .route("/healthz", get(pages::healthz::<G>))
        .route("/static/app.css", get(pages::stylesheet))
        .route("/login", get(pages::login_page).post(pages::login::<G>))
        .route("/logout", post(pages::logout::<G>))
        .route(
            "/invite/{token}",
            get(pages::invite_page::<G>).post(pages::accept_invite::<G>),
        )
        .route("/", get(pages::classes::<G>))
        .route("/picks", post(pages::add_pick::<G>))
        .route("/picks/{class_id}/delete", post(pages::remove_pick::<G>))
        .route("/rules", get(pages::rules::<G>).post(pages::add_rule::<G>))
        .route("/rules/{id}/toggle", post(pages::toggle_rule::<G>))
        .route("/rules/{id}/delete", post(pages::delete_rule::<G>))
        .route("/history", get(pages::history::<G>))
        .route("/settings", get(pages::settings::<G>))
        .route("/settings/password", post(pages::change_password::<G>))
        .route("/settings/gym", post(pages::save_gym_login::<G>))
        .layer(middleware::map_response(security_headers))
        .with_state(state)
}

/// Serve until `shutdown` resolves.
pub async fn serve<G: GymApi>(
    state: Arc<AppState<G>>,
    addr: SocketAddr,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "web server listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests;
```

- [ ] **Step 5: Create `src/web/tests.rs`**

```rust
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, NaiveTime, Utc, Weekday};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    auth, db,
    gym::{
        BookOutcome, GroupActivity, GymError, MyBooking, Session,
        model::{BusinessUnit, Instructor, Slots, TimeSpan},
        token::test_jwt,
    },
    planner::{Planned, Source},
};

// ------------------------------------------------------------------ fake gym

#[derive(Default)]
struct FakeGym {
    classes: Mutex<Vec<GroupActivity>>,
    /// Status to answer logins with; `None` accepts them.
    login_status: Mutex<Option<u16>>,
    logins: Mutex<Vec<(String, String)>>,
}

impl GymApi for FakeGym {
    async fn list_classes(
        &self,
        bu: i64,
        _: DateTime<Utc>,
        _: DateTime<Utc>,
    ) -> Result<Vec<GroupActivity>, GymError> {
        Ok(self
            .classes
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.business_unit.id == bu)
            .cloned()
            .collect())
    }
    async fn login(&self, user: &str, pass: &str) -> Result<Session, GymError> {
        self.logins.lock().unwrap().push((user.into(), pass.into()));
        match *self.login_status.lock().unwrap() {
            Some(status) => Err(GymError::Api {
                status,
                body: "no".into(),
            }),
            None => Ok(Session::from_jwt(&test_jwt("14090", 4_102_444_800)).unwrap()),
        }
    }
    async fn my_bookings(&self, _: &Session, _: DateTime<Utc>) -> Result<Vec<MyBooking>, GymError> {
        Ok(vec![])
    }
    async fn book(&self, _: &Session, _: i64, _: bool) -> Result<BookOutcome, GymError> {
        Ok(BookOutcome::Booked)
    }
}

fn class(id: i64, name: &str, bu: i64, days_ahead: i64) -> GroupActivity {
    let start = Utc::now() + Duration::days(days_ahead);
    GroupActivity {
        id,
        name: name.into(),
        cancelled: false,
        duration: TimeSpan {
            start,
            end: start + Duration::hours(1),
        },
        business_unit: BusinessUnit {
            id: bu,
            name: "x".into(),
        },
        bookable_earliest: Some(start - Duration::days(7)),
        bookable_latest: None,
        instructors: vec![Instructor {
            name: "Anna".into(),
        }],
        slots: Slots {
            left_to_book: 3,
            total: 12,
            has_waiting_list: false,
        },
    }
}

// ------------------------------------------------------------------- helpers

struct Ctx {
    app: Router,
    pool: PgPool,
    gym: Arc<FakeGym>,
    cipher: Cipher,
}

fn cipher() -> Cipher {
    Cipher::from_base64(&STANDARD.encode([9u8; 32])).unwrap()
}

fn ctx(pool: PgPool) -> Ctx {
    let gym = Arc::new(FakeGym::default());
    gym.classes.lock().unwrap().extend([
        class(100, "Styrka", 26, 2),
        class(101, "Zumba", 26, 3),
        class(200, "Yoga", 165, 2),
    ]);
    let state = AppState::new(pool.clone(), gym.clone(), cipher(), WebConfig::default());
    Ctx {
        app: router(state),
        pool,
        gym,
        cipher: cipher(),
    }
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Resp {
    fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
    fn set_cookie(&self) -> Option<String> {
        self.headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(String::from)
    }
}

/// Percent-encode a form value.
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<String>,
) -> Resp {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body.unwrap_or_default())).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    Resp {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned(),
    }
}

async fn get(c: &Ctx, uri: &str, cookie: &str) -> Resp {
    send(&c.app, "GET", uri, Some(cookie), None).await
}

async fn post(c: &Ctx, uri: &str, s: &Signed, fields: &[(&str, &str)]) -> Resp {
    let mut all = vec![("csrf", s.csrf.as_str())];
    all.extend_from_slice(fields);
    send(&c.app, "POST", uri, Some(&s.cookie), Some(form(&all))).await
}

struct Signed {
    id: i64,
    cookie: String,
    csrf: String,
}

const PASSWORD: &str = "a long enough password";

async fn add_user(pool: &PgPool, email: &str) -> i64 {
    let id = db::insert_user(
        pool,
        email,
        &email.split('@').next().unwrap().to_uppercase(),
        "user",
    )
    .await
    .unwrap();
    store::set_password(pool, id, &auth::hash_password(PASSWORD))
        .await
        .unwrap();
    id
}

fn csrf_of(html: &str) -> String {
    let after = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .expect("page has a csrf field");
    after.split('"').next().unwrap().to_string()
}

async fn sign_in(c: &Ctx, email: &str) -> Signed {
    let id = match db::user_id_by_email(&c.pool, email).await.unwrap() {
        Some(id) => id,
        None => add_user(&c.pool, email).await,
    };
    let r = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[("email", email), ("password", PASSWORD)])),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "login should succeed: {}",
        r.body
    );
    let cookie = r
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = csrf_of(&get(c, "/settings", &cookie).await.body);
    Signed { id, cookie, csrf }
}

fn planned(class_id: i64) -> Planned {
    Planned {
        class_id,
        class_name: "Styrka".into(),
        business_unit: 26,
        starts_at: Utc::now() + Duration::days(2),
        opens_at: Utc::now() - Duration::days(1),
        allow_waiting_list: false,
        source: Source::Pick,
    }
}

async fn count(pool: &PgPool, table: &str, user_id: i64) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE user_id = $1"))
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// --------------------------------------------------------------------- tests

#[sqlx::test(migrations = "./migrations")]
async fn health_and_static_files_need_no_login(pool: PgPool) {
    let c = ctx(pool);
    assert_eq!(
        send(&c.app, "GET", "/healthz", None, None).await.status,
        StatusCode::OK
    );
    let css = send(&c.app, "GET", "/static/app.css", None, None).await;
    assert_eq!(css.status, StatusCode::OK);
    assert_eq!(css.headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
}

#[sqlx::test(migrations = "./migrations")]
async fn every_page_redirects_to_login_without_a_session(pool: PgPool) {
    let c = ctx(pool);
    for (method, uri) in [
        ("GET", "/"),
        ("GET", "/rules"),
        ("GET", "/history"),
        ("GET", "/settings"),
        ("POST", "/rules"),
        ("POST", "/picks"),
        ("POST", "/rules/1/delete"),
        ("POST", "/settings/gym"),
        ("POST", "/logout"),
    ] {
        let r = send(&c.app, method, uri, None, None).await;
        assert_eq!(
            (r.status, r.location()),
            (StatusCode::SEE_OTHER, "/login"),
            "{method} {uri}"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn pages_carry_security_headers(pool: PgPool) {
    let c = ctx(pool);
    let r = send(&c.app, "GET", "/login", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["x-frame-options"], "DENY");
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
}

#[sqlx::test(migrations = "./migrations")]
async fn login_sets_a_hardened_cookie(pool: PgPool) {
    let c = ctx(pool);
    add_user(&c.pool, "alf@example.com").await;
    let r = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", " Alf@Example.com "),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/"));
    let cookie = r.set_cookie().unwrap();
    for part in [
        "medfit_session=",
        "HttpOnly",
        "SameSite=Strict",
        "Secure",
        "Max-Age=1209600",
        "Path=/",
    ] {
        assert!(cookie.contains(part), "{part} missing from {cookie}");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn wrong_password_and_unknown_email_look_the_same(pool: PgPool) {
    let c = ctx(pool);
    add_user(&c.pool, "alf@example.com").await;
    let wrong = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "alf@example.com"),
            ("password", "nope nope nope"),
        ])),
    )
    .await;
    let unknown = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "who@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    for r in [&wrong, &unknown] {
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(r.set_cookie().is_none());
        assert!(r.body.contains("Wrong email or password."));
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn login_is_blocked_after_five_failures_even_with_the_right_password(pool: PgPool) {
    let c = ctx(pool);
    add_user(&c.pool, "alf@example.com").await;
    for _ in 0..5 {
        let r = send(
            &c.app,
            "POST",
            "/login",
            None,
            Some(form(&[
                ("email", "alf@example.com"),
                ("password", "wrong wrong wrong"),
            ])),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "alf@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.set_cookie().is_none());
}

#[sqlx::test(migrations = "./migrations")]
async fn users_without_a_password_or_inactive_users_cannot_sign_in(pool: PgPool) {
    let c = ctx(pool);
    db::insert_user(&c.pool, "new@example.com", "New", "user")
        .await
        .unwrap();
    let r = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "new@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let id = add_user(&c.pool, "off@example.com").await;
    sqlx::query("UPDATE users SET active = FALSE WHERE id = $1")
        .bind(id)
        .execute(&c.pool)
        .await
        .unwrap();
    let r = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "off@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn deactivating_a_user_ends_their_session(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    assert_eq!(get(&c, "/", &s.cookie).await.status, StatusCode::OK);
    sqlx::query("UPDATE users SET active = FALSE WHERE id = $1")
        .bind(s.id)
        .execute(&c.pool)
        .await
        .unwrap();
    assert_eq!(get(&c, "/", &s.cookie).await.location(), "/login");
}

#[sqlx::test(migrations = "./migrations")]
async fn logout_needs_the_csrf_token_and_ends_the_session(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let bad = send(
        &c.app,
        "POST",
        "/logout",
        Some(&s.cookie),
        Some(form(&[("csrf", "wrong")])),
    )
    .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
    assert_eq!(
        get(&c, "/", &s.cookie).await.status,
        StatusCode::OK,
        "still signed in"
    );

    let ok = post(&c, "/logout", &s, &[]).await;
    assert_eq!(
        (ok.status, ok.location()),
        (StatusCode::SEE_OTHER, "/login")
    );
    assert!(ok.set_cookie().unwrap().contains("Max-Age=0"));
    assert_eq!(get(&c, "/", &s.cookie).await.location(), "/login");
}

#[sqlx::test(migrations = "./migrations")]
async fn classes_page_lists_classes_per_location_and_escapes_names(pool: PgPool) {
    let c = ctx(pool);
    c.gym
        .classes
        .lock()
        .unwrap()
        .push(class(102, "<script>alert(1)</script>", 26, 4));
    let s = sign_in(&c, "alf@example.com").await;

    let page = get(&c, "/", &s.cookie).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Styrka") && page.body.contains("Zumba"));
    assert!(!page.body.contains("Yoga"), "other location");
    assert!(
        !page.body.contains("<script>alert"),
        "class names must be escaped"
    );
    assert!(
        page.body
            .contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
        "escaped form not found"
    );
    assert!(page.body.contains("Book automatically"));

    let farsta = get(&c, "/?bu=165", &s.cookie).await;
    assert!(farsta.body.contains("Yoga") && !farsta.body.contains("Styrka"));
    // An unknown location falls back to the first one.
    assert!(get(&c, "/?bu=999", &s.cookie).await.body.contains("Styrka"));
}

#[sqlx::test(migrations = "./migrations")]
async fn picking_a_class_stores_server_side_details_and_can_be_undone(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let r = post(
        &c,
        "/picks",
        &s,
        &[
            ("class_id", "100"),
            ("business_unit", "26"),
            ("waiting_list", "1"),
        ],
    )
    .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/?bu=26&notice=picked")
    );

    let (name, waiting): (String, bool) =
        sqlx::query_as("SELECT class_name, allow_waiting_list FROM picks WHERE user_id = $1")
            .bind(s.id)
            .fetch_one(&c.pool)
            .await
            .unwrap();
    assert_eq!((name.as_str(), waiting), ("Styrka", true));

    let page = get(&c, "/?notice=picked", &s.cookie).await;
    assert!(
        page.body.contains("Picked")
            && page.body.contains("Remove")
            && page.body.contains("Added.")
    );

    let r = post(&c, "/picks/100/delete", &s, &[("business_unit", "26")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(count(&c.pool, "picks", s.id).await, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn cannot_pick_unknown_cancelled_or_past_classes(pool: PgPool) {
    let c = ctx(pool);
    c.gym.classes.lock().unwrap().extend([
        GroupActivity {
            cancelled: true,
            ..class(103, "Cancelled", 26, 2)
        },
        class(104, "Past", 26, -1),
    ]);
    let s = sign_in(&c, "alf@example.com").await;
    for (id, bu) in [
        ("999", "26"),
        ("103", "26"),
        ("104", "26"),
        ("100", "165"),
        ("100", "7"),
    ] {
        let r = post(&c, "/picks", &s, &[("class_id", id), ("business_unit", bu)]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "class {id} at {bu}");
    }
    assert_eq!(count(&c.pool, "picks", s.id).await, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_pick_cannot_be_removed_once_attempted(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    post(
        &c,
        "/picks",
        &s,
        &[("class_id", "100"), ("business_unit", "26")],
    )
    .await;
    db::claim_attempt(&c.pool, s.id, &planned(100))
        .await
        .unwrap();
    db::finish_attempt(
        &c.pool,
        s.id,
        100,
        db::BookingStatus::Booked,
        Some("booked"),
    )
    .await
    .unwrap();

    post(&c, "/picks/100/delete", &s, &[("business_unit", "26")]).await;
    assert_eq!(count(&c.pool, "picks", s.id).await, 1);
    let page = get(&c, "/", &s.cookie).await;
    assert!(page.body.contains("Booked") && !page.body.contains("Remove"));
}

#[sqlx::test(migrations = "./migrations")]
async fn forms_without_a_valid_csrf_token_change_nothing(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let fields = [
        ("business_unit", "26"),
        ("weekday", "2"),
        ("time", "11:00"),
        ("name_match", "styrka"),
    ];

    let mut wrong = vec![("csrf", "not-the-token")];
    wrong.extend(fields);
    let r = send(
        &c.app,
        "POST",
        "/rules",
        Some(&s.cookie),
        Some(form(&wrong)),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = send(
        &c.app,
        "POST",
        "/rules",
        Some(&s.cookie),
        Some(form(&fields)),
    )
    .await;
    assert!(r.status.is_client_error(), "missing token: {}", r.status);

    let r = post(
        &c,
        "/picks",
        &Signed {
            csrf: "x".into(),
            ..Signed {
                id: s.id,
                cookie: s.cookie.clone(),
                csrf: String::new(),
            }
        },
        &[("class_id", "100"), ("business_unit", "26")],
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        count(&c.pool, "rules", s.id).await + count(&c.pool, "picks", s.id).await,
        0
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn rules_can_be_added_paused_resumed_and_deleted(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let r = post(
        &c,
        "/rules",
        &s,
        &[
            ("business_unit", "165"),
            ("weekday", "2"),
            ("time", "11:00"),
            ("name_match", " styrka "),
            ("waiting_list", "1"),
        ],
    )
    .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/rules?notice=added")
    );

    let rule = &db::rules_for(&c.pool, s.id).await.unwrap()[0];
    assert_eq!(
        (
            rule.business_unit,
            rule.weekday,
            rule.name_match.as_str(),
            rule.allow_waiting_list
        ),
        (165, Weekday::Tue, "styrka", true)
    );
    assert_eq!(rule.start_time, NaiveTime::from_hms_opt(11, 0, 0).unwrap());
    let page = get(&c, "/rules?notice=added", &s.cookie).await;
    assert!(
        page.body.contains("Tuesday 11:00")
            && page.body.contains("Farsta")
            && page.body.contains("styrka")
    );

    let id = rule.id.to_string();
    post(
        &c,
        &format!("/rules/{id}/toggle"),
        &s,
        &[("enabled", "false")],
    )
    .await;
    assert!(
        db::rules_for(&c.pool, s.id).await.unwrap().is_empty(),
        "paused rules are not used"
    );
    assert!(get(&c, "/rules", &s.cookie).await.body.contains("paused"));
    post(
        &c,
        &format!("/rules/{id}/toggle"),
        &s,
        &[("enabled", "true")],
    )
    .await;
    assert_eq!(db::rules_for(&c.pool, s.id).await.unwrap().len(), 1);

    post(&c, &format!("/rules/{id}/delete"), &s, &[]).await;
    assert_eq!(count(&c.pool, "rules", s.id).await, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn invalid_rules_are_rejected_with_a_message(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let ok = [
        ("business_unit", "26"),
        ("weekday", "2"),
        ("time", "11:00"),
        ("name_match", "styrka"),
    ];
    for (field, value, message) in [
        ("business_unit", "7", "Choose a location."),
        ("weekday", "0", "Choose a weekday."),
        ("weekday", "8", "Choose a weekday."),
        ("time", "25:00", "HH:MM"),
        ("time", "", "HH:MM"),
        ("name_match", "   ", "part of the class name"),
    ] {
        let fields: Vec<(&str, &str)> = ok
            .iter()
            .map(|&(k, v)| if k == field { (k, value) } else { (k, v) })
            .collect();
        let r = post(&c, "/rules", &s, &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}={value}");
        assert!(r.body.contains(message), "{field}={value}: {}", r.body);
    }
    let long = "x".repeat(61);
    assert_eq!(
        post(
            &c,
            "/rules",
            &s,
            &[
                ("business_unit", "26"),
                ("weekday", "2"),
                ("time", "11:00"),
                ("name_match", &long)
            ]
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(count(&c.pool, "rules", s.id).await, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_user_can_have_at_most_fifty_rules(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    for i in 0..50 {
        let new = db::NewRule {
            business_unit: 26,
            weekday: Weekday::Mon,
            start_time: NaiveTime::from_hms_opt(8, 0, 0).unwrap(),
            name_match: format!("r{i}"),
            allow_waiting_list: false,
        };
        db::insert_rule(&c.pool, s.id, &new).await.unwrap();
    }
    let r = post(
        &c,
        "/rules",
        &s,
        &[
            ("business_unit", "26"),
            ("weekday", "2"),
            ("time", "11:00"),
            ("name_match", "one more"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("limit of 50"));
}

#[sqlx::test(migrations = "./migrations")]
async fn users_cannot_see_or_change_each_others_data(pool: PgPool) {
    let c = ctx(pool);
    let alf = sign_in(&c, "alf@example.com").await;
    let eva = sign_in(&c, "eva@example.com").await;
    post(
        &c,
        "/rules",
        &alf,
        &[
            ("business_unit", "26"),
            ("weekday", "2"),
            ("time", "11:00"),
            ("name_match", "secretclass"),
        ],
    )
    .await;
    post(
        &c,
        "/picks",
        &alf,
        &[("class_id", "100"), ("business_unit", "26")],
    )
    .await;
    db::claim_attempt(&c.pool, alf.id, &planned(555))
        .await
        .unwrap();
    let rule_id = db::rules_for(&c.pool, alf.id).await.unwrap()[0]
        .id
        .to_string();

    // Eva sees none of it.
    assert!(
        !get(&c, "/rules", &eva.cookie)
            .await
            .body
            .contains("secretclass")
    );
    assert!(
        !get(&c, "/history", &eva.cookie)
            .await
            .body
            .contains("Styrka")
    );
    assert!(!get(&c, "/", &eva.cookie).await.body.contains("Remove"));

    // Eva cannot change Alf's rule or pick.
    assert_eq!(
        post(
            &c,
            &format!("/rules/{rule_id}/toggle"),
            &eva,
            &[("enabled", "false")]
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post(&c, &format!("/rules/{rule_id}/delete"), &eva, &[])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    post(&c, "/picks/100/delete", &eva, &[("business_unit", "26")]).await;
    assert_eq!(count(&c.pool, "rules", alf.id).await, 1);
    assert_eq!(count(&c.pool, "picks", alf.id).await, 1);
    assert!(
        db::rules_for(&c.pool, alf.id).await.unwrap()[0]
            .id
            .to_string()
            == rule_id
    );

    // Alf's session token does not work with Eva's CSRF token, and vice versa.
    let crossed = Signed {
        id: alf.id,
        cookie: alf.cookie.clone(),
        csrf: eva.csrf.clone(),
    };
    assert_eq!(
        post(&c, &format!("/rules/{rule_id}/delete"), &crossed, &[])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn history_shows_the_users_attempts_with_their_message(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    db::claim_attempt(&c.pool, s.id, &planned(100))
        .await
        .unwrap();
    db::finish_attempt(
        &c.pool,
        s.id,
        100,
        db::BookingStatus::Full,
        Some("class is full"),
    )
    .await
    .unwrap();
    let page = get(&c, "/history", &s.cookie).await;
    assert!(
        page.body.contains("Styrka")
            && page.body.contains("full")
            && page.body.contains("class is full")
    );
    assert!(page.body.contains("Flemingsberg"));
}

#[sqlx::test(migrations = "./migrations")]
async fn changing_the_password_checks_the_old_one_and_signs_out_other_sessions(pool: PgPool) {
    let c = ctx(pool);
    let first = sign_in(&c, "alf@example.com").await;
    let second = sign_in(&c, "alf@example.com").await;
    let new = "another long password";

    for (current, new_pw, confirm, message) in [
        ("wrong", new, new, "current password is wrong"),
        (PASSWORD, new, "different", "not the same"),
        (PASSWORD, "short", "short", "at least 12"),
    ] {
        let r = post(
            &c,
            "/settings/password",
            &first,
            &[("current", current), ("new", new_pw), ("confirm", confirm)],
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains(message), "{message}: {}", r.body);
    }

    let r = post(
        &c,
        "/settings/password",
        &first,
        &[("current", PASSWORD), ("new", new), ("confirm", new)],
    )
    .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=password")
    );
    assert_eq!(
        get(&c, "/", &first.cookie).await.status,
        StatusCode::OK,
        "this session stays"
    );
    assert_eq!(
        get(&c, "/", &second.cookie).await.location(),
        "/login",
        "other sessions end"
    );

    let old = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "alf@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let fresh = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[("email", "alf@example.com"), ("password", new)])),
    )
    .await;
    assert_eq!(fresh.status, StatusCode::SEE_OTHER);
}

#[sqlx::test(migrations = "./migrations")]
async fn gym_login_is_tested_then_stored_encrypted(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let fields = [
        ("gym_username", " gym@example.com "),
        ("gym_password", "gym secret"),
    ];

    // The gym refuses: nothing is saved.
    *c.gym.login_status.lock().unwrap() = Some(401);
    let r = post(&c, "/settings/gym", &s, &fields).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("did not accept"));
    assert!(db::active_accounts(&c.pool).await.unwrap().is_empty());

    // The gym is down: a different error, nothing saved.
    *c.gym.login_status.lock().unwrap() = Some(503);
    assert_eq!(
        post(&c, "/settings/gym", &s, &fields).await.status,
        StatusCode::BAD_GATEWAY
    );
    assert!(db::active_accounts(&c.pool).await.unwrap().is_empty());

    // The gym accepts.
    *c.gym.login_status.lock().unwrap() = None;
    let r = post(&c, "/settings/gym", &s, &fields).await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=gym")
    );
    let account = &db::active_accounts(&c.pool).await.unwrap()[0];
    assert_eq!(account.gym_username, "gym@example.com");
    assert_ne!(account.password_enc, b"gym secret");
    assert_eq!(
        c.cipher.decrypt(&account.password_enc).unwrap(),
        "gym secret"
    );
    assert!(
        c.gym
            .logins
            .lock()
            .unwrap()
            .contains(&("gym@example.com".into(), "gym secret".into()))
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn saving_a_working_gym_login_clears_the_needs_attention_flag(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    db::upsert_gym_account(&c.pool, s.id, "gym@example.com", &c.cipher.encrypt("old"))
        .await
        .unwrap();
    db::mark_needs_attention(&c.pool, s.id, "gym rejected the login (HTTP 401)")
        .await
        .unwrap();
    let page = get(&c, "/settings", &s.cookie).await;
    assert!(page.body.contains("Bookings are paused") && page.body.contains("HTTP 401"));

    post(
        &c,
        "/settings/gym",
        &s,
        &[("gym_username", "gym@example.com"), ("gym_password", "new")],
    )
    .await;
    let page = get(&c, "/settings", &s.cookie).await;
    assert!(!page.body.contains("Bookings are paused"));
    assert_eq!(db::active_accounts(&c.pool).await.unwrap().len(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn settings_never_shows_the_gym_password(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    db::upsert_gym_account(
        &c.pool,
        s.id,
        "gym@example.com",
        &c.cipher.encrypt("super-secret-gym-pw"),
    )
    .await
    .unwrap();
    let page = get(&c, "/settings", &s.cookie).await;
    assert!(page.body.contains("gym@example.com"));
    assert!(!page.body.contains("super-secret-gym-pw"));
}

async fn invite_for(c: &Ctx, email: &str, ttl: Duration) -> (i64, String) {
    let id = db::insert_user(&c.pool, email, "Eva", "user")
        .await
        .unwrap();
    let token = auth::random_token();
    store::create_invite(&c.pool, id, &auth::hash_token(&token), Utc::now() + ttl)
        .await
        .unwrap();
    (id, token)
}

#[sqlx::test(migrations = "./migrations")]
async fn invite_link_sets_a_password_signs_in_and_works_only_once(pool: PgPool) {
    let c = ctx(pool);
    let (_, token) = invite_for(&c, "eva@example.com", Duration::days(7)).await;
    let uri = format!("/invite/{token}");

    let page = send(&c.app, "GET", &uri, None, None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Welcome, Eva"));

    let mismatch = send(
        &c.app,
        "POST",
        &uri,
        None,
        Some(form(&[
            ("password", PASSWORD),
            ("confirm", "something else here"),
        ])),
    )
    .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    let short = send(
        &c.app,
        "POST",
        &uri,
        None,
        Some(form(&[("password", "short"), ("confirm", "short")])),
    )
    .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);
    assert!(short.body.contains("at least 12"));

    let ok = send(
        &c.app,
        "POST",
        &uri,
        None,
        Some(form(&[("password", PASSWORD), ("confirm", PASSWORD)])),
    )
    .await;
    assert_eq!(
        (ok.status, ok.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=welcome")
    );
    let cookie = ok
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(get(&c, "/settings", &cookie).await.status, StatusCode::OK);
    let login = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "eva@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);

    // The link is dead now.
    assert_eq!(
        send(&c.app, "GET", &uri, None, None).await.status,
        StatusCode::NOT_FOUND
    );
    let again = send(
        &c.app,
        "POST",
        &uri,
        None,
        Some(form(&[
            ("password", "a different password"),
            ("confirm", "a different password"),
        ])),
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let still = send(
        &c.app,
        "POST",
        "/login",
        None,
        Some(form(&[
            ("email", "eva@example.com"),
            ("password", PASSWORD),
        ])),
    )
    .await;
    assert_eq!(
        still.status,
        StatusCode::SEE_OTHER,
        "password was not replaced"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn expired_unknown_and_inactive_invites_are_refused(pool: PgPool) {
    let c = ctx(pool);
    let (_, expired) = invite_for(&c, "old@example.com", Duration::seconds(-1)).await;
    let (id, inactive) = invite_for(&c, "off@example.com", Duration::days(7)).await;
    sqlx::query("UPDATE users SET active = FALSE WHERE id = $1")
        .bind(id)
        .execute(&c.pool)
        .await
        .unwrap();

    for token in [expired.as_str(), inactive.as_str(), "not-a-real-token"] {
        let uri = format!("/invite/{token}");
        assert_eq!(
            send(&c.app, "GET", &uri, None, None).await.status,
            StatusCode::NOT_FOUND
        );
        let post = send(
            &c.app,
            "POST",
            &uri,
            None,
            Some(form(&[("password", PASSWORD), ("confirm", PASSWORD)])),
        )
        .await;
        assert_eq!(post.status, StatusCode::NOT_FOUND);
    }
    assert!(
        db::user_id_by_email(&c.pool, "old@example.com")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store::login_row(&c.pool, "old@example.com")
            .await
            .unwrap()
            .is_none(),
        "no password was set"
    );
}
```

- [ ] **Step 6: Run the web tests**

Run: `cargo test --lib web::`
Expected: `test result: ok. 40 passed; 0 failed` (10 store, 5 views, 25 router tests).

- [ ] **Step 7: Commit**

```bash
git add src/web templates static
git commit -m "feat(web): pages, login, invites, rules, picks, history and settings"
```

---

### Task 6: CLI: `invite` and `run` with the web server

`medfit invite <email> <name>` creates the user if needed and prints a one-time link (valid 7 days). It is also the way to reset a forgotten password. `medfit run` now starts the web server beside the scheduler. Extra settings: `MEDFIT_LISTEN` (default `0.0.0.0:8080`), `MEDFIT_BASE_URL` (used in invite links) and `MEDFIT_COOKIE_SECURE` (set to `false` only for plain-HTTP testing).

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
//!   MEDFIT_LISTEN          web server address for `run` (default 0.0.0.0:8080)
//!   MEDFIT_BASE_URL        public address, used in invite links
//!   MEDFIT_COOKIE_SECURE   set to `false` only for plain-HTTP testing
//!
//! Credentials are read from the environment, never from arguments, so they
//! stay out of shell history.

use std::{process::ExitCode, sync::Arc};

use aes_gcm::{Aes256Gcm, KeyInit, aead::OsRng};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, NaiveTime, Utc, Weekday};
use medfit::{
    auth,
    crypto::Cipher,
    db::{self, NewPick, NewRule},
    gym::{GymClient, GymConfig},
    scheduler::{Scheduler, Settings},
    web::{self, AppState, WebConfig},
};

const USAGE: &str = "usage:
  medfit classes <business-unit> [days]
  medfit login | bookings
  medfit book <class-id> [--waiting-list]
  medfit genkey
  medfit migrate
  medfit user add <email> <name> [--admin]
  medfit invite <email> <name>        print a one-time link for setting a password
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
        ["invite", _] => {
            let (email, name) = (arg(&args, 1, "email")?, arg(&args, 2, "name")?);
            let pool = pool().await?;
            let uid = match db::user_id_by_email(&pool, email)
                .await
                .map_err(|e| e.to_string())?
            {
                Some(id) => id,
                None => db::insert_user(&pool, email, name, "user")
                    .await
                    .map_err(|e| e.to_string())?,
            };
            let token = auth::random_token();
            let expires = Utc::now() + Duration::days(7);
            web::store::create_invite(&pool, uid, &auth::hash_token(&token), expires)
                .await
                .map_err(|e| e.to_string())?;
            let base =
                std::env::var("MEDFIT_BASE_URL").unwrap_or_else(|_| "http://localhost:8080".into());
            println!("{}/invite/{token}", base.trim_end_matches('/'));
            eprintln!(
                "The link works once and expires on {}.",
                expires.format("%Y-%m-%d %H:%M UTC")
            );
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
            let addr: std::net::SocketAddr = std::env::var("MEDFIT_LISTEN")
                .unwrap_or_else(|_| "0.0.0.0:8080".into())
                .parse()
                .map_err(|_| "MEDFIT_LISTEN must look like 0.0.0.0:8080")?;
            let cookie_secure = !matches!(
                std::env::var("MEDFIT_COOKIE_SECURE").as_deref(),
                Ok("false" | "0")
            );
            if !cookie_secure {
                tracing::warn!(
                    "session cookies are not marked Secure (MEDFIT_COOKIE_SECURE=false)"
                );
            }
            let cipher = cipher()?;
            let gym = Arc::new(gym);
            let scheduler = Scheduler::new(
                pool.clone(),
                gym.clone(),
                cipher.clone(),
                Settings::default(),
            );
            let state = AppState::new(
                pool,
                gym,
                cipher,
                WebConfig {
                    cookie_secure,
                    ..WebConfig::default()
                },
            );
            tracing::info!("scheduler started");
            tokio::select! {
                _ = scheduler.run() => {}
                served = web::serve(state, addr, std::future::pending()) => {
                    served.map_err(|e| format!("web server stopped: {e}"))?;
                }
                _ = shutdown_signal() => tracing::info!("shutting down"),
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// Resolves on Ctrl-C or SIGTERM (what Kubernetes sends when stopping a pod).
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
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
Expected: clippy prints no warnings. Tests: `test result: ok. 97 passed; 0 failed`.

- [ ] **Step 3: Commit**

```bash
git add src/main.rs Cargo.lock
git commit -m "feat: invite command, web server in medfit run"
```

---

### Task 7: End-to-end check of the real binary

Uses the throwaway database and plain HTTP, so the cookie is not marked `Secure`.

- [ ] **Step 1: Run the check**

```bash
cargo build
B=./target/debug/medfit
docker exec medfit-test-pg psql -U postgres -c 'DROP DATABASE IF EXISTS e2e' -c 'CREATE DATABASE e2e'
export DATABASE_URL=postgres://postgres:test@localhost:55432/e2e
export MEDFIT_ENCRYPTION_KEY=$($B genkey) MEDFIT_COOKIE_SECURE=false
export MEDFIT_LISTEN=127.0.0.1:18080 MEDFIT_BASE_URL=http://127.0.0.1:18080
$B migrate
LINK=$($B invite eva@example.com Eva)
$B run > /tmp/run.log 2>&1 &
PID=$!; sleep 3
JAR=/tmp/jar.txt; rm -f $JAR
curl -s -o /dev/null -w '%{http_code}\n' $LINK
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' -c $JAR -d 'password=a+long+enough+password&confirm=a+long+enough+password' $LINK
curl -s -o /dev/null -w '%{http_code}\n' $LINK
curl -s -b $JAR -o /tmp/classes.html -w '%{http_code}\n' http://127.0.0.1:18080/
grep -c 'class="time"' /tmp/classes.html
kill -TERM $PID; wait $PID; echo "exit $?"
```
Expected, in order: `200`, `303 http://127.0.0.1:18080/settings?notice=welcome`, `404` (the link is used up), `200`, a number above 0 (real classes from the gym), and `exit 0`.

- [ ] **Step 2: Look at it in a browser** (optional but worth doing on your phone's width)

Start `$B run` again, open `http://127.0.0.1:18080/login`, sign in as `eva@example.com` with `a long enough password` (after creating a fresh invite), and click through Classes, Rules, History and Settings.

---

### Task 8: Deploy

This changes the live cluster. It needs your approval at the push in Step 4. The page stays internal: a `ClusterIP` Service and `kubectl port-forward`. Plan 4 adds the public hostname.

**Files (homelab repo):**
- Modify: `apps/medfit/deployment.yaml`, `apps/medfit/kustomization.yaml`
- Create: `apps/medfit/service.yaml`

- [ ] **Step 1: Build and push the image**

```bash
cd /path/to/medfit
docker build --platform linux/arm64 -t ghcr.io/ybergeek/medfit:0.2.0 .
docker push ghcr.io/ybergeek/medfit:0.2.0
```

- [ ] **Step 2: Update `apps/medfit/deployment.yaml`**

Change the image to `ghcr.io/ybergeek/medfit:0.2.0`. Under the container add the port and probes, and two environment variables. Place `ports`, `livenessProbe` and `readinessProbe` at the same level as `env`, and add the two entries at the end of the `env` list:

```yaml
          ports:
            - name: http
              containerPort: 8080
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 10
            periodSeconds: 20
          readinessProbe:
            httpGet:
              path: /healthz
              port: http
            periodSeconds: 10
```
```yaml
            # Plain HTTP through kubectl port-forward until Plan 4 adds HTTPS.
            # Plan 4 removes this variable and sets MEDFIT_BASE_URL to the public address.
            - name: MEDFIT_COOKIE_SECURE
              value: "false"
            - name: MEDFIT_BASE_URL
              value: "http://localhost:8080"
```

- [ ] **Step 3: Add the Service**

Create `apps/medfit/service.yaml`:

```yaml
---
apiVersion: v1
kind: Service
metadata:
  name: medfit
  namespace: medfit
  labels:
    app: medfit
spec:
  selector:
    app: medfit
  ports:
    - name: http
      port: 80
      targetPort: http
```

and add `  - service.yaml` to the `resources` list in `apps/medfit/kustomization.yaml`.

- [ ] **Step 4: Commit and push the homelab repo** (needs approval)

```bash
git add apps/medfit
git commit -m "feat(medfit): web interface (0.2.0), internal service"
git push origin main
flux reconcile source git flux-system && flux reconcile kustomization medfit
kubectl -n medfit rollout status deploy/medfit
```
Expected: the new pod becomes Ready (the probes call `/healthz`).

- [ ] **Step 5: Try it through a port-forward**

```bash
kubectl -n medfit port-forward svc/medfit 8080:80 &
kubectl -n medfit exec deploy/medfit -- medfit invite alf.jansson66@gmail.com Alf
```
Open the printed link (`http://localhost:8080/invite/...`) in a browser, choose a password, and check that Classes, Rules (your Farsta rule from the CLI shows up) and History work. Settings should show the gym login you saved earlier. Do not save the gym login again unless you want to test it: it logs in to the gym once.

- [ ] **Step 6: Invite the family**

For each person: `kubectl -n medfit exec deploy/medfit -- medfit invite <email> <name>`, send them the link (they need `kubectl port-forward` until Plan 4, so this is most useful after Plan 4), and have them enter their gym login in Settings.
