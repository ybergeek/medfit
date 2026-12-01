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

use super::access::testing as acc;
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

/// Sign in showing classes from today, so most tests see the fake classes
/// (which start 2-4 days ahead). The real default is 7 days.
async fn sign_in(c: &Ctx, email: &str) -> Signed {
    let s = sign_in_default(c, email).await;
    store::set_list_from_days(&c.pool, s.id, 0).await.unwrap();
    s
}

/// Sign in with the display settings a new user gets.
async fn sign_in_default(c: &Ctx, email: &str) -> Signed {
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

#[sqlx::test(migrations = "./migrations")]
async fn new_users_see_classes_from_seven_days_ahead(pool: PgPool) {
    let c = ctx(pool);
    c.gym
        .classes
        .lock()
        .unwrap()
        .push(class(110, "Far Away Pilates", 26, 9));
    let s = sign_in_default(&c, "alf@example.com").await;
    assert_eq!(store::list_from_days(&c.pool, s.id).await.unwrap(), 7);

    let page = get(&c, "/", &s.cookie).await;
    assert!(page.body.contains("Far Away Pilates"));
    assert!(
        !page.body.contains("Styrka") && !page.body.contains("Zumba"),
        "classes 2-3 days ahead are not listed"
    );
    assert!(page.body.contains("starting 7 days ahead"));
}

#[sqlx::test(migrations = "./migrations")]
async fn the_first_day_shown_can_be_changed_in_settings(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in_default(&c, "alf@example.com").await;
    assert!(!get(&c, "/", &s.cookie).await.body.contains("Styrka"));

    let r = post(&c, "/settings/display", &s, &[("from_days", "0")]).await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=display")
    );
    let page = get(&c, "/", &s.cookie).await;
    assert!(page.body.contains("Styrka") && page.body.contains("Showing classes from today"));
    assert!(
        get(&c, "/settings", &s.cookie)
            .await
            .body
            .contains("value=\"0\"")
    );

    for bad in ["15", "-1", "99"] {
        let r = post(&c, "/settings/display", &s, &[("from_days", bad)]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "from_days={bad}");
        assert!(r.body.contains("0 to 14"));
    }
    assert_eq!(
        store::list_from_days(&c.pool, s.id).await.unwrap(),
        0,
        "unchanged by bad input"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn hiding_a_class_name_removes_it_from_the_list_until_asked_to_show(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    assert!(
        get(&c, "/", &s.cookie)
            .await
            .body
            .contains("title=\"Hide classes with this name\"")
    );

    let r = post(
        &c,
        "/hidden",
        &s,
        &[
            ("name", "zumba"),
            ("back", "classes"),
            ("business_unit", "26"),
        ],
    )
    .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/?bu=26&notice=hidden")
    );

    let page = get(&c, "/?bu=26", &s.cookie).await;
    assert!(page.body.contains("Styrka") && !page.body.contains("Zumba"));
    assert!(page.body.contains("1 hidden by your filters"));

    let shown = get(&c, "/?bu=26&show=hidden", &s.cookie).await;
    assert!(shown.body.contains("Zumba") && shown.body.contains("Showing 1 hidden"));
    assert!(shown.body.contains("badge\">hidden"));
}

#[sqlx::test(migrations = "./migrations")]
async fn a_hidden_word_never_hides_a_picked_or_booked_class(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    post(
        &c,
        "/picks",
        &s,
        &[("class_id", "101"), ("business_unit", "26")],
    )
    .await;
    post(
        &c,
        "/hidden",
        &s,
        &[("name", "zumba"), ("back", "settings")],
    )
    .await;
    let page = get(&c, "/", &s.cookie).await;
    assert!(page.body.contains("Zumba") && page.body.contains("Picked"));
    assert!(!page.body.contains("hidden by your filters"));
}

#[sqlx::test(migrations = "./migrations")]
async fn hidden_words_can_be_managed_in_settings(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;

    let r = post(
        &c,
        "/hidden",
        &s,
        &[("name", "  Afro  "), ("back", "settings")],
    )
    .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=hidden")
    );
    post(&c, "/hidden", &s, &[("name", "afro"), ("back", "settings")]).await; // same word again: no duplicate
    let page = get(&c, "/settings", &s.cookie).await;
    assert_eq!(page.body.matches("<strong>Afro</strong>").count(), 1);

    for bad in ["", "   ", &"x".repeat(61)] {
        let r = post(&c, "/hidden", &s, &[("name", bad), ("back", "settings")]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains("Enter a word"));
    }

    let id = store::hidden_names(&c.pool, s.id).await.unwrap()[0].id;
    let r = post(
        &c,
        &format!("/hidden/{id}/delete"),
        &s,
        &[("back", "settings")],
    )
    .await;
    assert_eq!(
        (r.status, r.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=unhidden")
    );
    assert!(store::hidden_names(&c.pool, s.id).await.unwrap().is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn hidden_words_belong_to_one_user_and_are_escaped(pool: PgPool) {
    let c = ctx(pool);
    let alf = sign_in(&c, "alf@example.com").await;
    let eva = sign_in(&c, "eva@example.com").await;
    post(
        &c,
        "/hidden",
        &alf,
        &[("name", "<b>zumba</b>"), ("back", "settings")],
    )
    .await;
    post(
        &c,
        "/hidden",
        &alf,
        &[("name", "yoga"), ("back", "settings")],
    )
    .await;

    let page = get(&c, "/settings", &alf.cookie).await;
    assert!(!page.body.contains("<b>zumba</b>"), "must be escaped");
    assert!(
        !get(&c, "/settings", &eva.cookie)
            .await
            .body
            .contains("yoga")
    );
    assert!(
        get(&c, "/?bu=165", &eva.cookie).await.body.contains("Yoga"),
        "Alf's filter does not apply to Eva"
    );

    let id = store::hidden_names(&c.pool, alf.id).await.unwrap()[0].id;
    let r = post(
        &c,
        &format!("/hidden/{id}/delete"),
        &eva,
        &[("back", "settings")],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(store::hidden_names(&c.pool, alf.id).await.unwrap().len(), 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn display_forms_require_the_csrf_token(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    let bad = Signed {
        id: s.id,
        cookie: s.cookie.clone(),
        csrf: "nope".into(),
    };
    assert_eq!(
        post(&c, "/hidden", &bad, &[("name", "zumba")]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&c, "/settings/display", &bad, &[("from_days", "3")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert!(store::hidden_names(&c.pool, s.id).await.unwrap().is_empty());
    assert_eq!(store::list_from_days(&c.pool, s.id).await.unwrap(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_user_can_hide_at_most_one_hundred_words(pool: PgPool) {
    let c = ctx(pool);
    let s = sign_in(&c, "alf@example.com").await;
    for i in 0..100 {
        store::add_hidden_name(&c.pool, s.id, &format!("word{i}"))
            .await
            .unwrap();
    }
    let r = post(
        &c,
        "/hidden",
        &s,
        &[("name", "one more"), ("back", "settings")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("limit of 100"));
}

// ------------------------------------------------- Cloudflare Access enforced

/// A context where every request must carry a valid Access token.
async fn access_ctx(pool: PgPool) -> (Ctx, wiremock::MockServer) {
    let keys = acc::key_server().await;
    let gym = Arc::new(FakeGym::default());
    gym.classes
        .lock()
        .unwrap()
        .push(class(100, "Styrka", 26, 2));
    let cfg = WebConfig {
        access: Some(acc::config(&keys)),
        ..WebConfig::default()
    };
    let state = AppState::new(pool.clone(), gym.clone(), cipher(), cfg);
    (
        Ctx {
            app: router(state),
            pool,
            gym,
            cipher: cipher(),
        },
        keys,
    )
}

async fn send_as(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    cookie: Option<&str>,
    body: Option<String>,
) -> Resp {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header(access::TOKEN_HEADER, t);
    }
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

async fn access_login(c: &Ctx, token: &str, email: &str, password: &str) -> Resp {
    send_as(
        &c.app,
        "POST",
        "/login",
        Some(token),
        None,
        Some(form(&[("email", email), ("password", password)])),
    )
    .await
}

#[sqlx::test(migrations = "./migrations")]
async fn only_healthz_is_open_without_an_access_token(pool: PgPool) {
    let (c, _keys) = access_ctx(pool).await;
    assert_eq!(
        send_as(&c.app, "GET", "/healthz", None, None, None)
            .await
            .status,
        StatusCode::OK
    );
    for (method, uri) in [
        ("GET", "/login"),
        ("GET", "/"),
        ("GET", "/static/app.css"),
        ("POST", "/login"),
        ("GET", "/invite/x"),
    ] {
        let r = send_as(&c.app, method, uri, None, None, None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert!(
            r.headers.contains_key("content-security-policy"),
            "refusals carry the security headers too"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn invalid_access_tokens_are_refused(pool: PgPool) {
    let (c, _keys) = access_ctx(pool).await;
    let bad = [
        (
            "audience",
            acc::token(&acc::Opts {
                aud: "other-app",
                ..Default::default()
            }),
        ),
        (
            "expired",
            acc::token(&acc::Opts {
                expires_in: -60,
                ..Default::default()
            }),
        ),
        (
            "wrong key",
            acc::token(&acc::Opts {
                wrong_key: true,
                ..Default::default()
            }),
        ),
        ("garbage", "garbage".to_string()),
    ];
    for (name, t) in &bad {
        let r = send_as(&c.app, "GET", "/login", Some(t), None, None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{name}");
    }
    let ok = acc::token_for("alf@example.com");
    assert_eq!(
        send_as(&c.app, "GET", "/login", Some(&ok), None, None)
            .await
            .status,
        StatusCode::OK
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn signing_in_works_when_the_access_email_matches_the_account(pool: PgPool) {
    let (c, _keys) = access_ctx(pool).await;
    add_user(&c.pool, "alf@example.com").await;
    let token = acc::token_for("Alf@Example.com");

    let r = access_login(&c, &token, "alf@example.com", PASSWORD).await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/"));
    let cookie = r
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let page = send_as(&c.app, "GET", "/", Some(&token), Some(&cookie), None).await;
    assert_eq!(page.status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn someone_allowed_by_access_cannot_sign_in_as_another_user(pool: PgPool) {
    let (c, _keys) = access_ctx(pool).await;
    add_user(&c.pool, "alf@example.com").await;
    add_user(&c.pool, "eva@example.com").await;
    let eva_token = acc::token_for("eva@example.com");

    // Eva passed Access, and knows (or guesses) Alf's password.
    let r = access_login(&c, &eva_token, "alf@example.com", PASSWORD).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.set_cookie().is_none());
    assert!(
        r.body.contains("Wrong email or password."),
        "same message as a wrong password"
    );
    // Her own account still works.
    assert_eq!(
        access_login(&c, &eva_token, "eva@example.com", PASSWORD)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_stolen_session_cookie_is_useless_with_a_different_access_identity(pool: PgPool) {
    let (c, _keys) = access_ctx(pool).await;
    add_user(&c.pool, "alf@example.com").await;
    let alf_token = acc::token_for("alf@example.com");
    let eva_token = acc::token_for("eva@example.com");
    let r = access_login(&c, &alf_token, "alf@example.com", PASSWORD).await;
    let cookie = r
        .set_cookie()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let with_eva = send_as(&c.app, "GET", "/", Some(&eva_token), Some(&cookie), None).await;
    assert_eq!(
        (with_eva.status, with_eva.location()),
        (StatusCode::SEE_OTHER, "/login")
    );
    assert_eq!(
        send_as(&c.app, "GET", "/", Some(&alf_token), Some(&cookie), None)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send_as(&c.app, "GET", "/", None, Some(&cookie), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn an_invite_can_only_be_used_by_the_invited_email(pool: PgPool) {
    let (c, _keys) = access_ctx(pool).await;
    let (_, link_token) = invite_for(&c, "eva@example.com", Duration::days(7)).await;
    let uri = format!("/invite/{link_token}");
    let body = form(&[("password", PASSWORD), ("confirm", PASSWORD)]);
    let alf = acc::token_for("alf@example.com");
    let eva = acc::token_for("eva@example.com");

    assert_eq!(
        send_as(&c.app, "GET", &uri, Some(&alf), None, None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send_as(&c.app, "POST", &uri, Some(&alf), None, Some(body.clone()))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert!(
        store::login_row(&c.pool, "eva@example.com")
            .await
            .unwrap()
            .is_none(),
        "nothing was set"
    );

    assert_eq!(
        send_as(&c.app, "GET", &uri, Some(&eva), None, None)
            .await
            .status,
        StatusCode::OK
    );
    let done = send_as(&c.app, "POST", &uri, Some(&eva), None, Some(body)).await;
    assert_eq!(
        (done.status, done.location()),
        (StatusCode::SEE_OTHER, "/settings?notice=welcome")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn when_cloudflares_keys_cannot_be_fetched_the_site_stays_closed(pool: PgPool) {
    let mut cfg = acc::config(&acc::key_server().await);
    cfg.certs_url = Some("http://127.0.0.1:1/certs".into());
    let gym = Arc::new(FakeGym::default());
    let state = AppState::new(
        pool.clone(),
        gym,
        cipher(),
        WebConfig {
            access: Some(cfg),
            ..WebConfig::default()
        },
    );
    let app = router(state);
    let r = send_as(
        &app,
        "GET",
        "/login",
        Some(&acc::token_for("alf@example.com")),
        None,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        send_as(&app, "GET", "/healthz", None, None, None)
            .await
            .status,
        StatusCode::OK
    );
}
