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
