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
