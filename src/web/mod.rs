//! Web interface: server-rendered pages where users manage their rules and
//! picks and see what the scheduler did.
pub mod access;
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
use access::{AccessConfig, AccessIdentity, AccessVerifier};
use store::SessionUser;

/// The gym locations users can book at: (business unit id, name).
pub const LOCATIONS: [(i64, &str); 2] = [(26, "Flemingsberg"), (165, "Farsta")];
pub const SESSION_COOKIE: &str = "medfit_session";

#[derive(Debug, Clone)]
pub struct WebConfig {
    /// Mark the session cookie `Secure`. Turn off only for plain-HTTP testing.
    pub cookie_secure: bool,
    pub session_ttl: chrono::Duration,
    /// Require a Cloudflare Access token on every request. `None` turns the
    /// check off (local testing only).
    pub access: Option<AccessConfig>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            cookie_secure: true,
            session_ttl: chrono::Duration::days(14),
            access: None,
        }
    }
}

pub struct AppState<G: GymApi> {
    pub pool: PgPool,
    pub gym: Arc<G>,
    pub cipher: Cipher,
    pub cfg: WebConfig,
    pub(crate) access: Option<AccessVerifier>,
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
            access: cfg.access.as_ref().map(AccessVerifier::new),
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

impl<G: GymApi> AppState<G> {
    /// With Access checking on, the Cloudflare identity of the request must be
    /// the account's own email. With it off, everything is allowed.
    pub(crate) fn access_allows(&self, extensions: &axum::http::Extensions, email: &str) -> bool {
        self.access.is_none()
            || extensions
                .get::<AccessIdentity>()
                .is_some_and(|id| id.email == email.trim().to_lowercase())
    }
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
            // A session only counts for the person Cloudflare Access says is calling.
            Ok(Some(user)) if state.access_allows(&parts.extensions, &user.email) => {
                Ok(AuthUser { user, token_hash })
            }
            Ok(Some(_)) => Err(login()),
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
        .route("/hidden", post(pages::add_hidden::<G>))
        .route("/hidden/{id}/delete", post(pages::remove_hidden::<G>))
        .route("/history", get(pages::history::<G>))
        .route("/settings", get(pages::settings::<G>))
        .route("/settings/password", post(pages::change_password::<G>))
        .route("/settings/gym", post(pages::save_gym_login::<G>))
        .route("/settings/display", post(pages::save_display::<G>))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            access::guard::<G>,
        ))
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
