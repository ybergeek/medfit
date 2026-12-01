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
    from_days: i64,
    hidden_count: usize,
    show_hidden: bool,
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
    from_days: i64,
    hidden: Vec<store::HiddenName>,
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
        "hidden" => "Hidden. Classes with that name no longer show up in the list.",
        "unhidden" => "Filter removed.",
        "display" => "Display settings saved.",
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
    extensions: axum::http::Extensions,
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
    // Behind Cloudflare Access, the Access identity must be this account's own email.
    let access_ok = st.access_allows(&extensions, &email);
    match user_id {
        Some(id) if password_ok && access_ok => {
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

/// The name on a valid invite, if the caller may use it. Behind Cloudflare
/// Access only the invited person's own email may.
async fn invite_name<G: GymApi>(
    st: &AppState<G>,
    extensions: &axum::http::Extensions,
    token_hash: &[u8],
) -> Result<String, AppError> {
    const GONE: &str = "This invite link is not valid or has expired.";
    let (name, email) = store::invite_owner(&st.pool, token_hash)
        .await?
        .ok_or(AppError::NotFound(GONE))?;
    if st.access_allows(extensions, &email) {
        Ok(name)
    } else {
        Err(AppError::NotFound(GONE))
    }
}

pub async fn invite_page<G: GymApi>(
    State(st): St<G>,
    extensions: axum::http::Extensions,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let name = invite_name(&st, &extensions, &auth::hash_token(&token)).await?;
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
    extensions: axum::http::Extensions,
    Path(token): Path<String>,
    Form(f): Form<InviteForm>,
) -> Result<Response, AppError> {
    let token_hash = auth::hash_token(&token);
    let name = invite_name(&st, &extensions, &token_hash).await?;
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
    /// `hidden` shows the classes the user's hidden words filter out.
    show: Option<String>,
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
    let from_days = store::list_from_days(&st.pool, uid).await?;
    let hidden: Vec<String> = store::hidden_names(&st.pool, uid)
        .await?
        .into_iter()
        .map(|h| h.name)
        .collect();
    let show_hidden = q.show.as_deref() == Some("hidden");
    let filters = views::Filters {
        from_days,
        to_days: views::LAST_DAY,
        hidden: &hidden,
        show_hidden,
    };
    let listing = views::build_days(&list, now, &filters, &picks, &attempts, &rules);

    Ok(render(ClassesPage {
        shell: shell(&auth, "classes"),
        csrf: auth.user.csrf_token.clone(),
        bu,
        locations: location_options(bu),
        days: listing.days,
        from_days,
        hidden_count: listing.hidden_count,
        show_hidden,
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
            from_days: store::list_from_days(&st.pool, auth.user.user_id).await?,
            hidden: store::hidden_names(&st.pool, auth.user.user_id).await?,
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

// ------------------------------------------------------------ display filters

const MAX_HIDDEN_NAMES: usize = 100;

/// Where to go after a form that can be sent from two pages.
fn back_to(back: Option<&str>, business_unit: Option<i64>, notice: &str) -> Response {
    let to = match back {
        Some("settings") => format!("/settings?notice={notice}"),
        _ => format!(
            "/?bu={}&notice={notice}",
            business_unit
                .filter(|b| valid_location(*b))
                .unwrap_or(LOCATIONS[0].0)
        ),
    };
    Redirect::to(&to).into_response()
}

#[derive(Deserialize)]
pub struct HideForm {
    csrf: String,
    name: String,
    /// `settings` or `classes`: which page sent the form.
    back: Option<String>,
    business_unit: Option<i64>,
}

pub async fn add_hidden<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<HideForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    let uid = auth.user.user_id;
    let name = f.name.trim().to_string();
    let problem = if name.is_empty() || name.chars().count() > 60 {
        Some("Enter a word from the class name (1-60 characters).")
    } else if store::hidden_names(&st.pool, uid).await?.len() >= MAX_HIDDEN_NAMES {
        Some("You have reached the limit of 100 hidden words.")
    } else {
        None
    };
    if let Some(msg) = problem {
        return if f.back.as_deref() == Some("settings") {
            settings_page(
                &st,
                &auth,
                StatusCode::BAD_REQUEST,
                None,
                Some(msg.to_string()),
            )
            .await
        } else {
            Err(AppError::BadRequest(msg.to_string()))
        };
    }
    store::add_hidden_name(&st.pool, uid, &name).await?;
    Ok(back_to(f.back.as_deref(), f.business_unit, "hidden"))
}

#[derive(Deserialize)]
pub struct UnhideForm {
    csrf: String,
    back: Option<String>,
    business_unit: Option<i64>,
}

pub async fn remove_hidden<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Form(f): Form<UnhideForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    if !store::delete_hidden_name(&st.pool, auth.user.user_id, id).await? {
        return Err(AppError::NotFound("No such filter."));
    }
    Ok(back_to(f.back.as_deref(), f.business_unit, "unhidden"))
}

#[derive(Deserialize)]
pub struct DisplayForm {
    csrf: String,
    from_days: i64,
}

pub async fn save_display<G: GymApi>(
    State(st): St<G>,
    auth: AuthUser,
    Form(f): Form<DisplayForm>,
) -> Result<Response, AppError> {
    check_csrf(&auth, &f.csrf)?;
    if !(0..=views::LAST_DAY).contains(&f.from_days) {
        return settings_page(
            &st,
            &auth,
            StatusCode::BAD_REQUEST,
            None,
            Some("Choose a number of days from 0 to 14.".into()),
        )
        .await;
    }
    store::set_list_from_days(&st.pool, auth.user.user_id, f.from_days).await?;
    Ok(Redirect::to("/settings?notice=display").into_response())
}
