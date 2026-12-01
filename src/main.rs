//! Command-line tool for the Medfit auto-booker.
//!
//! Environment:
//!   DATABASE_URL           Postgres connection string (database commands)
//!   MEDFIT_ENCRYPTION_KEY  base64 of 32 bytes, see `genkey`
//!   MEDFIT_USER, MEDFIT_PASS  gym login (login, bookings, book, account set)
//!   MEDFIT_LISTEN          web server address for `run` (default 0.0.0.0:8080)
//!   MEDFIT_BASE_URL        public address, used in invite links
//!   MEDFIT_COOKIE_SECURE   set to `false` only for plain-HTTP testing
//!   MEDFIT_ACCESS_TEAM_DOMAIN, MEDFIT_ACCESS_AUD
//!                          require Cloudflare Access tokens (set both, or neither)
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
    web::{self, AppState, WebConfig, access::AccessConfig},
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

/// Cloudflare Access checking, from `MEDFIT_ACCESS_TEAM_DOMAIN` and
/// `MEDFIT_ACCESS_AUD`. Both or neither: setting only one is a mistake that
/// would silently leave the site unprotected, so it stops the start.
fn access_config() -> Res<Option<AccessConfig>> {
    let get = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    match (get("MEDFIT_ACCESS_TEAM_DOMAIN"), get("MEDFIT_ACCESS_AUD")) {
        (Some(team), Some(aud)) => {
            tracing::info!("requiring Cloudflare Access tokens from {team}");
            Ok(Some(AccessConfig::new(&team, &aud)))
        }
        (None, None) => {
            tracing::warn!(
                "Cloudflare Access is NOT being checked (MEDFIT_ACCESS_TEAM_DOMAIN and MEDFIT_ACCESS_AUD are not set)"
            );
            Ok(None)
        }
        _ => Err("set both MEDFIT_ACCESS_TEAM_DOMAIN and MEDFIT_ACCESS_AUD, or neither".into()),
    }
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
            let access = access_config()?;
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
                    access,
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
