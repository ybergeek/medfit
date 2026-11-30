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
    .bind(email.trim().to_lowercase())
    .bind(display_name)
    .bind(role)
    .fetch_one(pool)
    .await
}

pub async fn user_id_by_email(pool: &PgPool, email: &str) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM users WHERE email = lower($1)")
        .bind(email.trim())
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
