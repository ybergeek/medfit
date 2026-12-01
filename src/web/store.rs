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

/// Name and email of the person an unused, unexpired invite is for.
pub async fn invite_owner(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<(String, String)>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT u.display_name, u.email FROM invites i JOIN users u ON u.id = i.user_id
         WHERE i.token_hash = $1 AND i.used_at IS NULL AND i.expires_at > now() AND u.active",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| (r.get("display_name"), r.get("email"))))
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

/// First day shown on the Classes page, counted from today.
pub async fn list_from_days(pool: &PgPool, user_id: i64) -> Result<i64, sqlx::Error> {
    let days: i16 = sqlx::query_scalar("SELECT list_from_days FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await?;
    Ok(i64::from(days))
}

pub async fn set_list_from_days(pool: &PgPool, user_id: i64, days: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET list_from_days = $2 WHERE id = $1")
        .bind(user_id)
        .bind(days as i16)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub struct HiddenName {
    pub id: i64,
    pub name: String,
}

pub async fn hidden_names(pool: &PgPool, user_id: i64) -> Result<Vec<HiddenName>, sqlx::Error> {
    let rows =
        sqlx::query("SELECT id, name FROM hidden_names WHERE user_id = $1 ORDER BY lower(name)")
            .bind(user_id)
            .fetch_all(pool)
            .await?;
    Ok(rows
        .into_iter()
        .map(|r| HiddenName {
            id: r.get("id"),
            name: r.get("name"),
        })
        .collect())
}

/// Add a word to hide. Returns `false` if the user already has it (in any case).
pub async fn add_hidden_name(pool: &PgPool, user_id: i64, name: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO hidden_names (user_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(name)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn delete_hidden_name(pool: &PgPool, user_id: i64, id: i64) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM hidden_names WHERE id = $2 AND user_id = $1")
        .bind(user_id)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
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
            invite_owner(&pool, b"tok").await.unwrap(),
            Some(("Test".to_string(), "a@example.com".to_string()))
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
        assert!(invite_owner(&pool, b"tok").await.unwrap().is_none());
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

    #[sqlx::test(migrations = "./migrations")]
    async fn list_from_days_defaults_to_seven_and_is_per_user(pool: PgPool) {
        let (a, b) = (
            user(&pool, "a@example.com").await,
            user(&pool, "b@example.com").await,
        );
        assert_eq!(list_from_days(&pool, a).await.unwrap(), 7);
        set_list_from_days(&pool, a, 0).await.unwrap();
        assert_eq!(list_from_days(&pool, a).await.unwrap(), 0);
        assert_eq!(list_from_days(&pool, b).await.unwrap(), 7);
        assert!(
            set_list_from_days(&pool, a, 15).await.is_err(),
            "database refuses values above 14"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn hidden_names_are_unique_per_user_ignoring_case_and_scoped(pool: PgPool) {
        let (a, b) = (
            user(&pool, "a@example.com").await,
            user(&pool, "b@example.com").await,
        );
        assert!(add_hidden_name(&pool, a, "Zumba").await.unwrap());
        assert!(
            !add_hidden_name(&pool, a, "zumba").await.unwrap(),
            "same word, other case"
        );
        assert!(add_hidden_name(&pool, a, "Afro").await.unwrap());
        assert!(
            add_hidden_name(&pool, b, "Zumba").await.unwrap(),
            "other user can hide it too"
        );

        let names: Vec<String> = hidden_names(&pool, a)
            .await
            .unwrap()
            .into_iter()
            .map(|h| h.name)
            .collect();
        assert_eq!(names, vec!["Afro", "Zumba"]);
        assert_eq!(hidden_names(&pool, b).await.unwrap().len(), 1);

        let id = hidden_names(&pool, a).await.unwrap()[0].id;
        assert!(
            !delete_hidden_name(&pool, b, id).await.unwrap(),
            "other user cannot remove it"
        );
        assert!(delete_hidden_name(&pool, a, id).await.unwrap());
        assert_eq!(hidden_names(&pool, a).await.unwrap().len(), 1);
    }
}
