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
