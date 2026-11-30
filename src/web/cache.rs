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
