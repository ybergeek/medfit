//! Decides which classes a user's rules and picks want booked. Pure logic:
//! no I/O, the current time is passed in.
use std::collections::HashSet;

use chrono::{DateTime, Datelike, NaiveTime, Timelike, Utc, Weekday};
use chrono_tz::Europe::Stockholm;

use crate::gym::GroupActivity;

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: i64,
    pub business_unit: i64,
    pub weekday: Weekday,
    /// Local time in Europe/Stockholm.
    pub start_time: NaiveTime,
    /// Case-insensitive substring of the class name.
    pub name_match: String,
    pub allow_waiting_list: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pick {
    pub id: i64,
    pub business_unit: i64,
    pub gym_class_id: i64,
    pub allow_waiting_list: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Rule,
    Pick,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Rule => "rule",
            Source::Pick => "pick",
        }
    }
}

/// A class that should be booked, and when booking opens.
#[derive(Debug, Clone, PartialEq)]
pub struct Planned {
    pub class_id: i64,
    pub class_name: String,
    pub business_unit: i64,
    pub starts_at: DateTime<Utc>,
    pub opens_at: DateTime<Utc>,
    pub allow_waiting_list: bool,
    pub source: Source,
}

impl Rule {
    /// True if this rule wants the class: same location, local weekday and
    /// start time, and the class name contains the rule's text.
    pub fn matches(&self, c: &GroupActivity) -> bool {
        if c.business_unit.id != self.business_unit {
            return false;
        }
        let local = c.duration.start.with_timezone(&Stockholm);
        local.weekday() == self.weekday
            && local.hour() == self.start_time.hour()
            && local.minute() == self.start_time.minute()
            && c.name
                .to_lowercase()
                .contains(&self.name_match.to_lowercase())
    }
}

/// `skip` holds class ids that must not be planned: classes already booked at
/// the gym and classes already attempted. Picks win over rules for the same
/// class. The result is sorted by opening time.
pub fn plan(
    rules: &[Rule],
    picks: &[Pick],
    classes: &[GroupActivity],
    skip: &HashSet<i64>,
    now: DateTime<Utc>,
) -> Vec<Planned> {
    let mut seen: HashSet<i64> = HashSet::new();
    let mut out = Vec::new();
    let mut consider = |c: &GroupActivity, waiting: bool, source: Source| {
        let Some(opens_at) = c.bookable_earliest else {
            return;
        };
        let window_closed = c.bookable_latest.is_some_and(|l| l < now);
        if c.cancelled || c.duration.start <= now || window_closed || skip.contains(&c.id) {
            return;
        }
        if !seen.insert(c.id) {
            return;
        }
        out.push(Planned {
            class_id: c.id,
            class_name: c.name.clone(),
            business_unit: c.business_unit.id,
            starts_at: c.duration.start,
            opens_at,
            allow_waiting_list: waiting,
            source,
        });
    };
    for pick in picks {
        if let Some(c) = classes
            .iter()
            .find(|c| c.id == pick.gym_class_id && c.business_unit.id == pick.business_unit)
        {
            consider(c, pick.allow_waiting_list, Source::Pick);
        }
    }
    for rule in rules {
        for c in classes.iter().filter(|c| rule.matches(c)) {
            consider(c, rule.allow_waiting_list, Source::Rule);
        }
    }
    out.sort_by_key(|p| (p.opens_at, p.class_id));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gym::model::{BusinessUnit, Slots, TimeSpan};

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn class(id: i64, name: &str, start: &str, bu: i64) -> GroupActivity {
        let start = t(start);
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
            bookable_earliest: Some(start - chrono::Duration::days(7)),
            bookable_latest: Some(start - chrono::Duration::minutes(5)),
            instructors: vec![],
            slots: Slots {
                left_to_book: 5,
                total: 10,
                has_waiting_list: false,
            },
        }
    }

    fn rule(weekday: Weekday, hh: u32, mm: u32, name: &str) -> Rule {
        Rule {
            id: 1,
            business_unit: 26,
            weekday,
            start_time: NaiveTime::from_hms_opt(hh, mm, 0).unwrap(),
            name_match: name.into(),
            allow_waiting_list: false,
        }
    }

    const NOW: &str = "2026-11-26T12:00:00Z";

    #[test]
    fn rule_matches_local_weekday_time_and_name() {
        // 2026-12-03 is a Thursday; 07:30Z is 08:30 in Stockholm (UTC+1).
        let c = class(1, "Träning MedWeight Plus", "2026-12-03T07:30:00Z", 26);
        let got = plan(
            &[rule(Weekday::Thu, 8, 30, "medweight")],
            &[],
            &[c],
            &HashSet::new(),
            t(NOW),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].source, Source::Rule);
        assert_eq!(got[0].opens_at, t("2026-11-26T07:30:00Z"));
    }

    #[test]
    fn local_time_follows_daylight_saving() {
        // 2027-07-01 is a Thursday; 07:30Z is 09:30 in Stockholm (UTC+2).
        let c = class(1, "Zumba", "2027-07-01T07:30:00Z", 26);
        let now = t("2027-06-25T00:00:00Z");
        assert_eq!(
            plan(
                &[rule(Weekday::Thu, 9, 30, "zumba")],
                &[],
                std::slice::from_ref(&c),
                &HashSet::new(),
                now
            )
            .len(),
            1
        );
        assert!(
            plan(
                &[rule(Weekday::Thu, 8, 30, "zumba")],
                &[],
                &[c],
                &HashSet::new(),
                now
            )
            .is_empty()
        );
    }

    #[test]
    fn rule_does_not_match_other_weekday_time_name_or_unit() {
        let c = class(1, "Zumba", "2026-12-03T07:30:00Z", 26);
        let skip = HashSet::new();
        for r in [
            rule(Weekday::Fri, 8, 30, "zumba"),
            rule(Weekday::Thu, 9, 30, "zumba"),
            rule(Weekday::Thu, 8, 30, "yoga"),
            Rule {
                business_unit: 165,
                ..rule(Weekday::Thu, 8, 30, "zumba")
            },
        ] {
            assert!(plan(&[r], &[], std::slice::from_ref(&c), &skip, t(NOW)).is_empty());
        }
    }

    #[test]
    fn skips_cancelled_started_closed_and_skipped_classes() {
        let mut cancelled = class(1, "Zumba", "2026-12-03T07:30:00Z", 26);
        cancelled.cancelled = true;
        let started = class(2, "Zumba", "2026-11-26T11:00:00Z", 26);
        let mut closed = class(3, "Zumba", "2026-11-26T12:30:00Z", 26);
        closed.bookable_latest = Some(t("2026-11-26T11:00:00Z"));
        let skipped = class(4, "Zumba", "2026-12-10T07:30:00Z", 26);
        let mut no_window = class(5, "Zumba", "2026-12-17T07:30:00Z", 26);
        no_window.bookable_earliest = None;
        let picks: Vec<Pick> = [1, 2, 3, 4, 5]
            .iter()
            .map(|&id| Pick {
                id,
                business_unit: 26,
                gym_class_id: id,
                allow_waiting_list: false,
            })
            .collect();
        let skip = HashSet::from([4]);
        let got = plan(
            &[],
            &picks,
            &[cancelled, started, closed, skipped, no_window],
            &skip,
            t(NOW),
        );
        assert!(got.is_empty());
    }

    #[test]
    fn already_open_classes_are_planned_with_past_open_time() {
        let c = class(1, "Zumba", "2026-11-28T07:30:00Z", 26);
        let p = Pick {
            id: 1,
            business_unit: 26,
            gym_class_id: 1,
            allow_waiting_list: true,
        };
        let got = plan(&[], &[p], &[c], &HashSet::new(), t(NOW));
        assert_eq!(got.len(), 1);
        assert!(got[0].opens_at < t(NOW));
        assert!(got[0].allow_waiting_list);
    }

    #[test]
    fn pick_wins_over_rule_and_class_is_planned_once() {
        let c = class(1, "Zumba", "2026-12-03T07:30:00Z", 26);
        let p = Pick {
            id: 9,
            business_unit: 26,
            gym_class_id: 1,
            allow_waiting_list: true,
        };
        let got = plan(
            &[rule(Weekday::Thu, 8, 30, "zumba")],
            &[p],
            &[c],
            &HashSet::new(),
            t(NOW),
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].source, Source::Pick);
        assert!(got[0].allow_waiting_list);
    }

    #[test]
    fn results_are_sorted_by_opening_time() {
        let a = class(1, "Zumba", "2026-12-10T07:30:00Z", 26); // opens 12-03
        let b = class(2, "Zumba", "2026-12-03T07:30:00Z", 26); // opens 11-26
        let got = plan(
            &[rule(Weekday::Thu, 8, 30, "zumba")],
            &[],
            &[a, b],
            &HashSet::new(),
            t(NOW),
        );
        assert_eq!(
            got.iter().map(|p| p.class_id).collect::<Vec<_>>(),
            vec![2, 1]
        );
    }
}
