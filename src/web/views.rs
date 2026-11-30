//! Turns database rows and class lists into what the templates show.
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::Europe::Stockholm;

use crate::{gym::GroupActivity, planner::Rule};

pub const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

#[derive(Debug, Clone, PartialEq)]
pub struct ClassRow {
    pub id: i64,
    pub time: String,
    pub name: String,
    pub instructor: String,
    pub spots: String,
    pub opens: String,
    pub status_label: &'static str,
    pub status_class: &'static str,
    pub can_pick: bool,
    pub can_unpick: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DayGroup {
    pub label: String,
    pub classes: Vec<ClassRow>,
}

fn attempt_badge(status: &str) -> (&'static str, &'static str) {
    match status {
        "booked" => ("Booked", "ok"),
        "already_booked" => ("Already booked", "ok"),
        "full" => ("Full", "bad"),
        "attempting" => ("Booking now", "wait"),
        _ => ("Failed", "bad"),
    }
}

fn opens_text(opens: Option<DateTime<Utc>>, now: DateTime<Utc>) -> String {
    match opens {
        None => "-".into(),
        Some(t) if t <= now => "Open now".into(),
        Some(t) => format!(
            "Opens {}",
            t.with_timezone(&Stockholm).format("%a %-d %b %H:%M")
        ),
    }
}

/// Classes starting within `days` days, grouped by local (Stockholm) day.
pub fn build_days(
    classes: &[GroupActivity],
    now: DateTime<Utc>,
    days: i64,
    picks: &HashSet<i64>,
    attempts: &HashMap<i64, String>,
    rules: &[Rule],
) -> Vec<DayGroup> {
    let limit = now + chrono::Duration::days(days);
    let mut sorted: Vec<&GroupActivity> = classes
        .iter()
        .filter(|c| c.duration.start > now && c.duration.start <= limit)
        .collect();
    sorted.sort_by_key(|c| (c.duration.start, c.id));

    let mut by_day: BTreeMap<NaiveDate, Vec<ClassRow>> = BTreeMap::new();
    for c in sorted {
        let local = c.duration.start.with_timezone(&Stockholm);
        let attempt = attempts.get(&c.id);
        let picked = picks.contains(&c.id);
        let by_rule = rules.iter().any(|r| r.matches(c));
        let (status_label, status_class) = match attempt {
            Some(s) => attempt_badge(s),
            None if c.cancelled => ("Cancelled", "bad"),
            None if picked => ("Picked", "plan"),
            None if by_rule => ("By rule", "plan"),
            None => ("", ""),
        };
        by_day
            .entry(local.date_naive())
            .or_default()
            .push(ClassRow {
                id: c.id,
                time: format!(
                    "{}-{}",
                    local.format("%H:%M"),
                    c.duration.end.with_timezone(&Stockholm).format("%H:%M")
                ),
                name: c.name.clone(),
                instructor: c
                    .instructors
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                spots: format!("{}/{}", c.slots.left_to_book, c.slots.total),
                opens: opens_text(c.bookable_earliest, now),
                status_label,
                status_class,
                can_pick: attempt.is_none() && !picked && !by_rule && !c.cancelled,
                can_unpick: attempt.is_none() && picked,
            });
    }
    by_day
        .into_iter()
        .map(|(date, classes)| DayGroup {
            label: date.format("%A %-d %B").to_string(),
            classes,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gym::model::{BusinessUnit, Instructor, Slots, TimeSpan};
    use chrono::{NaiveTime, Weekday};

    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn class(id: i64, name: &str, start: &str) -> GroupActivity {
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
                id: 26,
                name: "x".into(),
            },
            bookable_earliest: Some(start - chrono::Duration::days(7)),
            bookable_latest: None,
            instructors: vec![
                Instructor {
                    name: "Anna".into(),
                },
                Instructor { name: "Bo".into() },
            ],
            slots: Slots {
                left_to_book: 2,
                total: 12,
                has_waiting_list: false,
            },
        }
    }

    const NOW: &str = "2026-11-30T12:00:00Z";

    fn days(
        classes: &[GroupActivity],
        picks: &[i64],
        attempts: &[(i64, &str)],
        rules: &[Rule],
    ) -> Vec<DayGroup> {
        build_days(
            classes,
            t(NOW),
            14,
            &picks.iter().copied().collect(),
            &attempts.iter().map(|(i, s)| (*i, s.to_string())).collect(),
            rules,
        )
    }

    #[test]
    fn groups_by_local_day_and_formats_times_in_stockholm() {
        // 23:30Z on 1 Dec is 00:30 on 2 Dec in Stockholm.
        let cs = [
            class(1, "Late", "2026-12-01T23:30:00Z"),
            class(2, "Early", "2026-12-01T07:30:00Z"),
        ];
        let d = days(&cs, &[], &[], &[]);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].label, "Tuesday 1 December");
        assert_eq!(d[0].classes[0].time, "08:30-09:30");
        assert_eq!(d[1].label, "Wednesday 2 December");
        assert_eq!(d[1].classes[0].time, "00:30-01:30");
        assert_eq!(d[0].classes[0].instructor, "Anna, Bo");
        assert_eq!(d[0].classes[0].spots, "2/12");
    }

    #[test]
    fn hides_past_classes_and_classes_beyond_the_range() {
        let cs = [
            class(1, "Past", "2026-11-30T11:00:00Z"),
            class(2, "Soon", "2026-12-01T10:00:00Z"),
            class(3, "Far", "2026-12-20T10:00:00Z"),
        ];
        let d = days(&cs, &[], &[], &[]);
        assert_eq!(
            d.iter()
                .flat_map(|g| &g.classes)
                .map(|c| c.id)
                .collect::<Vec<_>>(),
            vec![2]
        );
    }

    #[test]
    fn opens_text_says_open_now_or_gives_the_local_time() {
        let open = class(1, "A", "2026-12-03T10:00:00Z"); // opened 26 Nov
        let later = class(2, "B", "2026-12-14T10:00:00Z"); // opens 7 Dec 10:00Z = 11:00 local
        let d = days(&[open, later], &[], &[], &[]);
        assert_eq!(d[0].classes[0].opens, "Open now");
        assert_eq!(d[1].classes[0].opens, "Opens Mon 7 Dec 11:00");
    }

    #[test]
    fn status_precedence_and_buttons() {
        let rule = Rule {
            id: 1,
            business_unit: 26,
            weekday: Weekday::Wed,
            start_time: NaiveTime::from_hms_opt(11, 0, 0).unwrap(),
            name_match: "styrka".into(),
            allow_waiting_list: false,
        };
        let mut cancelled = class(5, "Zumba", "2026-12-04T10:00:00Z");
        cancelled.cancelled = true;
        let cs = [
            class(1, "Zumba", "2026-12-01T10:00:00Z"),  // nothing
            class(2, "Zumba", "2026-12-01T11:00:00Z"),  // picked
            class(3, "Styrka", "2026-12-02T10:00:00Z"), // by rule (Wed 11:00 local)
            class(4, "Zumba", "2026-12-03T10:00:00Z"),  // booked
            cancelled,
        ];
        let d = days(&cs, &[2], &[(4, "booked")], &[rule]);
        let row = |id| {
            d.iter()
                .flat_map(|g| &g.classes)
                .find(|c| c.id == id)
                .unwrap()
                .clone()
        };

        assert_eq!(
            (row(1).status_label, row(1).can_pick, row(1).can_unpick),
            ("", true, false)
        );
        assert_eq!(
            (row(2).status_label, row(2).can_pick, row(2).can_unpick),
            ("Picked", false, true)
        );
        assert_eq!(
            (row(3).status_label, row(3).can_pick, row(3).can_unpick),
            ("By rule", false, false)
        );
        assert_eq!(
            (row(4).status_label, row(4).can_pick, row(4).can_unpick),
            ("Booked", false, false)
        );
        assert_eq!((row(5).status_label, row(5).can_pick), ("Cancelled", false));
    }

    #[test]
    fn attempted_picks_cannot_be_removed() {
        let cs = [class(1, "Zumba", "2026-12-01T10:00:00Z")];
        let r = &days(&cs, &[1], &[(1, "full")], &[])[0].classes[0];
        assert_eq!(
            (r.status_label, r.status_class, r.can_unpick),
            ("Full", "bad", false)
        );
    }
}
