//! Turns database rows and class lists into what the templates show.
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Days, NaiveDate, Utc};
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
    /// Matches one of the user's hidden words (shown only on request).
    pub hidden: bool,
    /// Offer a "Hide" button: the class has no status of its own and is not hidden yet.
    pub can_hide: bool,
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

/// The last day shown, counted from today. Matches how far ahead the class
/// list is fetched.
pub const LAST_DAY: i64 = 14;

/// What the Classes page shows.
pub struct Filters<'a> {
    /// First day shown, counted from today in Stockholm time (0 = today).
    pub from_days: i64,
    pub to_days: i64,
    /// Words the user does not want to see in class names (any case).
    pub hidden: &'a [String],
    pub show_hidden: bool,
}

pub struct Listing {
    pub days: Vec<DayGroup>,
    /// Classes in the date range that the user's hidden words filter out.
    pub hidden_count: usize,
}

/// Classes in the date range (whole Stockholm days), grouped by day.
///
/// A class the user has picked, that matches a rule, or that has been
/// attempted is never hidden, so a hidden word cannot make a booking vanish.
pub fn build_days(
    classes: &[GroupActivity],
    now: DateTime<Utc>,
    filters: &Filters,
    picks: &HashSet<i64>,
    attempts: &HashMap<i64, String>,
    rules: &[Rule],
) -> Listing {
    let today = now.with_timezone(&Stockholm).date_naive();
    let first = today + Days::new(filters.from_days.max(0) as u64);
    let last = today + Days::new(filters.to_days.max(0) as u64);
    let words: Vec<String> = filters
        .hidden
        .iter()
        .map(|w| w.trim().to_lowercase())
        .filter(|w| !w.is_empty())
        .collect();

    let mut sorted: Vec<&GroupActivity> = classes
        .iter()
        .filter(|c| {
            let day = c.duration.start.with_timezone(&Stockholm).date_naive();
            c.duration.start > now && day >= first && day <= last
        })
        .collect();
    sorted.sort_by_key(|c| (c.duration.start, c.id));

    let mut hidden_count = 0;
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
        let lower_name = c.name.to_lowercase();
        let word_matches = words.iter().any(|w| lower_name.contains(w.as_str()));
        let has_own_status = attempt.is_some() || picked || by_rule;
        let hidden = word_matches && !has_own_status;
        if hidden {
            hidden_count += 1;
            if !filters.show_hidden {
                continue;
            }
        }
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
                hidden,
                can_hide: !has_own_status && !word_matches,
            });
    }
    Listing {
        days: by_day
            .into_iter()
            .map(|(date, classes)| DayGroup {
                label: date.format("%A %-d %B").to_string(),
                classes,
            })
            .collect(),
        hidden_count,
    }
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

    fn listing(
        classes: &[GroupActivity],
        filters: &Filters,
        picks: &[i64],
        attempts: &[(i64, &str)],
        rules: &[Rule],
    ) -> Listing {
        build_days(
            classes,
            t(NOW),
            filters,
            &picks.iter().copied().collect(),
            &attempts.iter().map(|(i, s)| (*i, s.to_string())).collect(),
            rules,
        )
    }

    /// Everything from today to the last day, nothing hidden.
    fn days(
        classes: &[GroupActivity],
        picks: &[i64],
        attempts: &[(i64, &str)],
        rules: &[Rule],
    ) -> Vec<DayGroup> {
        let all = Filters {
            from_days: 0,
            to_days: LAST_DAY,
            hidden: &[],
            show_hidden: false,
        };
        listing(classes, &all, picks, attempts, rules).days
    }

    fn ids(l: &Listing) -> Vec<i64> {
        l.days
            .iter()
            .flat_map(|g| &g.classes)
            .map(|c| c.id)
            .collect()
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

    #[test]
    fn from_days_counts_whole_stockholm_days_not_hours() {
        // NOW is Monday 30 Nov, 13:00 in Stockholm. Day 7 is Monday 7 Dec.
        let cs = [
            class(1, "A", "2026-12-06T22:59:00Z"), // 6 Dec 23:59 local: day 6
            class(2, "B", "2026-12-06T23:00:00Z"), // 7 Dec 00:00 local: first minute of day 7
            class(3, "C", "2026-12-07T05:00:00Z"), // 7 Dec 06:00 local, less than 7*24h from NOW
            class(4, "D", "2026-12-14T22:00:00Z"), // 14 Dec 23:00 local: last day
            class(5, "E", "2026-12-14T23:00:00Z"), // 15 Dec 00:00 local: too far
        ];
        let from_seven = Filters {
            from_days: 7,
            to_days: LAST_DAY,
            hidden: &[],
            show_hidden: false,
        };
        assert_eq!(
            ids(&listing(&cs, &from_seven, &[], &[], &[])),
            vec![2, 3, 4]
        );
        let from_today = Filters {
            from_days: 0,
            to_days: LAST_DAY,
            hidden: &[],
            show_hidden: false,
        };
        assert_eq!(
            ids(&listing(&cs, &from_today, &[], &[], &[])),
            vec![1, 2, 3, 4]
        );
    }

    fn hide(words: &[String], show: bool) -> Filters<'_> {
        Filters {
            from_days: 0,
            to_days: LAST_DAY,
            hidden: words,
            show_hidden: show,
        }
    }

    #[test]
    fn hidden_words_remove_classes_ignoring_case_and_are_counted() {
        let cs = [
            class(1, "Zumba Gold*", "2026-12-01T10:00:00Z"),
            class(2, "Afro Dance", "2026-12-01T11:00:00Z"),
            class(3, "Styrka", "2026-12-01T12:00:00Z"),
        ];
        let words = vec!["ZUMBA".to_string(), " afro ".to_string(), "  ".to_string()];
        let l = listing(&cs, &hide(&words, false), &[], &[], &[]);
        assert_eq!(ids(&l), vec![3]);
        assert_eq!(l.hidden_count, 2);

        // On request they are shown again, marked as hidden.
        let l = listing(&cs, &hide(&words, true), &[], &[], &[]);
        assert_eq!(ids(&l), vec![1, 2, 3]);
        assert_eq!(l.hidden_count, 2);
        let rows: Vec<_> = l.days.iter().flat_map(|g| &g.classes).collect();
        assert_eq!(
            rows.iter().map(|r| r.hidden).collect::<Vec<_>>(),
            vec![true, true, false]
        );
    }

    #[test]
    fn an_empty_word_list_hides_nothing() {
        let cs = [class(1, "Zumba", "2026-12-01T10:00:00Z")];
        let l = listing(&cs, &hide(&[], false), &[], &[], &[]);
        assert_eq!((ids(&l), l.hidden_count), (vec![1], 0));
    }

    #[test]
    fn picked_attempted_and_rule_classes_are_never_hidden() {
        let rule = Rule {
            id: 1,
            business_unit: 26,
            weekday: Weekday::Wed,
            start_time: NaiveTime::from_hms_opt(11, 0, 0).unwrap(),
            name_match: "zumba".into(),
            allow_waiting_list: false,
        };
        let cs = [
            class(1, "Zumba", "2026-12-01T10:00:00Z"), // picked
            class(2, "Zumba", "2026-12-01T11:00:00Z"), // attempted
            class(3, "Zumba", "2026-12-02T10:00:00Z"), // by rule (Wed 11:00 local)
            class(4, "Zumba", "2026-12-03T10:00:00Z"), // nothing: hidden
        ];
        let words = vec!["zumba".to_string()];
        let l = listing(&cs, &hide(&words, false), &[1], &[(2, "booked")], &[rule]);
        assert_eq!(ids(&l), vec![1, 2, 3]);
        assert_eq!(l.hidden_count, 1);
    }

    #[test]
    fn hide_button_only_on_classes_without_status_that_are_not_hidden_yet() {
        let cs = [
            class(1, "Yoga", "2026-12-01T10:00:00Z"),
            class(2, "Zumba", "2026-12-01T11:00:00Z"),
            class(3, "Pilates", "2026-12-01T12:00:00Z"),
        ];
        let words = vec!["zumba".to_string()];
        let l = listing(&cs, &hide(&words, true), &[3], &[], &[]);
        let row = |id| {
            l.days
                .iter()
                .flat_map(|g| &g.classes)
                .find(|c| c.id == id)
                .unwrap()
                .clone()
        };
        assert!(row(1).can_hide);
        assert!(!row(2).can_hide, "already hidden");
        assert!(!row(3).can_hide, "picked");
    }
}
