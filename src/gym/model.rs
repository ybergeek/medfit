use chrono::{DateTime, Utc};
use serde::Deserialize;

/// One scheduled group class, as returned by the public class list.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupActivity {
    pub id: i64,
    pub name: String,
    pub cancelled: bool,
    pub duration: TimeSpan,
    pub business_unit: BusinessUnit,
    pub bookable_earliest: Option<DateTime<Utc>>,
    pub bookable_latest: Option<DateTime<Utc>>,
    #[serde(default)]
    pub instructors: Vec<Instructor>,
    pub slots: Slots,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct BusinessUnit {
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct TimeSpan {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Instructor {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Slots {
    pub left_to_book: i64,
    pub total: i64,
    pub has_waiting_list: bool,
}

/// One of the customer's group-class bookings.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyBooking {
    pub group_activity: ActivityRef,
    pub duration: TimeSpan,
    pub business_unit: BusinessUnit,
}

/// The class a booking refers to. `id` equals `GroupActivity::id`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ActivityRef {
    pub id: i64,
    pub name: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/groupactivities.json");

    #[test]
    fn parses_real_class_list() {
        let classes: Vec<GroupActivity> = serde_json::from_str(FIXTURE).unwrap();
        assert_eq!(classes.len(), 4);
        let first = &classes[0];
        assert!(!first.name.is_empty());
        assert!(first.bookable_earliest.unwrap() < first.duration.start);
        assert!(first.duration.start < first.duration.end);
    }

    #[test]
    fn parses_real_my_bookings() {
        let raw = include_str!("../../tests/fixtures/my_bookings.json");
        let bookings: Vec<MyBooking> = serde_json::from_str(raw).unwrap();
        assert_eq!(bookings.len(), 4);
        assert!(bookings.iter().any(|b| b.business_unit.id == 165));
    }

    #[test]
    fn fixture_contains_a_full_class() {
        let classes: Vec<GroupActivity> = serde_json::from_str(FIXTURE).unwrap();
        assert!(classes.iter().any(|c| c.slots.left_to_book == 0));
    }
}
