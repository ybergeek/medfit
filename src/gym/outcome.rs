use chrono::{DateTime, Utc};
use serde_json::Value;

/// What the gym answered to a booking request.
#[derive(Debug, Clone, PartialEq)]
pub enum BookOutcome {
    /// The booking was created (or the customer was put on the waiting list
    /// when that was allowed).
    Booked,
    /// HTTP 403 `NO_FREE_SLOTS_AVAILABLE`. The gym gives the same answer when
    /// the customer already holds a booking, so callers must check
    /// `my_bookings` to tell the two apart.
    NoFreeSlots,
    /// HTTP 403 `TOO_EARLY_TO_BOOK`. `earliest` is when booking opens.
    TooEarly { earliest: Option<DateTime<Utc>> },
}

/// Map a rejected booking response to an outcome. Returns `None` for any
/// answer that is not one of the known rejections.
pub fn classify_rejection(status: u16, body: &str) -> Option<BookOutcome> {
    if status != 403 {
        return None;
    }
    let v: Value = serde_json::from_str(body).ok()?;
    match v.get("errorCode")?.as_str()? {
        "NO_FREE_SLOTS_AVAILABLE" => Some(BookOutcome::NoFreeSlots),
        "TOO_EARLY_TO_BOOK" => Some(BookOutcome::TooEarly {
            earliest: v
                .get("earliestTimepoint")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok()),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_captured_rejections() {
        let full = include_str!("../../tests/fixtures/book_full_403.json");
        let early = include_str!("../../tests/fixtures/book_not_open_403.json");
        let already = include_str!("../../tests/fixtures/book_already_403.json");
        assert_eq!(
            classify_rejection(403, full),
            Some(BookOutcome::NoFreeSlots)
        );
        assert_eq!(
            classify_rejection(403, already),
            Some(BookOutcome::NoFreeSlots)
        );
        assert_eq!(
            classify_rejection(403, early),
            Some(BookOutcome::TooEarly {
                earliest: Some("2026-11-29T05:00:00Z".parse().unwrap())
            })
        );
    }

    #[test]
    fn unknown_answers_are_not_classified() {
        assert_eq!(
            classify_rejection(403, r#"{"errorCode":"SOMETHING_NEW"}"#),
            None
        );
        assert_eq!(classify_rejection(403, "not json"), None);
        assert_eq!(
            classify_rejection(401, r#"{"errorCode":"NO_FREE_SLOTS_AVAILABLE"}"#),
            None
        );
    }
}
