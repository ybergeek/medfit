//! Small command-line tool for exercising the gym client.
//!
//! Credentials come from MEDFIT_USER and MEDFIT_PASS (never from arguments,
//! so they stay out of shell history).
//!
//!   medfit classes [days]          list upcoming classes (default 8 days)
//!   medfit login                   check that the credentials work
//!   medfit bookings                show your bookings as raw JSON
//!   medfit book <class-id> [--waiting-list]   book one class, print raw reply

use chrono::{Duration, Utc};
use medfit::gym::{GymClient, GymConfig, GymError};
use std::process::ExitCode;

fn credentials() -> Result<(String, String), String> {
    let user = std::env::var("MEDFIT_USER").map_err(|_| "MEDFIT_USER is not set")?;
    let pass = std::env::var("MEDFIT_PASS").map_err(|_| "MEDFIT_PASS is not set")?;
    Ok((user, pass))
}

async fn run(args: Vec<String>) -> Result<(), String> {
    let gym = GymClient::new(GymConfig::default()).map_err(|e| e.to_string())?;
    let err = |e: GymError| e.to_string();
    match args.first().map(String::as_str) {
        Some("classes") => {
            let days: i64 = args.get(1).map_or(Ok(8), |d| d.parse()).map_err(|_| "days must be a number")?;
            let now = Utc::now();
            for c in gym.list_classes(now, now + Duration::days(days)).await.map_err(err)? {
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
        Some("login") => {
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(err)?;
            println!("ok: customer {} token valid until {}", s.customer_id, s.expires_at);
        }
        Some("bookings") => {
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(err)?;
            let v = gym.my_bookings(&s, Utc::now()).await.map_err(err)?;
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("book") => {
            let id: i64 = args.get(1).ok_or("usage: book <class-id>")?.parse().map_err(|_| "class id must be a number")?;
            let waiting = args.iter().any(|a| a == "--waiting-list");
            let (u, p) = credentials()?;
            let s = gym.login(&u, &p).await.map_err(err)?;
            match gym.book(&s, id, waiting).await {
                Ok(v) => println!("booked: {v}"),
                Err(GymError::Api { status, body }) => println!("rejected: HTTP {status}: {body}"),
                Err(e) => return Err(e.to_string()),
            }
        }
        _ => return Err("usage: medfit classes [days] | login | bookings | book <class-id> [--waiting-list]".into()),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
