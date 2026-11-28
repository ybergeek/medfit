//! Client for the BRP Systems API behind medfit.goactivebooking.com.
pub mod client;
pub mod error;
pub mod model;
pub mod outcome;
pub mod token;

pub use client::{GymClient, GymConfig};
pub use error::GymError;
pub use model::{GroupActivity, MyBooking};
pub use outcome::BookOutcome;
pub use token::Session;
