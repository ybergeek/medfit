//! Client for the BRP Systems API behind medfit.goactivebooking.com.
pub mod client;
pub mod error;
pub mod model;
pub mod token;

pub use client::{GymClient, GymConfig};
pub use error::GymError;
pub use model::GroupActivity;
pub use token::Session;
