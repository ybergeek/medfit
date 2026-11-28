/// Errors from talking to the gym (BRP) API.
#[derive(Debug, thiserror::Error)]
pub enum GymError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("gym API returned {status}: {body}")]
    Api { status: u16, body: String },
    #[error("login response contained no token")]
    NoToken,
    #[error("invalid token: {0}")]
    BadToken(String),
}
