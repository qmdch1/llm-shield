#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("invalid guard config: {0}")]
    Config(String),
    #[error("cannot build guard http client: {0}")]
    Client(String),
}
