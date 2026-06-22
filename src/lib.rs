mod client;
mod error;
mod parse;
mod types;

pub use client::{LinkShieldAI, LinkShieldAIBuilder, DEFAULT_BASE_URL};
pub use error::{LinkShieldAIError, Result};
pub use types::{
    BasicCheckResult, ChimeraResult, DetailedCheckResult, NsfwCheckResult, RawJson, ScanResult,
    ScanUrl,
};
