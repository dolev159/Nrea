//! Staged release protection pipeline with dry-run and rollback-friendly action logs.

pub mod pipeline;

pub use pipeline::{plan_actions, protect_release, ProtectOptions, ProtectOutcome};
