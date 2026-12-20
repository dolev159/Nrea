//! Staged release protection pipeline with dry-run and rollback-friendly action logs.

pub mod pipeline;

pub use pipeline::{
    plan_actions, predicted_remaining_findings, protect_release, ProtectOptions, ProtectOutcome,
};
