//! Core data model, policy, and bounded filesystem utilities for NREA.
//!
//! NREA — Protect. Verify. Prove.

pub mod fsutil;
pub mod glob;
pub mod json;
pub mod model;
pub mod policy;

pub const TOOL_NAME: &str = "nrea";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPORT_SCHEMA_VERSION: &str = "1.0";
pub const POLICY_SCHEMA_VERSION: &str = "1.0";
pub const MANIFEST_SCHEMA_VERSION: &str = "1.0";
pub const MANIFEST_FILE: &str = "nrea-manifest.json";
pub const SIGNATURE_FILE: &str = "nrea-manifest.sig.json";
pub const ACTIONS_FILE: &str = "nrea-actions.json";
pub const POLICY_FILE: &str = "nrea.policy.json";
pub const METADATA_PREFIX: &str = "nrea-";
