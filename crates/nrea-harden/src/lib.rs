//! Executable-code hardening adapters for NREA.
//!
//! Unlike `nrea protect` (which reduces accidental release exposure by removing/archiving
//! non-runtime files), `nrea harden` transforms actual runtime code in a staged copy using
//! established, license-compatible tools:
//! - JavaScript: Terser (BSD-2-Clause) minify + identifier mangling
//! - JavaScript: javascript-obfuscator (BSD-2-Clause) identifier renaming, string array, control-flow flattening
//! - .NET: Obfuscar (MIT) symbol renaming, string hiding, metadata suppression
//!
//! The source artifact is never modified. Missing tools fail explicitly (never silently "clean").

pub mod harden;

pub use harden::{
    adapter_info, find_adapter_tool, harden_release, HardenChange, HardenOptions, HardenOutcome,
    HardenReport,
};
