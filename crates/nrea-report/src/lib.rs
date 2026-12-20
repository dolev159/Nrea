//! Report serialization: canonical JSON, SARIF 2.1.0, and safe self-contained HTML.

pub mod html;
pub mod sarif;

pub use html::{render_dashboard, DashboardExtras};
pub use sarif::{to_sarif, validate_sarif_structure};
