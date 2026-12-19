//! Benchmark harnesses: before/after comparison, functional + performance
//! measurement, and the NREA AI Shield deterministic exposure oracle.
//! `nrea ai scan` does not call an LLM.

pub mod ai;
pub mod bench;

pub use ai::{
    ai_benchmark, ai_scan, ai_scan_recommendations, ai_scan_summary, load_tasks, AiBenchmark,
    AiShieldScan, AiTask, AiTaskComparison,
};
pub use bench::{
    benchmark_artifact, benchmark_artifact_with_timeout, compare_directories, split_command,
};
