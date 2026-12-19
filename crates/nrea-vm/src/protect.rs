//! Virtualize `.nrea` / `.nreasm` sources inside a staged release directory.

use crate::compiler::{assemble, compile_dsl};
use crate::js::write_js_runtime;
use crate::module::{module_contains_plaintext, seal_program};
use ed25519_dalek::SigningKey;
use nrea_core::fsutil::{sha256_file, walk, WalkOptions};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmProtectReport {
    pub modules: Vec<VmModuleRecord>,
    pub js_runtime: Option<String>,
    pub stripped_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmModuleRecord {
    pub source: String,
    pub module: String,
    pub build_id: String,
    pub payload_sha256: String,
    pub entries: Vec<String>,
    pub signed: bool,
}

fn is_vm_source(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".nrea") || lower.ends_with(".nreasm")
}

/// Compile every VM source under `root` into a `.nreavm` module, emit a JS
/// runtime when JavaScript files are present, and remove the plaintext sources.
pub fn virtualize_directory(
    root: &Path,
    signing_key: Option<&SigningKey>,
    bind_runtime: bool,
) -> Result<VmProtectReport, String> {
    let walked = walk(
        root,
        &WalkOptions {
            max_depth: 32,
            max_files: 20_000,
            max_total_bytes: 512 * 1024 * 1024,
            compute_hashes: false,
            exclude_dirs: vec![".git".into()],
        },
    )?;
    let mut sources: Vec<(String, PathBuf)> = walked
        .files
        .iter()
        .filter(|f| is_vm_source(&f.rel))
        .map(|f| (f.rel.clone(), f.abs.clone()))
        .collect();
    sources.sort_by(|a, b| a.0.cmp(&b.0));

    let runtime_hash = if bind_runtime {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        Some(sha256_file(&exe)?.0)
    } else {
        None
    };

    let mut records = Vec::new();
    let mut stripped = Vec::new();
    let mut saw_js = walked
        .files
        .iter()
        .any(|f| f.rel.to_ascii_lowercase().ends_with(".js"));

    for (rel, abs) in sources {
        let text = fs::read_to_string(&abs).map_err(|e| format!("read {rel}: {e}"))?;
        let program = if rel.to_ascii_lowercase().ends_with(".nreasm") {
            assemble(&text)?
        } else {
            compile_dsl(&text)?
        };
        let sealed = seal_program(&program, signing_key, runtime_hash.as_deref())?;
        for secret in program
            .strings
            .iter()
            .chain(program.constants.iter().filter_map(|c| {
                if let crate::value::Value::Str(s) = c {
                    Some(s)
                } else {
                    None
                }
            }))
        {
            if secret.len() >= 8 && module_contains_plaintext(&sealed.bytes, secret) {
                return Err(format!(
                    "virtualized module still contains plaintext string from {rel}"
                ));
            }
        }
        let module_rel = if let Some(stripped) = rel.strip_suffix(".nreasm") {
            format!("{stripped}.nreavm")
        } else if let Some(stripped) = rel.strip_suffix(".nrea") {
            format!("{stripped}.nreavm")
        } else {
            format!("{rel}.nreavm")
        };
        let module_path = root.join(&module_rel);
        if let Some(parent) = module_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&module_path, &sealed.bytes)
            .map_err(|e| format!("write {}: {e}", module_path.display()))?;
        fs::remove_file(&abs).map_err(|e| format!("remove plaintext source {rel}: {e}"))?;
        stripped.push(rel.clone());
        records.push(VmModuleRecord {
            source: rel,
            module: module_rel,
            build_id: sealed.build_id_hex,
            payload_sha256: sealed.payload_sha256,
            entries: program.entries.keys().cloned().collect(),
            signed: signing_key.is_some(),
        });
    }

    let mut js_runtime = None;
    if !records.is_empty() {
        // Bind the first module; additional modules are loaded by path at runtime.
        let first = records[0].module.clone();
        let runtime_path = root.join("nrea-vm-runtime.js");
        write_js_runtime(&runtime_path, &first)?;
        js_runtime = Some("nrea-vm-runtime.js".into());
        saw_js = true;
    }
    let _ = saw_js;

    // WASM companions: record a hash binding next to each .wasm so a swapped
    // module is visible to verify. The VM does not rewrite WASM bytecode.
    for f in &walked.files {
        if f.rel.to_ascii_lowercase().ends_with(".wasm") {
            let (digest, _) = sha256_file(&f.abs)?;
            let sidecar = root.join(format!("{}.nrea-wasm-sha256", f.rel));
            fs::write(&sidecar, format!("{digest}\n"))
                .map_err(|e| format!("write wasm sidecar: {e}"))?;
        }
    }

    Ok(VmProtectReport {
        modules: records,
        js_runtime,
        stripped_sources: stripped,
    })
}

pub fn default_license_source() -> &'static str {
    r#"
fn license_ok(key) {
    return key == "NREA-DEMO-LICENSE-KEY";
}

fn can_enter(score, lives) {
    if score >= 1000 {
        return lives > 0;
    }
    return false;
}

fn auth_ok(token, expected) {
    return sha256_eq(token, expected);
}
"#
}
