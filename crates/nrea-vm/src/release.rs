//! Virtualize protected-logic sources inside a staged release directory.

use crate::js::looks_like_vm_js;
use crate::module::compile_file;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualizeReport {
    pub modules: Vec<VirtualizedModule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualizedModule {
    pub source: String,
    pub output: String,
    pub sha256: String,
}

pub fn find_virtualizable(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    walk(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == ".git" || name == "node_modules" {
                continue;
            }
            walk(root, &path, out)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if is_virtualizable(&path)? {
            out.push(path);
        }
    }
    let _ = root;
    Ok(())
}

fn is_virtualizable(path: &Path) -> Result<bool, String> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.ends_with(".nrea") || name.ends_with(".wasm") {
        return Ok(true);
    }
    if name.ends_with(".js") {
        let text = fs::read_to_string(path).unwrap_or_default();
        return Ok(looks_like_vm_js(&text));
    }
    Ok(false)
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Compile every virtualizable source from `source_root` into `output_root`.
/// Plaintext sources already copied into `output_root` are removed.
pub fn virtualize_release(
    source_root: &Path,
    output_root: &Path,
    signing_key: &SigningKey,
) -> Result<VirtualizeReport, String> {
    let sources = find_virtualizable(source_root)?;
    let mut modules = Vec::new();
    for src in sources {
        let relative = rel(source_root, &src);
        let out_rel = format!("{relative}.nreavm");
        let dest = output_root.join(&out_rel);
        let compiled = compile_file(&src, &dest, signing_key)?;
        let staged_plain = output_root.join(&relative);
        if staged_plain.exists() {
            fs::remove_file(&staged_plain)
                .map_err(|e| format!("remove plaintext {}: {e}", staged_plain.display()))?;
        }
        modules.push(VirtualizedModule {
            source: relative,
            output: out_rel,
            sha256: crate::module::module_sha256(&compiled.bytes),
        });
    }
    crate::native::harden_native_release(output_root, signing_key)?;
    let report = VirtualizeReport { modules };
    let report_path = output_root.join("nrea-vm.json");
    let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    fs::write(&report_path, format!("{text}\n"))
        .map_err(|e| format!("write {}: {e}", report_path.display()))?;
    Ok(report)
}
