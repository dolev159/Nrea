//! Shared shipped-source matching for loose files and archive members.
//!
//! Readable JavaScript is treated as source unless the file name is a
//! minified runtime bundle (`*.min.js` / `*.min.mjs` / `*.min.cjs`). Godot
//! `.gd` scripts are source both inside PCK archives and as loose files.

use nrea_core::glob::{any_glob, path_has_extension};
use nrea_core::policy::Policy;

/// True when `path` is a minified JavaScript runtime bundle.
pub fn is_minified_runtime_js(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    name.ends_with(".min.js") || name.ends_with(".min.mjs") || name.ends_with(".min.cjs")
}

/// True when `path` is a JavaScript file that a release may ship as runtime.
pub fn is_javascript_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs")
}

/// Historical protect scope: original JS under a `src/` directory.
pub fn is_src_javascript(path: &str) -> bool {
    any_glob(
        &[
            "**/src/**/*.js".into(),
            "**/src/**/*.mjs".into(),
            "**/src/**/*.cjs".into(),
        ],
        path,
    )
}

/// True when protect should auto-remove a `NREA-SRC-001` path.
///
/// Non-JavaScript source is removed. JavaScript is removed only when it lives
/// under `src/`, so shipped runtime entry points stay in the staged tree and
/// can be hardened separately.
pub fn should_remove_shipped_source(path: &str) -> bool {
    if is_javascript_path(path) {
        is_src_javascript(path) && !is_minified_runtime_js(path)
    } else {
        true
    }
}

/// Policy match for shipped source, excluding minified JS runtime bundles.
pub fn matches_shipped_source(path: &str, policy: &Policy) -> bool {
    if is_minified_runtime_js(path) {
        return path_has_extension(path, &policy.scan.deny_source_extensions)
            && !is_javascript_path(path);
    }
    path_has_extension(path, &policy.scan.deny_source_extensions)
        || any_glob(&policy.scan.deny_source_globs, path)
}

/// True when JavaScript content is a collapsed production bundle rather than
/// readable source. Filename-only `*.min.js` checks miss fixtures such as
/// `app.js` that ship a single long minified line plus a sourceMappingURL.
pub fn looks_like_minified_js(text: &str) -> bool {
    let mut lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("//# sourceMappingURL=")
            || trimmed.starts_with("//@ sourceMappingURL=")
            || (trimmed.starts_with("/*# sourceMappingURL=") && trimmed.ends_with("*/"))
        {
            continue;
        }
        lines.push(trimmed);
    }
    if lines.is_empty() {
        return false;
    }
    let joined = lines.join("\n");
    let longest = lines.iter().map(|line| line.len()).max().unwrap_or(0);
    let whitespace = joined.chars().filter(|ch| ch.is_whitespace()).count();
    let ratio = whitespace as f64 / joined.len() as f64;
    longest >= 120 && ratio <= 0.08 && lines.len() <= 8
}

/// Content-aware shipped-source check used after a bounded text read.
pub fn matches_shipped_source_content(path: &str, policy: &Policy, text: Option<&str>) -> bool {
    if !matches_shipped_source(path, policy) {
        return false;
    }
    if is_javascript_path(path) {
        if let Some(text) = text {
            return !looks_like_minified_js(text);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrea_core::policy::Profile;

    #[test]
    fn readable_js_matches_and_minified_runtime_does_not() {
        let policy = Policy::for_profile(Profile::Standard);
        assert!(matches_shipped_source("lib/engine.js", &policy));
        assert!(matches_shipped_source("dist/runtime.js", &policy));
        assert!(matches_shipped_source("resources/app/main.js", &policy));
        assert!(matches_shipped_source("assets/www/app.js", &policy));
        assert!(matches_shipped_source("scripts/Main.gd", &policy));
        assert!(!matches_shipped_source("dist/app.min.js", &policy));
        assert!(!matches_shipped_source("vendor.min.mjs", &policy));
        assert!(should_remove_shipped_source("src/game.js"));
        assert!(!should_remove_shipped_source("app.js"));
        assert!(should_remove_shipped_source("scripts/Main.gd"));
    }

    #[test]
    fn minified_bundle_content_is_not_readable_source() {
        let policy = Policy::for_profile(Profile::Standard);
        let bundle = "const MEMBER_DISCOUNT_RATE=.15;function calculateTotal(t,e){const n=Math.max(0,Math.round(Number(t)||0)),o=e?Math.round(n*MEMBER_DISCOUNT_RATE):0;return{subtotal:n,discount:o,total:n-o}}\"undefined\"!=typeof module&&module.exports&&(module.exports={MEMBER_DISCOUNT_RATE,calculateTotal});\n//# sourceMappingURL=app.js.map\n";
        assert!(looks_like_minified_js(bundle));
        assert!(!matches_shipped_source_content(
            "app.js",
            &policy,
            Some(bundle)
        ));
        assert!(matches_shipped_source_content(
            "dist/runtime.js",
            &policy,
            Some("export const ready=true;\n")
        ));
        assert!(matches_shipped_source_content(
            "lib/engine.js",
            &policy,
            Some("export function engine(){ return 7; }\n")
        ));
        assert!(matches_shipped_source_content(
            "src/app.js",
            &policy,
            Some("const MEMBER_DISCOUNT_RATE = 0.15;\nfunction calculateTotal(subtotalCents, isMember) {\n  return subtotalCents;\n}\n")
        ));
    }
}
