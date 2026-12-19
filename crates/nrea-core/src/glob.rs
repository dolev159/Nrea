/// Minimal deterministic glob matcher used by policy rules.
///
/// Supports `*` (any run of non-`/` characters), `?` (one non-`/` character),
/// and `**` as a whole path segment matching zero or more segments.
/// Paths are compared with forward slashes and ASCII-lowercased by callers
/// when case-insensitive matching is desired.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let pth: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match_segments(&pat, &pth)
}

/// Iterative segment matcher (dynamic programming) so patterns with many
/// `**` segments cannot trigger exponential recursion or stack overflow.
fn match_segments(pat: &[&str], pth: &[&str]) -> bool {
    let m = pth.len();
    // prev[j] == pattern prefix processed so far matches pth[0..j].
    let mut prev = vec![false; m + 1];
    prev[0] = true;
    for seg in pat {
        let mut cur = vec![false; m + 1];
        if *seg == "**" {
            // `**` matches zero segments (prev[j]) or consumes one segment
            // and keeps matching (cur[j - 1]).
            cur[0] = prev[0];
            for j in 1..=m {
                cur[j] = prev[j] || cur[j - 1];
            }
        } else {
            for j in 1..=m {
                cur[j] = prev[j - 1] && segment_match(seg, pth[j - 1]);
            }
        }
        prev = cur;
    }
    prev[m]
}

/// Single-segment matcher supporting `*` and `?` over Unicode scalar values.
/// Uses the classic linear-memory greedy wildcard algorithm.
fn segment_match(pat: &str, text: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if !pat.contains('*') && !pat.contains('?') {
        return pat == text;
    }
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(s) = star {
            star_ti += 1;
            ti = star_ti;
            pi = s + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn glob_match_ci(pattern: &str, path: &str) -> bool {
    glob_match(&pattern.to_ascii_lowercase(), &path.to_ascii_lowercase())
}

pub fn any_glob(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| glob_match_ci(p, path))
}

pub fn path_has_extension(path: &str, extensions: &[String]) -> bool {
    let lower = path.to_ascii_lowercase();
    extensions
        .iter()
        .any(|ext| lower.ends_with(&ext.to_ascii_lowercase()))
}

/// True for dotenv *templates* that document required keys without shipping
/// live credentials (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`).
/// Live files such as `.env`, `.env.local`, and `.env.production` stay flagged.
pub fn is_env_template(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let file = normalized
        .rsplit('/')
        .next()
        .unwrap_or(normalized.as_str())
        .to_ascii_lowercase();
    matches!(
        file.as_str(),
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.defaults"
            | "env.example"
            | "env.sample"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_globs() {
        assert!(glob_match("**/*.pdb", "app.pdb"));
        assert!(glob_match("**/*.pdb", "bin/app.pdb"));
        assert!(glob_match("**/src/**/*.js", "src/app.js"));
        assert!(glob_match("**/src/**/*.js", "a/b/src/x/y/app.js"));
        assert!(!glob_match("**/*.pdb", "app.pdb.txt"));
        assert!(glob_match_ci("**/Docs/Dev-Notes.md", "docs/dev-notes.md"));
        assert!(glob_match("a/?/c", "a/b/c"));
        assert!(!glob_match("a/?/c", "a/bb/c"));
    }

    #[test]
    fn star_star_and_empty_edges() {
        assert!(glob_match("**", ""));
        assert!(glob_match("**", "a"));
        assert!(glob_match("**", "a/b/c"));
        assert!(glob_match("**/**", "a/b/c"));
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(!glob_match("a/**/b", "a/x/c"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("*", "a/b"));
        assert!(!glob_match("*", ""));
        assert!(glob_match("", ""));
        assert!(is_env_template(".env.example"));
        assert!(is_env_template("config/.env.sample"));
        assert!(!is_env_template(".env"));
        assert!(!is_env_template(".env.local"));
        assert!(!is_env_template(".env.production"));
        assert!(!glob_match("", "a"));
        assert!(glob_match("a//b", "a/b"));
        assert!(glob_match("a/*/b", "a/文件/b"));
        assert!(glob_match("a/?/b", "a/文/b"));
    }

    #[test]
    fn many_globstars_do_not_explode() {
        let pattern = vec!["**"; 24].join("/");
        let path = (0..24)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(glob_match(&pattern, &path));
        let pattern = format!("{pattern}/target");
        assert!(glob_match(&pattern, "target"));
        assert!(glob_match(&pattern, &format!("{path}/target")));
        assert!(!glob_match(&pattern, "other"));
    }

    #[test]
    fn many_stars_in_one_segment() {
        assert!(glob_match("a**b", "ab"));
        assert!(glob_match("a**b", "axxxb"));
        assert!(glob_match("*a*b*c*", "zzza1b2c3"));
        assert!(!glob_match("*a*b*c*", "zzza1b2"));
        assert!(glob_match("**********", "anything"));
        assert!(glob_match("??????????", "0123456789"));
        assert!(!glob_match("??????????", "012345678"));
    }
}
