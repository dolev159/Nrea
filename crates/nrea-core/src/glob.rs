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

fn match_segments(pat: &[&str], pth: &[&str]) -> bool {
    if pat.is_empty() {
        return pth.is_empty();
    }
    if pat[0] == "**" {
        // Match zero segments, or consume one segment and stay on "**".
        if match_segments(&pat[1..], pth) {
            return true;
        }
        return !pth.is_empty() && match_segments(pat, &pth[1..]);
    }
    if pth.is_empty() {
        return false;
    }
    if segment_match(pat[0], pth[0]) {
        match_segments(&pat[1..], &pth[1..])
    } else {
        false
    }
}

fn segment_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => dp[i - 1][j - 1] && c == t[j - 1],
            };
        }
    }
    dp[p.len()][t.len()]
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
}
