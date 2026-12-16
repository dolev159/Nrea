//! Optional project config file for CLI defaults (`nrea.config.json`).

use nrea_core::fsutil::is_link_or_reparse;
use nrea_core::model::Severity;
use nrea_core::policy::Profile;
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "nrea.config.json";
pub const CONFIG_SCHEMA_VERSION: &str = "1.0";
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Project-level CLI defaults. Unknown fields and invalid values fail closed.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub policy: Option<PathBuf>,
    #[serde(default)]
    pub fail_on: Option<String>,
    #[serde(skip)]
    base_dir: PathBuf,
}

impl Config {
    /// Load an explicit config path, or `./nrea.config.json` when present.
    pub fn load(explicit: Option<&Path>) -> Result<Option<Config>, String> {
        let path = match explicit {
            Some(path) => path.to_path_buf(),
            None => {
                let candidate = PathBuf::from(CONFIG_FILE);
                match fs::symlink_metadata(&candidate) {
                    Ok(meta) => {
                        if is_link_or_reparse(&meta) {
                            return Err(format!(
                                "config {} must not be a symlink or reparse point",
                                candidate.display()
                            ));
                        }
                        candidate
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => {
                        return Err(format!("stat config {}: {e}", candidate.display()));
                    }
                }
            }
        };
        if explicit.is_some() {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if is_link_or_reparse(&meta) {
                    return Err(format!(
                        "config {} must not be a symlink or reparse point",
                        path.display()
                    ));
                }
            }
        }
        let text = read_bounded(&path)?;
        let config = Self::parse(&text, &path)?;
        Ok(Some(config))
    }

    pub fn parse(text: &str, path: &Path) -> Result<Config, String> {
        let value: serde_json::Value = nrea_core::json::parse_unique_json(text)
            .map_err(|e| format!("parse config {}: {e}", path.display()))?;
        if let Some(object) = value.as_object() {
            for key in ["profile", "policy", "fail_on"] {
                if object.get(key).is_some_and(serde_json::Value::is_null) {
                    return Err(format!(
                        "config {}: field '{key}' must not be null",
                        path.display()
                    ));
                }
            }
        }
        let mut config: Config = serde_json::from_value(value)
            .map_err(|e| format!("parse config {}: {e}", path.display()))?;
        config.validate(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        config.base_dir = parent.to_path_buf();
        Ok(config)
    }

    fn validate(&self, path: &Path) -> Result<(), String> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(format!(
                "config {}: unsupported schema_version '{}' (expected {})",
                path.display(),
                self.schema_version,
                CONFIG_SCHEMA_VERSION
            ));
        }
        if let Some(profile) = &self.profile {
            if *profile != profile.trim().to_ascii_lowercase() {
                return Err(format!(
                    "config {}: profile must be lowercase without surrounding whitespace",
                    path.display()
                ));
            }
            let parsed: Profile = profile
                .parse()
                .map_err(|e| format!("config {}: {e}", path.display()))?;
            if parsed == Profile::Custom {
                return Err(format!(
                    "config {}: profile 'custom' requires a policy file; use 'policy' instead",
                    path.display()
                ));
            }
        }
        if let Some(policy) = &self.policy {
            if policy.as_os_str().is_empty() {
                return Err(format!(
                    "config {}: policy path must not be empty",
                    path.display()
                ));
            }
        }
        if let Some(fail_on) = &self.fail_on {
            if *fail_on != fail_on.trim().to_ascii_lowercase() {
                return Err(format!(
                    "config {}: fail_on must be lowercase without surrounding whitespace",
                    path.display()
                ));
            }
            fail_on
                .parse::<Severity>()
                .map_err(|e| format!("config {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Policy path resolved relative to the config file's directory.
    pub fn policy_path(&self) -> Option<PathBuf> {
        self.policy.as_ref().map(|policy| {
            if policy.is_absolute() {
                policy.clone()
            } else {
                self.base_dir.join(policy)
            }
        })
    }

    pub fn profile_name(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    pub fn fail_on_name(&self) -> Option<&str> {
        self.fail_on.as_deref()
    }
}

fn read_bounded(path: &Path) -> Result<String, String> {
    let file = fs::File::open(path).map_err(|e| format!("read config {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat config {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("config {} is not a regular file", path.display()));
    }
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "config {} exceeds size limit ({} bytes)",
            path.display(),
            MAX_CONFIG_BYTES
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read config {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "config {} exceeds size limit ({} bytes)",
            path.display(),
            MAX_CONFIG_BYTES
        ));
    }
    String::from_utf8(bytes).map_err(|_| format!("config {} is not valid UTF-8", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_and_resolves_policy_relative_to_config() {
        let cfg = Config::parse(
            r#"{"schema_version":"1.0","profile":"audit","policy":"policies/nrea.json","fail_on":"medium"}"#,
            Path::new("configs/nrea.config.json"),
        )
        .unwrap();
        assert_eq!(cfg.schema_version, "1.0");
        assert_eq!(cfg.profile_name(), Some("audit"));
        assert_eq!(cfg.fail_on_name(), Some("medium"));
        assert_eq!(
            cfg.policy_path().unwrap(),
            PathBuf::from("configs").join("policies").join("nrea.json")
        );
    }

    #[test]
    fn keeps_absolute_policy_path() {
        let abs = std::env::temp_dir().join("custom-policy.json");
        let cfg = Config::parse(
            &format!(
                r#"{{"schema_version":"1.0","policy":{}}}"#,
                serde_json::to_string(&abs.to_string_lossy()).unwrap()
            ),
            Path::new("cfg/nrea.config.json"),
        )
        .unwrap();
        assert_eq!(cfg.policy_path().unwrap(), abs);
    }

    #[test]
    fn rejects_invalid_config_values_and_unknown_fields() {
        for text in [
            r#"{"schema_version":"2.0"}"#,
            r#"{"schema_version":"1.0","profile":"nope"}"#,
            r#"{"schema_version":"1.0","profile":"custom"}"#,
            r#"{"schema_version":"1.0","fail_on":"severe"}"#,
            r#"{"schema_version":"1.0","policy":""}"#,
            r#"{"schema_version":"1.0","unknown":true}"#,
            r#"{"schema_version":"1.0","fail_on":5}"#,
            r#"{"schema_version":"1.0","profile":null}"#,
            r#"{"schema_version":"1.0","policy":null}"#,
            r#"{"schema_version":"1.0","fail_on":null}"#,
            r#"{"schema_version":"1.0","profile":"Hardened"}"#,
            r#"{"schema_version":"1.0","profile":" hardened "}"#,
            r#"{"schema_version":"1.0","fail_on":"HIGH"}"#,
            r#"[]"#,
        ] {
            assert!(
                Config::parse(text, Path::new("nrea.config.json")).is_err(),
                "expected config rejection for {text}"
            );
        }
    }

    #[test]
    fn rejects_oversized_or_non_utf8_config_file() {
        let base = std::env::temp_dir().join(format!(
            "nrea-config-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        let big = base.join("big.json");
        fs::write(&big, vec![b' '; MAX_CONFIG_BYTES as usize + 1]).unwrap();
        assert!(Config::load(Some(&big)).is_err());
        let bad_utf8 = base.join("bad.json");
        fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert!(Config::load(Some(&bad_utf8)).is_err());
        assert!(Config::load(Some(&base.join("missing.json"))).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
