use crate::fsutil::NreaResult;
use crate::model::Severity;
use crate::POLICY_SCHEMA_VERSION;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Audit,
    Standard,
    Hardened,
    Custom,
}

impl Profile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Profile::Audit => "audit",
            Profile::Standard => "standard",
            Profile::Hardened => "hardened",
            Profile::Custom => "custom",
        }
    }
}

impl FromStr for Profile {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "audit" => Ok(Profile::Audit),
            "standard" => Ok(Profile::Standard),
            "hardened" => Ok(Profile::Hardened),
            "custom" => Ok(Profile::Custom),
            other => Err(format!(
                "unknown profile '{other}' (expected audit, standard, hardened, custom)"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    pub max_depth: usize,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_file_read_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: 32,
            max_files: 20_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            max_file_read_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanRules {
    pub deny_source_extensions: Vec<String>,
    pub deny_source_globs: Vec<String>,
    pub debug_symbol_extensions: Vec<String>,
    pub debug_symbol_globs: Vec<String>,
    pub source_map_extensions: Vec<String>,
    pub dev_config_globs: Vec<String>,
    pub internal_doc_globs: Vec<String>,
    pub sensitive_metadata_globs: Vec<String>,
    pub excluded_dirs: Vec<String>,
    pub architecture_keywords: Vec<String>,
    pub secret_scan: bool,
    pub check_manifest: bool,
    /// Policy ignore globs for findings (for example vendored runtime frameworks with
    /// known false positives). Suppressed findings are counted in completeness notes.
    pub ignore_globs: Vec<String>,
}

impl Default for ScanRules {
    fn default() -> Self {
        ScanRules {
            deny_source_extensions: vec![
                ".cs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".java", ".kt",
                ".kts", ".swift", ".m", ".mm", ".py", ".rb", ".php", ".scala", ".ts", ".tsx",
                ".jsx", ".vue", ".svelte",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            deny_source_globs: vec![
                "**/src/**/*.js".into(),
                "**/src/**/*.mjs".into(),
                "**/src/**/*.cjs".into(),
            ],
            debug_symbol_extensions: vec![
                ".pdb".into(),
                ".debug".into(),
                ".sym".into(),
                ".dbg".into(),
            ],
            debug_symbol_globs: vec![
                "**/*.pdb".into(),
                "**/*.dSYM/**".into(),
                "**/*.debug".into(),
                "**/*.sym".into(),
                "**/*.dbg".into(),
            ],
            source_map_extensions: vec![".map".into()],
            dev_config_globs: vec![
                "**/appsettings.Development.json".into(),
                "**/appsettings.*.Development.json".into(),
                "**/settings.Development.json".into(),
                "**/config/dev.json".into(),
                "**/config/development.json".into(),
                "**/config/settings.Development.json".into(),
                "**/.env".into(),
                "**/.env.*".into(),
                "**/*.dev.json".into(),
            ],
            internal_doc_globs: vec![
                "**/docs/dev-notes.md".into(),
                "**/docs/design-notes.md".into(),
                "**/dev-notes.md".into(),
                "**/design-notes.md".into(),
                "**/*-internal.md".into(),
                "**/internal/**".into(),
            ],
            sensitive_metadata_globs: vec![
                "**/.DS_Store".into(),
                "**/Thumbs.db".into(),
                "**/*.user".into(),
                "**/*.suo".into(),
                "**/*.snk".into(),
                "**/*.nupkg".into(),
                "**/.gitignore".into(),
            ],
            excluded_dirs: vec![".git".into()],
            architecture_keywords: vec![
                "isPremium".into(),
                "isEntitled".into(),
                "checkLicense".into(),
                "licenseKey".into(),
                "clientSecret".into(),
                "entitlement".into(),
            ],
            secret_scan: true,
            check_manifest: true,
            ignore_globs: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtectRules {
    pub archive_debug_symbols: bool,
    pub archive_source_maps: bool,
    pub remove_source_files: bool,
    pub remove_dev_configs: bool,
    pub remove_internal_docs: bool,
    pub remove_sensitive_metadata: bool,
    pub archive_sensitive_assets: bool,
    pub remove_prohibited_globs: Vec<String>,
    pub write_manifest: bool,
    pub sign_manifest: bool,
    pub metadata_prefix: String,
    pub private_dir_suffix: String,
}

impl Default for ProtectRules {
    fn default() -> Self {
        ProtectRules {
            archive_debug_symbols: true,
            archive_source_maps: true,
            remove_source_files: true,
            remove_dev_configs: true,
            remove_internal_docs: true,
            remove_sensitive_metadata: true,
            archive_sensitive_assets: true,
            remove_prohibited_globs: vec![],
            write_manifest: true,
            sign_manifest: false,
            metadata_prefix: crate::METADATA_PREFIX.into(),
            private_dir_suffix: "-private".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AssetPolicy {
    pub sensitive_globs: Vec<String>,
    pub internal_globs: Vec<String>,
    pub public_globs: Vec<String>,
}

impl Default for AssetPolicy {
    fn default() -> Self {
        AssetPolicy {
            sensitive_globs: vec![
                "**/*private*".into(),
                "**/*secret*".into(),
                "**/*proprietary*".into(),
                "**/private-design*".into(),
                "**/*.secret.dat".into(),
            ],
            internal_globs: vec![
                "**/*.dat".into(),
                "**/*.pak".into(),
                "**/*.bundle".into(),
                "**/*.asset".into(),
                "**/*.bin".into(),
                "**/*.rules".into(),
            ],
            public_globs: vec![
                "**/*.txt".into(),
                "**/*.md".into(),
                "**/*.html".into(),
                "**/*.css".into(),
                "**/*.png".into(),
                "**/*.jpg".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ArchitecturePolicy {
    pub keywords: Vec<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VerificationPolicy {
    pub fail_on: Severity,
    pub require_signature: bool,
}

impl Default for VerificationPolicy {
    fn default() -> Self {
        VerificationPolicy {
            fail_on: Severity::High,
            require_signature: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub schema_version: String,
    pub name: String,
    pub profile: Profile,
    pub limits: Limits,
    pub scan: ScanRules,
    pub protect: ProtectRules,
    pub assets: AssetPolicy,
    pub architecture: ArchitecturePolicy,
    pub verification: VerificationPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Policy::for_profile(Profile::Standard)
    }
}

impl Policy {
    pub fn for_profile(profile: Profile) -> Self {
        let mut p = Policy {
            schema_version: POLICY_SCHEMA_VERSION.into(),
            name: format!("nrea-{}", profile.as_str()),
            profile,
            limits: Limits::default(),
            scan: ScanRules::default(),
            protect: ProtectRules::default(),
            assets: AssetPolicy::default(),
            architecture: ArchitecturePolicy {
                keywords: ScanRules::default().architecture_keywords,
                recommendation: "Move sensitive business decisions (licensing, entitlements, currency, authoritative state) to a server you control. Client-side checks can be inspected and modified; treat client integrity as tamper evidence, not proof of trust.".into(),
            },
            verification: VerificationPolicy::default(),
        };
        match profile {
            Profile::Audit => {
                p.protect.archive_debug_symbols = false;
                p.protect.archive_source_maps = false;
                p.protect.remove_source_files = false;
                p.protect.remove_dev_configs = false;
                p.protect.remove_internal_docs = false;
                p.protect.remove_sensitive_metadata = false;
                p.protect.archive_sensitive_assets = false;
                p.protect.write_manifest = false;
                p.protect.sign_manifest = false;
                p.verification.fail_on = Severity::High;
                p.verification.require_signature = false;
            }
            Profile::Standard => {
                p.verification.fail_on = Severity::High;
            }
            Profile::Hardened => {
                p.protect.sign_manifest = true;
                p.protect.remove_prohibited_globs =
                    vec!["**/*.pdb".into(), "**/*.map".into(), "**/src/**".into()];
                p.verification.fail_on = Severity::Medium;
                p.verification.require_signature = true;
            }
            Profile::Custom => {}
        }
        p
    }

    pub fn load(path: &Path) -> NreaResult<Self> {
        use std::io::Read;
        const MAX_POLICY_BYTES: u64 = 1024 * 1024;
        let file =
            fs::File::open(path).map_err(|e| format!("read policy {}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_POLICY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("read policy {}: {e}", path.display()))?;
        if bytes.len() as u64 > MAX_POLICY_BYTES {
            return Err(format!(
                "policy file exceeds {} bytes: {}",
                MAX_POLICY_BYTES,
                path.display()
            ));
        }
        let text = String::from_utf8_lossy(&bytes);
        let p: Policy = serde_json::from_str(&text)
            .map_err(|e| format!("parse policy {}: {e}", path.display()))?;
        p.validate()?;
        Ok(p)
    }

    pub fn validate(&self) -> NreaResult<()> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(format!(
                "unsupported policy schema_version '{}' (expected {POLICY_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.limits.max_depth == 0 || self.limits.max_depth > 256 {
            return Err("limits.max_depth must be between 1 and 256".into());
        }
        if self.limits.max_files == 0 || self.limits.max_files > 1_000_000 {
            return Err("limits.max_files must be between 1 and 1000000".into());
        }
        const MAX_TOTAL_BYTES_CEILING: u64 = 1 << 40; // 1 TiB
        if self.limits.max_total_bytes == 0 || self.limits.max_total_bytes > MAX_TOTAL_BYTES_CEILING
        {
            return Err("limits.max_total_bytes must be between 1 and 1099511627776".into());
        }
        const MAX_FILE_READ_BYTES_CEILING: u64 = 1 << 30; // 1 GiB
        if self.limits.max_file_read_bytes == 0
            || self.limits.max_file_read_bytes > MAX_FILE_READ_BYTES_CEILING
        {
            return Err("limits.max_file_read_bytes must be between 1 and 1073741824".into());
        }
        if self.protect.metadata_prefix != crate::METADATA_PREFIX {
            return Err(format!(
                "protect.metadata_prefix must be '{}' in this version (metadata filenames are fixed)",
                crate::METADATA_PREFIX
            ));
        }
        if self.protect.private_dir_suffix.is_empty()
            || self.protect.private_dir_suffix.contains("..")
            || self.protect.private_dir_suffix.chars().any(|c| {
                c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
            })
            || self.protect.private_dir_suffix.ends_with('.')
            || self.protect.private_dir_suffix.ends_with(' ')
        {
            return Err(
                "protect.private_dir_suffix must be a plain directory-name suffix (no separators, '..', control or Windows-invalid characters)"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn to_pretty_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_have_documented_differences() {
        let audit = Policy::for_profile(Profile::Audit);
        let standard = Policy::for_profile(Profile::Standard);
        let hardened = Policy::for_profile(Profile::Hardened);
        assert!(!audit.protect.write_manifest);
        assert!(standard.protect.write_manifest);
        assert!(!standard.protect.sign_manifest);
        assert!(hardened.protect.sign_manifest);
        assert!(hardened.verification.require_signature);
    }

    #[test]
    fn policy_roundtrip_validates() {
        let p = Policy::for_profile(Profile::Standard);
        let text = p.to_pretty_json();
        let parsed: Policy = serde_json::from_str(&text).unwrap();
        parsed.validate().unwrap();
    }

    #[test]
    fn rejects_bad_policy() {
        let mut p = Policy::for_profile(Profile::Standard);
        p.schema_version = "999".into();
        assert!(p.validate().is_err());
        let mut p = Policy::for_profile(Profile::Standard);
        p.protect.metadata_prefix = "../evil".into();
        assert!(p.validate().is_err());
        let mut p = Policy::for_profile(Profile::Standard);
        p.protect.metadata_prefix = "custom-".into();
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_zero_and_huge_limits() {
        for (field, bad) in [
            ("max_depth", 0usize),
            ("max_depth", usize::MAX),
            ("max_files", 0usize),
            ("max_files", usize::MAX),
        ] {
            let mut p = Policy::for_profile(Profile::Standard);
            match field {
                "max_depth" => p.limits.max_depth = bad,
                "max_files" => p.limits.max_files = bad,
                _ => unreachable!(),
            }
            assert!(p.validate().is_err(), "{field} should reject {bad}");
        }
        for bad in [0u64, u64::MAX] {
            let mut p = Policy::for_profile(Profile::Standard);
            p.limits.max_total_bytes = bad;
            assert!(p.validate().is_err());
            let mut p = Policy::for_profile(Profile::Standard);
            p.limits.max_file_read_bytes = bad;
            assert!(p.validate().is_err());
        }
    }

    #[test]
    fn rejects_unsafe_metadata_prefix_and_private_suffix() {
        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "nrea:stream",
            "bad\u{0000}prefix",
            "bad\nprefix",
            "bad*prefix",
        ] {
            let mut p = Policy::for_profile(Profile::Standard);
            p.protect.metadata_prefix = bad.into();
            assert!(p.validate().is_err(), "prefix {bad:?} should be rejected");
        }
        for bad in [
            "",
            "..",
            "/abs",
            "a/b",
            "a\\b",
            "-private:",
            "-private.",
            "-private ",
            "x*y",
        ] {
            let mut p = Policy::for_profile(Profile::Standard);
            p.protect.private_dir_suffix = bad.into();
            assert!(p.validate().is_err(), "suffix {bad:?} should be rejected");
        }
        let p = Policy::for_profile(Profile::Standard);
        p.validate().unwrap();
    }
}
