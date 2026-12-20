use crate::fsutil::{is_link_or_reparse, reject_link_components, NreaResult};
use crate::json::{parse_unique_json, UniqueValue};
use crate::model::Severity;
use crate::POLICY_SCHEMA_VERSION;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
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

/// Named starter policy presets for `nrea init --preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    Game,
    App,
    Agent,
    Strict,
}

impl Preset {
    pub const ALL: [Preset; 4] = [Preset::Game, Preset::App, Preset::Agent, Preset::Strict];

    pub fn as_str(&self) -> &'static str {
        match self {
            Preset::Game => "game",
            Preset::App => "app",
            Preset::Agent => "agent",
            Preset::Strict => "strict",
        }
    }

    pub fn base_profile(&self) -> Profile {
        match self {
            Preset::Game | Preset::App | Preset::Agent => Profile::Standard,
            Preset::Strict => Profile::Hardened,
        }
    }

    pub fn summary(&self) -> &'static str {
        match self {
            Preset::Game => {
                "standard profile + game container assets (.pck/.utoc/.ucas) classified internal + vendored Unity MonoBleedingEdge ignored"
            }
            Preset::App => {
                "standard profile: archive/remove sources, maps, symbols, dev configs, internal docs, sensitive assets; unsigned manifest; fail on high"
            }
            Preset::Agent => {
                "standard profile with a stricter medium-severity gate (fail_on medium); unsigned manifest, no signature required"
            }
            Preset::Strict => {
                "hardened profile: signed manifest and signature required for verify, fail on medium, prohibits .pdb/.map/src; pass --sign-key and --public-key"
            }
        }
    }
}

impl FromStr for Preset {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "game" => Ok(Preset::Game),
            "app" => Ok(Preset::App),
            "agent" => Ok(Preset::Agent),
            "strict" => Ok(Preset::Strict),
            other => Err(format!(
                "unknown preset '{other}' (expected game, app, agent, strict)"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_depth: usize,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_file_read_bytes: u64,
    /// Ceiling on archive file size. Format-specific scanner caps still apply.
    pub max_archive_bytes: u64,
    /// Ceiling on archive central-directory / index entries inspected.
    pub max_archive_entries: usize,
    /// Ceiling on bytes the scanner may allocate for an archive directory/index.
    pub max_archive_memory_bytes: u64,
    /// Ceiling on uncompressed bytes read from a single archive entry.
    pub max_archive_entry_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: 32,
            max_files: 20_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
            max_file_read_bytes: 1024 * 1024,
            max_archive_bytes: 256 * 1024 * 1024,
            max_archive_entries: 50_000,
            max_archive_memory_bytes: 64 * 1024 * 1024,
            max_archive_entry_bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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
                "**/.envrc".into(),
                "**/*.dev.json".into(),
            ],
            internal_doc_globs: vec![
                "**/docs/dev-notes.md".into(),
                "**/docs/design-notes.md".into(),
                "**/dev-notes.md".into(),
                "**/design-notes.md".into(),
                "**/*-internal.md".into(),
                "**/internal/**".into(),
                "**/writeup.md".into(),
                "**/writeup-*.md".into(),
                "**/writeups/**".into(),
                "**/solution.md".into(),
                "**/walkthrough.md".into(),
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
#[serde(default, deny_unknown_fields)]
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
#[serde(default, deny_unknown_fields)]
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
#[serde(default, deny_unknown_fields)]
pub struct ArchitecturePolicy {
    pub keywords: Vec<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerificationPolicy {
    pub fail_on: Severity,
    pub require_signature: bool,
    /// Treat an incomplete scan (skipped files, limits hit, unreadable or partially
    /// inspected inputs) as a failure instead of a warning.
    pub fail_on_incomplete: bool,
}

impl Default for VerificationPolicy {
    fn default() -> Self {
        VerificationPolicy {
            fail_on: Severity::High,
            require_signature: false,
            fail_on_incomplete: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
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

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema_version: String,
    name: String,
    profile: Profile,
    #[serde(default, deserialize_with = "deserialize_present")]
    limits: Option<UniqueValue>,
    #[serde(default, deserialize_with = "deserialize_present")]
    scan: Option<UniqueValue>,
    #[serde(default, deserialize_with = "deserialize_present")]
    protect: Option<UniqueValue>,
    #[serde(default, deserialize_with = "deserialize_present")]
    assets: Option<UniqueValue>,
    #[serde(default, deserialize_with = "deserialize_present")]
    architecture: Option<UniqueValue>,
    #[serde(default, deserialize_with = "deserialize_present")]
    verification: Option<UniqueValue>,
}

fn apply_section<'de, D, T>(base: T, provided: Option<UniqueValue>) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Serialize + DeserializeOwned,
{
    let Some(provided) = provided else {
        return Ok(base);
    };
    let value = provided.0;
    let provided_obj = value.as_object().ok_or_else(|| {
        serde::de::Error::custom(
            "policy section must be a JSON object (null/array/scalar rejected)",
        )
    })?;
    let mut merged = serde_json::to_value(&base).map_err(serde::de::Error::custom)?;
    let merged_obj = merged
        .as_object_mut()
        .ok_or_else(|| serde::de::Error::custom("policy section default is not an object"))?;
    for (key, val) in provided_obj {
        merged_obj.insert(key.clone(), val.clone());
    }
    serde_json::from_value::<T>(merged).map_err(serde::de::Error::custom)
}

impl<'de> Deserialize<'de> for Policy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawPolicy::deserialize(deserializer)?;
        let mut policy = Policy::for_profile(raw.profile);
        policy.schema_version = raw.schema_version;
        policy.name = raw.name;
        let limits = policy.limits;
        policy.limits = apply_section::<D, Limits>(limits, raw.limits)?;
        let scan = policy.scan;
        policy.scan = apply_section::<D, ScanRules>(scan, raw.scan)?;
        let protect = policy.protect;
        policy.protect = apply_section::<D, ProtectRules>(protect, raw.protect)?;
        let assets = policy.assets;
        policy.assets = apply_section::<D, AssetPolicy>(assets, raw.assets)?;
        let architecture = policy.architecture;
        policy.architecture =
            apply_section::<D, ArchitecturePolicy>(architecture, raw.architecture)?;
        let verification = policy.verification;
        policy.verification =
            apply_section::<D, VerificationPolicy>(verification, raw.verification)?;
        Ok(policy)
    }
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
                p.verification.fail_on_incomplete = true;
            }
            Profile::Custom => {}
        }
        p
    }

    pub fn for_preset(preset: Preset) -> Self {
        let mut p = Policy::for_profile(preset.base_profile());
        p.name = format!("nrea-{}", preset.as_str());
        match preset {
            Preset::Game => {
                for glob in ["**/*.pck", "**/*.utoc", "**/*.ucas"] {
                    if !p.assets.internal_globs.iter().any(|g| g == glob) {
                        p.assets.internal_globs.push(glob.into());
                    }
                }
                p.scan.ignore_globs.push("**/MonoBleedingEdge/**".into());
            }
            Preset::App => {}
            Preset::Agent => {
                p.verification.fail_on = Severity::Medium;
            }
            Preset::Strict => {}
        }
        p
    }

    pub fn load(path: &Path) -> NreaResult<Self> {
        use std::io::Read;
        const MAX_POLICY_BYTES: u64 = 1024 * 1024;
        reject_link_components(path).map_err(|e| format!("policy {}: {e}", path.display()))?;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("read policy {}: {e}", path.display()))?;
        if is_link_or_reparse(&meta) {
            return Err(format!(
                "policy {} must not be a symlink or reparse point",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("policy {} is not a regular file", path.display()));
        }
        let file =
            fs::File::open(path).map_err(|e| format!("read policy {}: {e}", path.display()))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| format!("stat policy {}: {e}", path.display()))?;
        if !opened_meta.is_file() {
            return Err(format!("policy {} is not a regular file", path.display()));
        }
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
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("policy {} is not valid UTF-8", path.display()))?;
        let value = parse_unique_json(&text)
            .map_err(|e| format!("parse policy {}: {e}", path.display()))?;
        let p: Policy = serde_json::from_value(value)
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
        const MAX_ARCHIVE_BYTES_CEILING: u64 = 1 << 30; // 1 GiB
        if self.limits.max_archive_bytes == 0
            || self.limits.max_archive_bytes > MAX_ARCHIVE_BYTES_CEILING
        {
            return Err("limits.max_archive_bytes must be between 1 and 1073741824".into());
        }
        if self.limits.max_archive_entries == 0 || self.limits.max_archive_entries > 1_000_000 {
            return Err("limits.max_archive_entries must be between 1 and 1000000".into());
        }
        const MAX_ARCHIVE_MEMORY_CEILING: u64 = 256 * 1024 * 1024;
        if self.limits.max_archive_memory_bytes == 0
            || self.limits.max_archive_memory_bytes > MAX_ARCHIVE_MEMORY_CEILING
        {
            return Err("limits.max_archive_memory_bytes must be between 1 and 268435456".into());
        }
        if self.limits.max_archive_entry_bytes == 0
            || self.limits.max_archive_entry_bytes > MAX_FILE_READ_BYTES_CEILING
        {
            return Err("limits.max_archive_entry_bytes must be between 1 and 1073741824".into());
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
        serde_json::to_string_pretty(self).unwrap_or_else(|e| {
            // Policy is a plain Serialize type; a failure here is an internal bug,
            // not an empty document that callers could mistake for a valid policy.
            format!("{{\"error\":\"policy serialization failed: {e}\"}}")
        })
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
    fn presets_have_documented_defaults_and_validate() {
        let game = Policy::for_preset(Preset::Game);
        assert_eq!(game.profile, Profile::Standard);
        assert_eq!(game.name, "nrea-game");
        assert!(game.assets.internal_globs.iter().any(|g| g == "**/*.pck"));
        assert!(game.assets.internal_globs.iter().any(|g| g == "**/*.utoc"));
        assert!(game.assets.internal_globs.iter().any(|g| g == "**/*.ucas"));
        assert!(game
            .scan
            .ignore_globs
            .iter()
            .any(|g| g == "**/MonoBleedingEdge/**"));
        assert_eq!(game.verification.fail_on, Severity::High);
        assert!(!game.protect.sign_manifest);
        assert!(!game.verification.require_signature);

        let app = Policy::for_preset(Preset::App);
        let standard = Policy::for_profile(Profile::Standard);
        assert_eq!(app.profile, Profile::Standard);
        assert_eq!(app.name, "nrea-app");
        assert_eq!(app.verification.fail_on, Severity::High);
        assert!(!app.protect.sign_manifest);
        assert!(!app.verification.require_signature);
        assert_eq!(app.scan.ignore_globs, standard.scan.ignore_globs);
        assert_eq!(app.assets.internal_globs, standard.assets.internal_globs);

        let agent = Policy::for_preset(Preset::Agent);
        assert_eq!(agent.profile, Profile::Standard);
        assert_eq!(agent.name, "nrea-agent");
        assert_eq!(agent.verification.fail_on, Severity::Medium);
        assert!(!agent.protect.sign_manifest);
        assert!(!agent.verification.require_signature);

        let strict = Policy::for_preset(Preset::Strict);
        let hardened = Policy::for_profile(Profile::Hardened);
        assert_eq!(strict.profile, Profile::Hardened);
        assert_eq!(strict.name, "nrea-strict");
        assert!(strict.protect.sign_manifest);
        assert!(strict.verification.require_signature);
        assert_eq!(strict.verification.fail_on, Severity::Medium);
        assert_eq!(
            strict.protect.remove_prohibited_globs,
            hardened.protect.remove_prohibited_globs
        );

        for preset in Preset::ALL {
            let p = Policy::for_preset(preset);
            p.validate()
                .unwrap_or_else(|e| panic!("preset {} invalid: {e}", preset.as_str()));
            let text = p.to_pretty_json();
            let parsed: Policy = serde_json::from_str(&text).unwrap();
            parsed.validate().unwrap();
            assert_eq!(preset.as_str().parse::<Preset>().unwrap(), preset);
            assert_eq!(preset.base_profile(), p.profile);
        }
        assert!("nope".parse::<Preset>().is_err());
    }

    #[test]
    fn rejects_unknown_fields_fail_closed() {
        let p = Policy::for_profile(Profile::Standard);
        let mut top = serde_json::to_value(&p).unwrap();
        top["unknown_top_level"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Policy>(top).is_err());
        for key in [
            "limits",
            "scan",
            "protect",
            "assets",
            "architecture",
            "verification",
        ] {
            let mut value = serde_json::to_value(&p).unwrap();
            value[key]["unexpected_field"] = serde_json::json!(1);
            assert!(
                serde_json::from_value::<Policy>(value).is_err(),
                "unknown field in {key} should be rejected"
            );
        }
    }

    #[test]
    fn partial_top_level_policy_is_rejected_and_sections_use_profile_defaults() {
        assert!(serde_json::from_str::<Policy>(r#"{}"#).is_err());
        assert!(
            serde_json::from_str::<Policy>(r#"{"schema_version":"1.0","name":"only-name"}"#)
                .is_err()
        );
        let minimal: Policy = serde_json::from_str(
            r#"{"schema_version":"1.0","name":"minimal","profile":"standard"}"#,
        )
        .unwrap();
        minimal.validate().unwrap();
        assert_eq!(minimal.limits.max_depth, 32);
        assert_eq!(minimal.verification.fail_on, Severity::High);
        let hardened: Policy = serde_json::from_str(
            r#"{"schema_version":"1.0","name":"minimal-h","profile":"hardened"}"#,
        )
        .unwrap();
        hardened.validate().unwrap();
        assert!(hardened.protect.sign_manifest);
        assert!(hardened.verification.require_signature);
        assert_eq!(hardened.verification.fail_on, Severity::Medium);
        assert!(hardened
            .protect
            .remove_prohibited_globs
            .contains(&"**/*.pdb".to_string()));
        let audit: Policy = serde_json::from_str(
            r#"{"schema_version":"1.0","name":"minimal-a","profile":"audit"}"#,
        )
        .unwrap();
        audit.validate().unwrap();
        assert!(!audit.protect.write_manifest);
        assert!(!audit.protect.remove_source_files);
        assert!(serde_json::from_str::<Policy>(
            r#"{"schema_version":"1.0","name":"null-section","profile":"standard","verification":null}"#
        )
        .is_err());
        let partial_hardened: Policy = serde_json::from_str(
            r#"{"schema_version":"1.0","name":"partial-h","profile":"hardened","verification":{"fail_on":"high"}}"#,
        )
        .unwrap();
        partial_hardened.validate().unwrap();
        assert_eq!(partial_hardened.verification.fail_on, Severity::High);
        assert!(partial_hardened.verification.require_signature);
        assert!(partial_hardened.protect.sign_manifest);
        let partial_audit: Policy = serde_json::from_str(
            r#"{"schema_version":"1.0","name":"partial-a","profile":"audit","protect":{"write_manifest":true}}"#,
        )
        .unwrap();
        partial_audit.validate().unwrap();
        assert!(partial_audit.protect.write_manifest);
        assert!(!partial_audit.protect.remove_source_files);
        assert!(!partial_audit.protect.sign_manifest);
    }

    #[test]
    fn suffix_control_and_fractional_number_edges_match_loader() {
        let mut p = Policy::for_profile(Profile::Standard);
        for bad in ["-private\u{0085}", "-priv\u{0080}ate", "a\u{2029}b"] {
            p.protect.private_dir_suffix = bad.into();
            let expected_ok = bad == "a\u{2029}b";
            assert_eq!(p.validate().is_ok(), expected_ok, "{bad:?}");
        }
        let fractional = serde_json::from_str::<Policy>(
            r#"{"schema_version":"1.0","name":"frac","profile":"standard","limits":{"max_depth":1.0}}"#,
        );
        assert!(fractional.is_err());
    }

    #[test]
    fn limit_ceilings_match_policy_schema() {
        let mut p = Policy::for_profile(Profile::Standard);
        p.limits.max_total_bytes = 1 << 40;
        p.limits.max_file_read_bytes = 1 << 30;
        p.validate().unwrap();
        p.limits.max_total_bytes = (1 << 40) + 1;
        assert!(p.validate().is_err());
        p.limits.max_total_bytes = 1;
        p.limits.max_file_read_bytes = (1 << 30) + 1;
        assert!(p.validate().is_err());
    }

    #[test]
    fn load_rejects_invalid_utf8_policy() {
        let path = std::env::temp_dir().join(format!(
            "nrea-policy-invalid-utf8-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(
            &path,
            b"{\"schema_version\":\"1.0\",\"name\":\"\xff\",\"profile\":\"standard\"}",
        )
        .unwrap();
        let err = Policy::load(&path).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("not valid UTF-8"), "{err}");
    }

    #[test]
    fn rejects_duplicate_keys_in_policy_sections() {
        assert!(serde_json::from_str::<Policy>(
            r#"{"schema_version":"1.0","name":"dup","profile":"standard","verification":{"fail_on":"high","fail_on":"medium"}}"#
        )
        .is_err());
        let path = std::env::temp_dir().join(format!(
            "nrea-policy-dup-key-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(
            &path,
            r#"{"schema_version":"1.0","name":"dup","profile":"standard","scan":{"secret_scan":true,"secret_scan":false}}"#,
        )
        .unwrap();
        let err = Policy::load(&path).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(err.contains("duplicate JSON object key"), "{err}");
    }

    #[test]
    fn policy_schema_matches_loader_contract() {
        let schema_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("schemas")
            .join("policy.schema.json");
        let schema: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&schema_path).unwrap()).unwrap();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        let required: Vec<&str> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(required, ["schema_version", "name", "profile"]);
        let props = schema["properties"].as_object().unwrap();
        assert_eq!(props["schema_version"]["const"], "1.0");
        assert_eq!(props["name"]["type"], "string");
        let profiles: Vec<&str> = props["profile"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(profiles, ["audit", "standard", "hardened", "custom"]);
        let serialized = serde_json::to_value(Policy::for_profile(Profile::Standard)).unwrap();
        let mut schema_keys: Vec<&String> = props.keys().collect();
        schema_keys.sort();
        let serialized_obj = serialized.as_object().unwrap();
        let mut rust_keys: Vec<&String> = serialized_obj.keys().collect();
        rust_keys.sort();
        assert_eq!(schema_keys, rust_keys);
        for section in [
            "limits",
            "scan",
            "protect",
            "assets",
            "architecture",
            "verification",
        ] {
            assert_eq!(props[section]["type"], "object", "{section} type");
            assert_eq!(
                props[section]["additionalProperties"], false,
                "{section} must reject unknown fields"
            );
            let section_props = props[section]["properties"].as_object().unwrap();
            let section_rust = serialized_obj[section].as_object().unwrap();
            let mut schema_fields: Vec<&String> = section_props.keys().collect();
            schema_fields.sort();
            let mut rust_fields: Vec<&String> = section_rust.keys().collect();
            rust_fields.sort();
            assert_eq!(schema_fields, rust_fields, "{section} field mismatch");
        }
        let limits = &props["limits"]["properties"];
        assert_eq!(limits["max_depth"]["minimum"].as_u64(), Some(1));
        assert_eq!(limits["max_depth"]["maximum"].as_u64(), Some(256));
        assert_eq!(limits["max_files"]["minimum"].as_u64(), Some(1));
        assert_eq!(limits["max_files"]["maximum"].as_u64(), Some(1_000_000));
        assert_eq!(limits["max_total_bytes"]["minimum"].as_u64(), Some(1));
        assert_eq!(
            limits["max_total_bytes"]["maximum"].as_u64(),
            Some(1_099_511_627_776)
        );
        assert_eq!(limits["max_file_read_bytes"]["minimum"].as_u64(), Some(1));
        assert_eq!(
            limits["max_file_read_bytes"]["maximum"].as_u64(),
            Some(1_073_741_824)
        );
        for field in [
            "max_depth",
            "max_files",
            "max_total_bytes",
            "max_file_read_bytes",
        ] {
            assert_eq!(limits[field]["type"], "integer", "limits.{field}");
        }
        let scan = &props["scan"]["properties"];
        for field in [
            "deny_source_extensions",
            "deny_source_globs",
            "debug_symbol_extensions",
            "debug_symbol_globs",
            "source_map_extensions",
            "dev_config_globs",
            "internal_doc_globs",
            "sensitive_metadata_globs",
            "excluded_dirs",
            "architecture_keywords",
            "ignore_globs",
        ] {
            assert_eq!(scan[field]["type"], "array", "scan.{field}");
            assert_eq!(scan[field]["items"]["type"], "string", "scan.{field} items");
        }
        for field in ["secret_scan", "check_manifest"] {
            assert_eq!(scan[field]["type"], "boolean", "scan.{field}");
        }
        let protect = &props["protect"]["properties"];
        for field in [
            "archive_debug_symbols",
            "archive_source_maps",
            "remove_source_files",
            "remove_dev_configs",
            "remove_internal_docs",
            "remove_sensitive_metadata",
            "archive_sensitive_assets",
            "write_manifest",
            "sign_manifest",
        ] {
            assert_eq!(protect[field]["type"], "boolean", "protect.{field}");
        }
        assert_eq!(protect["remove_prohibited_globs"]["type"], "array");
        assert_eq!(
            protect["remove_prohibited_globs"]["items"]["type"],
            "string"
        );
        assert_eq!(protect["metadata_prefix"]["const"], crate::METADATA_PREFIX);
        assert_eq!(protect["private_dir_suffix"]["type"], "string");
        let pattern = protect["private_dir_suffix"]["pattern"].as_str().unwrap();
        assert_eq!(
            pattern,
            r#"^(?![\s\S]*\.\.)(?![\s\S]*[/\\:*?"<>|\u0000-\u001f\u007f-\u009f])[\s\S]*[^. ]$"#
        );
        let assets = &props["assets"]["properties"];
        for field in ["sensitive_globs", "internal_globs", "public_globs"] {
            assert_eq!(assets[field]["type"], "array", "assets.{field}");
            assert_eq!(
                assets[field]["items"]["type"], "string",
                "assets.{field} items"
            );
        }
        let architecture = &props["architecture"]["properties"];
        assert_eq!(architecture["keywords"]["type"], "array");
        assert_eq!(architecture["keywords"]["items"]["type"], "string");
        assert_eq!(architecture["recommendation"]["type"], "string");
        let verification = &props["verification"]["properties"];
        let fail_on: Vec<&str> = verification["fail_on"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(fail_on, ["critical", "high", "medium", "low", "info"]);
        assert_eq!(verification["require_signature"]["type"], "boolean");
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
