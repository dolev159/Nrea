//! Deterministic platform detection from scan findings, rule ids, and asset paths.

use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    Js,
    Electron,
    Tauri,
    Dotnet,
    Unity,
    Unreal,
    Godot,
    Android,
    Ios,
    Python,
    Web,
    Java,
    Native,
    Generic,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::Js => "js",
            Platform::Electron => "electron",
            Platform::Tauri => "tauri",
            Platform::Dotnet => "dotnet",
            Platform::Unity => "unity",
            Platform::Unreal => "unreal",
            Platform::Godot => "godot",
            Platform::Android => "android",
            Platform::Ios => "ios",
            Platform::Python => "python",
            Platform::Web => "web",
            Platform::Java => "java",
            Platform::Native => "native",
            Platform::Generic => "generic",
        }
    }

    pub fn all_names() -> &'static str {
        "auto, js, electron, tauri, dotnet, unity, unreal, godot, android, ios, python, web, java, native, generic"
    }
}

impl FromStr for Platform {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "js" | "javascript" => Ok(Platform::Js),
            "electron" | "asar" => Ok(Platform::Electron),
            "tauri" => Ok(Platform::Tauri),
            "dotnet" | ".net" => Ok(Platform::Dotnet),
            "unity" => Ok(Platform::Unity),
            "unreal" | "pak" | "iostore" => Ok(Platform::Unreal),
            "godot" => Ok(Platform::Godot),
            "android" | "apk" | "dex" => Ok(Platform::Android),
            "ios" | "ipa" => Ok(Platform::Ios),
            "python" => Ok(Platform::Python),
            "web" => Ok(Platform::Web),
            "java" => Ok(Platform::Java),
            "native" | "pe" | "elf" | "macho" => Ok(Platform::Native),
            "generic" => Ok(Platform::Generic),
            other => Err(format!(
                "unknown platform hint '{other}' (expected: {})",
                Platform::all_names()
            )),
        }
    }
}

/// Parse the CLI `--platform` value. `auto` (or empty) means detect.
pub fn parse_platform_hint(raw: &str) -> Result<Option<Platform>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    Platform::from_str(trimmed).map(Some)
}

fn rule_platform(rule_id: &str) -> Option<Platform> {
    let rule = rule_id.to_ascii_uppercase();
    if rule.starts_with("NREA-PCK-") {
        Some(Platform::Godot)
    } else if rule.starts_with("NREA-UNITYFS-") || rule.starts_with("NREA-IL2CPP-") {
        Some(Platform::Unity)
    } else if rule.starts_with("NREA-TAURI-") {
        Some(Platform::Tauri)
    } else if rule.starts_with("NREA-JAR-") {
        Some(Platform::Java)
    } else if rule.starts_with("NREA-APK-") || rule.starts_with("NREA-DEX-") {
        Some(Platform::Android)
    } else if rule.starts_with("NREA-IOS-") {
        Some(Platform::Ios)
    } else if rule.starts_with("NREA-ASAR-") || rule.starts_with("NREA-EFUSE-") {
        Some(Platform::Electron)
    } else if rule.starts_with("NREA-PAK-") || rule.starts_with("NREA-IOSTORE-") {
        Some(Platform::Unreal)
    } else if rule.starts_with("NREA-PY-") {
        Some(Platform::Python)
    } else if rule.starts_with("NREA-WEB-") {
        Some(Platform::Web)
    } else if rule.starts_with("NREA-NATIVE-") {
        Some(Platform::Native)
    } else {
        None
    }
}

/// File-signal strength tiers. Lower tier wins ties; stronger markers have smaller tiers.
fn path_signals(path: &str) -> Vec<(u8, Platform, &'static str)> {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    let mut out: Vec<(u8, Platform, &'static str)> = Vec::new();

    let ext = match file.rfind('.') {
        Some(idx) => &file[idx..],
        None => "",
    };

    // Tier 1: strong platform markers.
    if lower.ends_with(".asar") || lower.contains("app.asar") || lower.contains(".asar!") {
        out.push((1, Platform::Electron, "ext:.asar"));
    }
    if lower.contains("electron") {
        out.push((1, Platform::Electron, "marker:electron"));
    }
    if file.contains("fuse") || lower.contains("electron-fuse") || lower.contains("electron_fuse") {
        out.push((2, Platform::Electron, "marker:fuse"));
    }
    let tauri_platform_config =
        file.starts_with("tauri.") && (file.ends_with(".conf.json") || file.ends_with(".toml"));
    if file == "tauri.conf.json"
        || file == "tauri.conf.json5"
        || file == "tauri.toml"
        || tauri_platform_config
    {
        out.push((1, Platform::Tauri, "file:tauri.conf.json"));
    }
    if lower.contains("src-tauri/") {
        out.push((1, Platform::Tauri, "marker:src-tauri"));
    }
    if lower.contains("unityplayer")
        || lower.contains("_data/managed/")
        || lower.contains("assembly-csharp")
        || lower.contains("globalgamemanagers")
        || lower.contains("il2cpp_data/")
        || file == "global-metadata.dat"
        || lower.contains("unityfs")
        || lower.ends_with(".unity")
    {
        let label = if lower.contains("unityfs") {
            "marker:unityfs"
        } else if file == "global-metadata.dat" || lower.contains("il2cpp_data/") {
            "marker:il2cpp"
        } else {
            "marker:unity"
        };
        out.push((1, Platform::Unity, label));
    }
    if lower.ends_with(".csproj")
        || lower.ends_with(".sln")
        || lower.ends_with(".deps.json")
        || lower.ends_with(".runtimeconfig.json")
        || lower.ends_with(".dll")
        || file == "appsettings.json"
        || lower.contains("appsettings.")
    {
        out.push((1, Platform::Dotnet, "marker:dotnet"));
    }
    if file == "package.json" {
        out.push((1, Platform::Js, "file:package.json"));
    }
    if lower.ends_with(".pak") || lower.contains(".pak!") {
        out.push((1, Platform::Unreal, "ext:.pak"));
    }
    if lower.ends_with(".utoc") {
        out.push((1, Platform::Unreal, "ext:.utoc"));
    }
    if lower.ends_with(".ucas") {
        out.push((1, Platform::Unreal, "ext:.ucas"));
    }
    if lower.contains("content/paks/") {
        out.push((1, Platform::Unreal, "marker:unreal-paks"));
    }
    if lower.contains("iostore") {
        out.push((2, Platform::Unreal, "marker:iostore"));
    }
    if lower.ends_with(".pck") {
        out.push((1, Platform::Godot, "ext:.pck"));
    }
    if lower.ends_with(".apk")
        || lower.ends_with(".aab")
        || lower.ends_with(".dex")
        || lower.contains(".apk!")
        || lower.contains(".aab!")
    {
        out.push((1, Platform::Android, "ext:.apk/.aab/.dex"));
    }
    if file == "androidmanifest.xml" || lower.contains("androidmanifest.xml") {
        out.push((1, Platform::Android, "file:AndroidManifest.xml"));
    }
    if lower.ends_with(".ipa")
        || lower.contains(".ipa!")
        || lower.ends_with(".mobileprovision")
        || lower.starts_with("payload/")
        || lower.contains("/payload/")
    {
        out.push((1, Platform::Ios, "ext:.ipa"));
    }
    if file == "info.plist" {
        out.push((1, Platform::Ios, "file:Info.plist"));
    }
    if ext == ".jar" || ext == ".war" || ext == ".class" || lower.contains(".jar!") {
        out.push((1, Platform::Java, "ext:.jar"));
    }
    if ext == ".py" || ext == ".pyc" || ext == ".pyo" || ext == ".whl" {
        out.push((1, Platform::Python, "ext:.py"));
    }
    if file == "pyproject.toml" || file == "requirements.txt" || lower.contains(".egg-info/") {
        out.push((1, Platform::Python, "marker:python"));
    }

    // Tier 2: web markup and JS/TS extensions.
    if ext == ".html" || ext == ".htm" || ext == ".css" {
        out.push((2, Platform::Web, "ext:.html/.css"));
    }
    if matches!(
        ext,
        ".js" | ".mjs" | ".cjs" | ".jsx" | ".ts" | ".tsx" | ".vue" | ".svelte"
    ) {
        out.push((3, Platform::Js, "ext:.js/.ts"));
    }

    // Tier 3: native binary extensions (weaker than dotnet/unity markers).
    let versioned_so = file
        .find(".so.")
        .map(|idx| {
            let rest = &file[idx + 4..];
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
        .unwrap_or(false);
    if matches!(
        ext,
        ".exe" | ".elf" | ".so" | ".dylib" | ".macho" | ".sys" | ".out" | ".bundle" | ".o"
    ) || versioned_so
    {
        out.push((4, Platform::Native, "ext:native-binary"));
    }
    out
}

fn platform_rank(p: Platform) -> u8 {
    match p {
        Platform::Electron => 0,
        Platform::Tauri => 1,
        Platform::Unity => 2,
        Platform::Dotnet => 3,
        Platform::Unreal => 4,
        Platform::Godot => 5,
        Platform::Android => 6,
        Platform::Ios => 7,
        Platform::Java => 8,
        Platform::Python => 9,
        Platform::Js => 10,
        Platform::Web => 11,
        Platform::Native => 12,
        Platform::Generic => 13,
    }
}

/// Detect a platform from findings (rule_id + path) and asset paths.
/// Returns the detected platform and bounded, sorted human-readable signals.
pub fn detect_platform(
    root_label: &str,
    findings: &[(String, String)],
    assets: &[String],
) -> (Platform, Vec<String>) {
    // (kind_order, platform, signal)
    let mut votes: Vec<(u8, Platform, String)> = Vec::new();

    for (rule_id, _path) in findings {
        if let Some(p) = rule_platform(rule_id) {
            votes.push((0, p, format!("rule:{rule_id}")));
        }
    }
    for (rule_id, path) in findings {
        let _ = rule_id;
        for (tier, p, label) in path_signals(path) {
            votes.push((tier, p, format!("path:{label}")));
        }
    }
    for path in assets {
        for (tier, p, label) in path_signals(path) {
            votes.push((tier, p, format!("path:{label}")));
        }
    }
    let root_lower = root_label.to_ascii_lowercase();
    if root_lower.contains("electron") {
        votes.push((1, Platform::Electron, "root:electron".into()));
    }
    if root_lower.contains("tauri") {
        votes.push((1, Platform::Tauri, "root:tauri".into()));
    }
    if root_lower.contains("unity") {
        votes.push((2, Platform::Unity, "root:unity".into()));
    }
    if root_lower.contains("godot") {
        votes.push((2, Platform::Godot, "root:godot".into()));
    }
    if root_lower.contains("unreal") {
        votes.push((2, Platform::Unreal, "root:unreal".into()));
    }
    if root_lower.contains("android") {
        votes.push((2, Platform::Android, "root:android".into()));
    }
    if root_lower.contains("ios") || root_lower.contains("ipa") {
        votes.push((2, Platform::Ios, "root:ios".into()));
    }
    if root_lower.contains("web") {
        votes.push((2, Platform::Web, "root:web".into()));
    }
    if root_lower.contains("native") || root_lower.contains("macho") {
        votes.push((2, Platform::Native, "root:native".into()));
    }

    if votes.is_empty() {
        return (Platform::Generic, vec!["no platform signals".into()]);
    }

    // Rule signals (kind 0) win first, then strongest file signal tier, then platform rank.
    let best = votes
        .iter()
        .min_by_key(|(tier, p, signal)| {
            let rule_rank = if *tier == 0 { 0u8 } else { 1u8 };
            (rule_rank, *tier, platform_rank(*p), signal.clone())
        })
        .map(|(_, p, _)| *p)
        .unwrap_or(Platform::Generic);

    let mut signals: Vec<(u8, String)> = votes
        .into_iter()
        .filter(|(_, p, _)| *p == best)
        .map(|(tier, _, signal)| (tier, signal))
        .collect();
    signals.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut out: Vec<String> = Vec::new();
    for (_, s) in signals {
        if !out.contains(&s) {
            out.push(s);
        }
        if out.len() >= 12 {
            break;
        }
    }
    if out.is_empty() {
        out.push("no platform signals".into());
    }
    (best, out)
}
