#!/usr/bin/env node
// NREA optional Tauri v2 release-auditing adapter (experimental).
//
// Scans a Tauri source/config directory or a packaged release tree for Tauri v2
// configuration and capability security advisories plus shipped dev/source/key
// exposures. Node standard library only; no extraction, no execution, bounded
// in-memory text extraction. Emits NREA-style JSON findings with NREA-TAURI-* ids.
//
// Tauri configuration field names were checked against the official Tauri v2
// documentation (https://v2.tauri.app/reference/config/ and related security /
// updater pages, accessed 2026-12-16 UTC). This adapter performs static heuristic
// configuration checks only; it does not verify updater signatures, build a Tauri
// app, or run a Tauri runtime.
//
// Usage:
//   node integrations/tauri/scan-tauri.mjs <release-dir|config-file> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const ADAPTER_NAME = "nrea-tauri-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const DEFAULT_LIMITS = Object.freeze({
  maxFiles: 5000,
  maxSearchDepth: 8,
  maxConfigBytes: 256 * 1024,
  maxConfigs: 64,
  maxTotalConfigBytes: 1024 * 1024,
  maxCapabilities: 64,
  maxTextFiles: 300,
  maxTextBytes: 512 * 1024,
  maxTotalTextBytes: 4 * 1024 * 1024
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const TEXT_EXTENSIONS = new Set([
  ".txt", ".md", ".json", ".json5", ".toml", ".xml", ".config", ".cs", ".js", ".mjs", ".cjs",
  ".ts", ".tsx", ".jsx", ".rs", ".c", ".h", ".cpp", ".hpp", ".py", ".java", ".kt", ".kts",
  ".html", ".htm", ".css", ".scss", ".sass", ".less", ".yml", ".yaml", ".ini", ".ps1", ".sh",
  ".bat", ".map", ".vue", ".svelte", ".swift", ".m", ".mm", ".go", ".rb", ".php", ".scala",
  ".properties", ".env"
]);

const FRONTEND_SOURCE_EXTENSIONS = [".ts", ".tsx", ".jsx", ".vue", ".svelte"];

const DEBUG_SYMBOL_EXTENSIONS = [".pdb", ".debug", ".dbg", ".sym"];

const KEY_EXTENSIONS = [".key", ".pem", ".p12", ".pfx", ".jks", ".keystore"];

const CONFIG_BASENAMES = new Set(["tauri.conf.json", "tauri.conf.json5", "tauri.toml"]);

const PLATFORM_CONFIG_RE = /^tauri\.(?:linux|windows|macos|android|ios)\.(?:conf\.json|toml)$/i;

const SKIPPED_DIRS = new Set([".git", "node_modules"]);

// Content patterns are reported with the matched value redacted; never echo the value.
const CONTENT_PATTERNS = [
  {
    key: "private-key",
    ruleId: "NREA-TAURI-047",
    label: "PEM private-key header",
    severity: "critical",
    category: "secret",
    title: "Private key material found in shipped text",
    remediation:
      "Remove private keys from the release tree and rotate any exposed key. Store signing keys in a secret manager or environment variable only.",
    test: (text) => /-----BEGIN [A-Z0-9 _-]*PRIVATE[ _-]KEY-----/i.test(text)
  },
  {
    key: "cloud-key",
    ruleId: "NREA-TAURI-048",
    label: "cloud access key pattern",
    severity: "critical",
    category: "secret",
    title: "Cloud access key pattern found in shipped text",
    remediation: "Remove the credential, rotate it, and move secret access to a trusted server.",
    test: (text) => /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(text)
  },
  {
    key: "secret-assignment",
    ruleId: "NREA-TAURI-049",
    label: "secret-like assignment",
    severity: "high",
    category: "secret",
    title: "Secret-like assignment found in shipped text",
    remediation:
      "Remove secrets and signing-key values from shipped files; read them from environment variables or a secret manager at build/run time.",
    test: (text) =>
      /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key|signing[_-]?key)\b\s*[:=]\s*["'][^"'\s<>{}$]{12,}["']/i.test(
        text
      ) ||
      /^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|SIGNING_KEY)[A-Z0-9_]*\s*[:=]\s*[^\s#]{12,}\s*$/im.test(
        text
      )
  }
];

// Known synthetic placeholder used by the NREA fixtures; informational only, value never echoed.
const DEMO_MARKER_RE = /DEMO_ONLY_NOT_A_REAL_(?:SECRET|KEY)_\d{4}/;

const USAGE = `Usage: node scan-tauri.mjs <release-dir|config-file> [options]

Options:
  --json <file>                    Write the JSON report to this path
  --fail-on <level>                info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-files <n>                  Maximum files audited under target (default: ${DEFAULT_LIMITS.maxFiles})
  --max-search-depth <n>           Directory recursion depth (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-config-bytes <n>           Maximum Tauri config JSON bytes parsed per file (default: ${DEFAULT_LIMITS.maxConfigBytes})
  --max-configs <n>                Maximum Tauri configuration files parsed (default: ${DEFAULT_LIMITS.maxConfigs})
  --max-total-config-bytes <n>     Maximum Tauri config JSON bytes parsed per target (default: ${DEFAULT_LIMITS.maxTotalConfigBytes})
  --max-capabilities <n>           Maximum capability files parsed (default: ${DEFAULT_LIMITS.maxCapabilities})
  --max-text-files <n>             Maximum text files extracted in memory (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>             Maximum bytes extracted per text file (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>       Maximum text bytes extracted per target (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  -h, --help                       Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

function toPosix(value) {
  return String(value).split(path.sep).join("/");
}

export function normalizeEntry(raw) {
  let value = String(raw).replace(/\\/g, "/");
  // Strip drive prefix and control characters; drop traversal/dot segments before reporting.
  value = value.replace(/^[A-Za-z]:/, "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = value
    .split("/")
    .filter((seg) => seg !== "" && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/:/g, "_"));
  const joined = segments.length > 0 ? segments.join("/") : "unknown";
  return joined.length > 512 ? joined.slice(0, 512) : joined;
}

function basenameOf(entry) {
  const parts = String(entry).split("/");
  return parts[parts.length - 1].toLowerCase();
}

function sanitizeLabel(value, fallback = "unknown") {
  const cleaned = String(value ?? "")
    .replace(/[^A-Za-z0-9._ -]/g, "_")
    .trim()
    .slice(0, 64);
  return cleaned.length > 0 ? cleaned : fallback;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function emptyTextStats() {
  return {
    files_scanned: 0,
    bytes_scanned: 0,
    skipped_size_limit: 0,
    skipped_file_budget: 0,
    skipped_byte_budget: 0,
    skipped_binary: 0,
    skipped_read_error: 0
  };
}

export function isTauriConfigName(entry) {
  const base = basenameOf(entry);
  return CONFIG_BASENAMES.has(base) || PLATFORM_CONFIG_RE.test(base);
}

function configFormat(entry) {
  const base = basenameOf(entry);
  if (base.endsWith(".json")) return "json";
  if (base.endsWith(".json5")) return "json5";
  if (base.endsWith(".toml")) return "toml";
  return "unknown";
}

export function isCapabilityEntry(entry) {
  const lower = String(entry).toLowerCase();
  const parts = lower.split("/");
  const base = parts[parts.length - 1];
  if (!(base.endsWith(".json") || base.endsWith(".toml") || base.endsWith(".json5"))) return false;
  return parts.slice(0, -1).includes("capabilities");
}

export function isSourceMapEntry(entry) {
  return String(entry).toLowerCase().endsWith(".map");
}

export function isShippedFrontendSourceEntry(entry) {
  const lower = String(entry).toLowerCase();
  return FRONTEND_SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function isDevConfigEntry(entry) {
  const base = basenameOf(entry);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) return true;
  if (!/\.(?:json|json5|toml)$/.test(base)) return false;
  return /(?:^|[._-])dev(?:elopment|elop|el)?(?:[._-][^/]*)?\.(?:json|json5|toml)$/.test(base);
}

export function isInternalDocEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(entry);
  if (base === "dev-notes.md" || base === "design-notes.md" || base.endsWith("-internal.md")) return true;
  return /(?:^|\/)internal\//.test(lower);
}

export function isRustSourceEntry(entry) {
  return String(entry).toLowerCase().endsWith(".rs");
}

export function isRustBuildFileEntry(entry) {
  const base = basenameOf(entry);
  return base === "cargo.toml" || base === "cargo.lock";
}

export function isDebugSymbolEntry(entry) {
  const lower = String(entry).toLowerCase();
  if (DEBUG_SYMBOL_EXTENSIONS.some((ext) => lower.endsWith(ext))) return true;
  return lower.split("/").some((seg) => seg.endsWith(".dsym"));
}

export function isKeyMaterialEntry(entry) {
  const base = basenameOf(entry);
  if (KEY_EXTENSIONS.some((ext) => base.endsWith(ext))) return true;
  if (/^id_(?:rsa|ed25519|ecdsa)(?:\.pub)?$/.test(base)) return true;
  return /(?:updater|signing|private|secret)[-_]?key/.test(base);
}

function isEnvLikeEntry(entry) {
  const base = basenameOf(entry);
  return base === ".env" || base.endsWith(".env") || base.startsWith(".env.");
}

export function isTextLikeEntry(entry) {
  const base = basenameOf(entry);
  if (isEnvLikeEntry(entry)) return true;
  if (isKeyMaterialEntry(entry)) return true;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

export function isBroadScopePattern(pattern) {
  if (typeof pattern !== "string") return false;
  const p = pattern.replace(/\\/g, "/").trim().toLowerCase();
  if (!p) return false;
  if (
    p === "*" ||
    p === "**" ||
    p === "**/*" ||
    p === "*/**" ||
    p === "/*" ||
    p === "/**" ||
    p === "$home" ||
    p === "$home/*" ||
    p === "$home/**" ||
    p === "$home/**/*"
  ) {
    return true;
  }
  if (/^[a-z]:\/?\*{1,2}(?:\/\*)?$/.test(p)) return true;
  if (/^\$home\/\*\*(?:\/\*)?$/.test(p)) return true;
  return false;
}

function makeFinding(ruleId, severity, title, category, entryPath, evidence, remediation) {
  return {
    id: `${ruleId}:${entryPath}`,
    rule_id: ruleId,
    title,
    severity,
    category,
    path: entryPath,
    origin: ADAPTER_NAME,
    evidence,
    remediation
  };
}

function safeHostFromUrl(raw) {
  try {
    const url = new URL(String(raw));
    const host = url.hostname.replace(/[^A-Za-z0-9.:-]/g, "_").slice(0, 80);
    const scheme = url.protocol.replace(/[^a-z0-9:]/gi, "").slice(0, 12);
    return `${scheme}//${host || "unknown"}`;
  } catch {
    return "unparsed value omitted";
  }
}

// RFC 7396 JSON Merge Patch (used by Tauri for platform-specific config overlays).
function mergeJsonPatch(target, patch) {
  if (!isPlainObject(patch)) return patch;
  const base = isPlainObject(target) ? { ...target } : {};
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) delete base[key];
    else base[key] = mergeJsonPatch(base[key], value);
  }
  return base;
}

function readBoundedJson(absPath, relPath, limits, findings, notes, kind, budget = null) {
  let stat;
  try {
    stat = statSync(absPath);
  } catch {
    const ruleId = kind === "config" ? "NREA-TAURI-016" : "NREA-TAURI-037";
    findings.push(
      makeFinding(
        ruleId,
        "high",
        kind === "config" ? "Tauri configuration could not be inspected" : "Tauri capability could not be inspected",
        "configuration",
        relPath,
        "file stat failed (fail-closed)",
        "Ensure the file is readable and re-run the audit."
      )
    );
    notes.push(`${kind} ${relPath} could not be read; fail-closed`);
    return { value: null, bytes: 0, budgetExceeded: false, size: 0 };
  }
  if (stat.size > limits.maxConfigBytes) {
    const ruleId = kind === "config" ? "NREA-TAURI-016" : "NREA-TAURI-037";
    findings.push(
      makeFinding(
        ruleId,
        "high",
        kind === "config" ? "Tauri configuration exceeds parse limit" : "Tauri capability exceeds parse limit",
        "configuration",
        relPath,
        `size=${stat.size} exceeds limit=${limits.maxConfigBytes} (fail-closed)`,
        "Inspect the file manually; the adapter does not parse oversized configuration files."
      )
    );
    notes.push(`${kind} ${relPath} exceeds max-config-bytes (${stat.size} > ${limits.maxConfigBytes}); fail-closed`);
    return { value: null, bytes: 0, budgetExceeded: false, size: stat.size };
  }
  if (budget && budget.used + stat.size > budget.limit) {
    return { value: null, bytes: 0, budgetExceeded: true, size: stat.size };
  }
  let text;
  try {
    text = readFileSync(absPath, "utf8");
  } catch {
    const ruleId = kind === "config" ? "NREA-TAURI-016" : "NREA-TAURI-037";
    findings.push(
      makeFinding(
        ruleId,
        "high",
        kind === "config" ? "Tauri configuration could not be read" : "Tauri capability could not be read",
        "configuration",
        relPath,
        "file read failed (fail-closed)",
        "Ensure the file is readable and re-run the audit."
      )
    );
    notes.push(`${kind} ${relPath} could not be read; fail-closed`);
    return { value: null, bytes: 0, budgetExceeded: false, size: stat.size };
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    const ruleId = kind === "config" ? "NREA-TAURI-016" : "NREA-TAURI-037";
    findings.push(
      makeFinding(
        ruleId,
        "high",
        kind === "config" ? "Tauri configuration is malformed JSON" : "Tauri capability is malformed JSON",
        "configuration",
        relPath,
        "JSON parse failed (fail-closed; content not echoed)",
        "Fix the JSON syntax or inspect the file manually; malformed configuration is not treated as clean."
      )
    );
    notes.push(`${kind} ${relPath} is malformed JSON; fail-closed`);
    return { value: null, bytes: 0, budgetExceeded: false, size: stat.size };
  }
  if (!isPlainObject(value)) {
    const ruleId = kind === "config" ? "NREA-TAURI-016" : "NREA-TAURI-037";
    findings.push(
      makeFinding(
        ruleId,
        "high",
        kind === "config" ? "Tauri configuration root is not an object" : "Tauri capability root is not an object",
        "configuration",
        relPath,
        "JSON root value is not an object (fail-closed)",
        "Use a Tauri v2 JSON object configuration/capability file."
      )
    );
    notes.push(`${kind} ${relPath} root is not a JSON object; fail-closed`);
    return { value: null, bytes: 0, budgetExceeded: false, size: stat.size };
  }
  return { value, bytes: stat.size, budgetExceeded: false, size: stat.size };
}

function parseCsp(csp) {
  if (csp === null || csp === undefined) return { missing: true, reason: "csp is null/absent" };
  const directives = [];
  if (typeof csp === "string") {
    const trimmed = csp.trim();
    if (!trimmed) return { missing: true, reason: "csp is an empty string" };
    for (const part of trimmed.split(";")) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (tokens.length === 0) continue;
      directives.push({ name: tokens[0].toLowerCase(), sources: tokens.slice(1) });
    }
    return directives.length > 0 ? { directives } : { missing: true, reason: "csp has no directives" };
  }
  if (isPlainObject(csp)) {
    for (const [name, raw] of Object.entries(csp)) {
      let sources = [];
      if (typeof raw === "string") sources = raw.trim().split(/\s+/).filter(Boolean);
      else if (Array.isArray(raw)) sources = raw.filter((v) => typeof v === "string").flatMap((v) => v.trim().split(/\s+/).filter(Boolean));
      directives.push({ name: sanitizeLabel(name, "directive").toLowerCase(), sources });
    }
    return directives.length > 0 ? { directives } : { missing: true, reason: "csp object has no directives" };
  }
  return { missing: true, reason: "csp is not a string or object" };
}

function analyzeConfig(value, relPath, findings) {
  const configSummary = {
    path: relPath,
    format: "json",
    parsed: true,
    product_name: null,
    identifier: null,
    with_global_tauri: false,
    csp_present: false,
    updater_configured: false,
    updater_has_pubkey: false,
    asset_protocol_enabled: false,
    capabilities_count: 0
  };
  const app = isPlainObject(value.app) ? value.app : {};
  const build = isPlainObject(value.build) ? value.build : {};
  const bundle = isPlainObject(value.bundle) ? value.bundle : {};
  const security = isPlainObject(app.security) ? app.security : {};
  const plugins = isPlainObject(value.plugins) ? value.plugins : {};
  const pluginUpdater = isPlainObject(plugins.updater) ? plugins.updater : null;

  if (typeof value.productName === "string") configSummary.product_name = sanitizeLabel(value.productName, null);
  if (typeof value.identifier === "string") configSummary.identifier = sanitizeLabel(value.identifier, null);

  // NREA-TAURI-001 withGlobalTauri
  if (app.withGlobalTauri === true) {
    configSummary.with_global_tauri = true;
    findings.push(
      makeFinding(
        "NREA-TAURI-001",
        "high",
        "withGlobalTauri exposes the Tauri API on window.__TAURI__",
        "configuration",
        relPath,
        "app.withGlobalTauri=true",
        "Set app.withGlobalTauri to false and import only the specific @tauri-apps/api modules the frontend needs."
      )
    );
  }

  // NREA-TAURI-002..005 CSP
  const parsedCsp = parseCsp(security.csp);
  if (parsedCsp.missing) {
    findings.push(
      makeFinding(
        "NREA-TAURI-002",
        "high",
        "Content Security Policy is not configured",
        "configuration",
        relPath,
        `app.security.csp missing/invalid (${parsedCsp.reason})`,
        "Set a restrictive app.security.csp (default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self') and avoid remote sources."
      )
    );
  } else {
    configSummary.csp_present = true;
    const evalDirectives = [];
    const inlineDirectives = [];
    const wildcardTokens = new Map();
    for (const directive of parsedCsp.directives) {
      for (const rawSource of directive.sources) {
        const source = String(rawSource);
        const lower = source.toLowerCase();
        if (lower === "'unsafe-eval'" || lower === "unsafe-eval") {
          if (!evalDirectives.includes(directive.name)) evalDirectives.push(directive.name);
        }
        if (lower === "'unsafe-inline'" || lower === "unsafe-inline") {
          if (!inlineDirectives.includes(directive.name)) inlineDirectives.push(directive.name);
        }
        if (source.includes("*")) {
          const token = source.replace(/[^A-Za-z0-9*:/._'-]/g, "_").slice(0, 48);
          if (!wildcardTokens.has(directive.name)) wildcardTokens.set(directive.name, new Set());
          wildcardTokens.get(directive.name).add(token);
        }
      }
    }
    if (evalDirectives.length > 0) {
      findings.push(
        makeFinding(
          "NREA-TAURI-003",
          "high",
          "CSP allows unsafe-eval",
          "configuration",
          relPath,
          `unsafe-eval in directive(s): ${evalDirectives.slice(0, 8).join(", ")}`,
          "Remove 'unsafe-eval' from the CSP; precompile templates and avoid eval/new Function in frontend code."
        )
      );
    }
    if (inlineDirectives.length > 0) {
      findings.push(
        makeFinding(
          "NREA-TAURI-004",
          "medium",
          "CSP allows unsafe-inline",
          "configuration",
          relPath,
          `unsafe-inline in directive(s): ${inlineDirectives.slice(0, 8).join(", ")}`,
          "Remove 'unsafe-inline'; Tauri injects hashes/nonces for bundled scripts and styles automatically."
        )
      );
    }
    if (wildcardTokens.size > 0) {
      const parts = [];
      for (const [directiveName, tokens] of wildcardTokens.entries()) {
        parts.push(`${directiveName} (${Array.from(tokens).slice(0, 4).join(" ")})`);
      }
      findings.push(
        makeFinding(
          "NREA-TAURI-005",
          "medium",
          "CSP contains wildcard sources",
          "configuration",
          relPath,
          `wildcard source(s): ${parts.slice(0, 8).join("; ")}`,
          "Replace wildcard CSP sources with explicit trusted origins or 'self'; avoid loading remote scripts."
        )
      );
    }
  }

  // NREA-TAURI-006 dangerousDisableAssetCspModification
  const disabledCsp = security.dangerousDisableAssetCspModification;
  if (disabledCsp === true) {
    findings.push(
      makeFinding(
        "NREA-TAURI-006",
        "high",
        "dangerousDisableAssetCspModification disables Tauri CSP injection",
        "configuration",
        relPath,
        "app.security.dangerousDisableAssetCspModification=true",
        "Set dangerousDisableAssetCspModification to false so Tauri can inject nonce/hash sources into the CSP."
      )
    );
  } else if (Array.isArray(disabledCsp) && disabledCsp.length > 0) {
    const directives = disabledCsp.filter((v) => typeof v === "string").map((v) => sanitizeLabel(v, "directive")).slice(0, 8);
    findings.push(
      makeFinding(
        "NREA-TAURI-006",
        "medium",
        "dangerousDisableAssetCspModification excludes CSP directives",
        "configuration",
        relPath,
        `disabled CSP injection for directive(s): ${directives.join(", ") || "unknown"}`,
        "Remove directive exclusions so Tauri's compile-time CSP hardening applies to all directives."
      )
    );
  }

  // NREA-TAURI-007 assetProtocol scope
  const assetProtocol = isPlainObject(security.assetProtocol) ? security.assetProtocol : null;
  if (assetProtocol && assetProtocol.enable === true) {
    configSummary.asset_protocol_enabled = true;
    const rawScope = assetProtocol.scope;
    let allow = [];
    let requireLiteralLeadingDot = null;
    if (Array.isArray(rawScope)) {
      allow = rawScope.filter((v) => typeof v === "string");
    } else if (isPlainObject(rawScope)) {
      allow = Array.isArray(rawScope.allow) ? rawScope.allow.filter((v) => typeof v === "string") : [];
      if (rawScope.requireLiteralLeadingDot === false) requireLiteralLeadingDot = false;
    }
    const broad = allow.filter((pattern) => isBroadScopePattern(pattern));
    if (broad.length > 0) {
      findings.push(
        makeFinding(
          "NREA-TAURI-007",
          "high",
          "Asset protocol is enabled with a broad wildcard scope",
          "configuration",
          relPath,
          `app.security.assetProtocol.enable=true with ${broad.length} broad wildcard scope pattern(s) (e.g. "**", "**/*", "$HOME/**")`,
          "Disable the asset protocol if unused, or narrow scope to app-specific directories such as $APPCACHE/<app>/**/* and add deny rules."
        )
      );
    } else if (requireLiteralLeadingDot === false && allow.length > 0) {
      findings.push(
        makeFinding(
          "NREA-TAURI-007",
          "medium",
          "Asset protocol scope disables literal leading-dot matching",
          "configuration",
          relPath,
          "app.security.assetProtocol.scope.requireLiteralLeadingDot=false widens wildcard matching to dotfiles/dot-directories",
          "Keep requireLiteralLeadingDot at its default (true on Unix) or name dot-directories literally in the scope."
        )
      );
    }
  }

  // NREA-TAURI-008..010 updater
  const createUpdater = bundle.createUpdaterArtifacts;
  const updaterConfigured =
    (pluginUpdater !== null && Object.keys(pluginUpdater).length > 0) ||
    createUpdater === true ||
    createUpdater === "v1Compatible";
  if (updaterConfigured) {
    configSummary.updater_configured = true;
    const pubkey = pluginUpdater ? pluginUpdater.pubkey : undefined;
    const hasPubkey = typeof pubkey === "string" && pubkey.trim().length > 0;
    configSummary.updater_has_pubkey = hasPubkey;
    if (!hasPubkey) {
      findings.push(
        makeFinding(
          "NREA-TAURI-008",
          "high",
          "Updater configured without a non-empty pubkey",
          "configuration",
          relPath,
          "updater configured (plugins.updater / bundle.createUpdaterArtifacts) but plugins.updater.pubkey is missing or empty",
          "Generate updater keys with the Tauri CLI and set plugins.updater.pubkey to the public key content (not a file path); keep the private key out of the repo and build."
        )
      );
    }
    if (pluginUpdater && pluginUpdater.dangerousInsecureTransportProtocol === true) {
      findings.push(
        makeFinding(
          "NREA-TAURI-009",
          "high",
          "Updater enables dangerous insecure transport",
          "configuration",
          relPath,
          "plugins.updater.dangerousInsecureTransportProtocol=true",
          "Remove dangerousInsecureTransportProtocol and serve updates only over HTTPS."
        )
      );
    }
    if (pluginUpdater && Array.isArray(pluginUpdater.endpoints)) {
      const endpoints = pluginUpdater.endpoints.filter((v) => typeof v === "string");
      const httpEndpoints = endpoints.filter((v) => /^http:\/\//i.test(v.trim()));
      if (httpEndpoints.length > 0) {
        findings.push(
          makeFinding(
            "NREA-TAURI-010",
            "medium",
            "Updater endpoint uses plain HTTP",
            "configuration",
            relPath,
            `${httpEndpoints.length} updater endpoint(s) use the http:// scheme`,
            "Use HTTPS endpoints for all updater URLs."
          )
        );
      }
    }
  }

  // NREA-TAURI-011..012 devtools
  const features = Array.isArray(build.features) ? build.features.filter((v) => typeof v === "string") : [];
  if (features.some((f) => /(?:^|\/)devtools$/i.test(f.trim()))) {
    findings.push(
      makeFinding(
        "NREA-TAURI-011",
        "medium",
        "devtools Cargo feature enabled in build configuration",
        "configuration",
        relPath,
        "build.features includes the devtools feature (enables the web inspector in release builds)",
        "Remove the devtools feature from build.features / Cargo features for release builds."
      )
    );
  }
  const windows = Array.isArray(app.windows) ? app.windows : [];
  const devtoolsWindows = windows.filter((w) => isPlainObject(w) && w.devtools === true).length;
  if (devtoolsWindows > 0) {
    findings.push(
      makeFinding(
        "NREA-TAURI-012",
        "low",
        "Window configuration explicitly enables devtools",
        "configuration",
        relPath,
        `${devtoolsWindows} app.windows entry/entries set devtools=true (effective in release only with the devtools feature)`,
        "Set app.windows[].devtools to false for release configurations."
      )
    );
  }

  // NREA-TAURI-013 devUrl
  if (typeof build.devUrl === "string" && build.devUrl.trim().length > 0) {
    findings.push(
      makeFinding(
        "NREA-TAURI-013",
        "low",
        "devUrl present in configuration (advisory)",
        "configuration",
        relPath,
        `build.devUrl configured (${safeHostFromUrl(build.devUrl)}); dev-only setting, review before shipping`,
        "Keep devUrl only in development configuration; release builds should embed assets via frontendDist."
      )
    );
  }

  // NREA-TAURI-014 freezePrototype
  if (security.freezePrototype !== true) {
    findings.push(
      makeFinding(
        "NREA-TAURI-014",
        "low",
        "freezePrototype is not enabled",
        "configuration",
        relPath,
        "app.security.freezePrototype is not true",
        "Enable app.security.freezePrototype to harden the frontend against prototype pollution (test your frontend libraries first)."
      )
    );
  }

  // NREA-TAURI-015 identifier
  const identifier = typeof value.identifier === "string" ? value.identifier.trim() : "";
  if (identifier.toLowerCase() === "com.tauri.dev") {
    findings.push(
      makeFinding(
        "NREA-TAURI-015",
        "low",
        "Default Tauri identifier in use",
        "configuration",
        relPath,
        "identifier is the default com.tauri.dev (rejected by tauri build)",
        "Set a unique reverse-domain identifier such as com.example.app."
      )
    );
  } else if (!identifier || !/^[A-Za-z0-9.-]+$/.test(identifier) || !identifier.includes(".")) {
    findings.push(
      makeFinding(
        "NREA-TAURI-015",
        "low",
        "Tauri identifier missing or invalid",
        "configuration",
        relPath,
        "identifier is missing or not in reverse-domain notation",
        "Set a unique reverse-domain identifier (A-Z, a-z, 0-9, hyphen, period)."
      )
    );
  }

  // NREA-TAURI-018 remote frontendDist
  if (typeof build.frontendDist === "string" && /^https?:\/\//i.test(build.frontendDist.trim())) {
    findings.push(
      makeFinding(
        "NREA-TAURI-018",
        "low",
        "frontendDist is a remote URL (advisory)",
        "configuration",
        relPath,
        `build.frontendDist is a remote URL (${safeHostFromUrl(build.frontendDist)}); no local assets are embedded`,
        "Prefer bundling local frontend assets with frontendDist path; remote content increases supply-chain and XSS exposure."
      )
    );
  }

  // Inline capabilities from app.security.capabilities
  const capabilityEntries = Array.isArray(security.capabilities) ? security.capabilities : [];
  configSummary.capabilities_count = capabilityEntries.length;
  const inlineCaps = capabilityEntries.filter((entry) => isPlainObject(entry));
  if (inlineCaps.length > 0) {
    const violations = [];
    for (const cap of inlineCaps) violations.push(...collectCapabilityViolations(cap));
    for (const merged of mergeViolations(violations)) {
      findings.push(
        makeFinding(
          merged.ruleId,
          merged.severity,
          merged.title,
          "capability",
          relPath,
          `inline capability: ${merged.evidence}`,
          merged.remediation
        )
      );
    }
  }

  return configSummary;
}

function collectScopePaths(permission) {
  const paths = [];
  for (const field of ["allow", "deny"]) {
    const list = permission[field];
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      if (typeof entry === "string") paths.push(entry);
      else if (isPlainObject(entry)) {
        for (const key of ["path", "scope"]) {
          if (typeof entry[key] === "string") paths.push(entry[key]);
        }
      }
    }
  }
  return paths;
}

function classifyRemoteUrl(raw) {
  let value = String(raw).trim();
  if (!value) return "none";
  if (/^http:\/\//i.test(value)) return "plain-http";
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return "wildcard";
  }
  if (parsed.protocol !== "https:") return "plain-http";
  const host = parsed.hostname;
  if (host === "*") return "bare-wildcard";
  if (host.startsWith("*.")) return "subdomain-wildcard";
  if (host.includes("*")) return "wildcard";
  return "none";
}

function collectCapabilityViolations(cap) {
  const violations = [];
  const capId = sanitizeLabel(cap.identifier, "unnamed");
  const permissions = Array.isArray(cap.permissions) ? cap.permissions : null;
  if (!permissions) {
    violations.push({
      ruleId: "NREA-TAURI-037",
      severity: "high",
      title: "Tauri capability is missing a permissions array",
      evidence: `capability "${capId}" has no permissions array (fail-closed)`,
      remediation: "Define an explicit permissions array for every capability."
    });
    return violations;
  }

  const shellHits = new Set();
  const powerfulDefaults = new Set();
  const fsWildcardHits = new Set();
  let coreDefault = false;
  let fsBroadScopeCount = 0;

  for (const item of permissions) {
    let id = null;
    let allowPaths = [];
    if (typeof item === "string") {
      id = item.trim();
    } else if (isPlainObject(item)) {
      if (typeof item.identifier === "string") id = item.identifier.trim();
      allowPaths = collectScopePaths(item);
    }
    if (!id) continue;
    const lower = id.toLowerCase();
    if (/^shell:(?:default|allow-execute|allow-spawn)$/.test(lower)) shellHits.add(lower);
    if (/^core:default$/.test(lower)) coreDefault = true;
    if (/^(?:fs|http|updater|process):default$/.test(lower)) powerfulDefaults.add(lower);
    if (lower.startsWith("fs:")) {
      const broadPaths = allowPaths.filter((pattern) => isBroadScopePattern(pattern));
      if (broadPaths.length > 0) {
        fsWildcardHits.add(lower);
        fsBroadScopeCount += broadPaths.length;
      }
    }
  }

  if (shellHits.size > 0) {
    violations.push({
      ruleId: "NREA-TAURI-030",
      severity: "high",
      title: "Capability grants shell command execution",
      evidence: `capability "${capId}" grants shell execution permission(s): ${Array.from(shellHits).slice(0, 8).join(", ")}`,
      remediation:
        "Remove shell execute/spawn permissions from the webview; expose narrow Rust commands with explicit argument validation instead."
    });
  }
  if (fsWildcardHits.size > 0) {
    violations.push({
      ruleId: "NREA-TAURI-031",
      severity: "high",
      title: "Capability grants filesystem permission with broad wildcard scope",
      evidence: `capability "${capId}" grants ${fsWildcardHits.size} filesystem permission(s) with ${fsBroadScopeCount} broad wildcard scope path(s)`,
      remediation:
        "Narrow filesystem permissions to specific user-selected or app-owned paths; avoid **, **/*, $HOME/** and drive-wide scopes."
    });
  }
  const remote = isPlainObject(cap.remote) && Array.isArray(cap.remote.urls) ? cap.remote.urls.filter((u) => typeof u === "string") : [];
  const remoteClasses = remote.map((u) => classifyRemoteUrl(u)).filter((c) => c !== "none");
  if (remoteClasses.length > 0) {
    const highRisk = remoteClasses.some((c) => c === "plain-http" || c === "bare-wildcard" || c === "wildcard");
    const mediumRisk = remoteClasses.some((c) => c === "subdomain-wildcard");
    violations.push({
      ruleId: "NREA-TAURI-032",
      severity: highRisk ? "high" : mediumRisk ? "medium" : "low",
      title: "Capability exposes IPC permissions to remote URLs",
      evidence: `capability "${capId}" remote.urls has ${remoteClasses.length} remote pattern(s) (${Array.from(new Set(remoteClasses)).join(", ")})`,
      remediation:
        "Avoid remote capability URLs; if unavoidable, restrict to exact HTTPS origins and minimal permissions, never plain HTTP or wildcard hosts."
    });
  }
  if (coreDefault) {
    violations.push({
      ruleId: "NREA-TAURI-033",
      severity: "low",
      title: "Capability includes the broad core:default permission set",
      evidence: `capability "${capId}" includes core:default`,
      remediation: "Replace core:default with only the specific core permissions the window needs."
    });
  }
  if (powerfulDefaults.size > 0) {
    violations.push({
      ruleId: "NREA-TAURI-034",
      severity: "medium",
      title: "Capability includes broad plugin default permissions",
      evidence: `capability "${capId}" includes: ${Array.from(powerfulDefaults).slice(0, 8).join(", ")}`,
      remediation: "Replace plugin :default permission sets with the minimal individual allow-* permissions and scopes."
    });
  }
  const targetsAll = ["windows", "webviews"].some(
    (field) => Array.isArray(cap[field]) && cap[field].some((v) => typeof v === "string" && v.trim() === "*")
  );
  if (targetsAll) {
    violations.push({
      ruleId: "NREA-TAURI-035",
      severity: "low",
      title: "Capability targets all windows/webviews with a wildcard",
      evidence: `capability "${capId}" uses "*" in windows/webviews`,
      remediation: "Bind capabilities to named window/webview labels instead of a wildcard."
    });
  }
  return violations;
}

function mergeViolations(violations) {
  const order = [];
  const byRule = new Map();
  const rank = SEVERITY_RANK;
  for (const violation of violations) {
    if (!byRule.has(violation.ruleId)) {
      order.push(violation.ruleId);
      byRule.set(violation.ruleId, { ...violation, evidences: [violation.evidence] });
    } else {
      const existing = byRule.get(violation.ruleId);
      existing.evidences.push(violation.evidence);
      if (rank[violation.severity] > rank[existing.severity]) existing.severity = violation.severity;
    }
  }
  return order.map((ruleId) => {
    const merged = byRule.get(ruleId);
    const unique = Array.from(new Set(merged.evidences));
    return {
      ruleId: merged.ruleId,
      severity: merged.severity,
      title: merged.title,
      evidence: unique.slice(0, 4).join("; "),
      remediation: merged.remediation
    };
  });
}

function pathFindingsFor(relPath, size) {
  const findings = [];
  const base = basenameOf(relPath);

  if (isSourceMapEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-040",
        "medium",
        "Source map shipped in release tree",
        "exposure",
        relPath,
        `size=${size} bytes (source map; content check pending)`,
        "Disable source map generation for production builds or exclude *.map files from frontendDist and bundle resources."
      )
    );
  }
  if (isShippedFrontendSourceEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-041",
        "high",
        "Frontend source file shipped in release tree",
        "exposure",
        relPath,
        `size=${size} bytes; extension=${path.posix.extname(base)}`,
        "Ship only transpiled/minified built assets; exclude .ts/.tsx/.jsx/.vue/.svelte sources from frontendDist and bundle resources."
      )
    );
  }
  if (isDevConfigEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-042",
        "high",
        "Development configuration or environment file shipped",
        "exposure",
        relPath,
        `size=${size} bytes; dev/env-like file name`,
        "Remove .env-like and dev config files from release trees and bundle resources; inject configuration at runtime or build time from CI secrets."
      )
    );
  }
  if (isInternalDocEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-043",
        "medium",
        "Internal documentation shipped in release tree",
        "exposure",
        relPath,
        `size=${size} bytes; internal doc path/name`,
        "Exclude internal notes and docs from frontendDist and bundle resources."
      )
    );
  }
  if (isRustSourceEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-044",
        "high",
        "Rust source file shipped in release tree",
        "exposure",
        relPath,
        `size=${size} bytes; Rust .rs source`,
        "Do not ship src-tauri sources in release artifacts; publish only compiled binaries and installer bundles."
      )
    );
  }
  if (isRustBuildFileEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-045",
        "medium",
        "Cargo manifest or lockfile shipped in release tree",
        "exposure",
        relPath,
        `size=${size} bytes; Cargo manifest/lockfile`,
        "Exclude Cargo.toml/Cargo.lock and src-tauri from release artifacts."
      )
    );
  }
  if (isDebugSymbolEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-046",
        "medium",
        "Debug symbol file shipped in release tree",
        "exposure",
        relPath,
        `size=${size} bytes; debug symbol extension/path`,
        "Strip debug symbols and exclude .pdb/.debug/.dSYM artifacts from release distributions."
      )
    );
  }
  if (isKeyMaterialEntry(relPath)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-050",
        "high",
        "Key material filename shipped in release tree",
        "secret",
        relPath,
        `size=${size} bytes; key-like file name (content not echoed)`,
        "Remove key material from release trees and rotate affected keys; keep updater signing keys outside the repository and build output."
      )
    );
  }
  return findings;
}

function scanTextForPatterns(text, relPath, findings) {
  for (const pattern of CONTENT_PATTERNS) {
    let matched = false;
    try {
      matched = pattern.test(text);
    } catch {
      matched = false;
    }
    if (matched) {
      findings.push(
        makeFinding(
          pattern.ruleId,
          pattern.severity,
          pattern.title,
          pattern.category,
          relPath,
          `${pattern.label}; value redacted`,
          pattern.remediation
        )
      );
    }
  }
  if (DEMO_MARKER_RE.test(text)) {
    findings.push(
      makeFinding(
        "NREA-TAURI-060",
        "info",
        "Synthetic fixture placeholder marker detected",
        "fixture",
        relPath,
        "synthetic NREA fixture placeholder marker detected; value redacted (not a credential)",
        "Fixture-verification only; no action required."
      )
    );
  }
}

function walkDirectory(root, limits) {
  const files = [];
  const notes = [];
  let truncated = false;
  let skippedSymlinks = 0;
  const skippedDirs = new Set();

  const stack = [{ dir: root, depth: 0 }];
  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      notes.push(`directory unreadable at depth ${depth}; some files were not inspected`);
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const entry of entries) {
      const absPath = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }
      if (entry.isDirectory()) {
        if (SKIPPED_DIRS.has(entry.name)) {
          skippedDirs.add(entry.name);
          continue;
        }
        if (depth + 1 > limits.maxSearchDepth) {
          notes.push(`directory depth limit reached (--max-search-depth ${limits.maxSearchDepth}); deeper files were not inspected`);
          continue;
        }
        stack.push({ dir: absPath, depth: depth + 1 });
        continue;
      }
      if (!entry.isFile()) continue;
      if (files.length >= limits.maxFiles) {
        truncated = true;
        break;
      }
      const rel = normalizeEntry(toPosix(path.relative(root, absPath)));
      let size = 0;
      try {
        size = statSync(absPath).size;
      } catch {
        size = -1;
      }
      files.push({ absPath, rel, size });
    }
    if (truncated) break;
  }
  files.sort((a, b) => a.rel.localeCompare(b.rel, "en"));
  if (skippedSymlinks > 0) notes.push(`skipped ${skippedSymlinks} symbolic link(s)`);
  if (skippedDirs.size > 0) notes.push(`skipped directory/directories: ${Array.from(skippedDirs).sort().join(", ")}`);
  return { files, truncated, notes };
}

export function summarizeFindings(findings) {
  const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: findings.length };
  for (const finding of findings) {
    if (Object.prototype.hasOwnProperty.call(summary, finding.severity)) {
      summary[finding.severity] += 1;
    }
  }
  return summary;
}

export function countAtOrAbove(findings, failOn) {
  if (failOn === "none") return 0;
  const threshold = SEVERITY_RANK[failOn];
  return findings.filter((finding) => SEVERITY_RANK[finding.severity] >= threshold).length;
}

function validateLimits(limits) {
  for (const key of Object.keys(DEFAULT_LIMITS)) {
    const value = limits[key];
    if (!Number.isInteger(value) || value < 0 || (key !== "maxSearchDepth" && value === 0)) {
      throw new Error(`invalid limit ${key}: ${value}`);
    }
  }
}

export async function scanTauri(targetInput, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const target = path.resolve(targetInput);
  if (!existsSync(target)) throw new Error(`target not found: ${targetInput}`);
  const targetStat = statSync(target);
  if (!targetStat.isDirectory() && !targetStat.isFile()) {
    throw new Error("target must be a release directory or a Tauri config file");
  }

  const findings = [];
  const notes = [];
  const configs = [];
  const capabilities = [];
  let files = [];
  let truncated = false;
  let root;
  let singleFile = false;

  if (targetStat.isFile()) {
    singleFile = true;
    root = path.dirname(target);
    const rel = normalizeEntry(path.basename(target));
    files = [{ absPath: target, rel, size: targetStat.size }];
    notes.push("single-file target: only this file was inspected");
  } else {
    root = target;
    const walked = walkDirectory(root, limits);
    files = walked.files;
    truncated = walked.truncated;
    notes.push(...walked.notes);
  }

  const configFiles = files.filter((file) => isTauriConfigName(file.rel));
  const capabilityFiles = files.filter((file) => isCapabilityEntry(file.rel));
  const hasSrcTauri = files.some((file) => file.rel.toLowerCase().startsWith("src-tauri/"));
  const hasWebAssets = files.some((file) => {
    const base = basenameOf(file.rel);
    return base === "index.html" || base.endsWith(".html");
  });

  let targetKind;
  if (singleFile) targetKind = isTauriConfigName(normalizeEntry(path.basename(target))) ? "tauri-config-file" : "file";
  else if (configFiles.length > 0) targetKind = "tauri-project";
  else if (hasWebAssets) targetKind = "tauri-release-tree";
  else targetKind = "directory";

  if (truncated) {
    notes.push(`file limit reached: audited ${files.length} files (--max-files ${limits.maxFiles}); additional files were not inspected`);
  }
  if (configFiles.length === 0) {
    notes.push("no Tauri configuration file found (tauri.conf.json, tauri.conf.json5, Tauri.toml, platform-specific configs); configuration checks not run");
  }

  // Parse configs (bounded, fail-closed). Base configs are analyzed first; platform
  // overlays are merged with their sibling base config (RFC 7396 JSON Merge Patch)
  // and only overlay-introduced findings are reported. Parsed config values are only
  // retained for base configs that overlays may need, and config count/total bytes
  // are capped so a hostile tree cannot force unbounded parsing/retention.
  let configsParsed = 0;
  let configBytesParsed = 0;
  let configsTruncated = false;
  let configsSkippedLimit = 0;
  let configsSkippedByteBudget = 0;
  const parsedBaseConfigValues = new Map();
  const configBudget = { used: 0, limit: limits.maxTotalConfigBytes };
  const baseConfigFiles = configFiles.filter((file) => !PLATFORM_CONFIG_RE.test(basenameOf(file.rel)));
  const platformConfigFiles = configFiles.filter((file) => PLATFORM_CONFIG_RE.test(basenameOf(file.rel)));
  const orderedConfigFiles = [...baseConfigFiles, ...platformConfigFiles];
  for (let i = 0; i < orderedConfigFiles.length; i += 1) {
    const file = orderedConfigFiles[i];
    if (i >= limits.maxConfigs) {
      const skipped = orderedConfigFiles.length - i;
      configsTruncated = true;
      configsSkippedLimit = skipped;
      findings.push(
        makeFinding(
          "NREA-TAURI-016",
          "high",
          "Tauri configuration count limit reached; remaining configurations not inspected",
          "configuration",
          file.rel,
          `parsed ${configsParsed} of ${configFiles.length} config file(s); ${skipped} not inspected due to --max-configs ${limits.maxConfigs} (fail-closed)`,
          "Increase --max-configs for trusted projects or inspect the remaining configuration files manually; skipped configurations are not treated as clean."
        )
      );
      notes.push(
        `config limit reached: parsed ${configsParsed} of ${configFiles.length} configuration file(s); ` +
          `${skipped} not inspected (--max-configs ${limits.maxConfigs}); fail-closed/incomplete`
      );
      break;
    }
    const format = configFormat(file.rel);
    const isPlatformOverlay = PLATFORM_CONFIG_RE.test(basenameOf(file.rel));
    if (format !== "json") {
      findings.push(
        makeFinding(
          "NREA-TAURI-017",
          "medium",
          "Tauri configuration format not inspected by adapter",
          "configuration",
          file.rel,
          `format=${format}; adapter parses JSON configs only (fail-closed note)`,
          "Convert to tauri.conf.json for automated auditing or inspect the JSON5/TOML config manually against the Tauri v2 config reference."
        )
      );
      notes.push(`configuration ${file.rel} format=${format} is not parsed by this adapter (fail-closed/uninspected)`);
      configs.push({ path: file.rel, format, parsed: false });
      continue;
    }
    const read = readBoundedJson(file.absPath, file.rel, limits, findings, notes, "config", configBudget);
    if (read.budgetExceeded) {
      const skipped = orderedConfigFiles.length - i;
      configsTruncated = true;
      configsSkippedByteBudget = skipped;
      findings.push(
        makeFinding(
          "NREA-TAURI-016",
          "high",
          "Tauri configuration total byte limit reached; remaining configurations not inspected",
          "configuration",
          file.rel,
          `successfully parsed ${configBytesParsed} config byte(s) of ${configFiles.length} config file(s); ${skipped} not inspected due to --max-total-config-bytes ${limits.maxTotalConfigBytes} (next=${read.size} bytes) (fail-closed)`,
          "Increase --max-total-config-bytes for trusted projects or inspect the remaining configuration files manually; skipped configurations are not treated as clean."
        )
      );
      notes.push(
        `config total byte limit reached: parsed ${configBytesParsed} byte(s); ` +
          `${skipped} configuration file(s) not inspected (--max-total-config-bytes ${limits.maxTotalConfigBytes}); fail-closed/incomplete`
      );
      break;
    }
    if (!read.value) {
      configs.push({ path: file.rel, format, parsed: false });
      continue;
    }
    configBytesParsed += read.bytes;
    configBudget.used += read.bytes;
    const value = read.value;
    if (!isPlatformOverlay) {
      parsedBaseConfigValues.set(file.rel, value);
      const summary = analyzeConfig(value, file.rel, findings);
      configs.push(summary);
      configsParsed += 1;
      continue;
    }
    const dir = file.rel.includes("/") ? file.rel.slice(0, file.rel.lastIndexOf("/")) : "";
    const baseRel = dir ? `${dir}/tauri.conf.json` : "tauri.conf.json";
    const baseValue = parsedBaseConfigValues.get(baseRel);
    if (baseValue) {
      const merged = mergeJsonPatch(baseValue, value);
      const tempFindings = [];
      const summary = analyzeConfig(merged, file.rel, tempFindings);
      const baseKeys = new Set(
        findings
          .filter((finding) => finding.path === baseRel)
          .map((finding) => `${finding.rule_id}|${finding.severity}|${finding.evidence}`)
      );
      for (const finding of tempFindings) {
        const key = `${finding.rule_id}|${finding.severity}|${finding.evidence}`;
        if (!baseKeys.has(key)) findings.push(finding);
      }
      configs.push({ ...summary, overlay: true, merged_with: baseRel });
      notes.push(`platform-specific config ${file.rel} merged with ${baseRel} (RFC 7396 JSON Merge Patch) for semantic analysis`);
    } else {
      const summary = analyzeConfig(value, file.rel, findings);
      configs.push({ ...summary, overlay: true, merged_with: null });
      notes.push(`platform-specific config ${file.rel} has no sibling base config; analyzed standalone`);
    }
    configsParsed += 1;
  }
  parsedBaseConfigValues.clear();

  // Parse capability files (bounded, fail-closed).
  let capabilitiesParsed = 0;
  const capabilityFilesSelected = capabilityFiles.slice(0, limits.maxCapabilities);
  if (capabilityFiles.length > capabilityFilesSelected.length) {
    notes.push(
      `capability limit reached: parsed ${capabilityFilesSelected.length} of ${capabilityFiles.length} capability files (--max-capabilities ${limits.maxCapabilities})`
    );
  }
  for (const file of capabilityFilesSelected) {
    const format = configFormat(file.rel);
    if (format !== "json") {
      findings.push(
        makeFinding(
          "NREA-TAURI-036",
          "medium",
          "Tauri capability format not inspected by adapter",
          "capability",
          file.rel,
          `format=${format}; adapter parses JSON capabilities only (fail-closed note)`,
          "Use a JSON capability file for automated auditing or inspect the TOML/JSON5 capability manually."
        )
      );
      notes.push(`capability ${file.rel} format=${format} is not parsed by this adapter (fail-closed/uninspected)`);
      capabilities.push({ path: file.rel, format, parsed: false });
      continue;
    }
    const read = readBoundedJson(file.absPath, file.rel, limits, findings, notes, "capability");
    const value = read.value;
    if (!value) {
      capabilities.push({ path: file.rel, format, parsed: false });
      continue;
    }
    const violations = mergeViolations(collectCapabilityViolations(value));
    for (const violation of violations) {
      findings.push(
        makeFinding(
          violation.ruleId,
          violation.severity,
          violation.title,
          "capability",
          file.rel,
          violation.evidence,
          violation.remediation
        )
      );
    }
    const permissions = Array.isArray(value.permissions) ? value.permissions : [];
    capabilities.push({
      path: file.rel,
      format,
      parsed: true,
      identifier: sanitizeLabel(value.identifier, null),
      permissions_count: permissions.length,
      windows_count: Array.isArray(value.windows) ? value.windows.length : 0,
      has_remote: isPlainObject(value.remote) && Array.isArray(value.remote.urls) && value.remote.urls.length > 0
    });
    capabilitiesParsed += 1;
  }

  // Per-file path findings and bounded text-content scan.
  const textStats = emptyTextStats();
  let bytesAudited = 0;
  for (const file of files) {
    if (file.size >= 0) bytesAudited += file.size;
    const pathFindings = pathFindingsFor(file.rel, file.size);
    findings.push(...pathFindings);
    const mapFinding = pathFindings.find((finding) => finding.rule_id === "NREA-TAURI-040") || null;

    if (!isTextLikeEntry(file.rel)) continue;
    if (file.size < 0) {
      textStats.skipped_read_error += 1;
      continue;
    }
    if (file.size > limits.maxTextBytes) {
      textStats.skipped_size_limit += 1;
      if (mapFinding) mapFinding.evidence = `size=${file.size} bytes; text scan skipped (size limit)`;
      continue;
    }
    if (textStats.files_scanned >= limits.maxTextFiles) {
      textStats.skipped_file_budget += 1;
      if (mapFinding) mapFinding.evidence = `size=${file.size} bytes; text scan skipped (file budget)`;
      continue;
    }
    if (textStats.bytes_scanned + file.size > limits.maxTotalTextBytes) {
      textStats.skipped_byte_budget += 1;
      if (mapFinding) mapFinding.evidence = `size=${file.size} bytes; text scan skipped (byte budget)`;
      continue;
    }
    let buffer;
    try {
      buffer = readFileSync(file.absPath);
    } catch {
      textStats.skipped_read_error += 1;
      continue;
    }
    const probeLength = Math.min(buffer.length, 8192);
    let hasNul = false;
    for (let i = 0; i < probeLength; i += 1) {
      if (buffer[i] === 0) {
        hasNul = true;
        break;
      }
    }
    if (hasNul) {
      textStats.skipped_binary += 1;
      if (mapFinding) mapFinding.evidence = `size=${file.size} bytes; binary content skipped`;
      continue;
    }
    const text = buffer.toString("utf8");
    textStats.files_scanned += 1;
    textStats.bytes_scanned += buffer.length;
    scanTextForPatterns(text, file.rel, findings);

    if (mapFinding) {
      try {
        const parsedMap = JSON.parse(text);
        const sources = Array.isArray(parsedMap.sources) ? parsedMap.sources.length : 0;
        const sourcesContent = Array.isArray(parsedMap.sourcesContent)
          ? parsedMap.sourcesContent.filter((item) => typeof item === "string" && item.length > 0).length
          : 0;
        if (sourcesContent > 0) {
          mapFinding.severity = "high";
          mapFinding.evidence = `JSON source map with ${sourcesContent} embedded sourcesContent entr${sourcesContent === 1 ? "y" : "ies"} (sources=${sources})`;
        } else {
          mapFinding.evidence = `JSON source map without embedded sourcesContent (sources=${sources}); size=${file.size} bytes`;
        }
      } catch {
        mapFinding.evidence = `non-JSON .map file; size=${file.size} bytes`;
      }
    }
  }

  const skippedTotal =
    textStats.skipped_size_limit +
    textStats.skipped_file_budget +
    textStats.skipped_byte_budget +
    textStats.skipped_binary +
    textStats.skipped_read_error;
  if (skippedTotal > 0) {
    notes.push(
      `text extraction bounds skipped ${skippedTotal} text-like file(s) ` +
        `(size=${textStats.skipped_size_limit}, file_budget=${textStats.skipped_file_budget}, ` +
        `byte_budget=${textStats.skipped_byte_budget}, binary=${textStats.skipped_binary}, read_error=${textStats.skipped_read_error})`
    );
  }
  if (configsParsed > 0) notes.push(`parsed ${configsParsed} Tauri JSON configuration file(s)`);
  if (capabilitiesParsed > 0) notes.push(`parsed ${capabilitiesParsed} Tauri capability file(s)`);
  if (hasSrcTauri) notes.push("src-tauri project layout detected");

  findings.sort((a, b) => a.path.localeCompare(b.path, "en") || a.rule_id.localeCompare(b.rule_id, "en"));

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: sanitizeLabel(path.basename(root), "root"),
    target_kind: targetKind,
    layout: hasSrcTauri ? "src-tauri" : configFiles.length > 0 ? "flat" : "none",
    limits: { ...limits },
    files_found: files.length,
    files_audited: files.length,
    files_truncated: truncated,
    bytes_audited: bytesAudited,
    configs_found: configFiles.length,
    configs_parsed: configsParsed,
    configs_truncated: configsTruncated,
    configs_skipped_limit: configsSkippedLimit,
    configs_skipped_byte_budget: configsSkippedByteBudget,
    config_bytes_parsed: configBytesParsed,
    capabilities_found: capabilityFiles.length,
    capabilities_parsed: capabilitiesParsed,
    text: textStats,
    configs,
    capabilities,
    findings,
    summary: summarizeFindings(findings),
    notes
  };
}

function parsePositiveInt(value, flag, allowZero = false) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || (!allowZero && n === 0)) {
    throw new Error(`${flag} expects a ${allowZero ? "non-negative" : "positive"} integer`);
  }
  return n;
}

function parseCliArgs(argv) {
  const opts = {
    target: null,
    json: null,
    failOn: DEFAULT_FAIL_ON,
    limits: {},
    help: false
  };
  const limitFlags = {
    "--max-files": ["maxFiles", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-config-bytes": ["maxConfigBytes", false],
    "--max-configs": ["maxConfigs", false],
    "--max-total-config-bytes": ["maxTotalConfigBytes", false],
    "--max-capabilities": ["maxCapabilities", false],
    "--max-text-files": ["maxTextFiles", false],
    "--max-text-bytes": ["maxTextBytes", false],
    "--max-total-text-bytes": ["maxTotalTextBytes", false]
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const takeValue = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--json") {
      opts.json = takeValue();
    } else if (arg === "--fail-on" || arg === "--fail-on-severity") {
      opts.failOn = takeValue().trim().toLowerCase();
    } else if (Object.prototype.hasOwnProperty.call(limitFlags, arg)) {
      const [key, allowZero] = limitFlags[arg];
      opts.limits[key] = parsePositiveInt(takeValue(), arg, allowZero);
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown option ${arg}`);
    } else if (opts.target === null) {
      opts.target = arg;
    } else {
      throw new Error(`unexpected argument ${arg}`);
    }
  }
  return opts;
}

export async function runCli(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    stderr.write(`scan-tauri: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    stderr.write(`scan-tauri: missing <release-dir|config-file>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    stderr.write("scan-tauri: unknown --fail-on (expected: info, low, medium, high, critical, none)\n");
    return 2;
  }

  try {
    const report = await scanTauri(opts.target, { limits: opts.limits });
    if (opts.json) {
      const outPath = path.resolve(opts.json);
      mkdirSync(path.dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    }

    const s = report.summary;
    stdout.write(
      `tauri-adapter (experimental): ${report.files_audited} file(s), ${report.configs_parsed}/${report.configs_found} config(s), ` +
        `${s.total} finding(s) [critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const finding of report.findings) {
      stdout.write(`  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`);
    }
    for (const note of report.notes) stdout.write(`  note: ${note}\n`);
    if (opts.json) stdout.write(`report: ${normalizeEntry(path.basename(opts.json))}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      stderr.write(`tauri-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`);
      return 1;
    }
    return 0;
  } catch (err) {
    stderr.write(`scan-tauri: ${err.message}\n`);
    return 2;
  }
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const invoked = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === "win32"
    ? invoked.toLowerCase() === self.toLowerCase()
    : invoked === self;
}

if (isMainModule()) {
  process.exitCode = await runCli(process.argv.slice(2));
}
