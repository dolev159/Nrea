#!/usr/bin/env node
// NREA optional Secure Architecture static-assessment adapter (experimental).
//
// Assesses whether sensitive authority (pricing/discount/tax calculation,
// licensing/entitlement decisions, feature gating/role checks and secret-like
// material) is embedded in client-side source code. Supports bounded, in-memory
// heuristic inspection of JavaScript/TypeScript, Python, Java/Kotlin, C#/.NET,
// Swift and (basic) C/C++/Go/Rust sources plus client config files. It never
// executes, imports, fetches, extracts, rewrites or obfuscates scanned files.
//
// When the target directory also contains server/ or api/ source components,
// the adapter records that positive architecture evidence and reports how many
// client API-call markers were observed. Server-side files are not reported as
// client-side logic findings.
//
// Usage:
//   node integrations/architecture/scan-architecture.mjs <source-dir> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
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

const ADAPTER_NAME = "nrea-architecture-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const DEFAULT_LIMITS = Object.freeze({
  maxDirFiles: 5000,
  maxSearchDepth: 8,
  maxTextFiles: 500,
  maxTextBytes: 512 * 1024,
  maxTotalTextBytes: 4 * 1024 * 1024
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const SOURCE_LANGUAGES = Object.freeze({
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "javascript",
  ".vue": "javascript",
  ".svelte": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".py": "python",
  ".java": "java",
  ".kt": "kotlin",
  ".kts": "kotlin",
  ".cs": "csharp",
  ".swift": "swift",
  ".go": "go",
  ".rs": "rust",
  ".c": "c",
  ".h": "c",
  ".cc": "cpp",
  ".cpp": "cpp",
  ".cxx": "cpp",
  ".hpp": "cpp"
});

const CONFIG_EXTENSIONS = new Set([
  ".json", ".yaml", ".yml", ".env", ".properties", ".plist", ".xml", ".toml", ".ini", ".conf", ".config"
]);

const CLIENT_DIR_NAMES = new Set([
  "client", "clients", "frontend", "front-end", "web", "mobile", "app", "apps", "src", "lib", "packages"
]);
const SERVER_DIR_NAMES = new Set(["server", "servers", "api", "backend", "functions"]);

const LANG_FAMILY = Object.freeze({
  javascript: "js-ts",
  typescript: "js-ts",
  python: "python",
  java: "jvm",
  kotlin: "jvm",
  csharp: "dotnet",
  swift: "swift",
  go: "generic",
  rust: "generic",
  c: "generic",
  cpp: "generic"
});

// ---------------------------------------------------------------------------
// Language-aware heuristics
// ---------------------------------------------------------------------------

function escapeRe(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function nameVariants(name) {
  const snake = String(name)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/-/g, "_")
    .toLowerCase();
  const camel = snake.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
  const pascal = camel.charAt(0).toUpperCase() + camel.slice(1);
  const lower = camel.charAt(0).toLowerCase() + camel.slice(1);
  return [...new Set([String(name), lower, pascal, snake, snake.toUpperCase()])].map(escapeRe);
}

function variantsPattern(names) {
  return [...new Set(names.flatMap((name) => nameVariants(name)))].join("|");
}

function buildDefRegexes(names) {
  const v = variantsPattern(names);
  return {
    "js-ts": new RegExp(
      `(?:\\b(?:async\\s+)?function\\s+(?:${v})\\s*\\(|` +
        `\\b(?:const|let|var)\\s+(?:${v})\\s*=\\s*(?:async\\s*)?(?:function\\b|\\([^)]*\\)\\s*=>)|` +
        `\\b(?:${v})\\s*\\([^)]*\\)\\s*\\{)`
    ),
    python: new RegExp(`\\bdef\\s+(?:${v})\\s*\\(`),
    jvm: new RegExp(
      `\\b(?:${v})\\s*\\([^)]*\\)\\s*(?::\\s*[\\w<>\\[\\]?.]+\\s*)?(?:throws\\s+[^\\{\\r\\n]{1,80})?\\{`
    ),
    dotnet: new RegExp(`\\b(?:${v})\\s*\\([^)]*\\)\\s*(?:async\\s*)?(?:=>|\\{)`),
    swift: new RegExp(`\\bfunc\\s+(?:${v})\\s*\\(`),
    generic: new RegExp(`(?:\\b(?:func|fn|function)\\s+(?:${v})\\s*\\(|\\b(?:${v})\\s*\\([^)]*\\)\\s*\\{)`)
  };
}

const PRICING_FUNCTIONS = [
  "computeQuote",
  "calculateQuote",
  "computePrice",
  "calculatePrice",
  "calculateTotal",
  "computeTotal",
  "applyDiscount",
  "computeDiscount",
  "calculateDiscount",
  "computeTax",
  "calculateTax",
  "quoteFor",
  "priceFor",
  "discountFor",
  "priceForSeats",
  "quoteForSeats",
  "discountForSeats",
  "computeInvoice",
  "calculateInvoice"
];
const PRICING_FUNCTION_DEF_RE = buildDefRegexes(PRICING_FUNCTIONS);

const PRICING_CONST_NAMES = [
  "TAX_RATE",
  "SALES_TAX_RATE",
  "VAT_RATE",
  "DISCOUNT_RATE",
  "DISCOUNT_BPS",
  "MEMBER_DISCOUNT_RATE",
  "MEMBER_DISCOUNT_BPS",
  "TIER_RATE_BPS",
  "BASE_PRICE_CENTS",
  "BASE_SEAT_CENTS",
  "UNIT_PRICE_CENTS",
  "PRICE_PER_SEAT_CENTS",
  "PRICE_PER_SEAT",
  "SUBSCRIPTION_PRICE_CENTS",
  "PLAN_RATES",
  "PLAN_PRICES",
  "PRICING_TABLE",
  "PRICE_TABLE"
];
const PRICING_CONST_RE = new RegExp(
  `\\b(?:${variantsPattern(PRICING_CONST_NAMES)})\\b\\s*(?::\\s*[\\w<>\\[\\]?.]+\\s*)?` +
    `(?:=(?!=|>)|:)\\s*(?:Object\\.freeze\\s*\\(\\s*)?(?:[0-9]|\\{|\\[)`
);

const PRICE_IDENT =
  "priceCents|price_cents|subtotalCents|subtotal_cents|discountCents|discount_cents|" +
  "totalCents|total_cents|taxCents|tax_cents|unitPriceCents|unit_price_cents|" +
  "basePriceCents|base_price_cents|discountBps|discount_bps|taxRate|tax_rate|" +
  "subtotal|discount|price";
const PRICING_MATH_RE = new RegExp(
  `\\b(?:${PRICE_IDENT})\\b\\s*(?:[+\\-*/%]=|[+\\-*/%](?!=))|` +
    `\\b(?:${PRICE_IDENT})\\b\\s*=(?!=|>)\\s*[^;\\r\\n]{0,120}(?:[*+\\-/]|[1-9]\\d*(?:\\.\\d+)?|0\\.\\d+)`
);

const LICENSE_FUNCTIONS = [
  "validateLicense",
  "verifyLicense",
  "checkLicense",
  "activateLicense",
  "licenseTierFor",
  "isValidLicense",
  "isLicenseValid",
  "parseLicense",
  "isEntitled",
  "hasEntitlement",
  "checkEntitlement",
  "requireEntitlement",
  "entitlementFor",
  "resolveEntitlement",
  "validateEntitlement",
  "verifyEntitlement",
  "canAccessPlan",
  "validateSubscription",
  "isSubscriptionActive",
  "checkSubscription"
];
const LICENSE_FUNCTION_DEF_RE = buildDefRegexes(LICENSE_FUNCTIONS);

const LICENSE_KEY_LOGIC_RE =
  /\b(?:licenseKey|license_key|licenseToken|license_token)\b[^\r\n;]{0,100}(?:===|!==|==|!=|\.(?:match|test|startsWith|endsWith|includes)\s*\(|\.(?:equals|equalsIgnoreCase)\s*\(|re\.(?:match|search|fullmatch)\s*\()|\.(?:test|match)\s*\([^)\r\n]{0,80}\b(?:licenseKey|license_key)\b/;

const PLAN_WORDS = "free|starter|basic|pro|professional|team|business|enterprise|premium|ultimate";
const PLAN_COMPARE_RE = new RegExp(
  `\\b(?:plan|tier|planTier|plan_tier|planCode|plan_code|licenseTier|license_tier|subscriptionPlan|subscription_plan)\\w*\\s*` +
    `(?:(?:===|!==|==|!=)\\s*["'](?:${PLAN_WORDS})["']|` +
    `\\.(?:equals|equalsIgnoreCase)\\s*\\(\\s*["'](?:${PLAN_WORDS})["']\\s*\\)|` +
    `\\.(?:startsWith|endsWith)\\s*\\(\\s*["'](?:${PLAN_WORDS})["']\\s*\\))`,
  "i"
);

const LICENSE_MATRIX_RE =
  /\b(?:LICENSE_TIERS|licenseTiers|license_tiers|TIER_LIMITS|tierLimits|tier_limits|PLAN_LIMITS|planLimits|plan_limits|SUBSCRIPTION_TIERS|subscriptionTiers|subscription_tiers|LICENSE_MATRIX|licenseMatrix|license_matrix|ENTITLEMENTS|entitlements)\b\s*(?::[^=\r\n]{1,40})?(?:=(?!=|>)|:)\s*(?:Object\.freeze\s*\(\s*)?[{\[]/;

const SEAT_LIMIT_RE =
  /\b(?:maxSeats|max_seats|seatLimit|seat_limit|seatLimitFor|licensedSeats|licensed_seats)\b[^\r\n;]{0,80}(?:>=|<=|>|<|[=:]\s*\d)|\bseats\b\s*(?:>=|<=|>|<)\s*\d/i;

const EXPIRY_RE =
  /\b(?:expiresAt|expires_at|expiryDate|expiry_date|expiresOn|expires_on|licenseExpires|license_expires|expires)\b[^\r\n;]{0,80}(?:<=|>=|<|>|===|==|Date\.now|new Date|time\.time|datetime\.now|Instant\.now|DateTime\.|isBefore|isAfter)/;

const FEATURE_GATE_RE =
  /\b(?:hasFeature|has_feature|canAccessFeature|can_access_feature|featureGate|feature_gate|requireFeature|require_feature|checkFeature|check_feature|featureEnabled|feature_enabled|isFeatureEnabled|is_feature_enabled|canUseFeature|can_use_feature|hasPlanFeature|featureAllowed)\s*\(/;

const FEATURE_MATRIX_RE =
  /\b(?:FEATURE_MATRIX|featureMatrix|feature_matrix|FEATURE_GATES|featureGates|feature_gates|FEATURE_FLAGS|featureFlags|feature_flags|PLAN_FEATURES|planFeatures|plan_features|FEATURE_ENTITLEMENTS)\b\s*(?::[^=\r\n]{1,40})?(?:=(?!=|>)|:)\s*(?:Object\.freeze\s*\(\s*)?[{\[]/;

const ROLE_CHECK_RE = new RegExp(
  `\\b(?:role|userRole|user_role|accountRole|account_role|permission|permissions)\\w*\\s*` +
    `(?:(?:===|!==|==|!=)\\s*["'](?:admin|administrator|root|superuser|owner|staff)["']|` +
    `\\.(?:equals|equalsIgnoreCase)\\s*\\(\\s*["'](?:admin|administrator|root|superuser|owner|staff)["']\\s*\\)|` +
    `\\.(?:includes|contains)\\s*\\(\\s*["'](?:admin|administrator|root|superuser|owner|staff)["']\\s*\\))`,
  "i"
);
const ROLE_REVERSE_RE =
  /\b["'](?:admin|administrator|root|superuser)["']\s*(?:===|==)\s*[^;\r\n]{0,40}\b(?:role|userRole|user_role|accountRole|account_role)\b/;

const ADMIN_FUNCTIONS = [
  "isAdmin",
  "requireAdmin",
  "checkAdmin",
  "hasAdminRole",
  "isSuperuser",
  "isAuthorizedAdmin",
  "isRoot"
];
const ADMIN_FUNCTION_DEF_RE = buildDefRegexes(ADMIN_FUNCTIONS);

const CREDENTIAL_PATTERNS = [
  {
    key: "pem-private-key",
    label: "PEM private-key header",
    severity: "critical",
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/
  },
  {
    key: "cloud-access-key",
    label: "cloud access-key pattern",
    severity: "critical",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/
  },
  {
    key: "payment-live-key",
    label: "payment provider live secret-key pattern",
    severity: "critical",
    re: /\bsk_live_[0-9A-Za-z]{16,}\b/
  },
  {
    key: "google-api-key",
    label: "Google API key pattern",
    severity: "high",
    re: /\bAIza[0-9A-Za-z_-]{30,}\b/
  },
  {
    key: "github-token",
    label: "GitHub token pattern",
    severity: "high",
    re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/
  },
  {
    key: "slack-token",
    label: "Slack token pattern",
    severity: "high",
    re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/
  },
  {
    key: "jwt-token",
    label: "embedded JWT-like token pattern",
    severity: "high",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/
  },
  {
    key: "bearer-token",
    label: "hardcoded Bearer token pattern",
    severity: "high",
    re: /\bBearer\s+[A-Za-z0-9._~+/-]{24,}/
  }
];

// Assignment patterns report only a label; matched values are never stored.
const SECRET_NAME_RE =
  /(?:api[_-]?key|apikey|secret|password|passwd|pwd|token|credential|private[_-]?key|signing[_-]?key|encryption[_-]?key|aes[_-]?key|hmac[_-]?key|master[_-]?key|backdoor)/i;
const SECRET_NAME_EXCLUDE_RE =
  /(?:header|name|label|field|env|var|url|uri|endpoint|path|file|prefix|suffix|type|mode|algorithm|length|count|limit|size|index|placeholder|hint|policy|format|expiry|expires|ttl|timeout|issuer|audience|scope|redirect|storage|regex|pattern|matcher|validator|checker|prompt|message|text|title|description|error|warning|class|selector|query|column|table|tokenizer|publickey|pubkey|keyid)$/i;

const CODE_ASSIGN_RE =
  /\b([A-Za-z_$][A-Za-z0-9_$]*)\b[ \t]*(?::[ \t]*[A-Za-z_][A-Za-z0-9_<>\[\].?, ]{0,60})?[ \t]*(?::=|=)(?!=|>)[ \t]*(?:"([^"\r\n]{8,512})"|'([^'\r\n]{8,512})'|`([^`\r\n]{8,512})`)/g;
const QUOTED_PROP_RE = /["']([A-Za-z_$][A-Za-z0-9_$-]{1,80})["']\s*:\s*(?:"([^"\r\n]{8,512})"|'([^'\r\n]{8,512})')/g;
const OBJECT_PROP_RE =
  /\b([A-Za-z_$][A-Za-z0-9_$]*)\b\s*:\s*(?:"([^"\r\n]{8,512})"|'([^'\r\n]{8,512})'|`([^`\r\n]{8,512})`)/g;
const CONFIG_ASSIGN_RE =
  /(?:^|\n)[ \t]*(?:export[ \t]+)?["']?([A-Za-z_$][A-Za-z0-9_$.-]{1,80})["']?[ \t]*[:=][ \t]*(?:"([^"\r\n]{8,512})"|'([^'\r\n]{8,512})'|([^\s#\r\n]{8,512}))/g;

const API_CALL_PATTERNS = [
  /\bfetch\s*\(/g,
  /\baxios(?:\.\w+)?\s*\(/g,
  /\bXMLHttpRequest\b/g,
  /\bky\.(?:get|post|put|delete)\s*\(/g,
  /\brequests\.(?:get|post|put|delete|request)\s*\(/g,
  /\bhttpx\./g,
  /\burllib\.request\b/g,
  /\bHttpClient\b/g,
  /\bOkHttpClient\b/g,
  /\bRetrofit\b/g,
  /\bHttpURLConnection\b/g,
  /\bURLSession\b/g,
  /\bAlamofire\b/g,
  /["'`]\/api\/[A-Za-z0-9_./-]+/g
];

const USAGE = `Usage: node scan-architecture.mjs <source-dir> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-dir-files <n>            Maximum files audited under the directory (default: ${DEFAULT_LIMITS.maxDirFiles})
  --max-search-depth <n>         Directory recursion depth (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-text-files <n>           Maximum text files extracted in memory (default: ${DEFAULT_LIMITS.maxTextFiles})
  --max-text-bytes <n>           Maximum bytes extracted per text file (default: ${DEFAULT_LIMITS.maxTextBytes})
  --max-total-text-bytes <n>     Maximum text bytes extracted per tree (default: ${DEFAULT_LIMITS.maxTotalTextBytes})
  -h, --help                     Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

function emptyTextStats() {
  return {
    files_scanned: 0,
    bytes_scanned: 0,
    skipped_size_limit: 0,
    skipped_file_budget: 0,
    skipped_byte_budget: 0,
    skipped_read_error: 0,
    skipped_binary: 0
  };
}

function toPosix(value) {
  return String(value).split(path.sep).join("/");
}

export function normalizeEntry(raw) {
  let value = String(raw).replace(/\\/g, "/");
  value = value.replace(/^[A-Za-z]:/, "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = value
    .split("/")
    .filter((seg) => seg !== "" && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/:/g, "_"));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

function basenameOf(entry) {
  const parts = String(entry).split("/");
  return parts[parts.length - 1].toLowerCase();
}

function extensionOf(entry) {
  const base = basenameOf(entry);
  const dot = base.lastIndexOf(".");
  return dot >= 0 ? base.slice(dot) : "";
}

export function detectLanguage(entry) {
  return SOURCE_LANGUAGES[extensionOf(entry)] || null;
}

export function isSourceEntry(entry) {
  return detectLanguage(entry) !== null;
}

export function isConfigLikeEntry(entry) {
  const base = basenameOf(entry);
  if (base === ".env" || base.startsWith(".env.") || base.endsWith(".env")) return true;
  return CONFIG_EXTENSIONS.has(extensionOf(entry));
}

export function classifyRole(entry) {
  const segments = normalizeEntry(entry).toLowerCase().split("/");
  const dirs = segments.slice(0, -1);
  if (dirs.length === 0) return "client";
  if (CLIENT_DIR_NAMES.has(dirs[0])) return "client";
  if (dirs.some((dir) => SERVER_DIR_NAMES.has(dir))) return "server";
  return "client";
}

function languageFamily(language) {
  return LANG_FAMILY[language] || "generic";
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

function countMatches(text, re, cap = 1000) {
  let count = 0;
  re.lastIndex = 0;
  let match;
  while ((match = re.exec(text)) !== null) {
    count += 1;
    if (count >= cap) break;
    if (match[0].length === 0) re.lastIndex += 1;
  }
  re.lastIndex = 0;
  return count;
}

export function classifyCodeShape(text, bytes = Buffer.byteLength(text, "utf8")) {
  if (bytes === 0) {
    return {
      classification: "empty",
      lines: 0,
      max_line_length: 0,
      whitespace_ratio: 0,
      hex_identifier_count: 0,
      escape_sequence_count: 0
    };
  }
  const lines = text.split(/\r\n|\n|\r/);
  if (lines.length > 0 && lines[lines.length - 1] === "" && /(?:\r\n|\n|\r)$/.test(text)) lines.pop();
  let maxLineLength = 0;
  for (const line of lines) {
    if (line.length > maxLineLength) maxLineLength = line.length;
  }
  const whitespace = (text.match(/\s/g) || []).length;
  const ratio = Number((whitespace / Math.max(1, text.length)).toFixed(4));
  const hexIdentifiers = countMatches(text, /\b_0x[0-9a-fA-F]{2,}\b/g, 1000);
  const escapes = countMatches(text, /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g, 1000);
  const minified = maxLineLength >= 500;
  const obfuscated = hexIdentifiers >= 8 || escapes >= 50;
  return {
    classification: minified || obfuscated ? "minified-or-obfuscated" : "readable",
    lines: lines.length,
    max_line_length: maxLineLength,
    whitespace_ratio: ratio,
    hex_identifier_count: hexIdentifiers,
    escape_sequence_count: escapes
  };
}

function makeFinding(ruleId, severity, title, category, findingPath, evidence, remediation) {
  return {
    id: `${ruleId}:${findingPath}`,
    rule_id: ruleId,
    title,
    severity,
    category,
    path: findingPath,
    origin: ADAPTER_NAME,
    evidence,
    remediation
  };
}

function secretAssignmentLabel(name) {
  const lower = String(name).toLowerCase();
  if (/backdoor/.test(lower) || (/admin/.test(lower) && /(?:pass|pwd|secret|token|key|credential)/.test(lower))) {
    return "hardcoded admin/backdoor credential assignment";
  }
  if (/(?:private|signing|encryption|aes|hmac|master)[_-]?key/.test(lower)) {
    return "hardcoded signing/encryption key assignment";
  }
  if (/api[_-]?key/.test(lower)) return "hardcoded API-key assignment";
  if (/token/.test(lower)) return "hardcoded token assignment";
  if (/password|passwd|pwd/.test(lower)) return "hardcoded password assignment";
  if (/secret/.test(lower)) return "hardcoded secret assignment";
  if (/credential/.test(lower)) return "hardcoded credential assignment";
  return "secret-like assignment";
}

function isSecretName(name) {
  if (!SECRET_NAME_RE.test(name)) return false;
  if (SECRET_NAME_EXCLUDE_RE.test(name)) return false;
  return true;
}

function acceptableSecretValue(rawValue) {
  const value = String(rawValue ?? "");
  if (value.trim().length < 8) return false;
  if (value.includes("${") || value.includes("{{") || value.includes("$(")) return false;
  if (value.startsWith("$") || /^%[^%]+%$/.test(value.trim())) return false;
  if (/^<[^>]*>$/.test(value.trim())) return false;
  if (/^(?:process\.env|os\.environ|env\.|System\.getenv|Environment\.GetEnvironmentVariable)/.test(value)) return false;
  return true;
}

function collectAssignments(text, re, labels) {
  re.lastIndex = 0;
  let match;
  let count = 0;
  while ((match = re.exec(text)) !== null && count < 200) {
    count += 1;
    const name = match[1];
    const value = match[2] ?? match[3] ?? match[4] ?? "";
    if (!isSecretName(name)) continue;
    if (!acceptableSecretValue(value)) continue;
    labels.add(secretAssignmentLabel(name));
    if (match[0].length === 0) re.lastIndex += 1;
  }
  re.lastIndex = 0;
}

function scanSecrets(text, isConfig) {
  const labels = new Set();
  let severity = "high";
  let hasCredentialPattern = false;
  for (const pattern of CREDENTIAL_PATTERNS) {
    if (pattern.re.test(text)) {
      hasCredentialPattern = true;
      labels.add(pattern.label);
      if (SEVERITY_RANK[pattern.severity] > SEVERITY_RANK[severity]) severity = pattern.severity;
    }
  }
  if (isConfig) {
    collectAssignments(text, CONFIG_ASSIGN_RE, labels);
  } else {
    collectAssignments(text, CODE_ASSIGN_RE, labels);
    collectAssignments(text, QUOTED_PROP_RE, labels);
    collectAssignments(text, OBJECT_PROP_RE, labels);
  }
  if (labels.size === 0) return null;
  return {
    labels: [...labels].sort(),
    severity: hasCredentialPattern ? severity : "high"
  };
}

function scanPricing(text, family) {
  const signals = [];
  const hasFunction = PRICING_DEF(PRICING_FUNCTION_DEF_RE, family, text);
  const hasConstant = PRICING_CONST_RE.test(text);
  const hasMath = PRICING_MATH_RE.test(text);
  if (hasFunction) signals.push("pricing_calculation_function");
  if (hasConstant) signals.push("pricing_numeric_constant");
  if (hasMath) signals.push("pricing_arithmetic");
  if (signals.length === 0) return null;
  const severity = hasConstant || hasMath ? "high" : "medium";
  return { signals: signals.sort(), severity };
}

function PRICING_DEF(regexes, family, text) {
  const re = regexes[family] || regexes.generic;
  return re.test(text);
}

function scanLicensing(text, family) {
  const signals = [];
  let strong = false;
  const defRe = LICENSE_FUNCTION_DEF_RE[family] || LICENSE_FUNCTION_DEF_RE.generic;
  if (defRe.test(text)) {
    signals.push("license_or_entitlement_function");
    strong = true;
  }
  if (LICENSE_KEY_LOGIC_RE.test(text)) {
    signals.push("license_key_validation_logic");
    strong = true;
  }
  if (LICENSE_MATRIX_RE.test(text)) {
    signals.push("license_tier_matrix");
    strong = true;
  }
  if (PLAN_COMPARE_RE.test(text)) signals.push("plan_or_tier_comparison");
  if (SEAT_LIMIT_RE.test(text)) signals.push("seat_limit_logic");
  if (EXPIRY_RE.test(text)) signals.push("expiry_check");
  if (signals.length === 0) return null;
  return { signals: signals.sort(), severity: strong ? "high" : "medium" };
}

function scanFeatureGating(text, family) {
  const signals = [];
  let high = false;
  if (FEATURE_GATE_RE.test(text)) signals.push("feature_gate_function");
  if (FEATURE_MATRIX_RE.test(text)) signals.push("feature_matrix");
  if (ROLE_CHECK_RE.test(text) || ROLE_REVERSE_RE.test(text)) {
    signals.push("role_or_admin_check");
    high = true;
  }
  const adminRe = ADMIN_FUNCTION_DEF_RE[family] || ADMIN_FUNCTION_DEF_RE.generic;
  if (adminRe.test(text)) {
    signals.push("admin_authorization_function");
    high = true;
  }
  if (signals.length === 0) return null;
  return { signals: signals.sort(), severity: high ? "high" : "medium" };
}

function countClientApiMarkers(text) {
  let count = 0;
  for (const re of API_CALL_PATTERNS) {
    count += countMatches(text, re, 1000);
    if (count >= 10000) break;
  }
  return count;
}

function addClientLogicFindings(entry, language, text, findings) {
  const family = languageFamily(language);
  const pricing = scanPricing(text, family);
  if (pricing) {
    findings.push(
      makeFinding(
        "NREA-ARCHA-001",
        pricing.severity,
        "Client-side pricing or business calculation logic detected",
        "client-side-business-logic",
        entry,
        `Client-side source matches static architecture signal(s): ${pricing.signals.join(", ")}. Heuristic pattern match, not semantic proof; source snippets and values were not copied into this report.`,
        "Move authoritative pricing, discount, tax and quote calculation to a server you control; treat client calculations as display hints only and validate every amount server-side."
      )
    );
  }
  const licensing = scanLicensing(text, family);
  if (licensing) {
    findings.push(
      makeFinding(
        "NREA-ARCHA-002",
        licensing.severity,
        "Client-side licensing or entitlement authority detected",
        "client-side-licensing-authority",
        entry,
        `Client-side source matches static architecture signal(s): ${licensing.signals.join(", ")}. Heuristic pattern match, not semantic proof; source snippets and values were not copied into this report.`,
        "Move license validation, tier/seat/expiry and entitlement decisions to a server you control; issue short-lived signed entitlements and verify them on every protected endpoint."
      )
    );
  }
  const gating = scanFeatureGating(text, family);
  if (gating) {
    findings.push(
      makeFinding(
        "NREA-ARCHA-004",
        gating.severity,
        "Client-side feature gating or role authorization check detected",
        "client-side-feature-gating",
        entry,
        `Client-side source matches static architecture signal(s): ${gating.signals.join(", ")}. Heuristic pattern match, not semantic proof; source snippets and values were not copied into this report.`,
        "Enforce feature gates, roles and administrative authorization on the server; use client checks only for UI hints and never as the trust boundary."
      )
    );
  }
  if (family === "js-ts") {
    const shape = classifyCodeShape(text, Buffer.byteLength(text, "utf8"));
    if (shape.classification === "minified-or-obfuscated") {
      findings.push(
        makeFinding(
          "NREA-ARCHA-005",
          "low",
          "Client-side code appears minified or obfuscated (advisory)",
          "client-side-obfuscation-note",
          entry,
          `Client JavaScript shape suggests minification/obfuscation (lines=${shape.lines}, max_line_length=${shape.max_line_length}, hex_identifier_count=${shape.hex_identifier_count}, escape_sequence_count=${shape.escape_sequence_count}). Heuristic markers may be incomplete and obfuscation is not secrecy.`,
          "Do not rely on minification or obfuscation to protect authority or secrets; review the unminified source and keep authoritative logic and secrets on a server you control."
        )
      );
    }
  }
}

function addSecretFinding(entry, secret, findings) {
  findings.push(
    makeFinding(
      "NREA-ARCHA-003",
      secret.severity,
      "Secret-like material embedded in client-side source (values redacted)",
      "embedded-secret-material",
      entry,
      `Embedded secret-like pattern(s) matched in client-side text (values redacted): ${secret.labels.join(", ")}. Matched values are never copied into this report or CLI output.`,
      "Remove the embedded credential/key from client code and rotate it immediately if it was ever real; move secrets and signing/encryption operations to a server you control. Client-side secrets are readable by every user."
    )
  );
}

function processFile({
  abs,
  entry,
  size,
  limits,
  files,
  languages,
  findings,
  serverComponents,
  clientLogicRulePaths
}) {
  const language = detectLanguage(entry);
  const configLike = isConfigLikeEntry(entry);
  if (!language && !configLike) return;
  if (language) files.source_files_found += 1;

  const skip = (reason) => {
    files.text[reason] += 1;
  };

  if (size > limits.maxTextBytes) {
    skip("skipped_size_limit");
    return;
  }
  if (files.text.files_scanned >= limits.maxTextFiles) {
    skip("skipped_file_budget");
    return;
  }
  if (files.text.bytes_scanned + size > limits.maxTotalTextBytes) {
    skip("skipped_byte_budget");
    return;
  }

  let buffer;
  try {
    buffer = readFileSync(abs);
  } catch {
    skip("skipped_read_error");
    return;
  }
  if (buffer.length > limits.maxTextBytes) {
    skip("skipped_size_limit");
    return;
  }
  if (buffer.includes(0)) {
    skip("skipped_binary");
    return;
  }

  files.text.files_scanned += 1;
  files.text.bytes_scanned += buffer.length;
  const text = buffer.toString("utf8");
  const role = classifyRole(entry);

  if (language) {
    files.source_files_scanned += 1;
    if (role === "server") {
      files.server_source_files += 1;
      serverComponents.push(entry);
      return;
    }
    files.client_source_files += 1;
    if (!languages[language]) {
      languages[language] = { files_scanned: 0, bytes_scanned: 0 };
    }
    languages[language].files_scanned += 1;
    languages[language].bytes_scanned += buffer.length;
    files.client_api_call_markers += countClientApiMarkers(text);

    const before = findings.length;
    addClientLogicFindings(entry, language, text, findings);
    const secret = scanSecrets(text, false);
    if (secret) addSecretFinding(entry, secret, findings);
    for (let i = before; i < findings.length; i += 1) {
      if (["NREA-ARCHA-001", "NREA-ARCHA-002", "NREA-ARCHA-003", "NREA-ARCHA-004"].includes(findings[i].rule_id)) {
        clientLogicRulePaths.add(findings[i].path);
      }
    }
  } else if (role === "client") {
    files.config_files_scanned += 1;
    const secret = scanSecrets(text, true);
    if (secret) addSecretFinding(entry, secret, findings);
  }
}

function validateLimits(limits) {
  const positive = ["maxDirFiles", "maxTextFiles", "maxTextBytes", "maxTotalTextBytes"];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
}

export async function scanArchitecture(targetInput, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const target = path.resolve(targetInput);
  if (!existsSync(target)) throw new Error(`target not found: ${targetInput}`);
  const targetStat = statSync(target);
  if (!targetStat.isDirectory()) throw new Error("target must be a source directory");

  const files = {
    files_found: 0,
    files_scanned: 0,
    files_truncated: false,
    source_files_found: 0,
    source_files_scanned: 0,
    client_source_files: 0,
    server_source_files: 0,
    config_files_scanned: 0,
    client_api_call_markers: 0,
    text: emptyTextStats()
  };
  const languages = {};
  const findings = [];
  const notes = [];
  const serverComponents = [];
  const clientLogicRulePaths = new Set();

  const walk = (dirAbs, relPrefix, depth) => {
    if (depth > limits.maxSearchDepth) return;
    let entries;
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const dirent of entries) {
      if (dirent.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory()) {
        if (dirent.name === ".git") continue;
        if (depth + 1 <= limits.maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile()) {
        files.files_found += 1;
        if (files.files_scanned >= limits.maxDirFiles) {
          files.files_truncated = true;
          continue;
        }
        files.files_scanned += 1;
        let size = 0;
        try {
          size = statSync(abs).size;
        } catch {
          size = 0;
        }
        processFile({
          abs,
          entry: normalizeEntry(rel),
          size,
          limits,
          files,
          languages,
          findings,
          serverComponents,
          clientLogicRulePaths
        });
      }
    }
  };
  walk(target, "", 0);

  if (files.files_truncated) {
    notes.push(
      `directory file limit reached: audited ${files.files_scanned} of ${files.files_found} files ` +
        `(--max-dir-files ${limits.maxDirFiles})`
    );
  }
  const text = files.text;
  const skippedTotal =
    text.skipped_size_limit +
    text.skipped_file_budget +
    text.skipped_byte_budget +
    text.skipped_read_error +
    text.skipped_binary;
  if (skippedTotal > 0) {
    notes.push(
      `text extraction bounds skipped ${skippedTotal} text-like file${skippedTotal === 1 ? "" : "s"} ` +
        `(size=${text.skipped_size_limit}, file_budget=${text.skipped_file_budget}, ` +
        `byte_budget=${text.skipped_byte_budget}, binary=${text.skipped_binary}, ` +
        `read_error=${text.skipped_read_error}); skipped files are not claimed clean`
    );
  }
  if (files.source_files_found === 0) {
    notes.push("no recognized client/server source files found under target");
  }

  serverComponents.sort((a, b) => a.localeCompare(b, "en"));
  const serverAuthorityEvidence = files.server_source_files > 0;
  const sensitiveClientLogic = clientLogicRulePaths.size > 0;

  if (serverAuthorityEvidence) {
    findings.push(
      makeFinding(
        "NREA-ARCHA-006",
        "info",
        "Server-authority component present alongside client code (positive architecture signal)",
        "server-authority-evidence",
        serverComponents[0] || "server",
        `Paired server-side source component(s) detected: ${files.server_source_files} file(s) under server/ or api/; client API-call marker(s): ${files.client_api_call_markers}. Static architecture evidence only; server-side enforcement and access control still require separate verification.`,
        "Keep authoritative pricing, licensing, entitlement, feature-gate and secret handling on the server; verify that every protected API endpoint authenticates and authorizes requests and treat client checks as UX hints only."
      )
    );
    if (sensitiveClientLogic) {
      notes.push(
        "architecture: server components present, but client source still contains sensitive logic findings; move the remaining authority server-side"
      );
    } else {
      notes.push(
        `architecture: paired server-side component(s) detected (${files.server_source_files} server source file(s)); ` +
          `client API-call markers: ${files.client_api_call_markers}; server-side enforcement still requires separate verification`
      );
    }
  } else if (sensitiveClientLogic) {
    notes.push(
      "architecture: sensitive client-side logic detected and no server/ or api/ source components found; authoritative decisions appear to live in client code only"
    );
  }

  const clientFindings = findings.filter((finding) =>
    ["NREA-ARCHA-001", "NREA-ARCHA-002", "NREA-ARCHA-003", "NREA-ARCHA-004"].includes(finding.rule_id)
  );
  const thinClient =
    files.client_source_files > 0 && files.client_api_call_markers > 0 && clientFindings.length === 0;
  if (thinClient && serverAuthorityEvidence) {
    notes.push("architecture: thin client delegates to API endpoints with no client-side sensitive authority markers");
  }

  findings.sort((a, b) => a.path.localeCompare(b.path, "en") || a.rule_id.localeCompare(b.rule_id, "en"));

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: normalizeEntry(path.basename(target)),
    target_kind: "source-directory",
    limits: { ...limits },
    files,
    languages,
    architecture: {
      client_source_files: files.client_source_files,
      server_source_files: files.server_source_files,
      server_components: serverComponents,
      client_api_call_markers: files.client_api_call_markers,
      server_authority_evidence: serverAuthorityEvidence,
      client_only_sensitive_logic: sensitiveClientLogic && !serverAuthorityEvidence,
      thin_client: thinClient
    },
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
    "--max-dir-files": ["maxDirFiles", false],
    "--max-search-depth": ["maxSearchDepth", true],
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

export async function runCli(argv) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`scan-architecture: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-architecture: missing <source-dir>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-architecture: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
    );
    return 2;
  }

  try {
    const report = await scanArchitecture(opts.target, { limits: opts.limits });
    if (opts.json) {
      const outPath = path.resolve(opts.json);
      mkdirSync(path.dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    }

    const s = report.summary;
    process.stdout.write(
      `architecture-adapter (experimental): ${report.files.files_scanned} file(s), ` +
        `${report.files.source_files_scanned} source file(s), ` +
        `${report.files.text.files_scanned} text file(s) (${report.files.text.bytes_scanned} bytes), ` +
        `${s.total} finding(s) [critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const finding of report.findings) {
      process.stdout.write(`  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`);
    }
    for (const note of report.notes) process.stdout.write(`  note: ${note}\n`);
    if (opts.json) process.stdout.write(`report: ${toPosix(opts.json)}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      process.stderr.write(
        `architecture-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`architecture-adapter: ${err.message}\n`);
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
