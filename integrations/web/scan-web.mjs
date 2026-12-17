#!/usr/bin/env node
// NREA optional web release-bundle audit adapter (experimental).
//
// Scans a web release directory or a single JavaScript bundle file (.js/.mjs/.cjs)
// using Node stdlib only. It performs bounded, in-memory text inspection (no code
// execution, no network access, no extraction or rewriting) for production bundle
// exposures: shipped source maps and sourceMappingURL references (local, remote,
// data URI), embedded sourcesContent, shipped sources/dev config/internal docs/tests,
// development build and HMR markers, secret-like patterns (values redacted),
// HTML external script/link SRI, crossorigin and CSP-meta advisories, inline scripts,
// dynamic code constructs, debugger statements, internal TODO comments, bundle
// size/obfuscation-cost reporting, and a conservative architecture advisory for
// client-side pricing/entitlement/license logic.
//
// Usage:
//   node integrations/web/scan-web.mjs <release-dir|bundle.js> [options]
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

const ADAPTER_NAME = "nrea-web-release-adapter";
const ADAPTER_VERSION = "0.2.0";
const DEFAULT_FAIL_ON = "high";

export const DEFAULT_LIMITS = Object.freeze({
  maxDirFiles: 5000,
  maxSearchDepth: 8,
  maxTextFiles: 500,
  maxTextBytes: 512 * 1024,
  maxTotalTextBytes: 4 * 1024 * 1024
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

export const LARGE_BUNDLE_ADVISORY_BYTES = 256 * 1024;
const BUNDLE_SIZE_BUCKETS = Object.freeze([
  { maxBytes: 100 * 1024, bucket: "small", tier: "low" },
  { maxBytes: 256 * 1024, bucket: "medium", tier: "moderate" },
  { maxBytes: 1024 * 1024, bucket: "large", tier: "high" }
]);

// Heuristic size-based reporting only; obfuscation cost is not measured by running a toolchain.
export function bundleSizeReport(bytes) {
  const value = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  for (const entry of BUNDLE_SIZE_BUCKETS) {
    if (value < entry.maxBytes) {
      return { size_bucket: entry.bucket, obfuscation_cost_tier: entry.tier };
    }
  }
  return { size_bucket: "very-large", obfuscation_cost_tier: "high" };
}

const TEXT_EXTENSIONS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".css", ".scss", ".less",
  ".html", ".htm", ".json", ".map", ".txt", ".md", ".rst", ".xml", ".svg", ".yml", ".yaml",
  ".toml", ".ini", ".conf", ".properties", ".env", ".log"
]);

const SHIPPED_SOURCE_EXTENSIONS = [".ts", ".tsx", ".jsx", ".vue", ".svelte", ".scss", ".less"];

// Development build / HMR markers. Kept intentionally narrow; plain NODE_ENV
// strings are not matched because they are common in production bundles.
const DEV_MARKERS = [
  { key: "webpack-dev-server", label: "webpack-dev-server marker", re: /webpack-dev-server/i },
  { key: "webpack-hmr", label: "webpack HMR client marker", re: /__webpack_hmr|\[HMR\]|webpackHotUpdate/ },
  { key: "react-development", label: "React development build marker", re: /react-dom\.development\.js|react\.development\.js/ },
  { key: "vue-development", label: "Vue development build marker", re: /Vue\.config\.development|__VUE_DEVTOOLS_GLOBAL_HOOK__/ }
];

// Content patterns are reported with the matched value redacted; never echo the value.
const CONTENT_PATTERNS = [
  {
    key: "private-key",
    label: "PEM private-key header",
    severity: "critical",
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/
  },
  {
    key: "cloud-key",
    label: "cloud access key pattern",
    severity: "critical",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/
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
    re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/
  },
  {
    key: "stripe-secret-key",
    label: "Stripe live secret-key pattern",
    severity: "critical",
    re: /\bsk_live_[0-9A-Za-z]{16,}\b/
  },
  {
    key: "secret-assignment",
    label: "secret-like assignment",
    severity: "high",
    re: /(?:\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["'][^"'\s<>{}$]{12,}["']|(?:^|\n)[ \t]*(?:export[ \t]+)?(?:[A-Z][A-Z0-9_]*_)?(?:API_KEY|SECRET|PASSWORD|PASSWD|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET)[ \t]*=[ \t]*[^\s#"'`]{12,})/i
  }
];

// Known synthetic placeholder used by the NREA fixtures; informational only.
const DEMO_MARKER_RE = /DEMO_ONLY_NOT_A_REAL_SECRET_\d{4}/;

// Conservative architecture heuristic patterns. Only signal labels are emitted,
// never source snippets. Plain plan words ("pro", "enterprise") do not trigger
// unless they appear in an explicit plan/tier comparison.
const ARCH_PATTERNS = [
  {
    key: "pricing-calculation",
    re: /\b(?:priceCents|price_cents|subtotalCents|subtotal_cents|discountCents|discount_cents|totalCents|total_cents|discountBps|discount_bps|tierRateBps|tier_rate_bps)\b\s*(?:[*/+\-]|>=|<=|>|<)|\b(?:computePrice|calculatePrice|computeQuote|calculateQuote|applyDiscount|tierRateBps|discountForSeats)\s*\(/
  },
  {
    key: "entitlement-decision",
    re: /\b(?:isEntitled|hasEntitlement|checkEntitlement|requireEntitlement|entitlementFor|canAccessFeature|hasFeature|featureGate)\s*\(|\b(?:entitlement|entitlements)\s*:\s*(?:["'{[])|if\s*\([^)\r\n]{0,120}\b(?:entitlement|entitled|paywall)\b/
  },
  {
    key: "license-decision",
    re: /\b(?:validateLicense|verifyLicense|checkLicense|activateLicense|licenseTierFor)\s*\(|\b(?:licenseKey|license_key|licenseTier|license_tier|licenseType|license_type)\b[^;\r\n]{0,60}(?:===|!==|==|!=|:)/
  },
  {
    key: "plan-tier-comparison",
    re: /\b(?:plan|tier|planTier|planCode|license)\w*\s*(?:===|==|!==|!=)\s*["'](?:free|starter|basic|pro|professional|team|business|enterprise|premium|ultimate)["']|["'](?:free|starter|basic|pro|professional|team|business|enterprise|premium|ultimate)["']\s*(?:===|==|!==|!=)\s*\b(?:[A-Za-z_$][\w$]*\.)*(?:plan|tier|planTier|planCode|license)\w*/i
  },
  {
    key: "seat-limit-decision",
    re: /\b(?:maxSeats|seatLimit|seatCount|seats)\b[^;\r\n]{0,60}(?:>=|<=|>|<|\*|\+)/
  }
];

const USAGE = `Usage: node scan-web.mjs <release-dir|bundle.js> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-dir-files <n>            Maximum files audited under a release directory (default: ${DEFAULT_LIMITS.maxDirFiles})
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
  // Strip drive prefix and control characters; drop traversal/dot segments before reporting.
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

function segmentsOf(entry) {
  return String(entry).toLowerCase().split("/");
}

export function isSourceMapEntry(entry) {
  return String(entry).toLowerCase().endsWith(".map");
}

export function isShippedSourceEntry(entry) {
  const lower = String(entry).toLowerCase();
  return SHIPPED_SOURCE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function isJavaScriptEntry(entry) {
  const lower = String(entry).toLowerCase();
  return lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs");
}

export function isHtmlEntry(entry) {
  const lower = String(entry).toLowerCase();
  return lower.endsWith(".html") || lower.endsWith(".htm");
}

export function isCssEntry(entry) {
  return String(entry).toLowerCase().endsWith(".css");
}

export function isTextLikeEntry(entry) {
  const base = basenameOf(entry);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) return true;
  if (base === "readme" || base.startsWith("readme.")) return true;
  const dot = base.lastIndexOf(".");
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot));
}

export function devConfigInfo(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (base === ".env" || base.endsWith(".env") || base.startsWith(".env.")) {
    return { severity: "high", kind: "env" };
  }
  if (base.startsWith(".git")) return { severity: "medium", kind: "vcs-metadata" };
  if (/\.development\.(?:js|mjs|cjs)$/.test(base) || base === "react-dom.development.js" || base === "react.development.js") {
    return null;
  }
  if (
    /(?:^|\/)config\/(?:dev|development|local|staging|test)\.(?:json|js|mjs|cjs|ts|ya?ml|toml|ini|conf|properties)$/.test(
      lower
    )
  ) {
    return { severity: "medium", kind: "dev-config" };
  }
  if (
    /(?:^|[._-])(?:dev|development|local|staging)(?:[._-][^/]*)?\.(?:json|js|mjs|cjs|ts|ya?ml|toml|ini|conf|properties)$/.test(
      base
    )
  ) {
    return { severity: "medium", kind: "dev-config" };
  }
  return null;
}

export function isInternalDocEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (base === "readme" || base.startsWith("readme.")) return true;
  if (
    base === "dev-notes.md" ||
    base === "design-notes.md" ||
    base === "dev-notes.txt" ||
    base === "design-notes.txt" ||
    base.endsWith("-internal.md") ||
    base.endsWith(".internal.md") ||
    base.endsWith("-internal.txt") ||
    base.endsWith(".internal.txt") ||
    base.startsWith("internal-notes.")
  ) {
    return true;
  }
  return /(?:^|\/)(?:docs|doc|internal)\//.test(lower);
}

export function isTestEntry(entry) {
  const lower = String(entry).toLowerCase();
  const base = basenameOf(lower);
  if (segmentsOf(lower).some((seg) => seg === "tests" || seg === "test" || seg === "__tests__" || seg === "spec" || seg === "specs" || seg === "__mocks__")) {
    return true;
  }
  if (/(?:^|[._-])(?:test|spec)\.[a-z0-9]+$/.test(base)) return true;
  return false;
}

export function isDevBuildPath(entry) {
  const base = basenameOf(entry);
  return /\.development\.(?:js|mjs|cjs)$/.test(base) || base === "react-dom.development.js" || base === "react.development.js";
}

export function scanTextContent(text) {
  const matches = [];
  for (const pattern of CONTENT_PATTERNS) {
    if (pattern.re.test(text)) matches.push(pattern);
  }
  return matches;
}

function countMatches(text, re) {
  let count = 0;
  re.lastIndex = 0;
  let match;
  while ((match = re.exec(text)) !== null) {
    count += 1;
    if (count >= 1000) break;
    if (match[0].length === 0) re.lastIndex += 1;
  }
  return count;
}

function countInternalComments(text) {
  const markerRe = /\b(?:TODO|FIXME|HACK|XXX)\b|INTERNAL[- ](?:NOTE|ONLY)/i;
  let count = 0;
  let i = 0;
  while (i < text.length && count < 1000) {
    if (text.charCodeAt(i) !== 47) {
      i += 1;
      continue;
    }
    const prev = i === 0 ? "" : text[i - 1];
    const boundary = i === 0 || /[\s;{}]/.test(prev);
    const next = text.charCodeAt(i + 1);
    if (boundary && next === 47) {
      const start = i;
      i += 2;
      while (i < text.length && text[i] !== "\n" && text[i] !== "\r") i += 1;
      if (markerRe.test(text.slice(start, i))) count += 1;
      continue;
    }
    if (boundary && next === 42) {
      const end = text.indexOf("*/", i + 2);
      if (end === -1) break;
      if (markerRe.test(text.slice(i, end + 2))) count += 1;
      i = end + 2;
      continue;
    }
    i += 1;
  }
  return count;
}

const MAX_INLINE_MAPS = 20;
const MAX_INLINE_BYTES = 256 * 1024;

function sourceMapReferences(text) {
  const types = new Set();
  const inline = [];
  let skipped = 0;
  const pattern = /\/\/[#@]\s*sourceMappingURL\s*=\s*([^\s'"`]+)|\/\*[#@]\s*sourceMappingURL\s*=([^*]+)\*\//g;
  for (const match of text.matchAll(pattern)) {
    const raw = (match[1] ?? match[2]).trim();
    if (!raw) continue;
    if (/^data:/i.test(raw)) {
      types.add("data-uri");
      if (inline.length < MAX_INLINE_MAPS) inline.push(raw);
      else skipped += 1;
    } else if (/^(?:https?:)?\/\//i.test(raw)) {
      types.add("remote");
    } else {
      types.add("local");
    }
  }
  return { types: ["local", "remote", "data-uri"].filter(kind => types.has(kind)), inline, skipped };
}

export function extractSourceMappingUrlTypes(text) {
  return sourceMapReferences(text).types;
}

function inspectInlineMap(raw) {
  const unknown = (error) => ({
    status: "uninspected",
    sources: null,
    sources_content_entries: null,
    sources_content_bytes: null,
    error
  });
  const comma = raw.indexOf(",");
  if (comma < 0 || comma > 128) return unknown("invalid data URI header");
  const header = /^data:application\/json(?:;charset=utf-?8)?(;base64)?$/i.exec(raw.slice(0, comma));
  if (!header) return unknown("unsupported data URI header");
  const payload = raw.slice(comma + 1);
  let text;
  try {
    if (header[1]) {
      if (payload.length > Math.ceil(MAX_INLINE_BYTES / 3) * 4) return unknown("inline map exceeds byte limit");
      const bytes = Buffer.from(payload, "base64");
      if (bytes.length > MAX_INLINE_BYTES) return unknown("inline map exceeds byte limit");
      const encoded = bytes.toString("base64");
      if (encoded !== payload && encoded.replace(/=+$/, "") !== payload) return unknown("invalid base64");
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } else {
      if (payload.length > MAX_INLINE_BYTES * 3) return unknown("inline map exceeds byte limit");
      if (/[^\x21-\x7e]/.test(payload)) return unknown("expected percent-encoded UTF-8");
      text = decodeURIComponent(payload);
      if (Buffer.byteLength(text) > MAX_INLINE_BYTES) return unknown("inline map exceeds byte limit");
    }
  } catch {
    return unknown("invalid inline map encoding");
  }
  const info = parseSourceMapInfo(text.replace(/^\uFEFF/, ""));
  if (!info.isSourceMap || info.error) return unknown(info.error || "unrecognized source map");
  return {
    status: "inspected",
    sources: info.sources,
    sources_content_entries: info.sourcesContentEntries,
    sources_content_bytes: info.sourcesContentBytes,
    error: null
  };
}

export function parseSourceMapInfo(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return {
      parsed: false,
      isSourceMap: false,
      sources: 0,
      sourcesContentEntries: 0,
      sourcesContentBytes: 0,
      error: "not valid JSON"
    };
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {
      parsed: true,
      isSourceMap: false,
      sources: 0,
      sourcesContentEntries: 0,
      sourcesContentBytes: 0,
      error: "JSON value is not a source map object"
    };
  }
  let isMap = false;
  let sources = 0;
  let contentEntries = 0;
  let contentBytes = 0;
  let incomplete = false;
  const visit = (obj, depth) => {
    if (!obj || typeof obj !== "object" || Array.isArray(obj) || depth > 2) {
      incomplete = true;
      return;
    }
    if (obj.sections !== undefined && !Array.isArray(obj.sections)) incomplete = true;
    if (Array.isArray(obj.sections)) {
      if (obj.sourcesContent !== undefined || !obj.sections.length) incomplete = true;
      isMap = true;
      if (obj.sections.length > 1000) incomplete = true;
      for (const section of obj.sections.slice(0, 1000)) {
        visit(section?.map, depth + 1);
      }
      return;
    }
    if (typeof obj.mappings !== "string" && !Array.isArray(obj.sourcesContent)) incomplete = true;
    if (obj.sourcesContent != null && !Array.isArray(obj.sourcesContent)) incomplete = true;
    if (Array.isArray(obj.sources)) sources += obj.sources.length;
    if (typeof obj.mappings === "string") isMap = true;
    if (Array.isArray(obj.sourcesContent)) {
      isMap = true;
      for (const item of obj.sourcesContent) {
        if (typeof item === "string") {
          contentEntries += 1;
          contentBytes += Buffer.byteLength(item, "utf8");
        } else if (item !== null) incomplete = true;
      }
    }
  };
  visit(value, 0);
  if (!isMap) {
    return {
      parsed: true,
      isSourceMap: false,
      sources: 0,
      sourcesContentEntries: 0,
      sourcesContentBytes: 0,
      error: "JSON object is not a source map"
    };
  }
  return {
    parsed: true,
    isSourceMap: true,
    sources,
    sourcesContentEntries: contentEntries,
    sourcesContentBytes: contentBytes,
    error: incomplete ? "incomplete source map metadata" : null
  };
}

export function classifyBundle(text, bytes = Buffer.byteLength(text, "utf8")) {
  if (bytes === 0) {
    return { classification: "empty", lines: 0, max_line_length: 0, whitespace_ratio: 0 };
  }
  const lines = text.split(/\r\n|\n|\r/);
  if (lines.length > 0 && lines[lines.length - 1] === "" && /(?:\r\n|\n|\r)$/.test(text)) lines.pop();
  let maxLineLength = 0;
  for (const line of lines) {
    if (line.length > maxLineLength) maxLineLength = line.length;
  }
  const whitespace = (text.match(/\s/g) || []).length;
  const ratio = Number((whitespace / Math.max(1, text.length)).toFixed(4));
  return {
    classification: maxLineLength >= 500 ? "minified" : "readable",
    lines: lines.length,
    max_line_length: maxLineLength,
    whitespace_ratio: ratio
  };
}

function readHtmlAttr(attrs, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const match = attrs.match(re);
  if (!match) return null;
  return match[1] ?? match[2] ?? match[3] ?? "";
}

function isTagBoundary(ch) {
  return ch === "" || ch === ">" || ch === "/" || /\s/.test(ch);
}

function hasHtmlAttr(attrs, name) {
  const re = new RegExp(`(?:^|[\\s/])${name}(?=\\s|=|/|$)`, "i");
  return re.test(attrs);
}

function isRemoteUrl(value) {
  return /^(?:https?:)?\/\//i.test(String(value || "").trim());
}

function isWeakCsp(content) {
  const lower = String(content || "").toLowerCase();
  return (
    /(?:^|[;\s])'unsafe-inline'/.test(lower) ||
    /(?:^|[;\s])'unsafe-eval'/.test(lower) ||
    /(?:^|[;\s])\*(?=$|[;\s])/.test(lower)
  );
}

export function analyzeHtml(text) {
  const lower = text.toLowerCase();
  let scriptTags = 0;
  let externalScripts = 0;
  let externalWithoutIntegrity = 0;
  let externalScriptsMissingCrossorigin = 0;
  let inlineScripts = 0;
  let cursor = 0;
  while (scriptTags < 500) {
    const idx = lower.indexOf("<script", cursor);
    if (idx === -1) break;
    if (!isTagBoundary(lower[idx + 7] || "")) {
      cursor = idx + 7;
      continue;
    }
    const gt = text.indexOf(">", idx + 7);
    if (gt === -1) break;
    const attrs = text.slice(idx + 7, gt);
    const close = lower.indexOf("</script", gt + 1);
    if (close === -1) break;
    const body = text.slice(gt + 1, close);
    const closeGt = text.indexOf(">", close + 8);
    cursor = closeGt === -1 ? lower.length : closeGt + 1;
    scriptTags += 1;
    const src = readHtmlAttr(attrs, "src");
    const integrity = readHtmlAttr(attrs, "integrity");
    if (src && isRemoteUrl(src)) {
      externalScripts += 1;
      if (!integrity || !integrity.trim()) {
        externalWithoutIntegrity += 1;
      } else if (!hasHtmlAttr(attrs, "crossorigin")) {
        externalScriptsMissingCrossorigin += 1;
      }
    } else if (!src && body.trim().length > 0) {
      inlineScripts += 1;
    }
  }
  let linkTags = 0;
  let externalLinks = 0;
  let externalLinksWithoutIntegrity = 0;
  let externalLinksMissingCrossorigin = 0;
  cursor = 0;
  while (linkTags < 500) {
    const idx = lower.indexOf("<link", cursor);
    if (idx === -1) break;
    if (!isTagBoundary(lower[idx + 5] || "")) {
      cursor = idx + 5;
      continue;
    }
    const gt = text.indexOf(">", idx + 5);
    if (gt === -1) break;
    cursor = gt + 1;
    linkTags += 1;
    const attrs = text.slice(idx + 5, gt);
    const rel = readHtmlAttr(attrs, "rel");
    const relTokens = rel ? rel.trim().toLowerCase().split(/\s+/) : [];
    const sriApplicable = relTokens.some(
      (token) => token === "stylesheet" || token === "preload" || token === "modulepreload"
    );
    if (!sriApplicable) continue;
    const href = readHtmlAttr(attrs, "href");
    if (!href || !isRemoteUrl(href)) continue;
    externalLinks += 1;
    const integrity = readHtmlAttr(attrs, "integrity");
    if (!integrity || !integrity.trim()) {
      externalLinksWithoutIntegrity += 1;
    } else if (!hasHtmlAttr(attrs, "crossorigin")) {
      externalLinksMissingCrossorigin += 1;
    }
  }
  let cspMetaPresent = false;
  let cspMetaWeak = false;
  let metaCount = 0;
  cursor = 0;
  while (metaCount < 200) {
    const idx = lower.indexOf("<meta", cursor);
    if (idx === -1) break;
    if (!isTagBoundary(lower[idx + 5] || "")) {
      cursor = idx + 5;
      continue;
    }
    const gt = text.indexOf(">", idx + 5);
    if (gt === -1) break;
    cursor = gt + 1;
    metaCount += 1;
    const attrs = text.slice(idx + 5, gt);
    const httpEquiv = readHtmlAttr(attrs, "http-equiv");
    const content = readHtmlAttr(attrs, "content");
    if (
      httpEquiv &&
      httpEquiv.trim().toLowerCase() === "content-security-policy" &&
      content &&
      content.trim().length > 0
    ) {
      cspMetaPresent = true;
      cspMetaWeak = isWeakCsp(content);
      break;
    }
  }
  return {
    script_tags: scriptTags,
    external_scripts: externalScripts,
    external_without_integrity: externalWithoutIntegrity,
    external_scripts_missing_crossorigin: externalScriptsMissingCrossorigin,
    inline_scripts: inlineScripts,
    link_tags: linkTags,
    external_links: externalLinks,
    external_links_without_integrity: externalLinksWithoutIntegrity,
    external_links_missing_crossorigin: externalLinksMissingCrossorigin,
    csp_meta_present: cspMetaPresent,
    csp_meta_weak: cspMetaWeak
  };
}

export function detectArchitectureSignals(text) {
  const signals = [];
  for (const pattern of ARCH_PATTERNS) {
    if (pattern.re.test(text)) signals.push(pattern.key);
  }
  const strong = signals.filter((key) => key !== "seat-limit-decision");
  return { triggered: strong.length > 0, signals };
}

function findDevContentMarkers(text) {
  return DEV_MARKERS.filter((marker) => marker.re.test(text)).map((marker) => marker.label);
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

function addPathFindings(findingPath, entry, size, findings) {
  if (isShippedSourceEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-WEB-003",
        "high",
        "Web source file shipped in release",
        "source-exposure",
        findingPath,
        `File matches shipped web-source policy (${size}-byte file). Shipped TypeScript/JSX/component/style sources reveal implementation details and business rules.`,
        "Exclude .ts/.tsx/.jsx/.vue/.svelte/.scss/.less sources from the web release directory; ship compiled/minified browser assets only and keep sources in the private repository."
      )
    );
  }

  const devConfig = devConfigInfo(entry);
  if (devConfig) {
    const titles = {
      env: "Environment/configuration file (.env) shipped",
      "dev-config": "Development configuration shipped",
      "vcs-metadata": "VCS metadata file (.git*) shipped"
    };
    const kindLabel = {
      env: ".env policy",
      "dev-config": "development configuration policy",
      "vcs-metadata": ".git* metadata policy"
    };
    findings.push(
      makeFinding(
        "NREA-WEB-004",
        devConfig.severity,
        titles[devConfig.kind],
        "config-exposure",
        findingPath,
        `Entry matches ${kindLabel[devConfig.kind]} (${size}-byte file). Environment files, dev configs and VCS metadata can leak endpoints, flags, ignore rules or credentials.`,
        "Remove .env, dev/test configs and .git* files from the web release directory; ship only production runtime configuration with no secrets."
      )
    );
  }

  if (isInternalDocEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-WEB-005",
        "medium",
        "Internal documentation or README shipped in release",
        "documentation-exposure",
        findingPath,
        `Internal notes/documentation/README present (${size}-byte file); design notes and READMEs reveal business rules and architecture to human and AI analysts.`,
        "Keep internal notes and README files in the private repository and exclude them from the web release directory."
      )
    );
  }

  if (isTestEntry(entry)) {
    findings.push(
      makeFinding(
        "NREA-WEB-006",
        "medium",
        "Test or spec file shipped in release",
        "test-exposure",
        findingPath,
        `File matches shipped-test policy (tests/spec path or *.test.*/*.spec.* name, ${size}-byte file). Tests reveal expected behavior and fixtures.`,
        "Exclude tests, specs, mocks and test configuration from the web release directory."
      )
    );
  }
}

function addDevMarkerFinding(findingPath, size, labels, findings) {
  if (labels.length === 0) return;
  findings.push(
    makeFinding(
      "NREA-WEB-007",
      "medium",
      "Development build or HMR markers shipped",
      "development-build-exposure",
      findingPath,
      `Development build/HMR marker(s) observed: ${labels.join(", ")} (${size}-byte file). Development builds and HMR clients expose warnings, internals and debugging hooks.`,
      "Build the production bundle with development mode and HMR/dev-server clients disabled; verify the release index and vendor bundles contain production builds only."
    )
  );
}

function makeSecretFinding(findingPath, matches) {
  let severity = "high";
  for (const match of matches) {
    if (SEVERITY_RANK[match.severity] > SEVERITY_RANK[severity]) severity = match.severity;
  }
  const labels = matches.map((match) => match.label).join(", ");
  return makeFinding(
    "NREA-WEB-008",
    severity,
    "Possible private key or credential pattern embedded in shipped web file",
    "secret-exposure",
    findingPath,
    `Embedded credential pattern matched in extracted text (value redacted): ${labels}.`,
    "Remove the key/credential from the web release, rotate it immediately, and move authoritative logic and secrets to a server you control. Public web bundles are readable by every visitor."
  );
}

function makeDemoFinding(findingPath) {
  return makeFinding(
    "NREA-WEB-015",
    "info",
    "Synthetic placeholder marker observed in shipped web file",
    "fixture-verification",
    findingPath,
    "Known synthetic placeholder marker observed in extracted text; placeholder only, not a credential.",
    "Informational only: this marker verifies bounded text extraction on the NREA synthetic web fixture."
  );
}

function makeSourceMapFinding(findingPath, size, info, skipReason) {
  const remediation =
    "Do not ship .map files in the web release directory; upload source maps privately to access-controlled error monitoring (or keep them internal for debugging).";
  if (!info) {
    return makeFinding(
      "NREA-WEB-001",
      "medium",
      "Source map file shipped (not inspected)",
      "source-map-exposure",
      findingPath,
      `Source map file present (${size}-byte) but was not inspected (${skipReason}); embedded sourcesContent was not checked.`,
      remediation
    );
  }
  if (info.isSourceMap && info.sourcesContentEntries > 0) {
    return makeFinding(
      "NREA-WEB-001",
      "high",
      "Source map exposes embedded original source (sourcesContent)",
      "source-map-exposure",
      findingPath,
      `Source map embeds sourcesContent: ${info.sourcesContentEntries} embedded source entr${
        info.sourcesContentEntries === 1 ? "y" : "ies"
      } (${info.sourcesContentBytes} bytes) across ${info.sources} source reference(s) (${size}-byte map). Source content was not copied into this report.`,
      remediation
    );
  }
  if (info.isSourceMap && !info.error) {
    return makeFinding(
      "NREA-WEB-001",
      "medium",
      "Source map file shipped",
      "source-map-exposure",
      findingPath,
      `Source map file present (${size}-byte, parsed JSON with ${info.sources} source reference(s)); no embedded sourcesContent detected within inspection bounds.`,
      remediation
    );
  }
  return makeFinding(
    "NREA-WEB-001",
    "medium",
    "Source map file shipped",
    "source-map-exposure",
    findingPath,
    `Source map file present (${size}-byte); not parsed as a standard JSON source map within inspection bounds (${info.error || "unrecognized format"}).`,
    remediation
  );
}

function makeSourceMapRefFinding(findingPath, urlTypes) {
  const severity = urlTypes.includes("data-uri") ? "high" : "medium";
  const title =
    severity === "high"
      ? "Inline data-URI source map reference in shipped code"
      : "Source map reference comment in shipped code";
  return makeFinding(
    "NREA-WEB-002",
    severity,
    title,
    "source-map-reference",
    findingPath,
    `sourceMappingURL comment present (type: ${urlTypes.join(", ")}; URL not echoed). Local, remote and inline map references expose build/debug paths and encourage source retrieval.`,
    "Remove sourceMappingURL comments from production bundles and configure the bundler not to emit them; upload maps privately to error monitoring instead."
  );
}

function addHtmlFindings(findingPath, info, findings) {
  if (info.external_without_integrity > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-009",
        "low",
        "External script referenced without Subresource Integrity (advisory)",
        "html-integrity-advisory",
        findingPath,
        `${info.external_without_integrity} external script tag(s) reference remote scripts without a non-empty integrity attribute (${info.external_scripts} external script tag(s) total).`,
        "Add Subresource Integrity (integrity + crossorigin) to third-party script tags, pin versions, or self-host reviewed assets; SRI protects only pinned external resources."
      )
    );
  }
  if (info.external_links_without_integrity > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-017",
        "low",
        "External stylesheet or preload link referenced without Subresource Integrity (advisory)",
        "html-integrity-advisory",
        findingPath,
        `${info.external_links_without_integrity} external link tag(s) reference remote stylesheet/preload resources without a non-empty integrity attribute (${info.external_links} external link tag(s) total).`,
        "Add Subresource Integrity (integrity + crossorigin) to pinned third-party stylesheet/preload/modulepreload links, or self-host reviewed assets; SRI protects only pinned external resources."
      )
    );
  }
  const sriMissingCrossorigin =
    info.external_scripts_missing_crossorigin + info.external_links_missing_crossorigin;
  if (sriMissingCrossorigin > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-018",
        "low",
        "Subresource Integrity attribute present without crossorigin (advisory)",
        "html-integrity-advisory",
        findingPath,
        `${sriMissingCrossorigin} external tag(s) include an integrity attribute without a crossorigin attribute (${info.external_scripts_missing_crossorigin} script(s), ${info.external_links_missing_crossorigin} link(s)). Cross-origin SRI is only enforced when the request uses CORS.`,
        "Add crossorigin=\"anonymous\" (or use-credentials when required) alongside integrity on cross-origin script/link tags, and verify the CDN sends Access-Control-Allow-Origin."
      )
    );
  }
  if (!info.csp_meta_present) {
    findings.push(
      makeFinding(
        "NREA-WEB-010",
        "low",
        "Content-Security-Policy meta tag not found in HTML (advisory)",
        "html-csp-advisory",
        findingPath,
        "HTML document has no Content-Security-Policy meta tag (advisory static check; HTTP response headers were not inspected).",
        "Serve a restrictive Content-Security-Policy header (preferred) or meta tag, and add companion security headers (HSTS, X-Content-Type-Options: nosniff, Referrer-Policy, frame-ancestors via CSP header); avoid inline scripts or use nonces/hashes and validate the policy in a real browser."
      )
    );
  } else if (info.csp_meta_weak) {
    findings.push(
      makeFinding(
        "NREA-WEB-019",
        "low",
        "Content-Security-Policy meta tag contains weak directives (advisory)",
        "html-csp-advisory",
        findingPath,
        "Content-Security-Policy meta tag contains weak source tokens (unsafe-inline, unsafe-eval or wildcard *); static heuristic, HTTP response headers were not inspected and policy content is not echoed.",
        "Remove 'unsafe-inline'/'unsafe-eval' and wildcard sources; prefer a strict CSP response header with nonces/hashes, and validate the policy in a real browser. Meta CSP cannot enforce frame-ancestors or sandbox directives."
      )
    );
  }
  if (info.inline_scripts > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-011",
        "info",
        "Inline script block present in HTML (advisory)",
        "html-inline-script-advisory",
        findingPath,
        `${info.inline_scripts} inline script block(s) present in the HTML document (advisory; script content not copied into this report).`,
        "Prefer external scripts or authorize inline scripts with CSP nonces/hashes; inline scripts complicate CSP and can hide bundled logic in HTML."
      )
    );
  }
}

function addBundleContentFindings(findingPath, bundle, findings) {
  if (bundle.dynamic_code_calls > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-012",
        "info",
        "Dynamic code evaluation construct present (eval / new Function) (advisory)",
        "dynamic-code-advisory",
        findingPath,
        `${bundle.dynamic_code_calls} occurrence(s) matching eval( or new Function( found (static heuristic; code was not executed).`,
        "Avoid eval()/new Function() in production bundles where possible, and use a strict Content-Security-Policy that disallows unsafe-eval."
      )
    );
  }
  if (bundle.debugger_statements > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-013",
        "low",
        "debugger statement present in shipped JavaScript",
        "debug-artifact-exposure",
        findingPath,
        `${bundle.debugger_statements} debugger statement(s) matched in the bundle.`,
        "Strip debugger statements in the production build/minification pipeline."
      )
    );
  }
  if (bundle.todo_comments > 0) {
    findings.push(
      makeFinding(
        "NREA-WEB-014",
        "low",
        "Internal TODO/FIXME-style comment present in shipped JavaScript",
        "comment-exposure",
        findingPath,
        `${bundle.todo_comments} comment(s) matching internal note markers (TODO/FIXME/HACK/XXX/INTERNAL) found; comment text was not copied into this report.`,
        "Strip comments in the production build/minification pipeline and keep internal notes in the private repository."
      )
    );
  }
  if (bundle.bytes >= LARGE_BUNDLE_ADVISORY_BYTES) {
    findings.push(
      makeFinding(
        "NREA-WEB-020",
        "info",
        "Large JavaScript bundle shipped (size and obfuscation-cost advisory)",
        "bundle-size-advisory",
        findingPath,
        `JavaScript bundle is ${bundle.bytes} bytes (~${Math.round(bundle.bytes / 1024)} KiB; size bucket: ${bundle.size_bucket}; heuristic obfuscation-cost tier: ${bundle.obfuscation_cost_tier}; ${bundle.lines} line(s), longest line ${bundle.max_line_length}).`,
        "Split code, tree-shake unused dependencies and strip dev/source content; serve compressed assets. Obfuscation increases bundle size and parse/run cost and is friction, not secrecy; keep authoritative logic and secrets server-side."
      )
    );
  }
}

function addArchitectureFinding(findingPath, signals, findings) {
  findings.push(
    makeFinding(
      "NREA-WEB-ARCH-001",
      "low",
      "Possible client-side pricing, entitlement or license logic (advisory)",
      "architecture-advisory",
      findingPath,
      `Client-side JavaScript matches static architecture heuristic signal(s): ${signals.join(", ")}. Heuristic pattern match, not semantic proof; source snippets and values were not copied into this report.`,
      "Move authoritative pricing, discount, entitlement, seat and license decisions to a server you control; treat client checks as UX hints and tamper evidence only, not as trust."
    )
  );
}

function processFile({
  abs,
  entry,
  size,
  limits,
  files,
  findings,
  notes,
  bundles,
  sourceMaps,
  inlineMaps,
  htmlPages,
  isSingleBundle
}) {
  const js = isJavaScriptEntry(entry);
  const map = isSourceMapEntry(entry);
  const html = isHtmlEntry(entry);
  const css = isCssEntry(entry);
  if (js) files.js_files_found += 1;
  if (map) files.source_maps_found += 1;

  addPathFindings(entry, entry, size, findings);
  const devLabels = [];
  if (isDevBuildPath(entry)) devLabels.push("development bundle filename");

  const emitUninspectedBundle = (reason, status) => {
    const sizeInfo = bundleSizeReport(size);
    bundles.push({
      path: entry,
      bytes: size,
      sha256: null,
      status,
      error: reason,
      classification: null,
      lines: 0,
      max_line_length: 0,
      whitespace_ratio: 0,
      size_bucket: sizeInfo.size_bucket,
      obfuscation_cost_tier: sizeInfo.obfuscation_cost_tier,
      source_mapping_url_types: [],
      dynamic_code_calls: 0,
      debugger_statements: 0,
      todo_comments: 0
    });
    const failClosed = isSingleBundle || reason === "binary data" || reason === "read error";
    if (failClosed) {
      notes.push(`JavaScript bundle could not be audited: ${entry} (${reason})`);
      findings.push(
        makeFinding(
          "NREA-WEB-016",
          "high",
          "JavaScript bundle could not be audited",
          "audit-coverage",
          entry,
          `Bundle was not audited: ${reason}. The bundle is not claimed clean.`,
          "Re-run the audit with sufficient --max-text-* bounds on a text JavaScript bundle, or inspect the bundle build output directly."
        )
      );
    }
  };

  const skipText = (reason, status) => {
    if (map) {
      sourceMaps.push({
        path: entry,
        bytes: size,
        sha256: null,
        inspected: false,
        parsed: false,
        is_source_map: false,
        sources: 0,
        sources_content_entries: 0,
        sources_content_bytes: 0,
        error: reason
      });
      findings.push(makeSourceMapFinding(entry, size, null, reason));
      notes.push(`source map was not inspected (${reason}): ${entry}`);
    }
    if (js) emitUninspectedBundle(reason, status);
    addDevMarkerFinding(entry, size, devLabels, findings);
  };

  if (!isTextLikeEntry(entry)) {
    addDevMarkerFinding(entry, size, devLabels, findings);
    return;
  }

  if (size > limits.maxTextBytes) {
    files.text.skipped_size_limit += 1;
    skipText(`size exceeds maxTextBytes (${limits.maxTextBytes})`, isSingleBundle ? "uninspected" : "skipped");
    return;
  }
  if (files.text.files_scanned >= limits.maxTextFiles) {
    files.text.skipped_file_budget += 1;
    skipText(`maxTextFiles budget reached (${limits.maxTextFiles})`, isSingleBundle ? "uninspected" : "skipped");
    return;
  }
  if (files.text.bytes_scanned + size > limits.maxTotalTextBytes) {
    files.text.skipped_byte_budget += 1;
    skipText(`maxTotalTextBytes budget reached (${limits.maxTotalTextBytes})`, isSingleBundle ? "uninspected" : "skipped");
    return;
  }

  let buffer;
  try {
    buffer = readFileSync(abs);
  } catch {
    files.text.skipped_read_error += 1;
    skipText("read error", "uninspected");
    return;
  }
  if (buffer.length > limits.maxTextBytes) {
    files.text.skipped_size_limit += 1;
    skipText(`size exceeds maxTextBytes (${limits.maxTextBytes})`, isSingleBundle ? "uninspected" : "skipped");
    return;
  }
  if (buffer.includes(0)) {
    files.text.skipped_binary += 1;
    skipText("binary data", "uninspected");
    return;
  }

  files.text.files_scanned += 1;
  files.text.bytes_scanned += buffer.length;
  const sha256 = createHash("sha256").update(buffer).digest("hex");
  const text = buffer.toString("utf8");

  if (map) {
    files.source_maps_inspected += 1;
    const info = parseSourceMapInfo(text);
    sourceMaps.push({
      path: entry,
      bytes: buffer.length,
      sha256,
      inspected: true,
      parsed: info.parsed,
      is_source_map: info.isSourceMap,
      sources: info.sources,
      sources_content_entries: info.sourcesContentEntries,
      sources_content_bytes: info.sourcesContentBytes,
      error: info.error
    });
    findings.push(makeSourceMapFinding(entry, buffer.length, info, null));
  }

  if (html) {
    files.html_files_scanned += 1;
    const info = analyzeHtml(text);
    htmlPages.push({ path: entry, bytes: buffer.length, sha256, ...info });
    addHtmlFindings(entry, info, findings);
  }

  if (js || html) {
    for (const label of findDevContentMarkers(text)) {
      if (!devLabels.includes(label)) devLabels.push(label);
    }
  }

  let urlTypes = [];
  if (js || css) {
    const refs = sourceMapReferences(text);
    urlTypes = refs.types;
    for (const [index, raw] of refs.inline.entries()) {
      inlineMaps.push({ path: entry, index, ...inspectInlineMap(raw) });
    }
    if (refs.skipped) notes.push(`inline map limit: skipped ${refs.skipped} in ${entry}`);
    if (urlTypes.length > 0) findings.push(makeSourceMapRefFinding(entry, urlTypes));
  }

  if (js) {
    files.js_files_scanned += 1;
    files.js_bytes_scanned += buffer.length;
    const shape = classifyBundle(text, buffer.length);
    if (shape.classification === "minified") files.bundles_minified += 1;
    else if (shape.classification === "readable") files.bundles_readable += 1;
    const sizeInfo = bundleSizeReport(buffer.length);
    const bundle = {
      path: entry,
      bytes: buffer.length,
      sha256,
      status: "inspected",
      error: null,
      classification: shape.classification,
      lines: shape.lines,
      max_line_length: shape.max_line_length,
      whitespace_ratio: shape.whitespace_ratio,
      size_bucket: sizeInfo.size_bucket,
      obfuscation_cost_tier: sizeInfo.obfuscation_cost_tier,
      source_mapping_url_types: urlTypes,
      dynamic_code_calls:
        countMatches(text, /\beval\s*\(/g) + countMatches(text, /\bnew\s+Function\s*\(/g),
      debugger_statements: countMatches(text, /\bdebugger\b(?:\s*;)?/g),
      todo_comments: countInternalComments(text)
    };
    bundles.push(bundle);
    addBundleContentFindings(entry, bundle, findings);
    const architecture = detectArchitectureSignals(text);
    if (architecture.triggered) addArchitectureFinding(entry, architecture.signals, findings);
  }

  const contentMatches = scanTextContent(text);
  if (contentMatches.length > 0) findings.push(makeSecretFinding(entry, contentMatches));
  if (DEMO_MARKER_RE.test(text)) findings.push(makeDemoFinding(entry));

  addDevMarkerFinding(entry, size, devLabels, findings);
}

// ---------------------------------------------------------------------------
// Report, CLI
// ---------------------------------------------------------------------------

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

export async function scanRelease(targetInput, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const target = path.resolve(targetInput);
  if (!existsSync(target)) throw new Error(`target not found: ${targetInput}`);
  const targetStat = statSync(target);
  if (!targetStat.isDirectory() && !targetStat.isFile()) {
    throw new Error("target must be a release directory or a .js bundle file");
  }

  const files = {
    files_found: 0,
    files_scanned: 0,
    files_truncated: false,
    js_files_found: 0,
    js_files_scanned: 0,
    js_bytes_scanned: 0,
    source_maps_found: 0,
    source_maps_inspected: 0,
    html_files_scanned: 0,
    bundles_minified: 0,
    bundles_readable: 0,
    text: emptyTextStats()
  };
  const findings = [];
  const notes = [];
  const bundles = [];
  const sourceMaps = [];
  const inlineMaps = [];
  const htmlPages = [];
  let targetKind;

  if (targetStat.isDirectory()) {
    targetKind = "release-directory";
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
            findings,
            notes,
            bundles,
            sourceMaps,
            inlineMaps,
            htmlPages,
            isSingleBundle: false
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
    if (files.js_files_found === 0) notes.push("no JavaScript bundles found under target");
  } else {
    if (!/\.(?:js|mjs|cjs)$/i.test(target)) {
      throw new Error("target must be a release directory or a .js bundle file");
    }
    targetKind = "js-bundle";
    files.files_found = 1;
    files.files_scanned = 1;
    const entry = normalizeEntry(path.basename(target));
    processFile({
      abs: target,
      entry,
      size: targetStat.size,
      limits,
      files,
      findings,
      notes,
      bundles,
      sourceMaps,
      inlineMaps,
      htmlPages,
      isSingleBundle: true
    });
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
        `read_error=${text.skipped_read_error})`
    );
  }

  findings.sort(
    (a, b) => a.path.localeCompare(b.path, "en") || a.rule_id.localeCompare(b.rule_id, "en")
  );

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: normalizeEntry(path.basename(target)),
    target_kind: targetKind,
    limits: { ...limits },
    files,
    bundles,
    source_maps: sourceMaps,
    inline_source_maps: inlineMaps,
    html: htmlPages,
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
    process.stderr.write(`scan-web: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-web: missing <release-dir|bundle.js>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-web: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
    );
    return 2;
  }

  try {
    const report = await scanRelease(opts.target, { limits: opts.limits });
    if (opts.json) {
      const outPath = path.resolve(opts.json);
      mkdirSync(path.dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    }

    const s = report.summary;
    process.stdout.write(
      `web-release-adapter (experimental): ${report.files.files_scanned} file(s), ` +
        `${report.files.js_files_scanned} JS bundle(s) (${report.files.bundles_minified} minified, ` +
        `${report.files.bundles_readable} readable), ` +
        `${report.files.source_maps_inspected}/${report.files.source_maps_found} source map(s) inspected, ` +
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
        `web-release-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`web-release-adapter: ${err.message}\n`);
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
