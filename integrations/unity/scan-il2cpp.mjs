#!/usr/bin/env node
// NREA optional Unity IL2CPP metadata auditing adapter (experimental).
//
// Scans a Unity IL2CPP release directory (or a single global-metadata.dat) and
// reports bounded, metadata-only facts about global-metadata.dat and the player
// layout. Nothing is extracted, decompiled, disassembled, executed or rewritten,
// and no native binary (GameAssembly*/UnityPlayer*/UnityFramework) is opened or
// parsed.
//
// Format facts were derived from public documentation and public format
// descriptions (no third-party code is vendored or imported):
// - Perfare/Il2CppDumper, Il2CppDumper/Il2Cpp/Metadata.cs and MetadataClass.cs:
//   https://github.com/Perfare/Il2CppDumper
// - djkaty/Il2CppInspector, Il2CppInspector.Common/IL2CPP/Il2CppConstants.cs
//   (MetadataSignature = 0xFAB11BAF) and Metadata.cs:
//   https://github.com/djkaty/Il2CppInspector
// - Unity Manual, "IL2CPP scripting back end" (Unity 6):
//   https://docs.unity3d.com/6000.0/Documentation/Manual/il2cpp.html
//
// NOTE ON MAGIC: public format sources (Il2CppDumper Metadata.cs and
// Il2CppInspector Il2CppConstants.cs, accessed 2026-12-16) both use the
// little-endian header sanity/magic value 0xFAB11BAF (bytes AF 1B B1 FA) for
// global-metadata.dat, not 0xAF1B88CA. This adapter verifies 0xFAB11BAF.
//
// Full global-metadata.dat parsing supports versions 27, 29 and 31 (shared
// 64-word/256-byte header layout). Version 108 (Unity 6000.6.11f1) is observed
// partially: 500-byte header with 41 offset/size/count sections, bounded string
// table, string-literal offset/data sample and image-name observation, with
// partial_version:true/complete:false. Older/newer versions (for example 24,
// 30, 32+ or 112) are unsupported and fail closed (NREA-IL2CPP-004), never
// silently clean. Metadata with a missing magic (which may be corrupt, truncated
// or modified/encrypted by third-party tooling) also fails closed; no decryption
// is attempted.
//
// Bounds: metadata files larger than --max-metadata-bytes (default 512 MiB) are
// not hashed or opened. Only the 256-byte header, a bounded string table
// (--max-string-table-bytes, default 4 MiB; --max-strings entries, default
// 100000), a bounded string-literal table and bounded string-literal data
// (4 MiB each) and a bounded image-definition table (--max-images) are read.
// Other definition tables are bounds-checked from the header but not parsed.
// Directory traversal is bounded by --max-search-depth and
// --max-entries-visited. Exceeding a bound fails closed (NREA-IL2CPP-004 or
// NREA-IL2CPP-008).
//
// Privacy: reports contain relative, sanitized paths only. String-table samples
// are limited to identifier-like names; string-literal samples are capped,
// truncated and redacted when they look path-like, email-like or secret-like.
// The sample redaction is a best-effort heuristic, not a secret scanner.
//
// Usage:
//   node integrations/unity/scan-il2cpp.mjs <dir|global-metadata.dat> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import {
  closeSync,
  createReadStream,
  existsSync,
  mkdirSync,
  openSync,
  readSync,
  readdirSync,
  statSync,
  writeFileSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const ADAPTER_NAME = "nrea-unity-il2cpp-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const IL2CPP_METADATA_MAGIC = 0xfab11baf;
export const SUPPORTED_METADATA_VERSIONS = Object.freeze([27, 29, 31]);
export const PARTIAL_METADATA_VERSIONS = Object.freeze([108]);
export const METADATA_HEADER_SIZE = 256;
export const V108_HEADER_SIZE = 500;
export const V108_SECTION_ENTRY_SIZE = 12;
export const V108_SECTION_NAMES = Object.freeze([
  "string_literal_table",
  "string_literal_data",
  "string_table",
  "events",
  "properties",
  "methods",
  "parameter_default_values",
  "field_default_values",
  "field_and_parameter_default_value_data",
  "field_marshaled_sizes",
  "parameters",
  "fields",
  "generic_parameters",
  "generic_parameter_constraints",
  "generic_containers",
  "nested_types",
  "interfaces",
  "vtable_methods",
  "interface_offsets",
  "type_definitions",
  "type_inline_arrays",
  "images",
  "assemblies",
  "field_refs",
  "referenced_assemblies",
  "attribute_data",
  "attribute_data_ranges",
  "unresolved_virtual_call_parameter_types",
  "unresolved_virtual_call_parameter_ranges",
  "windows_runtime_type_names",
  "windows_runtime_strings",
  "exported_type_definitions",
  "method_specs_on_generic_type",
  "generic_method_specs_on_type",
  "method_specs",
  "generic_method_functions_definitions",
  "generic_method_functions_definitions_with_adjustor",
  "invoker_indices",
  "rgctx_ranges",
  "rgctx_values",
  "static_constructor_type_indices"
]);
export const UNSUPPORTED_HEADER_DIAGNOSTIC_BYTES = 256;
export const UNSUPPORTED_HEADER_DIAGNOSTIC_WORDS = 64;
export const IMAGE_DEFINITION_SIZE = 40;
export const STRING_LITERAL_ENTRY_SIZE = 8;

export const DEFAULT_LIMITS = Object.freeze({
  maxMetadataFiles: 8,
  maxSearchDepth: 8,
  maxEntriesVisited: 50000,
  maxMetadataBytes: 512 * 1024 * 1024,
  maxStringTableBytes: 4 * 1024 * 1024,
  maxStrings: 100000,
  maxStringLiteralTableBytes: 4 * 1024 * 1024,
  maxStringLiteralDataBytes: 4 * 1024 * 1024,
  maxStringLiterals: 100000,
  maxImages: 4096,
  maxTypeDefinitions: 100000,
  maxMethods: 200000,
  maxFields: 200000,
  maxDefinitionRecords: 500000,
  maxDefinitionSectionBytes: 32 * 1024 * 1024,
  maxReportedPaths: 16,
  maxIdentifierSamples: 8,
  maxLiteralSamples: 5,
  maxSampleLength: 80,
  maxLiteralReadBytes: 256
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

const USAGE = `Usage: node scan-il2cpp.mjs <dir|global-metadata.dat> [options]

Options:
  --json <file>                        Write the JSON report to this path
  --fail-on <level>                    info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-metadata-files <n>             Maximum global-metadata.dat files scanned (default: ${DEFAULT_LIMITS.maxMetadataFiles})
  --max-search-depth <n>               Directory recursion depth for discovery (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-entries-visited <n>            Maximum directory entries visited per walk (default: ${DEFAULT_LIMITS.maxEntriesVisited})
  --max-metadata-bytes <n>             Maximum metadata file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxMetadataBytes})
  --max-string-table-bytes <n>         Maximum metadata string table bytes read (default: ${DEFAULT_LIMITS.maxStringTableBytes})
  --max-strings <n>                    Maximum metadata string-table entries parsed (default: ${DEFAULT_LIMITS.maxStrings})
  --max-string-literal-table-bytes <n> Maximum string-literal table bytes read (default: ${DEFAULT_LIMITS.maxStringLiteralTableBytes})
  --max-string-literal-data-bytes <n>  Maximum string-literal data bytes declared/read (default: ${DEFAULT_LIMITS.maxStringLiteralDataBytes})
  --max-string-literals <n>            Maximum string-literal entries parsed (default: ${DEFAULT_LIMITS.maxStringLiterals})
  --max-images <n>                     Maximum image definitions parsed (default: ${DEFAULT_LIMITS.maxImages})
  --max-type-definitions <n>           Maximum version-108 type definition records parsed (default: ${DEFAULT_LIMITS.maxTypeDefinitions})
  --max-methods <n>                    Maximum version-108 method definition records parsed (default: ${DEFAULT_LIMITS.maxMethods})
  --max-fields <n>                     Maximum version-108 field definition records parsed (default: ${DEFAULT_LIMITS.maxFields})
  --max-definition-records <n>         Maximum version-108 records parsed from each additional table (default: ${DEFAULT_LIMITS.maxDefinitionRecords})
  --max-definition-section-bytes <n>   Maximum bytes read from each version-108 definition section (default: ${DEFAULT_LIMITS.maxDefinitionSectionBytes})
  --max-reported-paths <n>             Maximum path samples listed per layout (default: ${DEFAULT_LIMITS.maxReportedPaths})
  --max-identifier-samples <n>         Maximum identifier samples listed (default: ${DEFAULT_LIMITS.maxIdentifierSamples})
  --max-literal-samples <n>            Maximum string-literal samples listed (default: ${DEFAULT_LIMITS.maxLiteralSamples})
  -h, --help                           Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

export class Il2CppMetadataError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = "Il2CppMetadataError";
    this.details = details;
  }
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

function sanitizeLabel(raw, maxLength = 160) {
  const text = normalizeEntry(raw).replace(/\s+/g, " ").trim();
  if (text.length <= maxLength) return text;
  return `${text.slice(0, Math.max(1, maxLength - 3))}...`;
}

function sanitizeText(raw, maxLength = 200) {
  const text = String(raw)
    .replace(/[\x00-\x1f\x7f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return text.length > maxLength ? `${text.slice(0, Math.max(1, maxLength - 3))}...` : text;
}

function isSecretLike(text) {
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) return true;
  if (/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(text)) return true;
  if (/\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|xox[abprs])[_-][A-Za-z0-9_-]{8,}\b/i.test(text)) return true;
  if (/\bBearer\s+[A-Za-z0-9._~+/-]{16,}\b/i.test(text)) return true;
  if (/(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|credential|connection[_-]?string)/i.test(text)) {
    return true;
  }
  if (/\b(?:token|key|secret|password|passwd|credential|credentials|sig|signature|auth)\s*[:=]\s*\S+/i.test(text)) return true;
  if (/[?&](?:token|key|secret|password|passwd|sig|signature|auth|access_token|api_key)=[^&\s]+/i.test(text)) return true;
  if (/:\/\/[^/\s@]+@/.test(text)) return true;
  if (/[A-Za-z0-9+/=_-]{32,}/.test(text)) return true;
  return false;
}

function isPathLike(text) {
  if (/^[A-Za-z]:[\\/]/.test(text)) return true;
  if (/^\\\\/.test(text)) return true;
  if (/^\/\/[^/\s]+\//.test(text)) return true;
  if (/^\/[^\s]+/.test(text)) return true;
  if (/^(?:~[\\/]|file:\/\/)/.test(text)) return true;
  if (/(?:^|[\s"'=])(?:\/[A-Za-z0-9._-]+\/|[A-Za-z]:[\\/]|\\\\[A-Za-z0-9._-]+\\|\/\/[A-Za-z0-9._-]+\/|file:\/\/)/.test(text)) return true;
  return false;
}

function isEmailLike(text) {
  return /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.test(text);
}

export function sanitizeLiteral(raw, maxLength = DEFAULT_LIMITS.maxSampleLength) {
  const text = String(raw);
  if (isPathLike(text)) return { value: "[redacted-path]", redacted: true, truncated: false };
  if (isSecretLike(text)) return { value: "[redacted-secret-like]", redacted: true, truncated: false };
  if (isEmailLike(text)) return { value: "[redacted-email]", redacted: true, truncated: false };
  const clean = text
    .replace(/[\x00-\x1f\x7f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (clean.length > maxLength) {
    return {
      value: `${clean.slice(0, Math.max(1, maxLength - 3))}...`,
      redacted: false,
      truncated: true
    };
  }
  return { value: clean, redacted: false, truncated: false };
}

function isSafeIdentifier(text) {
  if (typeof text !== "string" || text.length === 0 || text.length > 64) return false;
  if (!/^[A-Za-z_][A-Za-z0-9_.+`]*$/.test(text)) return false;
  if (isPathLike(text) || isSecretLike(text) || isEmailLike(text)) return false;
  return true;
}

function sanitizeImageName(raw, maxLength = 96) {
  if (typeof raw !== "string" || raw.length === 0) return "[empty-identifier]";
  if (isPathLike(raw) || isSecretLike(raw) || isEmailLike(raw)) return "[redacted-identifier]";
  if (!/^[A-Za-z0-9_][A-Za-z0-9_.+`-]*$/.test(raw)) return "[unprintable-identifier]";
  return raw.length > maxLength ? `${raw.slice(0, maxLength - 3)}...` : raw;
}

export function sanitizeDefinitionName(raw, maxLength = 96) {
  if (typeof raw !== "string" || raw.length === 0) return "[empty-identifier]";
  if (isPathLike(raw) || isSecretLike(raw) || isEmailLike(raw) || /[\\/]/.test(raw)) {
    return "[redacted-identifier]";
  }
  if (/[\x00-\x1f\x7f\s]/.test(raw)) return "[unprintable-identifier]";
  if (!/^[\x20-\x7e\u00a0-\uffff]+$/.test(raw)) return "[unprintable-identifier]";
  return raw.length > maxLength ? `${raw.slice(0, maxLength - 3)}...` : raw;
}

function validateLimits(limits) {
  const positive = [
    "maxMetadataFiles",
    "maxEntriesVisited",
    "maxMetadataBytes",
    "maxStringTableBytes",
    "maxStrings",
    "maxStringLiteralTableBytes",
    "maxStringLiteralDataBytes",
    "maxStringLiterals",
    "maxImages",
    "maxTypeDefinitions",
    "maxMethods",
    "maxFields",
    "maxDefinitionRecords",
    "maxDefinitionSectionBytes",
    "maxReportedPaths",
    "maxIdentifierSamples",
    "maxLiteralSamples",
    "maxSampleLength",
    "maxLiteralReadBytes"
  ];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
  if (limits.maxSearchDepth > 16) throw new Error("limit maxSearchDepth must be at most 16");
  if (limits.maxMetadataFiles > 64) throw new Error("limit maxMetadataFiles must be at most 64");
  if (limits.maxReportedPaths > 256) throw new Error("limit maxReportedPaths must be at most 256");
  if (limits.maxIdentifierSamples > 64) throw new Error("limit maxIdentifierSamples must be at most 64");
  if (limits.maxLiteralSamples > 64) throw new Error("limit maxLiteralSamples must be at most 64");
  if (limits.maxSampleLength > 256) throw new Error("limit maxSampleLength must be at most 256");
  if (limits.maxLiteralReadBytes > 1024) throw new Error("limit maxLiteralReadBytes must be at most 1024");
  if (limits.maxStrings > 1000000) throw new Error("limit maxStrings must be at most 1000000");
  const maxSection = 64 * 1024 * 1024;
  for (const key of ["maxStringTableBytes", "maxStringLiteralTableBytes", "maxStringLiteralDataBytes", "maxDefinitionSectionBytes"]) {
    if (limits[key] > maxSection) throw new Error(`limit ${key} must be at most ${maxSection}`);
  }
  if (limits.maxTypeDefinitions > 500000) throw new Error("limit maxTypeDefinitions must be at most 500000");
  if (limits.maxMethods > 1000000) throw new Error("limit maxMethods must be at most 1000000");
  if (limits.maxFields > 1000000) throw new Error("limit maxFields must be at most 1000000");
  if (limits.maxDefinitionRecords > 2000000) throw new Error("limit maxDefinitionRecords must be at most 2000000");
  if (limits.maxMetadataBytes > 2 * 1024 * 1024 * 1024) {
    throw new Error("limit maxMetadataBytes must be at most 2147483648");
  }
}

function readExact(fd, offset, length) {
  if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
    throw new Il2CppMetadataError("read range is invalid", { reason: "corrupt" });
  }
  if (length === 0) return Buffer.alloc(0);
  const buf = Buffer.alloc(length);
  let read = 0;
  while (read < length) {
    const n = readSync(fd, buf, read, length - read, offset + read);
    if (n <= 0) break;
    read += n;
  }
  if (read !== length) {
    throw new Il2CppMetadataError("unexpected end of metadata file", { reason: "truncated" });
  }
  return buf;
}

// Header word pairs (offset word index, size word index) for versions 27, 29
// and 31. Each supported version has a 64-word (256-byte) header.
export function headerPairsForVersion(version) {
  if (!SUPPORTED_METADATA_VERSIONS.includes(version)) return null;
  const pairs = [
    ["string_literal_table", 2, 3],
    ["string_literal_data", 4, 5],
    ["string_table", 6, 7],
    ["events", 8, 9],
    ["properties", 10, 11],
    ["methods", 12, 13],
    ["parameter_default_values", 14, 15],
    ["field_default_values", 16, 17],
    ["field_and_parameter_default_value_data", 18, 19],
    ["field_marshaled_sizes", 20, 21],
    ["parameters", 22, 23],
    ["fields", 24, 25],
    ["generic_parameters", 26, 27],
    ["generic_parameter_constraints", 28, 29],
    ["generic_containers", 30, 31],
    ["nested_types", 32, 33],
    ["interfaces", 34, 35],
    ["vtable_methods", 36, 37],
    ["interface_offsets", 38, 39],
    ["type_definitions", 40, 41],
    ["images", 42, 43],
    ["assemblies", 44, 45],
    ["field_refs", 46, 47],
    ["referenced_assemblies", 48, 49]
  ];
  if (version === 27) {
    pairs.push(
      ["attributes_info", 50, 51],
      ["attribute_types", 52, 53],
      ["unresolved_virtual_call_parameter_types", 54, 55],
      ["unresolved_virtual_call_parameter_ranges", 56, 57],
      ["windows_runtime_type_names", 58, 59],
      ["windows_runtime_strings", 60, 61],
      ["exported_type_definitions", 62, 63]
    );
  } else {
    pairs.push(
      ["attribute_data", 50, 51],
      ["attribute_data_ranges", 52, 53],
      ["unresolved_virtual_call_parameter_types", 54, 55],
      ["unresolved_virtual_call_parameter_ranges", 56, 57],
      ["windows_runtime_type_names", 58, 59],
      ["windows_runtime_strings", 60, 61],
      ["exported_type_definitions", 62, 63]
    );
  }
  return pairs.map(([name, offsetWord, sizeWord]) => ({ name, offsetWord, sizeWord }));
}

function decodeUtf8Strict(buf, message) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    throw new Il2CppMetadataError(message, { reason: "corrupt" });
  }
}

// Exported for tests and fixture self-tests: parse the bounded header, string
// table, string-literal table/data (bounded) and image definitions (bounded).
// Throws Il2CppMetadataError on any structural problem (fail closed).

// Partial version-108 observation. Header layout facts follow the public
// Cpp2IL Il2CppGlobalMetadataHeader/Il2CppGlobalMetadataSectionHeader
// descriptions for metadata version 108 (magic+version prefix, 41 sections of
// 12-byte offset/size/count entries, 500-byte header). This decodes only the
// bounded header/section table, string table, string-literal offset table and
// bounded samples, and image name indexes. It does not decode type/method/
// field/attribute tables or native code, and is marked partial/unverified for
// full metadata layouts.
function indexWidthForCount(count) {
  if (count <= 255) return 1;
  if (count <= 65535) return 2;
  return 4;
}

function readIl2CppMetadataV108(fd, st, magicHex, limits) {
  const fail = (message, reason = "corrupt", extra = {}) => {
    throw new Il2CppMetadataError(message, {
      reason,
      magic_hex: magicHex,
      metadata_version: 108,
      supported_version: true,
      partial_version: true,
      bytes: st.size,
      ...extra
    });
  };
  if (st.size < V108_HEADER_SIZE) {
    fail(
      `metadata file is truncated: ${st.size} bytes is smaller than the ${V108_HEADER_SIZE}-byte version-108 header`,
      "truncated"
    );
  }
  const header = readExact(fd, 0, V108_HEADER_SIZE);
  const sections = {};
  const sectionList = [];
  for (let i = 0; i < V108_SECTION_NAMES.length; i += 1) {
    const base = 8 + i * V108_SECTION_ENTRY_SIZE;
    const name = V108_SECTION_NAMES[i];
    const offset = header.readInt32LE(base);
    const size = header.readInt32LE(base + 4);
    const count = header.readInt32LE(base + 8);
    if (offset < 0 || size < 0 || count < 0) {
      fail(`metadata section ${name} declares a negative offset/size/count (${offset}/${size}/${count})`);
    }
    if (size > 0) {
      if (offset < V108_HEADER_SIZE) {
        fail(`metadata section ${name} offset ${offset} overlaps the ${V108_HEADER_SIZE}-byte header`);
      }
      if (!Number.isSafeInteger(offset + size) || offset + size > st.size) {
        fail(
          `metadata section ${name} range ${offset}+${size} extends beyond file size ${st.size} (truncated or corrupt)`,
          "truncated"
        );
      }
    } else if (offset > st.size) {
      fail(`metadata section ${name} offset ${offset} is beyond file size ${st.size}`);
    }
    sections[name] = { offset, size, count };
    sectionList.push({ name, offset, size, count });
  }
  if (sections.string_literal_table.offset !== V108_HEADER_SIZE) {
    fail(
      `string literal table offset ${sections.string_literal_table.offset} does not match the ${V108_HEADER_SIZE}-byte header size (corrupt, reordered or modified metadata)`
    );
  }
  const nonEmpty = sectionList.filter((section) => section.size > 0).sort((a, b) => a.offset - b.offset);
  for (let i = 1; i < nonEmpty.length; i += 1) {
    const prev = nonEmpty[i - 1];
    const cur = nonEmpty[i];
    if (cur.offset < prev.offset + prev.size) {
      fail(`metadata sections ${prev.name} and ${cur.name} overlap (corrupt or reordered metadata)`);
    }
  }

  const strSec = sections.string_table;
  if (strSec.size > limits.maxStringTableBytes) {
    fail(`string table size ${strSec.size} exceeds maxStringTableBytes ${limits.maxStringTableBytes}`, "bounds-exceeded");
  }
  if (strSec.count > limits.maxStrings) {
    fail(`declared string count ${strSec.count} exceeds maxStrings ${limits.maxStrings}`, "bounds-exceeded");
  }
  const strings = new Map();
  let stringCount = 0;
  let invalidUtf8Strings = 0;
  if (strSec.size > 0) {
    const strBuf = readExact(fd, strSec.offset, strSec.size);
    if (strBuf[strBuf.length - 1] !== 0) fail("string table is not NUL-terminated");
    let pos = 0;
    while (pos < strBuf.length) {
      if (stringCount >= limits.maxStrings) {
        fail(
          `string table entry count exceeds maxStrings ${limits.maxStrings}; parsing stopped after ${stringCount} entries`,
          "bounds-exceeded"
        );
      }
      const nul = strBuf.indexOf(0, pos);
      if (nul < 0) fail("string table contains an unterminated string");
      let text = null;
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(strBuf.subarray(pos, nul));
      } catch {
        invalidUtf8Strings += 1;
      }
      strings.set(pos, text);
      stringCount += 1;
      pos = nul + 1;
    }
  }

  const slTableSec = sections.string_literal_table;
  const slDataSec = sections.string_literal_data;
  if (slTableSec.size > limits.maxStringLiteralTableBytes) {
    fail(`string literal table size ${slTableSec.size} exceeds maxStringLiteralTableBytes ${limits.maxStringLiteralTableBytes}`, "bounds-exceeded");
  }
  if (slDataSec.size > limits.maxStringLiteralDataBytes) {
    fail(`string literal data size ${slDataSec.size} exceeds maxStringLiteralDataBytes ${limits.maxStringLiteralDataBytes}`, "bounds-exceeded");
  }
  if (slTableSec.size % 4 !== 0) {
    fail(`string literal offset table size ${slTableSec.size} is not a multiple of 4 bytes`);
  }
  const offsetCount = slTableSec.size / 4;
  if (slTableSec.count !== offsetCount) {
    fail(`string literal offset count ${slTableSec.count} does not match table size ${slTableSec.size}`);
  }
  if (offsetCount > limits.maxStringLiterals + 1) {
    fail(`string literal offset count ${offsetCount} exceeds maxStringLiterals ${limits.maxStringLiterals}`, "bounds-exceeded");
  }
  const literalCount = offsetCount > 0 ? offsetCount - 1 : 0;
  if (slDataSec.count !== literalCount) {
    fail(`string literal data count ${slDataSec.count} does not match offset table (${literalCount})`);
  }
  let literalOffsets = [];
  let literalTotalBytes = 0;
  if (offsetCount > 0) {
    const tableBuf = readExact(fd, slTableSec.offset, slTableSec.size);
    literalOffsets = new Array(offsetCount);
    for (let i = 0; i < offsetCount; i += 1) {
      literalOffsets[i] = tableBuf.readUInt32LE(i * 4);
    }
    if (literalOffsets[0] !== 0 || literalOffsets[offsetCount - 1] !== slDataSec.size) {
      fail("string literal offset table does not span the string literal data section");
    }
    for (let i = 1; i < offsetCount; i += 1) {
      if (literalOffsets[i] < literalOffsets[i - 1]) {
        fail("string literal offset table is not monotonic");
      }
    }
    for (let i = 0; i < literalCount; i += 1) {
      literalTotalBytes += literalOffsets[i + 1] - literalOffsets[i];
    }
  }

  const imgSec = sections.images;
  if (imgSec.size > 0 && imgSec.count === 0) fail("images section has bytes but zero declared count");
  if (imgSec.size === 0 && imgSec.count > 0) fail("images section declares entries but zero bytes");
  if (imgSec.count > limits.maxImages) {
    fail(`image count ${imgSec.count} exceeds maxImages ${limits.maxImages}`, "bounds-exceeded");
  }
  let imageRecordSize = null;
  const imageNamesSample = [];
  let imageTypeCountTotal = 0;
  const declaredTypeCount = sections.type_definitions.count;
  const declaredMethodCount = sections.methods.count;
  const typeIndexWidth = indexWidthForCount(declaredTypeCount);
  const methodIndexWidth = indexWidthForCount(declaredMethodCount);
  const expectedImageRecordSize = 44 + 3 * typeIndexWidth + methodIndexWidth;
  if (imgSec.count > 0) {
    if (imgSec.size % imgSec.count !== 0) {
      fail(`images section size ${imgSec.size} is not a multiple of declared count ${imgSec.count}`);
    }
    imageRecordSize = imgSec.size / imgSec.count;
    if (imageRecordSize !== expectedImageRecordSize) {
      fail(
        `images record size ${imageRecordSize} does not match version-108 layout ${expectedImageRecordSize} for declared type/method index widths ${typeIndexWidth}/${methodIndexWidth}`
      );
    }
    for (let i = 0; i < imgSec.count; i += 1) {
      const rec = readExact(fd, imgSec.offset + i * imageRecordSize, imageRecordSize);
      const nameIndex = rec.readUInt32LE(0);
      const assemblyIndex = rec.readInt32LE(4);
      if (assemblyIndex < 0 || assemblyIndex >= sections.assemblies.count) {
        fail(`image ${i} assembly index ${assemblyIndex} is outside the declared assembly table (${sections.assemblies.count})`);
      }
      const firstTypeIndex =
        typeIndexWidth === 1
          ? rec.readUInt8(8)
          : typeIndexWidth === 2
            ? rec.readUInt16LE(8)
            : rec.readUInt32LE(8);
      const typeCount = rec.readUInt32LE(8 + typeIndexWidth);
      if (!Number.isSafeInteger(firstTypeIndex + typeCount) || firstTypeIndex + typeCount > declaredTypeCount) {
        fail(
          `image ${i} type range ${firstTypeIndex}+${typeCount} exceeds declared type definition count ${declaredTypeCount}`
        );
      }
      imageTypeCountTotal += typeCount;
      if (!Number.isSafeInteger(imageTypeCountTotal)) {
        fail("image type count total exceeds safe integer range");
      }
      if (!strings.has(nameIndex) || strings.get(nameIndex) === null) {
        fail(`image ${i} name index ${nameIndex} does not point to a valid string-table entry start`);
      }
      if (imageNamesSample.length < limits.maxIdentifierSamples) {
        imageNamesSample.push(sanitizeImageName(strings.get(nameIndex)));
      }
    }
  }

  const typeDefSec = sections.type_definitions;
  const methodSec = sections.methods;
  const fieldSec = sections.fields;
  if (typeDefSec.count > limits.maxTypeDefinitions) {
    fail(`type definition count ${typeDefSec.count} exceeds maxTypeDefinitions ${limits.maxTypeDefinitions}`, "bounds-exceeded");
  }
  if (methodSec.count > limits.maxMethods) {
    fail(`method count ${methodSec.count} exceeds maxMethods ${limits.maxMethods}`, "bounds-exceeded");
  }
  if (fieldSec.count > limits.maxFields) {
    fail(`field count ${fieldSec.count} exceeds maxFields ${limits.maxFields}`, "bounds-exceeded");
  }
  const widths = {
    typeDefinition: indexWidthForCount(typeDefSec.count),
    genericContainer: indexWidthForCount(sections.generic_containers.count),
    parameterDefinition: indexWidthForCount(sections.parameters.count),
    interfaceOffset: indexWidthForCount(sections.interface_offsets.count),
    event: indexWidthForCount(sections.events.count),
    property: indexWidthForCount(sections.properties.count),
    nestedType: indexWidthForCount(sections.nested_types.count),
    methodDefinition: indexWidthForCount(methodSec.count),
    genericParameter: indexWidthForCount(sections.generic_parameters.count),
    field: indexWidthForCount(fieldSec.count),
    defaultValueData: indexWidthForCount(sections.field_and_parameter_default_value_data.count),
    type: null
  };
  const io = sections.interface_offsets;
  if (io.count > 0) {
    if (io.size % io.count !== 0) {
      fail(`interface_offsets section size ${io.size} is not a multiple of declared count ${io.count}`);
    }
    const ioRecordSize = io.size / io.count;
    if (![5, 6, 8].includes(ioRecordSize)) {
      fail(`interface_offsets record size ${ioRecordSize} does not match version-108 layout (type index width plus 4-byte offset)`);
    }
    widths.type = ioRecordSize - 4;
    if (![1, 2, 4].includes(widths.type)) {
      fail(`derived version-108 type index width ${widths.type} is not 1, 2 or 4 bytes`);
    }
  } else if (io.size > 0) {
    fail(`interface_offsets section has ${io.size} bytes but zero declared count`);
  }
  const anyDefinition =
    typeDefSec.count > 0 || methodSec.count > 0 || fieldSec.count > 0 ||
    sections.parameters.count > 0 || sections.events.count > 0 ||
    sections.properties.count > 0 || sections.assemblies.count > 0 ||
    sections.interface_offsets.count > 0 || sections.interfaces.count > 0;
  if (anyDefinition && widths.type === null) {
    fail("cannot derive version-108 type index width from an empty interface_offsets section");
  }
  if (widths.type !== null) {
    const iface = sections.interfaces;
    if (iface.size !== iface.count * widths.type) {
      fail(`interfaces section size ${iface.size} does not match declared count ${iface.count} times type index width ${widths.type}`);
    }
  } else if (sections.interfaces.size > 0) {
    fail("interfaces section has bytes but no version-108 type index width is available");
  }
  if (sections.vtable_methods.size % 4 !== 0) {
    fail("vtable_methods section size is not a multiple of 4 bytes");
  }
  if (sections.vtable_methods.count !== sections.vtable_methods.size / 4) {
    fail(`vtable_methods section count ${sections.vtable_methods.count} does not match size/4 ${sections.vtable_methods.size / 4}`);
  }

  const layoutFields = (fields) => {
    let pos = 0;
    const offsets = {};
    for (const [name, size] of fields) {
      if (!Number.isInteger(size) || size <= 0) {
        fail(`invalid version-108 layout width for ${name}: ${size}`);
      }
      offsets[name] = pos;
      pos += size;
    }
    offsets.recordSize = pos;
    return offsets;
  };
  const readVar = (buf, offset, width, label) => {
    if (offset < 0 || offset + width > buf.length) {
      fail(`version-108 ${label} read exceeds its section buffer`);
    }
    if (width === 1) {
      const raw = buf.readUInt8(offset);
      return raw === 0xff ? { value: -1, isNull: true } : { value: raw, isNull: false };
    }
    if (width === 2) {
      const raw = buf.readUInt16LE(offset);
      return raw === 0xffff ? { value: -1, isNull: true } : { value: raw, isNull: false };
    }
    if (width === 4) {
      const raw = buf.readInt32LE(offset);
      if (raw === -1) return { value: -1, isNull: true };
      if (raw < 0) fail(`version-108 ${label} has invalid negative index ${raw}`);
      return { value: raw, isNull: false };
    }
    fail(`invalid variable index width ${width} for ${label}`);
  };
  const stringAt = (index, label) => {
    if (index < 0 || !strings.has(index) || strings.get(index) === null) {
      fail(`version-108 ${label} string index ${index} does not point to a valid string-table entry`);
    }
    return strings.get(index);
  };
  const checkOptionalRange = (idx, count, sectionCount, label) => {
    if (count > 0) {
      if (idx.isNull) {
        fail(`version-108 ${label} declares ${count} entries but its start index is null`);
      }
      if (idx.value + count > sectionCount) {
        fail(`version-108 ${label} range ${idx.value}+${count} exceeds declared section count ${sectionCount}`);
      }
    } else if (!idx.isNull && idx.value > sectionCount) {
      fail(`version-108 ${label} start index ${idx.value} exceeds declared section count ${sectionCount}`);
    }
  };
  const checkDefinitionSection = (name, sec, layout) => {
    if (sec.size > limits.maxDefinitionSectionBytes) {
      fail(`${name} section size ${sec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (sec.count > limits.maxDefinitionRecords) {
      fail(`${name} count ${sec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (sec.count === 0) {
      if (sec.size !== 0) fail(`${name} section has ${sec.size} bytes but zero declared count`);
      return;
    }
    if (sec.size % sec.count !== 0) {
      fail(`${name} section size ${sec.size} is not a multiple of declared count ${sec.count}`);
    }
    const recordSize = sec.size / sec.count;
    if (recordSize !== layout.recordSize) {
      fail(`${name} record size ${recordSize} does not match version-108 layout ${layout.recordSize} for derived variable widths`);
    }
  };

  let typeLayout = null;
  let methodLayout = null;
  let fieldLayout = null;
  let parameterLayout = null;
  let eventLayout = null;
  let propertyLayout = null;
  let genericContainerLayout = null;
  let genericParameterLayout = null;
  let assemblyLayout = null;
  let genericInstWidth = null;
  let methodSpecWidth = null;
  let invokerWidth = null;
  let genericMethodPointerWidth = null;
  let adjustorThunkWidth = null;
  let marshaledLayout = null;
  let inlineArrayLayout = null;
  let attributeRangeLayout = null;
  let rawAttributeDataBytes = 0;
  let rawAttributeDataSha256 = null;
  let rawDefaultValueDataBytes = 0;
  let rawDefaultValueDataSha256 = null;
  const typeNamesSample = [];
  const methodNamesSample = [];
  const fieldNamesSample = [];
  const seenTypeNames = new Set();
  const seenMethodNames = new Set();
  const seenFieldNames = new Set();
  let typeRecordsParsed = 0;
  let methodRecordsParsed = 0;
  let fieldRecordsParsed = 0;
  let parameterRecordsParsed = 0;
  let eventRecordsParsed = 0;
  let propertyRecordsParsed = 0;
  let genericContainerRecordsParsed = 0;
  let genericParameterRecordsParsed = 0;
  let nestedTypeRecordsParsed = 0;
  let interfaceRecordsParsed = 0;
  let interfaceOffsetRecordsParsed = 0;
  let vtableMethodRecordsParsed = 0;
  let assemblyRecordsParsed = 0;
  let referencedAssemblyRecordsParsed = 0;
  let fieldDefaultValueRecordsParsed = 0;
  let parameterDefaultValueRecordsParsed = 0;
  let fieldRefRecordsParsed = 0;
  let staticConstructorIndicesParsed = 0;
  let invokerIndicesParsed = 0;
  let fieldMarshaledSizeRecordsParsed = 0;
  let genericParameterConstraintRecordsParsed = 0;
  let typeInlineArrayRecordsParsed = 0;
  let attributeDataRangeRecordsParsed = 0;
  let unresolvedVirtualCallTypeRecordsParsed = 0;
  let unresolvedVirtualCallRangeRecordsParsed = 0;
  let exportedTypeRecordsParsed = 0;
  let methodSpecsOnGenericTypeRecordsParsed = 0;
  let genericMethodSpecsOnTypeRecordsParsed = 0;
  let methodSpecRecordsParsed = 0;
  let genericMethodFunctionRecordsParsed = 0;
  let genericMethodFunctionWithAdjustorRecordsParsed = 0;
  let rgctxRangeRecordsParsed = 0;
  let rgctxValueRecordsParsed = 0;
  const parameterNamesSample = [];
  const eventNamesSample = [];
  const propertyNamesSample = [];
  const genericParameterNamesSample = [];
  const assemblyNamesSample = [];
  const seenParameterNames = new Set();
  const seenEventNames = new Set();
  const seenPropertyNames = new Set();
  const seenGenericParameterNames = new Set();
  const seenAssemblyNames = new Set();
  const addNameSample = (list, seen, raw) => {
    if (list.length >= limits.maxIdentifierSamples) return;
    const value = sanitizeDefinitionName(raw);
    if (seen.has(value)) return;
    seen.add(value);
    list.push(value);
  };
  if (anyDefinition) {
    typeLayout = layoutFields([
      ["name", 4], ["namespace", 4],
      ["byval", widths.type], ["declaring", widths.type], ["parent", widths.type],
      ["generic", widths.genericContainer], ["flags", 4],
      ["firstField", widths.field], ["firstMethod", widths.methodDefinition],
      ["firstEvent", widths.event], ["firstProperty", widths.property],
      ["nestedStart", widths.nestedType], ["interfacesStart", widths.interfaceOffset],
      ["vtableStart", 4], ["interfaceOffsetsStart", widths.interfaceOffset],
      ["methodCount", 2], ["propertyCount", 2], ["fieldCount", 2], ["eventCount", 2],
      ["nestedCount", 2], ["vtableCount", 2], ["interfacesCount", 2], ["interfaceOffsetsCount", 2],
      ["bitfield", 4], ["token", 4]
    ]);
    methodLayout = layoutFields([
      ["name", 4], ["declaringType", widths.typeDefinition], ["returnType", widths.type],
      ["returnParameterToken", 4], ["parameterStart", widths.parameterDefinition],
      ["genericContainer", widths.genericContainer], ["token", 4],
      ["flags", 2], ["iflags", 2], ["slot", 2], ["parameterCount", 2]
    ]);
    fieldLayout = layoutFields([
      ["name", 4], ["type", widths.type], ["token", 4]
    ]);
    checkDefinitionSection("type_definitions", typeDefSec, typeLayout);
    checkDefinitionSection("methods", methodSec, methodLayout);
    checkDefinitionSection("fields", fieldSec, fieldLayout);

    if (typeDefSec.count > 0) {
      const buf = readExact(fd, typeDefSec.offset, typeDefSec.size);
      for (let i = 0; i < typeDefSec.count; i += 1) {
        const base = i * typeLayout.recordSize;
        const nameText = stringAt(buf.readInt32LE(base + typeLayout.name), `type ${i} name`);
        stringAt(buf.readInt32LE(base + typeLayout.namespace), `type ${i} namespace`);
        readVar(buf, base + typeLayout.byval, widths.type, `type ${i} byval`);
        readVar(buf, base + typeLayout.declaring, widths.type, `type ${i} declaring`);
        readVar(buf, base + typeLayout.parent, widths.type, `type ${i} parent`);
        const generic = readVar(buf, base + typeLayout.generic, widths.genericContainer, `type ${i} generic container`);
        if (!generic.isNull && generic.value >= sections.generic_containers.count) {
          fail(`type ${i} generic container index ${generic.value} exceeds declared generic_containers count ${sections.generic_containers.count}`);
        }
        const firstField = readVar(buf, base + typeLayout.firstField, widths.field, `type ${i} first field`);
        const fieldCount = buf.readUInt16LE(base + typeLayout.fieldCount);
        checkOptionalRange(firstField, fieldCount, fieldSec.count, `type ${i} fields`);
        const firstMethod = readVar(buf, base + typeLayout.firstMethod, widths.methodDefinition, `type ${i} first method`);
        const methodCount = buf.readUInt16LE(base + typeLayout.methodCount);
        checkOptionalRange(firstMethod, methodCount, methodSec.count, `type ${i} methods`);
        const firstEvent = readVar(buf, base + typeLayout.firstEvent, widths.event, `type ${i} first event`);
        const eventCount = buf.readUInt16LE(base + typeLayout.eventCount);
        checkOptionalRange(firstEvent, eventCount, sections.events.count, `type ${i} events`);
        const firstProperty = readVar(buf, base + typeLayout.firstProperty, widths.property, `type ${i} first property`);
        const propertyCount = buf.readUInt16LE(base + typeLayout.propertyCount);
        checkOptionalRange(firstProperty, propertyCount, sections.properties.count, `type ${i} properties`);
        const nestedStart = readVar(buf, base + typeLayout.nestedStart, widths.nestedType, `type ${i} nested types start`);
        const nestedCount = buf.readUInt16LE(base + typeLayout.nestedCount);
        checkOptionalRange(nestedStart, nestedCount, sections.nested_types.count, `type ${i} nested types`);
        const interfacesStart = readVar(buf, base + typeLayout.interfacesStart, widths.interfaceOffset, `type ${i} interfaces start`);
        const interfacesCount = buf.readUInt16LE(base + typeLayout.interfacesCount);
        checkOptionalRange(interfacesStart, interfacesCount, sections.interfaces.count, `type ${i} interfaces`);
        const vtableStart = buf.readInt32LE(base + typeLayout.vtableStart);
        const vtableCount = buf.readUInt16LE(base + typeLayout.vtableCount);
        if (vtableCount > 0 && (vtableStart < 0 || vtableStart + vtableCount > sections.vtable_methods.count)) {
          fail(`type ${i} vtable range ${vtableStart}+${vtableCount} is outside declared vtable_methods count ${sections.vtable_methods.count}`);
        }
        const interfaceOffsetsStart = readVar(buf, base + typeLayout.interfaceOffsetsStart, widths.interfaceOffset, `type ${i} interface offsets start`);
        const interfaceOffsetsCount = buf.readUInt16LE(base + typeLayout.interfaceOffsetsCount);
        checkOptionalRange(interfaceOffsetsStart, interfaceOffsetsCount, sections.interface_offsets.count, `type ${i} interface offsets`);
        addNameSample(typeNamesSample, seenTypeNames, nameText);
        typeRecordsParsed += 1;
      }
    }
    if (methodSec.count > 0) {
      const buf = readExact(fd, methodSec.offset, methodSec.size);
      for (let i = 0; i < methodSec.count; i += 1) {
        const base = i * methodLayout.recordSize;
        const nameText = stringAt(buf.readInt32LE(base + methodLayout.name), `method ${i} name`);
        const declaringType = readVar(buf, base + methodLayout.declaringType, widths.typeDefinition, `method ${i} declaring type`);
        if (declaringType.isNull || declaringType.value >= typeDefSec.count) {
          fail(`method ${i} declaring type index ${declaringType.value} is outside declared type_definitions count ${typeDefSec.count}`);
        }
        readVar(buf, base + methodLayout.returnType, widths.type, `method ${i} return type`);
        const parameterStart = readVar(buf, base + methodLayout.parameterStart, widths.parameterDefinition, `method ${i} parameter start`);
        const parameterCount = buf.readUInt16LE(base + methodLayout.parameterCount);
        checkOptionalRange(parameterStart, parameterCount, sections.parameters.count, `method ${i} parameters`);
        const generic = readVar(buf, base + methodLayout.genericContainer, widths.genericContainer, `method ${i} generic container`);
        if (!generic.isNull && generic.value >= sections.generic_containers.count) {
          fail(`method ${i} generic container index ${generic.value} exceeds declared generic_containers count ${sections.generic_containers.count}`);
        }
        addNameSample(methodNamesSample, seenMethodNames, nameText);
        methodRecordsParsed += 1;
      }
    }
    if (fieldSec.count > 0) {
      const buf = readExact(fd, fieldSec.offset, fieldSec.size);
      for (let i = 0; i < fieldSec.count; i += 1) {
        const base = i * fieldLayout.recordSize;
        const nameText = stringAt(buf.readInt32LE(base + fieldLayout.name), `field ${i} name`);
        const typeIdx = readVar(buf, base + fieldLayout.type, widths.type, `field ${i} type`);
        if (typeIdx.isNull) {
          fail(`field ${i} type index is null`);
        }
        addNameSample(fieldNamesSample, seenFieldNames, nameText);
        fieldRecordsParsed += 1;
      }
    }

    const parameterSec = sections.parameters;
    const eventSec = sections.events;
    const propertySec = sections.properties;
    const genericContainerSec = sections.generic_containers;
    const genericParameterSec = sections.generic_parameters;
    const nestedTypeSec = sections.nested_types;
    const interfaceSec = sections.interfaces;
    const interfaceOffsetSec = sections.interface_offsets;
    const vtableMethodSec = sections.vtable_methods;
    const assemblySec = sections.assemblies;
    const referencedAssemblySec = sections.referenced_assemblies;
    const fieldDefaultValueSec = sections.field_default_values;
    const parameterDefaultValueSec = sections.parameter_default_values;
    const fieldRefSec = sections.field_refs;
    const staticConstructorSec = sections.static_constructor_type_indices;
    const invokerSec = sections.invoker_indices;
    const defaultValueDataCount = sections.field_and_parameter_default_value_data.count;

    parameterLayout = layoutFields([["name", 4], ["token", 4], ["type", widths.type]]);
    checkDefinitionSection("parameters", parameterSec, parameterLayout);
    if (parameterSec.count > 0) {
      const buf = readExact(fd, parameterSec.offset, parameterSec.size);
      for (let i = 0; i < parameterSec.count; i += 1) {
        const base = i * parameterLayout.recordSize;
        const nameText = stringAt(buf.readInt32LE(base + parameterLayout.name), `parameter ${i} name`);
        const typeIdx = readVar(buf, base + parameterLayout.type, widths.type, `parameter ${i} type`);
        if (typeIdx.isNull) fail(`version-108 parameter ${i} type index is null`);
        addNameSample(parameterNamesSample, seenParameterNames, nameText);
        parameterRecordsParsed += 1;
      }
    }

    eventLayout = layoutFields([
      ["name", 4], ["type", widths.type],
      ["add", widths.methodDefinition], ["remove", widths.methodDefinition], ["raise", widths.methodDefinition],
      ["token", 4]
    ]);
    checkDefinitionSection("events", eventSec, eventLayout);
    if (eventSec.count > 0) {
      const buf = readExact(fd, eventSec.offset, eventSec.size);
      for (let i = 0; i < eventSec.count; i += 1) {
        const base = i * eventLayout.recordSize;
        const nameText = stringAt(buf.readInt32LE(base + eventLayout.name), `event ${i} name`);
        const typeIdx = readVar(buf, base + eventLayout.type, widths.type, `event ${i} type`);
        if (typeIdx.isNull) fail(`version-108 event ${i} type index is null`);
        readVar(buf, base + eventLayout.add, widths.methodDefinition, `event ${i} add`);
        readVar(buf, base + eventLayout.remove, widths.methodDefinition, `event ${i} remove`);
        readVar(buf, base + eventLayout.raise, widths.methodDefinition, `event ${i} raise`);
        addNameSample(eventNamesSample, seenEventNames, nameText);
        eventRecordsParsed += 1;
      }
    }

    propertyLayout = layoutFields([
      ["name", 4], ["get", widths.methodDefinition], ["set", widths.methodDefinition], ["attrs", 4], ["token", 4]
    ]);
    checkDefinitionSection("properties", propertySec, propertyLayout);
    if (propertySec.count > 0) {
      const buf = readExact(fd, propertySec.offset, propertySec.size);
      for (let i = 0; i < propertySec.count; i += 1) {
        const base = i * propertyLayout.recordSize;
        const nameText = stringAt(buf.readInt32LE(base + propertyLayout.name), `property ${i} name`);
        readVar(buf, base + propertyLayout.get, widths.methodDefinition, `property ${i} get`);
        readVar(buf, base + propertyLayout.set, widths.methodDefinition, `property ${i} set`);
        addNameSample(propertyNamesSample, seenPropertyNames, nameText);
        propertyRecordsParsed += 1;
      }
    }

    genericContainerLayout = layoutFields([
      ["owner", 4], ["parameterCount", 2], ["isMethod", 1], ["parameterStart", widths.genericParameter]
    ]);
    checkDefinitionSection("generic_containers", genericContainerSec, genericContainerLayout);
    if (genericContainerSec.count > 0) {
      const buf = readExact(fd, genericContainerSec.offset, genericContainerSec.size);
      for (let i = 0; i < genericContainerSec.count; i += 1) {
        const base = i * genericContainerLayout.recordSize;
        const owner = buf.readInt32LE(base + genericContainerLayout.owner);
        const parameterCount = buf.readUInt16LE(base + genericContainerLayout.parameterCount);
        const isMethod = buf.readUInt8(base + genericContainerLayout.isMethod);
        if (isMethod > 1) fail(`version-108 generic container ${i} has invalid isGenericMethod byte ${isMethod}`);
        const parameterStart = readVar(buf, base + genericContainerLayout.parameterStart, widths.genericParameter, `generic container ${i} parameter start`);
        if (isMethod === 0) {
          if (owner < 0 || owner >= typeDefSec.count) fail(`version-108 generic container ${i} type owner ${owner} is outside declared type_definitions count ${typeDefSec.count}`);
        } else if (owner < 0 || owner >= methodSec.count) {
          fail(`version-108 generic container ${i} method owner ${owner} is outside declared methods count ${methodSec.count}`);
        }
        checkOptionalRange(parameterStart, parameterCount, genericParameterSec.count, `generic container ${i} parameters`);
        genericContainerRecordsParsed += 1;
      }
    }

    genericParameterLayout = layoutFields([
      ["owner", widths.genericContainer], ["name", 4],
      ["constraintsStart", 2], ["constraintsCount", 2], ["indexInOwner", 2], ["flags", 2]
    ]);
    checkDefinitionSection("generic_parameters", genericParameterSec, genericParameterLayout);
    if (genericParameterSec.count > 0) {
      const buf = readExact(fd, genericParameterSec.offset, genericParameterSec.size);
      for (let i = 0; i < genericParameterSec.count; i += 1) {
        const base = i * genericParameterLayout.recordSize;
        const owner = readVar(buf, base + genericParameterLayout.owner, widths.genericContainer, `generic parameter ${i} owner`);
        if (owner.isNull || owner.value >= genericContainerSec.count) {
          fail(`version-108 generic parameter ${i} owner index ${owner.value} is outside declared generic_containers count ${genericContainerSec.count}`);
        }
        const nameText = stringAt(buf.readInt32LE(base + genericParameterLayout.name), `generic parameter ${i} name`);
        const constraintsStart = buf.readInt16LE(base + genericParameterLayout.constraintsStart);
        const constraintsCount = buf.readInt16LE(base + genericParameterLayout.constraintsCount);
        if (constraintsCount < 0) fail(`version-108 generic parameter ${i} has negative constraintsCount ${constraintsCount}`);
        if (constraintsCount > 0) {
          if (constraintsStart < 0 || constraintsStart + constraintsCount > sections.generic_parameter_constraints.count) {
            fail(`version-108 generic parameter ${i} constraints range ${constraintsStart}+${constraintsCount} exceeds declared generic_parameter_constraints count ${sections.generic_parameter_constraints.count}`);
          }
        }
        addNameSample(genericParameterNamesSample, seenGenericParameterNames, nameText);
        genericParameterRecordsParsed += 1;
      }
    }

    if (nestedTypeSec.size !== nestedTypeSec.count * 4) {
      fail(`version-108 nested_types section size ${nestedTypeSec.size} does not match declared count ${nestedTypeSec.count} times 4-byte entries`);
    }
    if (nestedTypeSec.count > limits.maxDefinitionRecords) {
      fail(`nested_types count ${nestedTypeSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (nestedTypeSec.size > limits.maxDefinitionSectionBytes) {
      fail(`nested_types section size ${nestedTypeSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (nestedTypeSec.count > 0) {
      const buf = readExact(fd, nestedTypeSec.offset, nestedTypeSec.size);
      for (let i = 0; i < nestedTypeSec.count; i += 1) {
        const value = buf.readInt32LE(i * 4);
        if (value < 0 || value >= typeDefSec.count) {
          fail(`version-108 nested type ${i} value ${value} is outside declared type_definitions count ${typeDefSec.count}`);
        }
        nestedTypeRecordsParsed += 1;
      }
    }

    if (interfaceSec.count > limits.maxDefinitionRecords) {
      fail(`interfaces count ${interfaceSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (interfaceSec.size > limits.maxDefinitionSectionBytes) {
      fail(`interfaces section size ${interfaceSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (interfaceSec.count > 0) {
      const buf = readExact(fd, interfaceSec.offset, interfaceSec.size);
      for (let i = 0; i < interfaceSec.count; i += 1) {
        const idx = readVar(buf, i * widths.type, widths.type, `interface ${i} type`);
        if (idx.isNull) fail(`version-108 interface ${i} type index is null`);
        interfaceRecordsParsed += 1;
      }
    }

    const interfaceOffsetLayout = layoutFields([["type", widths.type], ["offset", 4]]);
    checkDefinitionSection("interface_offsets", interfaceOffsetSec, interfaceOffsetLayout);
    if (interfaceOffsetSec.count > 0) {
      const buf = readExact(fd, interfaceOffsetSec.offset, interfaceOffsetSec.size);
      for (let i = 0; i < interfaceOffsetSec.count; i += 1) {
        const base = i * interfaceOffsetLayout.recordSize;
        const idx = readVar(buf, base + interfaceOffsetLayout.type, widths.type, `interface offset ${i} type`);
        if (idx.isNull) fail(`version-108 interface offset ${i} type index is null`);
        const offset = buf.readInt32LE(base + interfaceOffsetLayout.offset);
        if (offset < 0) fail(`version-108 interface offset ${i} has negative offset ${offset}`);
        interfaceOffsetRecordsParsed += 1;
      }
    }

    if (vtableMethodSec.count > limits.maxDefinitionRecords) {
      fail(`vtable_methods count ${vtableMethodSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (vtableMethodSec.size > limits.maxDefinitionSectionBytes) {
      fail(`vtable_methods section size ${vtableMethodSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (vtableMethodSec.count > 0) {
      readExact(fd, vtableMethodSec.offset, vtableMethodSec.size);
      vtableMethodRecordsParsed = vtableMethodSec.count;
    }

    if (referencedAssemblySec.size !== referencedAssemblySec.count * 4) {
      fail(`version-108 referenced_assemblies section size ${referencedAssemblySec.size} does not match declared count ${referencedAssemblySec.count} times 4-byte entries`);
    }
    if (referencedAssemblySec.count > limits.maxDefinitionRecords) {
      fail(`referenced_assemblies count ${referencedAssemblySec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (referencedAssemblySec.size > limits.maxDefinitionSectionBytes) {
      fail(`referenced_assemblies section size ${referencedAssemblySec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    assemblyLayout = layoutFields([
      ["image", 4], ["token", 4], ["moduleToken", 4], ["refStart", 4], ["refCount", 4],
      ["name", 4], ["culture", 4], ["publicKey", 4], ["hashAlg", 4], ["hashLen", 4],
      ["flags", 4], ["major", 4], ["minor", 4], ["build", 4], ["revision", 4], ["publicKeyToken", 8]
    ]);
    checkDefinitionSection("assemblies", assemblySec, assemblyLayout);
    if (assemblySec.count > 0) {
      const buf = readExact(fd, assemblySec.offset, assemblySec.size);
      for (let i = 0; i < assemblySec.count; i += 1) {
        const base = i * assemblyLayout.recordSize;
        const imageIndex = buf.readInt32LE(base + assemblyLayout.image);
        if (imageIndex < 0 || imageIndex >= imgSec.count) {
          fail(`version-108 assembly ${i} image index ${imageIndex} is outside declared images count ${imgSec.count}`);
        }
        const refStart = buf.readInt32LE(base + assemblyLayout.refStart);
        const refCount = buf.readInt32LE(base + assemblyLayout.refCount);
        if (refCount < 0) fail(`version-108 assembly ${i} has negative referenced assembly count ${refCount}`);
        if (refCount > 0 && (refStart < 0 || refStart + refCount > referencedAssemblySec.count)) {
          fail(`version-108 assembly ${i} referenced range ${refStart}+${refCount} exceeds declared referenced_assemblies count ${referencedAssemblySec.count}`);
        }
        if (refCount === 0 && refStart > referencedAssemblySec.count) {
          fail(`version-108 assembly ${i} referenced start ${refStart} exceeds declared referenced_assemblies count ${referencedAssemblySec.count}`);
        }
        const nameText = stringAt(buf.readInt32LE(base + assemblyLayout.name), `assembly ${i} name`);
        stringAt(buf.readInt32LE(base + assemblyLayout.culture), `assembly ${i} culture`);
        addNameSample(assemblyNamesSample, seenAssemblyNames, nameText);
        assemblyRecordsParsed += 1;
      }
    }
    if (referencedAssemblySec.count > 0) {
      const buf = readExact(fd, referencedAssemblySec.offset, referencedAssemblySec.size);
      for (let i = 0; i < referencedAssemblySec.count; i += 1) {
        const value = buf.readInt32LE(i * 4);
        if (value < 0 || value >= assemblySec.count) {
          fail(`version-108 referenced assembly ${i} index ${value} is outside declared assemblies count ${assemblySec.count}`);
        }
        referencedAssemblyRecordsParsed += 1;
      }
    }

    const defaultValueWidth = widths.defaultValueData;
    const fieldDefaultLayout = layoutFields([
      ["field", widths.field], ["type", widths.type], ["data", defaultValueWidth]
    ]);
    checkDefinitionSection("field_default_values", fieldDefaultValueSec, fieldDefaultLayout);
    if (fieldDefaultValueSec.count > 0) {
      const buf = readExact(fd, fieldDefaultValueSec.offset, fieldDefaultValueSec.size);
      for (let i = 0; i < fieldDefaultValueSec.count; i += 1) {
        const base = i * fieldDefaultLayout.recordSize;
        const fieldIdx = readVar(buf, base + fieldDefaultLayout.field, widths.field, `field default ${i} field`);
        if (!fieldIdx.isNull && fieldIdx.value >= fieldSec.count) {
          fail(`version-108 field default ${i} field index ${fieldIdx.value} is outside declared fields count ${fieldSec.count}`);
        }
        readVar(buf, base + fieldDefaultLayout.type, widths.type, `field default ${i} type`);
        const dataIdx = readVar(buf, base + fieldDefaultLayout.data, defaultValueWidth, `field default ${i} data`);
        if (!dataIdx.isNull && dataIdx.value >= defaultValueDataCount) {
          fail(`version-108 field default ${i} data index ${dataIdx.value} is outside declared default-value data count ${defaultValueDataCount}`);
        }
        fieldDefaultValueRecordsParsed += 1;
      }
    }

    const parameterDefaultLayout = layoutFields([
      ["parameter", widths.parameterDefinition], ["type", widths.type], ["data", defaultValueWidth]
    ]);
    checkDefinitionSection("parameter_default_values", parameterDefaultValueSec, parameterDefaultLayout);
    if (parameterDefaultValueSec.count > 0) {
      const buf = readExact(fd, parameterDefaultValueSec.offset, parameterDefaultValueSec.size);
      for (let i = 0; i < parameterDefaultValueSec.count; i += 1) {
        const base = i * parameterDefaultLayout.recordSize;
        const paramIdx = readVar(buf, base + parameterDefaultLayout.parameter, widths.parameterDefinition, `parameter default ${i} parameter`);
        if (paramIdx.isNull || paramIdx.value >= parameterSec.count) {
          fail(`version-108 parameter default ${i} parameter index ${paramIdx.value} is outside declared parameters count ${parameterSec.count}`);
        }
        readVar(buf, base + parameterDefaultLayout.type, widths.type, `parameter default ${i} type`);
        const dataIdx = readVar(buf, base + parameterDefaultLayout.data, defaultValueWidth, `parameter default ${i} data`);
        if (!dataIdx.isNull && dataIdx.value >= defaultValueDataCount) {
          fail(`version-108 parameter default ${i} data index ${dataIdx.value} is outside declared default-value data count ${defaultValueDataCount}`);
        }
        parameterDefaultValueRecordsParsed += 1;
      }
    }

    const fieldRefLayout = layoutFields([["type", widths.type], ["field", widths.field]]);
    checkDefinitionSection("field_refs", fieldRefSec, fieldRefLayout);
    if (fieldRefSec.count > 0) {
      const buf = readExact(fd, fieldRefSec.offset, fieldRefSec.size);
      for (let i = 0; i < fieldRefSec.count; i += 1) {
        const base = i * fieldRefLayout.recordSize;
        const typeIdx = readVar(buf, base + fieldRefLayout.type, widths.type, `field ref ${i} type`);
        if (typeIdx.isNull) fail(`version-108 field ref ${i} type index is null`);
        const fieldIdx = readVar(buf, base + fieldRefLayout.field, widths.field, `field ref ${i} field`);
        if (fieldIdx.isNull) fail(`version-108 field ref ${i} field index is null`);
        fieldRefRecordsParsed += 1;
      }
    }

    if (staticConstructorSec.size !== staticConstructorSec.count * widths.typeDefinition) {
      fail(`version-108 static_constructor_type_indices section size ${staticConstructorSec.size} does not match declared count ${staticConstructorSec.count} times type-definition index width ${widths.typeDefinition}`);
    }
    if (staticConstructorSec.count > limits.maxDefinitionRecords) {
      fail(`static_constructor_type_indices count ${staticConstructorSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (staticConstructorSec.size > limits.maxDefinitionSectionBytes) {
      fail(`static_constructor_type_indices section size ${staticConstructorSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (staticConstructorSec.count > 0) {
      const buf = readExact(fd, staticConstructorSec.offset, staticConstructorSec.size);
      for (let i = 0; i < staticConstructorSec.count; i += 1) {
        const idx = readVar(buf, i * widths.typeDefinition, widths.typeDefinition, `static constructor type ${i}`);
        if (idx.isNull || idx.value >= typeDefSec.count) {
          fail(`version-108 static constructor type ${i} index ${idx.value} is outside declared type_definitions count ${typeDefSec.count}`);
        }
        staticConstructorIndicesParsed += 1;
      }
    }

    if (invokerSec.count > limits.maxDefinitionRecords) {
      fail(`invoker_indices count ${invokerSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (invokerSec.size > limits.maxDefinitionSectionBytes) {
      fail(`invoker_indices section size ${invokerSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (invokerSec.count > 0) {
      if (invokerSec.size % invokerSec.count !== 0) {
        fail(`invoker_indices section size ${invokerSec.size} is not a multiple of declared count ${invokerSec.count}`);
      }
      const invokerWidth = invokerSec.size / invokerSec.count;
      if (![1, 2, 4].includes(invokerWidth)) {
        fail(`invoker_indices record size ${invokerWidth} is not 1, 2 or 4 bytes`);
      }
      const buf = readExact(fd, invokerSec.offset, invokerSec.size);
      for (let i = 0; i < invokerSec.count; i += 1) {
        readVar(buf, i * invokerWidth, invokerWidth, `invoker index ${i}`);
        invokerIndicesParsed += 1;
      }
    }

    const marshaledSec = sections.field_marshaled_sizes;
    const constraintsSec = sections.generic_parameter_constraints;
    const inlineArraySec = sections.type_inline_arrays;
    const attributeDataSec = sections.attribute_data;
    const attributeRangeSec = sections.attribute_data_ranges;
    const unresolvedTypeSec = sections.unresolved_virtual_call_parameter_types;
    const unresolvedRangeSec = sections.unresolved_virtual_call_parameter_ranges;
    const exportedTypeSec = sections.exported_type_definitions;
    const specsOnGenericTypeSec = sections.method_specs_on_generic_type;
    const genericSpecsOnTypeSec = sections.generic_method_specs_on_type;
    const methodSpecSec = sections.method_specs;
    const genericMethodFuncSec = sections.generic_method_functions_definitions;
    const genericMethodFuncAdjustorSec = sections.generic_method_functions_definitions_with_adjustor;
    const rgctxRangeSec = sections.rgctx_ranges;
    const rgctxValueSec = sections.rgctx_values;

    // Validate raw default-value data bytes are readable within bounds and hash them.
    const defaultDataSec = sections.field_and_parameter_default_value_data;
    if (defaultDataSec.size > limits.maxDefinitionSectionBytes) {
      fail(`field_and_parameter_default_value_data size ${defaultDataSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (defaultDataSec.count > limits.maxDefinitionRecords) {
      fail(`field_and_parameter_default_value_data count ${defaultDataSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    const defaultDataBuf = defaultDataSec.size > 0 ? readExact(fd, defaultDataSec.offset, defaultDataSec.size) : Buffer.alloc(0);
    const defaultDataSha256 = createHash("sha256").update(defaultDataBuf).digest("hex");
    rawDefaultValueDataBytes = defaultDataSec.size;
    rawDefaultValueDataSha256 = defaultDataSha256;

    marshaledLayout = layoutFields([
      ["field", widths.field], ["type", widths.type], ["size", 4]
    ]);
    checkDefinitionSection("field_marshaled_sizes", marshaledSec, marshaledLayout);
    if (marshaledSec.count > 0) {
      const buf = readExact(fd, marshaledSec.offset, marshaledSec.size);
      for (let i = 0; i < marshaledSec.count; i += 1) {
        const base = i * marshaledLayout.recordSize;
        const fieldIdx = readVar(buf, base + marshaledLayout.field, widths.field, `marshaled field ${i} field`);
        if (fieldIdx.isNull || fieldIdx.value >= fieldSec.count) {
          fail(`version-108 field marshaled size ${i} field index ${fieldIdx.value} is outside declared fields count ${fieldSec.count}`);
        }
        const typeIdx = readVar(buf, base + marshaledLayout.type, widths.type, `marshaled field ${i} type`);
        if (typeIdx.isNull) fail(`version-108 field marshaled size ${i} type index is null`);
        fieldMarshaledSizeRecordsParsed += 1;
      }
    }

    if (constraintsSec.size !== constraintsSec.count * widths.type) {
      fail(`version-108 generic_parameter_constraints section size ${constraintsSec.size} does not match declared count ${constraintsSec.count} times type index width ${widths.type}`);
    }
    if (constraintsSec.count > limits.maxDefinitionRecords) {
      fail(`generic_parameter_constraints count ${constraintsSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (constraintsSec.size > limits.maxDefinitionSectionBytes) {
      fail(`generic_parameter_constraints section size ${constraintsSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (constraintsSec.count > 0) {
      const buf = readExact(fd, constraintsSec.offset, constraintsSec.size);
      for (let i = 0; i < constraintsSec.count; i += 1) {
        const idx = readVar(buf, i * widths.type, widths.type, `generic parameter constraint ${i}`);
        if (idx.isNull) fail(`version-108 generic parameter constraint ${i} type index is null`);
        genericParameterConstraintRecordsParsed += 1;
      }
    }

    inlineArrayLayout = layoutFields([["type", widths.type], ["length", 4]]);
    checkDefinitionSection("type_inline_arrays", inlineArraySec, inlineArrayLayout);
    if (inlineArraySec.count > 0) {
      const buf = readExact(fd, inlineArraySec.offset, inlineArraySec.size);
      for (let i = 0; i < inlineArraySec.count; i += 1) {
        const base = i * inlineArrayLayout.recordSize;
        const idx = readVar(buf, base + inlineArrayLayout.type, widths.type, `inline array ${i} type`);
        if (idx.isNull) fail(`version-108 inline array ${i} type index is null`);
        typeInlineArrayRecordsParsed += 1;
      }
    }

    if (attributeDataSec.size > limits.maxDefinitionSectionBytes) {
      fail(`attribute_data size ${attributeDataSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (attributeDataSec.count > limits.maxDefinitionRecords) {
      fail(`attribute_data count ${attributeDataSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    const attributeDataBuf = attributeDataSec.size > 0 ? readExact(fd, attributeDataSec.offset, attributeDataSec.size) : Buffer.alloc(0);
    const attributeDataSha256 = createHash("sha256").update(attributeDataBuf).digest("hex");
    rawAttributeDataBytes = attributeDataSec.size;
    rawAttributeDataSha256 = attributeDataSha256;

    attributeRangeLayout = layoutFields([["token", 4], ["startOffset", 4]]);
    checkDefinitionSection("attribute_data_ranges", attributeRangeSec, attributeRangeLayout);
    if (attributeRangeSec.count > 0) {
      const buf = readExact(fd, attributeRangeSec.offset, attributeRangeSec.size);
      for (let i = 0; i < attributeRangeSec.count; i += 1) {
        const base = i * attributeRangeLayout.recordSize;
        const startOffset = buf.readUInt32LE(base + attributeRangeLayout.startOffset);
        if (startOffset > attributeDataSec.size) {
          fail(`version-108 attribute data range ${i} startOffset ${startOffset} exceeds attribute_data size ${attributeDataSec.size}`);
        }
        attributeDataRangeRecordsParsed += 1;
      }
    }

    if (unresolvedTypeSec.size !== unresolvedTypeSec.count * widths.type) {
      fail(`version-108 unresolved_virtual_call_parameter_types section size ${unresolvedTypeSec.size} does not match declared count ${unresolvedTypeSec.count} times type index width ${widths.type}`);
    }
    if (unresolvedTypeSec.count > limits.maxDefinitionRecords) {
      fail(`unresolved_virtual_call_parameter_types count ${unresolvedTypeSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (unresolvedTypeSec.size > limits.maxDefinitionSectionBytes) {
      fail(`unresolved_virtual_call_parameter_types section size ${unresolvedTypeSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (unresolvedTypeSec.count > 0) {
      const buf = readExact(fd, unresolvedTypeSec.offset, unresolvedTypeSec.size);
      for (let i = 0; i < unresolvedTypeSec.count; i += 1) {
        const idx = readVar(buf, i * widths.type, widths.type, `unresolved virtual call type ${i}`);
        if (idx.isNull) fail(`version-108 unresolved virtual call type ${i} is null`);
        unresolvedVirtualCallTypeRecordsParsed += 1;
      }
    }
    const unresolvedRangeLayout = layoutFields([["start", 4], ["count", 4]]);
    checkDefinitionSection("unresolved_virtual_call_parameter_ranges", unresolvedRangeSec, unresolvedRangeLayout);
    if (unresolvedRangeSec.count > 0) {
      const buf = readExact(fd, unresolvedRangeSec.offset, unresolvedRangeSec.size);
      for (let i = 0; i < unresolvedRangeSec.count; i += 1) {
        const base = i * unresolvedRangeLayout.recordSize;
        const start = buf.readInt32LE(base + unresolvedRangeLayout.start);
        const count = buf.readInt32LE(base + unresolvedRangeLayout.count);
        if (count < 0) fail(`version-108 unresolved virtual call range ${i} has negative count ${count}`);
        if (count > 0 && (start < 0 || start + count > unresolvedTypeSec.count)) {
          fail(`version-108 unresolved virtual call range ${i} range ${start}+${count} exceeds declared types count ${unresolvedTypeSec.count}`);
        }
        if (count === 0 && start > unresolvedTypeSec.count) {
          fail(`version-108 unresolved virtual call range ${i} start ${start} exceeds declared types count ${unresolvedTypeSec.count}`);
        }
        unresolvedVirtualCallRangeRecordsParsed += 1;
      }
    }

    if (exportedTypeSec.size !== exportedTypeSec.count * 4) {
      fail(`version-108 exported_type_definitions section size ${exportedTypeSec.size} does not match declared count ${exportedTypeSec.count} times 4-byte entries`);
    }
    if (exportedTypeSec.count > limits.maxDefinitionRecords) {
      fail(`exported_type_definitions count ${exportedTypeSec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
    }
    if (exportedTypeSec.size > limits.maxDefinitionSectionBytes) {
      fail(`exported_type_definitions section size ${exportedTypeSec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
    }
    if (exportedTypeSec.count > 0) {
      const buf = readExact(fd, exportedTypeSec.offset, exportedTypeSec.size);
      for (let i = 0; i < exportedTypeSec.count; i += 1) {
        const value = buf.readInt32LE(i * 4);
        if (value < 0 || value >= typeDefSec.count) {
          fail(`version-108 exported type ${i} value ${value} is outside declared type_definitions count ${typeDefSec.count}`);
        }
        exportedTypeRecordsParsed += 1;
      }
    }

    // v108 method-spec/generic-method index widths derived exactly like Cpp2IL.
    for (const [name, sec] of [
      ["method_specs_on_generic_type", specsOnGenericTypeSec],
      ["generic_method_specs_on_type", genericSpecsOnTypeSec],
      ["method_specs", methodSpecSec],
      ["generic_method_functions_definitions", genericMethodFuncSec],
      ["generic_method_functions_definitions_with_adjustor", genericMethodFuncAdjustorSec]
    ]) {
      if (sec.count > limits.maxDefinitionRecords) {
        fail(`${name} count ${sec.count} exceeds maxDefinitionRecords ${limits.maxDefinitionRecords}`, "bounds-exceeded");
      }
      if (sec.size > limits.maxDefinitionSectionBytes) {
        fail(`${name} section size ${sec.size} exceeds maxDefinitionSectionBytes ${limits.maxDefinitionSectionBytes}`, "bounds-exceeded");
      }
    }
    if (specsOnGenericTypeSec.count > 0) {
      if (specsOnGenericTypeSec.size % specsOnGenericTypeSec.count !== 0) {
        fail(`method_specs_on_generic_type section size ${specsOnGenericTypeSec.size} is not a multiple of declared count ${specsOnGenericTypeSec.count}`);
      }
      genericInstWidth = specsOnGenericTypeSec.size / specsOnGenericTypeSec.count - widths.methodDefinition;
    } else if (genericSpecsOnTypeSec.count > 0) {
      if (genericSpecsOnTypeSec.size % genericSpecsOnTypeSec.count !== 0) {
        fail(`generic_method_specs_on_type section size ${genericSpecsOnTypeSec.size} is not a multiple of declared count ${genericSpecsOnTypeSec.count}`);
      }
      genericInstWidth = genericSpecsOnTypeSec.size / genericSpecsOnTypeSec.count - widths.methodDefinition;
    } else if (methodSpecSec.count > 0) {
      if (methodSpecSec.size % methodSpecSec.count !== 0) {
        fail(`method_specs section size ${methodSpecSec.size} is not a multiple of declared count ${methodSpecSec.count}`);
      }
      genericInstWidth = (methodSpecSec.size / methodSpecSec.count - widths.methodDefinition) / 2;
    } else {
      genericInstWidth = 4;
    }
    if (!Number.isInteger(genericInstWidth) || ![1, 2, 4].includes(genericInstWidth)) {
      fail(`derived version-108 generic-inst index width ${genericInstWidth} is not 1, 2 or 4 bytes`);
    }
    const totalMethodSpecs = specsOnGenericTypeSec.count + genericSpecsOnTypeSec.count + methodSpecSec.count;
    methodSpecWidth = indexWidthForCount(totalMethodSpecs);
    invokerWidth = invokerSec.count > 0 ? invokerSec.size / invokerSec.count : 4;
    if (!Number.isInteger(invokerWidth) || ![1, 2, 4].includes(invokerWidth)) {
      fail(`derived version-108 invoker index width ${invokerWidth} is not 1, 2 or 4 bytes`);
    }
    if (genericMethodFuncSec.count > 0) {
      if (genericMethodFuncSec.size % genericMethodFuncSec.count !== 0) {
        fail(`generic_method_functions_definitions section size ${genericMethodFuncSec.size} is not a multiple of declared count ${genericMethodFuncSec.count}`);
      }
      genericMethodPointerWidth = genericMethodFuncSec.size / genericMethodFuncSec.count - methodSpecWidth - invokerWidth;
    } else {
      genericMethodPointerWidth = 4;
    }
    if (!Number.isInteger(genericMethodPointerWidth) || ![1, 2, 4].includes(genericMethodPointerWidth)) {
      fail(`derived version-108 generic-method-pointer index width ${genericMethodPointerWidth} is not 1, 2 or 4 bytes`);
    }
    if (genericMethodFuncAdjustorSec.count > 0) {
      if (genericMethodFuncAdjustorSec.size % genericMethodFuncAdjustorSec.count !== 0) {
        fail(`generic_method_functions_definitions_with_adjustor section size ${genericMethodFuncAdjustorSec.size} is not a multiple of declared count ${genericMethodFuncAdjustorSec.count}`);
      }
      adjustorThunkWidth = genericMethodFuncAdjustorSec.size / genericMethodFuncAdjustorSec.count - methodSpecWidth - invokerWidth - genericMethodPointerWidth;
    } else {
      adjustorThunkWidth = 4;
    }
    if (!Number.isInteger(adjustorThunkWidth) || ![1, 2, 4].includes(adjustorThunkWidth)) {
      fail(`derived version-108 adjustor-thunk index width ${adjustorThunkWidth} is not 1, 2 or 4 bytes`);
    }

    const specOnGenericTypeLayout = layoutFields([
      ["method", widths.methodDefinition], ["classInst", genericInstWidth]
    ]);
    checkDefinitionSection("method_specs_on_generic_type", specsOnGenericTypeSec, specOnGenericTypeLayout);
    if (specsOnGenericTypeSec.count > 0) {
      const buf = readExact(fd, specsOnGenericTypeSec.offset, specsOnGenericTypeSec.size);
      for (let i = 0; i < specsOnGenericTypeSec.count; i += 1) {
        const base = i * specOnGenericTypeLayout.recordSize;
        const methodIdx = readVar(buf, base + specOnGenericTypeLayout.method, widths.methodDefinition, `method spec on generic type ${i} method`);
        if (methodIdx.isNull || methodIdx.value >= methodSec.count) {
          fail(`version-108 method spec on generic type ${i} method index ${methodIdx.value} is outside declared methods count ${methodSec.count}`);
        }
        readVar(buf, base + specOnGenericTypeLayout.classInst, genericInstWidth, `method spec on generic type ${i} class inst`);
        methodSpecsOnGenericTypeRecordsParsed += 1;
      }
    }
    const genericSpecOnTypeLayout = layoutFields([
      ["method", widths.methodDefinition], ["methodInst", genericInstWidth]
    ]);
    checkDefinitionSection("generic_method_specs_on_type", genericSpecsOnTypeSec, genericSpecOnTypeLayout);
    if (genericSpecsOnTypeSec.count > 0) {
      const buf = readExact(fd, genericSpecsOnTypeSec.offset, genericSpecsOnTypeSec.size);
      for (let i = 0; i < genericSpecsOnTypeSec.count; i += 1) {
        const base = i * genericSpecOnTypeLayout.recordSize;
        const methodIdx = readVar(buf, base + genericSpecOnTypeLayout.method, widths.methodDefinition, `generic method spec on type ${i} method`);
        if (methodIdx.isNull || methodIdx.value >= methodSec.count) {
          fail(`version-108 generic method spec on type ${i} method index ${methodIdx.value} is outside declared methods count ${methodSec.count}`);
        }
        readVar(buf, base + genericSpecOnTypeLayout.methodInst, genericInstWidth, `generic method spec on type ${i} method inst`);
        genericMethodSpecsOnTypeRecordsParsed += 1;
      }
    }
    const methodSpecLayout = layoutFields([
      ["method", widths.methodDefinition], ["classInst", genericInstWidth], ["methodInst", genericInstWidth]
    ]);
    checkDefinitionSection("method_specs", methodSpecSec, methodSpecLayout);
    if (methodSpecSec.count > 0) {
      const buf = readExact(fd, methodSpecSec.offset, methodSpecSec.size);
      for (let i = 0; i < methodSpecSec.count; i += 1) {
        const base = i * methodSpecLayout.recordSize;
        const methodIdx = readVar(buf, base + methodSpecLayout.method, widths.methodDefinition, `method spec ${i} method`);
        if (methodIdx.isNull || methodIdx.value >= methodSec.count) {
          fail(`version-108 method spec ${i} method index ${methodIdx.value} is outside declared methods count ${methodSec.count}`);
        }
        readVar(buf, base + methodSpecLayout.classInst, genericInstWidth, `method spec ${i} class inst`);
        readVar(buf, base + methodSpecLayout.methodInst, genericInstWidth, `method spec ${i} method inst`);
        methodSpecRecordsParsed += 1;
      }
    }
    const genericMethodFuncLayout = layoutFields([
      ["genericMethod", methodSpecWidth], ["method", genericMethodPointerWidth], ["invoker", invokerWidth]
    ]);
    checkDefinitionSection("generic_method_functions_definitions", genericMethodFuncSec, genericMethodFuncLayout);
    if (genericMethodFuncSec.count > 0) {
      const buf = readExact(fd, genericMethodFuncSec.offset, genericMethodFuncSec.size);
      for (let i = 0; i < genericMethodFuncSec.count; i += 1) {
        const base = i * genericMethodFuncLayout.recordSize;
        const specIdx = readVar(buf, base + genericMethodFuncLayout.genericMethod, methodSpecWidth, `generic method function ${i} spec`);
        if (specIdx.isNull || specIdx.value >= totalMethodSpecs) {
          fail(`version-108 generic method function ${i} spec index ${specIdx.value} is outside total method specs ${totalMethodSpecs}`);
        }
        readVar(buf, base + genericMethodFuncLayout.method, genericMethodPointerWidth, `generic method function ${i} method pointer`);
        readVar(buf, base + genericMethodFuncLayout.invoker, invokerWidth, `generic method function ${i} invoker`);
        genericMethodFunctionRecordsParsed += 1;
      }
    }
    const genericMethodFuncAdjustorLayout = layoutFields([
      ["genericMethod", methodSpecWidth], ["method", genericMethodPointerWidth], ["invoker", invokerWidth], ["adjustor", adjustorThunkWidth]
    ]);
    checkDefinitionSection("generic_method_functions_definitions_with_adjustor", genericMethodFuncAdjustorSec, genericMethodFuncAdjustorLayout);
    if (genericMethodFuncAdjustorSec.count > 0) {
      const buf = readExact(fd, genericMethodFuncAdjustorSec.offset, genericMethodFuncAdjustorSec.size);
      for (let i = 0; i < genericMethodFuncAdjustorSec.count; i += 1) {
        const base = i * genericMethodFuncAdjustorLayout.recordSize;
        const specIdx = readVar(buf, base + genericMethodFuncAdjustorLayout.genericMethod, methodSpecWidth, `generic method function with adjustor ${i} spec`);
        if (specIdx.isNull || specIdx.value >= totalMethodSpecs) {
          fail(`version-108 generic method function with adjustor ${i} spec index ${specIdx.value} is outside total method specs ${totalMethodSpecs}`);
        }
        readVar(buf, base + genericMethodFuncAdjustorLayout.method, genericMethodPointerWidth, `generic method function with adjustor ${i} method pointer`);
        readVar(buf, base + genericMethodFuncAdjustorLayout.invoker, invokerWidth, `generic method function with adjustor ${i} invoker`);
        readVar(buf, base + genericMethodFuncAdjustorLayout.adjustor, adjustorThunkWidth, `generic method function with adjustor ${i} adjustor`);
        genericMethodFunctionWithAdjustorRecordsParsed += 1;
      }
    }

    const rgctxRangeLayout = layoutFields([["token", 4], ["start", 4], ["length", 4]]);
    checkDefinitionSection("rgctx_ranges", rgctxRangeSec, rgctxRangeLayout);
    if (rgctxRangeSec.count > 0) {
      const buf = readExact(fd, rgctxRangeSec.offset, rgctxRangeSec.size);
      for (let i = 0; i < rgctxRangeSec.count; i += 1) {
        const base = i * rgctxRangeLayout.recordSize;
        const start = buf.readInt32LE(base + rgctxRangeLayout.start);
        const length = buf.readInt32LE(base + rgctxRangeLayout.length);
        if (length < 0) fail(`version-108 rgctx range ${i} has negative length ${length}`);
        if (length > 0 && (start < 0 || start + length > rgctxValueSec.count)) {
          fail(`version-108 rgctx range ${i} range ${start}+${length} exceeds declared rgctx_values count ${rgctxValueSec.count}`);
        }
        if (length === 0 && start > rgctxValueSec.count) {
          fail(`version-108 rgctx range ${i} start ${start} exceeds declared rgctx_values count ${rgctxValueSec.count}`);
        }
        rgctxRangeRecordsParsed += 1;
      }
    }
    const rgctxValueLayout = layoutFields([["type", 1], ["data", 4]]);
    checkDefinitionSection("rgctx_values", rgctxValueSec, rgctxValueLayout);
    if (rgctxValueSec.count > 0) {
      const buf = readExact(fd, rgctxValueSec.offset, rgctxValueSec.size);
      for (let i = 0; i < rgctxValueSec.count; i += 1) {
        const base = i * rgctxValueLayout.recordSize;
        const type = buf.readUInt8(base + rgctxValueLayout.type);
        if (type > 8) fail(`version-108 rgctx value ${i} has unknown type ${type}`);
        rgctxValueRecordsParsed += 1;
      }
    }
    const windowsTypeNameSec = sections.windows_runtime_type_names;
    const windowsStringSec = sections.windows_runtime_strings;
    if (windowsTypeNameSec.size !== 0 || windowsTypeNameSec.count !== 0 ||
        windowsStringSec.size !== 0 || windowsStringSec.count !== 0) {
      fail("version-108 windows-runtime metadata tables are non-empty but not decoded by this adapter (fail-closed)");
    }
  }

  const identifierSample = [];
  const seenIdentifiers = new Set();
  for (const text of strings.values()) {
    if (identifierSample.length >= limits.maxIdentifierSamples) break;
    if (text === null || !isSafeIdentifier(text) || seenIdentifiers.has(text)) continue;
    seenIdentifiers.add(text);
    identifierSample.push(text);
  }

  const literalSample = [];
  let literalSampleRedacted = 0;
  let literalSampleTruncated = 0;
  if (literalCount > 0 && limits.maxLiteralSamples > 0) {
    const scanLimit = Math.min(literalCount, 4096);
    for (let i = 0; i < scanLimit && literalSample.length < limits.maxLiteralSamples; i += 1) {
      const length = literalOffsets[i + 1] - literalOffsets[i];
      if (length < 3) continue;
      const readLength = Math.min(length, limits.maxLiteralReadBytes);
      const rawBytes = readExact(fd, slDataSec.offset + literalOffsets[i], readLength);
      const rawText = rawBytes.toString("utf8");
      if (!/^[\x20-\x7e\u00a0-\uffff]+$/.test(rawText) || rawText.includes("\ufffd")) continue;
      const sanitized = sanitizeLiteral(rawText, limits.maxSampleLength);
      const wasTruncated = sanitized.truncated || length > readLength;
      if (sanitized.redacted) literalSampleRedacted += 1;
      if (wasTruncated) literalSampleTruncated += 1;
      literalSample.push(
        wasTruncated && !sanitized.redacted && !sanitized.value.endsWith("...")
          ? `${sanitized.value}...`
          : sanitized.value
      );
    }
  }

  const sectionSummary = {};
  const declaredSectionCounts = {};
  for (const section of sectionList) {
    sectionSummary[section.name] = { offset: section.offset, size: section.size, count: section.count };
    declaredSectionCounts[section.name] = section.count;
  }

  return {
    bytes: st.size,
    magic_hex: magicHex,
    metadata_version: 108,
    supported_version: true,
    partial_version: true,
    header_size: V108_HEADER_SIZE,
    header_valid: true,
    complete: false,
    limited_reasons: ["partial-version-108"],
    string_count: stringCount,
    string_table_bytes: strSec.size,
    invalid_utf8_strings: invalidUtf8Strings,
    string_literal_count: literalCount,
    string_literal_total_bytes: literalTotalBytes,
    string_literal_data_bytes: slDataSec.size,
    image_count: imgSec.count,
    image_type_count_total: imageTypeCountTotal,
    image_record_size: imageRecordSize,
    image_names_sample: imageNamesSample,
    identifier_sample: identifierSample,
    string_literal_sample: literalSample,
    string_literal_sample_redacted: literalSampleRedacted,
    string_literal_sample_truncated: literalSampleTruncated,
    type_definition_records_parsed: typeRecordsParsed,
    method_records_parsed: methodRecordsParsed,
    field_records_parsed: fieldRecordsParsed,
    type_definition_record_size: typeLayout ? typeLayout.recordSize : null,
    method_record_size: methodLayout ? methodLayout.recordSize : null,
    field_record_size: fieldLayout ? fieldLayout.recordSize : null,
    variable_index_widths: anyDefinition ? {
      type: widths.type,
      type_definition: widths.typeDefinition,
      generic_container: widths.genericContainer,
      parameter_definition: widths.parameterDefinition,
      interface_offset: widths.interfaceOffset,
      event: widths.event,
      property: widths.property,
      nested_type: widths.nestedType,
      method_definition: widths.methodDefinition,
      generic_parameter: widths.genericParameter,
      field: widths.field,
      default_value_data: widths.defaultValueData
    } : null,
    type_names_sample: typeNamesSample,
    method_names_sample: methodNamesSample,
    field_names_sample: fieldNamesSample,
    parameter_records_parsed: parameterRecordsParsed,
    parameter_record_size: anyDefinition ? parameterLayout.recordSize : null,
    parameter_names_sample: parameterNamesSample,
    event_records_parsed: eventRecordsParsed,
    event_record_size: anyDefinition ? eventLayout.recordSize : null,
    event_names_sample: eventNamesSample,
    property_records_parsed: propertyRecordsParsed,
    property_record_size: anyDefinition ? propertyLayout.recordSize : null,
    property_names_sample: propertyNamesSample,
    generic_container_records_parsed: genericContainerRecordsParsed,
    generic_container_record_size: anyDefinition ? genericContainerLayout.recordSize : null,
    generic_parameter_records_parsed: genericParameterRecordsParsed,
    generic_parameter_record_size: anyDefinition ? genericParameterLayout.recordSize : null,
    generic_parameter_names_sample: genericParameterNamesSample,
    nested_type_records_parsed: nestedTypeRecordsParsed,
    interface_records_parsed: interfaceRecordsParsed,
    interface_offset_records_parsed: interfaceOffsetRecordsParsed,
    vtable_method_records_parsed: vtableMethodRecordsParsed,
    assembly_records_parsed: assemblyRecordsParsed,
    assembly_record_size: anyDefinition ? assemblyLayout.recordSize : null,
    assembly_names_sample: assemblyNamesSample,
    referenced_assembly_records_parsed: referencedAssemblyRecordsParsed,
    field_default_value_records_parsed: fieldDefaultValueRecordsParsed,
    parameter_default_value_records_parsed: parameterDefaultValueRecordsParsed,
    field_ref_records_parsed: fieldRefRecordsParsed,
    static_constructor_type_indices_parsed: staticConstructorIndicesParsed,
    invoker_indices_parsed: invokerIndicesParsed,
    field_marshaled_size_records_parsed: fieldMarshaledSizeRecordsParsed,
    field_marshaled_size_record_size: anyDefinition ? marshaledLayout.recordSize : null,
    generic_parameter_constraint_records_parsed: genericParameterConstraintRecordsParsed,
    type_inline_array_records_parsed: typeInlineArrayRecordsParsed,
    type_inline_array_record_size: anyDefinition ? inlineArrayLayout.recordSize : null,
    attribute_data_range_records_parsed: attributeDataRangeRecordsParsed,
    attribute_data_range_record_size: anyDefinition ? attributeRangeLayout.recordSize : null,
    unresolved_virtual_call_type_records_parsed: unresolvedVirtualCallTypeRecordsParsed,
    unresolved_virtual_call_range_records_parsed: unresolvedVirtualCallRangeRecordsParsed,
    exported_type_records_parsed: exportedTypeRecordsParsed,
    method_specs_on_generic_type_records_parsed: methodSpecsOnGenericTypeRecordsParsed,
    generic_method_specs_on_type_records_parsed: genericMethodSpecsOnTypeRecordsParsed,
    method_spec_records_parsed: methodSpecRecordsParsed,
    generic_method_function_records_parsed: genericMethodFunctionRecordsParsed,
    generic_method_function_with_adjustor_records_parsed: genericMethodFunctionWithAdjustorRecordsParsed,
    rgctx_range_records_parsed: rgctxRangeRecordsParsed,
    rgctx_value_records_parsed: rgctxValueRecordsParsed,
    method_spec_index_widths: anyDefinition ? {
      generic_inst: genericInstWidth,
      method_spec: methodSpecWidth,
      invoker: invokerWidth,
      generic_method_pointer: genericMethodPointerWidth,
      adjustor_thunk: adjustorThunkWidth
    } : null,
    attribute_data_bytes: anyDefinition ? rawAttributeDataBytes : null,
    attribute_data_sha256: anyDefinition ? rawAttributeDataSha256 : null,
    default_value_data_bytes: anyDefinition ? rawDefaultValueDataBytes : null,
    default_value_data_sha256: anyDefinition ? rawDefaultValueDataSha256 : null,
    windows_runtime_tables_empty: anyDefinition ? true : null,
    sections: sectionSummary,
    declared_section_counts: declaredSectionCounts,
    type_definition_count: declaredSectionCounts.type_definitions,
    method_count: declaredSectionCounts.methods,
    field_count: declaredSectionCounts.fields,
    property_count: declaredSectionCounts.properties,
    event_count: declaredSectionCounts.events,
    assembly_count: declaredSectionCounts.assemblies,
    generic_parameter_count: declaredSectionCounts.generic_parameters,
    error: null
  };
}

export function readIl2CppMetadata(filePath, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const abs = path.resolve(filePath);
  let st;
  try {
    st = statSync(abs);
  } catch {
    throw new Il2CppMetadataError("metadata file could not be stat'ed", { reason: "io-error" });
  }
  if (!st.isFile()) {
    throw new Il2CppMetadataError("metadata target is not a regular file", { reason: "io-error" });
  }
  if (st.size > limits.maxMetadataBytes) {
    throw new Il2CppMetadataError(
      `metadata size ${st.size} bytes exceeds maxMetadataBytes ${limits.maxMetadataBytes}; it was not opened or hashed`,
      { reason: "bounds-exceeded", bytes: st.size }
    );
  }
  if (st.size < 8) {
    throw new Il2CppMetadataError(
      `metadata file is too small (${st.size} bytes) to contain a magic value and version`,
      { reason: "truncated", bytes: st.size }
    );
  }

  let fd;
  try {
    fd = openSync(abs, "r");
  } catch {
    throw new Il2CppMetadataError("metadata file could not be opened", { reason: "io-error", bytes: st.size });
  }

  try {
    const prefix = readExact(fd, 0, 8);
    const magic = prefix.readUInt32LE(0);
    const magicHex = `0x${magic.toString(16).padStart(8, "0")}`;
    const version = prefix.readInt32LE(4);
    if (magic !== IL2CPP_METADATA_MAGIC) {
      throw new Il2CppMetadataError(
        `metadata magic 0xFAB11BAF not found (observed ${magicHex}); file is corrupt, truncated, or modified/encrypted by non-standard tooling`,
        { reason: "bad-magic", magic_hex: magicHex, metadata_version: version, bytes: st.size }
      );
    }
    if (version === 108) {
      return readIl2CppMetadataV108(fd, st, magicHex, limits);
    }
    if (!SUPPORTED_METADATA_VERSIONS.includes(version)) {
      let headerDiagnostics = null;
      try {
        const diagnosticBytes = Math.min(st.size, UNSUPPORTED_HEADER_DIAGNOSTIC_BYTES);
        const diagnostic = readExact(fd, 0, diagnosticBytes);
        const wordCount = Math.min(
          Math.floor(diagnosticBytes / 4),
          UNSUPPORTED_HEADER_DIAGNOSTIC_WORDS
        );
        const words = [];
        for (let index = 0; index < wordCount; index += 1) {
          words.push(diagnostic.readUInt32LE(index * 4));
        }
        headerDiagnostics = {
          bytes_read: diagnosticBytes,
          prefix_sha256: createHash("sha256").update(diagnostic).digest("hex"),
          u32_le: words
        };
      } catch {
        headerDiagnostics = null;
      }
      throw new Il2CppMetadataError(
        `unsupported metadata version ${version} (supported: ${SUPPORTED_METADATA_VERSIONS.join(", ")})`,
        {
          reason: "unsupported-version",
          magic_hex: magicHex,
          metadata_version: version,
          supported_version: false,
          bytes: st.size,
          header_diagnostics: headerDiagnostics
        }
      );
    }
    if (st.size < METADATA_HEADER_SIZE) {
      throw new Il2CppMetadataError(
        `metadata file is truncated: ${st.size} bytes is smaller than the ${METADATA_HEADER_SIZE}-byte header for version ${version}`,
        {
          reason: "truncated",
          magic_hex: magicHex,
          metadata_version: version,
          supported_version: true,
          bytes: st.size
        }
      );
    }

    const headerBuf = readExact(fd, 0, METADATA_HEADER_SIZE);
    const pairs = headerPairsForVersion(version);
    const sections = {};
    for (const pair of pairs) {
      const offset = headerBuf.readUInt32LE(pair.offsetWord * 4);
      const size = headerBuf.readInt32LE(pair.sizeWord * 4);
      if (size < 0) {
        throw new Il2CppMetadataError(
          `metadata section ${pair.name} declares a negative size (${size})`,
          {
            reason: "corrupt",
            magic_hex: magicHex,
            metadata_version: version,
            supported_version: true,
            bytes: st.size
          }
        );
      }
      if (size > 0) {
        if (offset < METADATA_HEADER_SIZE) {
          throw new Il2CppMetadataError(
            `metadata section ${pair.name} offset ${offset} overlaps the ${METADATA_HEADER_SIZE}-byte header`,
            {
              reason: "corrupt",
              magic_hex: magicHex,
              metadata_version: version,
              supported_version: true,
              bytes: st.size
            }
          );
        }
        if (!Number.isSafeInteger(offset + size) || offset + size > st.size) {
          throw new Il2CppMetadataError(
            `metadata section ${pair.name} range ${offset}+${size} extends beyond file size ${st.size} (truncated or corrupt)`,
            {
              reason: "truncated",
              magic_hex: magicHex,
              metadata_version: version,
              supported_version: true,
              bytes: st.size
            }
          );
        }
      } else if (offset > st.size) {
        throw new Il2CppMetadataError(
          `metadata section ${pair.name} offset ${offset} is beyond file size ${st.size}`,
          {
            reason: "corrupt",
            magic_hex: magicHex,
            metadata_version: version,
            supported_version: true,
            bytes: st.size
          }
        );
      }
      sections[pair.name] = { offset, size };
    }

    const fail = (message, reason = "corrupt") => {
      throw new Il2CppMetadataError(message, {
        reason,
        magic_hex: magicHex,
        metadata_version: version,
        supported_version: true,
        bytes: st.size
      });
    };

    // Generated metadata writes the first header block directly after the
    // header; public format descriptions use stringLiteralOffset to verify the
    // header size and sub-version.
    if (sections.string_literal_table.offset !== METADATA_HEADER_SIZE) {
      fail(
        `string literal table offset ${sections.string_literal_table.offset} does not match the ${METADATA_HEADER_SIZE}-byte header size (corrupt, reordered or modified metadata)`
      );
    }

    const slTable = sections.string_literal_table;
    const slData = sections.string_literal_data;
    const strTable = sections.string_table;
    const imgSection = sections.images;

    if (strTable.size > limits.maxStringTableBytes) {
      fail(
        `string table size ${strTable.size} exceeds maxStringTableBytes ${limits.maxStringTableBytes}`,
        "bounds-exceeded"
      );
    }
    if (slTable.size > limits.maxStringLiteralTableBytes) {
      fail(
        `string literal table size ${slTable.size} exceeds maxStringLiteralTableBytes ${limits.maxStringLiteralTableBytes}`,
        "bounds-exceeded"
      );
    }
    if (slData.size > limits.maxStringLiteralDataBytes) {
      fail(
        `string literal data size ${slData.size} exceeds maxStringLiteralDataBytes ${limits.maxStringLiteralDataBytes}`,
        "bounds-exceeded"
      );
    }
    if (slTable.size % STRING_LITERAL_ENTRY_SIZE !== 0) {
      fail(
        `string literal table size ${slTable.size} is not a multiple of ${STRING_LITERAL_ENTRY_SIZE} bytes`
      );
    }
    const stringLiteralCount = slTable.size / STRING_LITERAL_ENTRY_SIZE;
    if (stringLiteralCount > limits.maxStringLiterals) {
      fail(
        `string literal count ${stringLiteralCount} exceeds maxStringLiterals ${limits.maxStringLiterals}`,
        "bounds-exceeded"
      );
    }
    if (imgSection.size % IMAGE_DEFINITION_SIZE !== 0) {
      fail(`image definition table size ${imgSection.size} is not a multiple of ${IMAGE_DEFINITION_SIZE} bytes`);
    }
    const imageCount = imgSection.size / IMAGE_DEFINITION_SIZE;
    if (imageCount > limits.maxImages) {
      fail(`image count ${imageCount} exceeds maxImages ${limits.maxImages}`, "bounds-exceeded");
    }

    // String table (NUL-terminated UTF-8). Name indexes are byte offsets from
    // the start of this table.
    const strings = new Map();
    let stringCount = 0;
    if (strTable.size > 0) {
      const strBuf = readExact(fd, strTable.offset, strTable.size);
      if (strBuf[strBuf.length - 1] !== 0) {
        fail("string table is not NUL-terminated");
      }
      let pos = 0;
      while (pos < strBuf.length) {
        if (stringCount >= limits.maxStrings) {
          fail(
            `string table entry count exceeds maxStrings ${limits.maxStrings}; string table parsing was truncated after ${stringCount} entries and remaining entries were not parsed`,
            "bounds-exceeded"
          );
        }
        const nul = strBuf.indexOf(0, pos);
        if (nul < 0) fail("string table contains an unterminated string");
        const text = decodeUtf8Strict(
          strBuf.subarray(pos, nul),
          "string table contains invalid UTF-8"
        );
        strings.set(pos, text);
        stringCount += 1;
        pos = nul + 1;
      }
    }

    // String literal table (8-byte entries: uint32 length, int32 dataIndex).
    const literalEntries = [];
    let literalTotalBytes = 0;
    if (slTable.size > 0) {
      const slTableBuf = readExact(fd, slTable.offset, slTable.size);
      for (let i = 0; i < stringLiteralCount; i += 1) {
        const base = i * STRING_LITERAL_ENTRY_SIZE;
        const length = slTableBuf.readUInt32LE(base);
        const dataIndex = slTableBuf.readInt32LE(base + 4);
        if (dataIndex < 0 || !Number.isSafeInteger(dataIndex + length) || dataIndex + length > slData.size) {
          fail(
            `string literal ${i} range ${dataIndex}+${length} exceeds string literal data size ${slData.size}`
          );
        }
        literalEntries.push({ length, dataIndex });
        literalTotalBytes += length;
        if (!Number.isSafeInteger(literalTotalBytes)) {
          fail("string literal total bytes exceed safe integer range");
        }
      }
    }

    // Image definitions (40-byte entries for versions 27/29/31; nameIndex is a
    // byte offset into the string table, token is expected to be 1).
    const imageNamesSample = [];
    let imageTypeCountTotal = 0;
    if (imageCount > 0) {
      const imgBuf = readExact(fd, imgSection.offset, imgSection.size);
      for (let i = 0; i < imageCount; i += 1) {
        const base = i * IMAGE_DEFINITION_SIZE;
        const nameIndex = imgBuf.readUInt32LE(base);
        const typeCount = imgBuf.readUInt32LE(base + 12);
        const token = imgBuf.readUInt32LE(base + 28);
        if (token !== 1) {
          fail(`image ${i} token ${token} failed integrity sanity check (expected 1)`);
        }
        const rawName = strings.get(nameIndex);
        if (rawName === undefined) {
          fail(`image ${i} name index ${nameIndex} does not point to a string-table entry start`);
        }
        imageTypeCountTotal += typeCount;
        if (!Number.isSafeInteger(imageTypeCountTotal)) {
          fail("image type count total exceeds safe integer range");
        }
        if (imageNamesSample.length < limits.maxIdentifierSamples) {
          imageNamesSample.push(sanitizeImageName(rawName));
        }
      }
    }

    // Bounded identifier sample from the string table.
    const identifierSample = [];
    const seenIdentifiers = new Set();
    for (const text of strings.values()) {
      if (identifierSample.length >= limits.maxIdentifierSamples) break;
      if (!isSafeIdentifier(text) || seenIdentifiers.has(text)) continue;
      seenIdentifiers.add(text);
      identifierSample.push(text);
    }

    // Bounded, sanitized string-literal sample.
    const literalSample = [];
    let literalSampleRedacted = 0;
    let literalSampleTruncated = 0;
    if (literalEntries.length > 0 && limits.maxLiteralSamples > 0) {
      for (const entry of literalEntries) {
        if (literalSample.length >= limits.maxLiteralSamples) break;
        if (entry.length === 0) {
          literalSample.push("");
          continue;
        }
        const readLength = Math.min(entry.length, limits.maxLiteralReadBytes);
        const rawBytes = readExact(fd, slData.offset + entry.dataIndex, readLength);
        const rawText = rawBytes.toString("utf8");
        const sanitized = sanitizeLiteral(rawText, limits.maxSampleLength);
        const wasTruncated = sanitized.truncated || entry.length > readLength;
        if (sanitized.redacted) literalSampleRedacted += 1;
        if (wasTruncated) literalSampleTruncated += 1;
        literalSample.push(wasTruncated && !sanitized.redacted && !sanitized.value.endsWith("...")
          ? `${sanitized.value}...`
          : sanitized.value);
      }
    }

    const sectionSummary = {};
    for (const pair of pairs) {
      sectionSummary[pair.name] = { ...sections[pair.name] };
    }

    return {
      bytes: st.size,
      magic_hex: magicHex,
      metadata_version: version,
      supported_version: true,
      header_size: METADATA_HEADER_SIZE,
      header_valid: true,
      complete: true,
      limited_reasons: [],
      string_count: stringCount,
      string_table_bytes: strTable.size,
      string_literal_count: stringLiteralCount,
      string_literal_total_bytes: literalTotalBytes,
      string_literal_data_bytes: slData.size,
      image_count: imageCount,
      image_type_count_total: imageTypeCountTotal,
      image_names_sample: imageNamesSample,
      identifier_sample: identifierSample,
      string_literal_sample: literalSample,
      string_literal_sample_redacted: literalSampleRedacted,
      string_literal_sample_truncated: literalSampleTruncated,
      sections: sectionSummary,
      error: null
    };
  } finally {
    try {
      closeSync(fd);
    } catch {
      // ignore close errors
    }
  }
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(filePath);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hashDigest(hash)));
  });
}

function hashDigest(hash) {
  return hash.digest("hex");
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

function emptyMetadataRecord(label) {
  return {
    path: label,
    bytes: 0,
    sha256: null,
    magic_hex: null,
    metadata_version: null,
    supported_version: null,
    partial_version: false,
    header_size: null,
    header_valid: false,
    complete: false,
    limited_reasons: [],
    string_count: null,
    string_table_bytes: null,
    invalid_utf8_strings: 0,
    string_literal_count: null,
    string_literal_total_bytes: null,
    string_literal_data_bytes: null,
    image_count: null,
    image_type_count_total: null,
    image_record_size: null,
    image_names_sample: [],
    identifier_sample: [],
    string_literal_sample: [],
    string_literal_sample_redacted: 0,
    string_literal_sample_truncated: 0,
    type_definition_records_parsed: null,
    method_records_parsed: null,
    field_records_parsed: null,
    type_definition_record_size: null,
    method_record_size: null,
    field_record_size: null,
    variable_index_widths: null,
    type_names_sample: [],
    method_names_sample: [],
    field_names_sample: [],
    parameter_records_parsed: null,
    parameter_record_size: null,
    parameter_names_sample: [],
    event_records_parsed: null,
    event_record_size: null,
    event_names_sample: [],
    property_records_parsed: null,
    property_record_size: null,
    property_names_sample: [],
    generic_container_records_parsed: null,
    generic_container_record_size: null,
    generic_parameter_records_parsed: null,
    generic_parameter_record_size: null,
    generic_parameter_names_sample: [],
    nested_type_records_parsed: null,
    interface_records_parsed: null,
    interface_offset_records_parsed: null,
    vtable_method_records_parsed: null,
    assembly_records_parsed: null,
    assembly_record_size: null,
    assembly_names_sample: [],
    referenced_assembly_records_parsed: null,
    field_default_value_records_parsed: null,
    parameter_default_value_records_parsed: null,
    field_ref_records_parsed: null,
    static_constructor_type_indices_parsed: null,
    invoker_indices_parsed: null,
    field_marshaled_size_records_parsed: null,
    field_marshaled_size_record_size: null,
    generic_parameter_constraint_records_parsed: null,
    type_inline_array_records_parsed: null,
    type_inline_array_record_size: null,
    attribute_data_range_records_parsed: null,
    attribute_data_range_record_size: null,
    unresolved_virtual_call_type_records_parsed: null,
    unresolved_virtual_call_range_records_parsed: null,
    exported_type_records_parsed: null,
    method_specs_on_generic_type_records_parsed: null,
    generic_method_specs_on_type_records_parsed: null,
    method_spec_records_parsed: null,
    generic_method_function_records_parsed: null,
    generic_method_function_with_adjustor_records_parsed: null,
    rgctx_range_records_parsed: null,
    rgctx_value_records_parsed: null,
    method_spec_index_widths: null,
    attribute_data_bytes: null,
    attribute_data_sha256: null,
    default_value_data_bytes: null,
    default_value_data_sha256: null,
    windows_runtime_tables_empty: null,
    sections: null,
    declared_section_counts: null,
    type_definition_count: null,
    method_count: null,
    field_count: null,
    property_count: null,
    event_count: null,
    assembly_count: null,
    generic_parameter_count: null,
    error: null
  };
}

async function scanMetadata(candidate, limits) {
  const record = emptyMetadataRecord(candidate.label);
  const findings = [];
  const notes = [];

  let st;
  try {
    st = statSync(candidate.abs);
  } catch {
    record.error = "metadata file could not be stat'ed";
    record.limited_reasons.push("io-error");
    notes.push(`metadata could not be audited: ${candidate.label} (metadata file could not be stat'ed)`);
    findings.push(
      makeFinding(
        "NREA-IL2CPP-004",
        "high",
        "IL2CPP global-metadata.dat could not be audited",
        "audit-coverage",
        candidate.label,
        "Metadata file was not audited (fail-closed): metadata file could not be stat'ed. No metadata or exposure claim is made.",
        "Re-run the audit on an intact global-metadata.dat within the configured --max-* bounds, or inspect the build pipeline that produced the player."
      )
    );
    return { metadata: record, findings, notes };
  }
  record.bytes = st.size;

  const failClosed = (message, reason) => {
    record.error = message;
    record.limited_reasons = [reason];
    record.complete = false;
    notes.push(`metadata could not be audited: ${candidate.label} (${message})`);
    findings.push(
      makeFinding(
        "NREA-IL2CPP-004",
        "high",
        "IL2CPP global-metadata.dat could not be audited",
        "audit-coverage",
        candidate.label,
        `Metadata was not audited (fail-closed): ${message}. No metadata or exposure claim is made for this file.`,
        "Audit an intact, unmodified Unity IL2CPP global-metadata.dat for a supported metadata version (27, 29, 31 or partial version 108) within the configured --max-* bounds. Unsupported, corrupt, truncated, oversized or third-party modified/encrypted metadata is reported as uninspected, not clean; no decryption is attempted."
      )
    );
    return { metadata: record, findings, notes };
  };

  if (st.size > limits.maxMetadataBytes) {
    record.error = "metadata exceeds maxMetadataBytes limit";
    record.limited_reasons = ["bounds-exceeded"];
    notes.push(
      `metadata skipped (${st.size} bytes exceeds maxMetadataBytes ${limits.maxMetadataBytes}): ${candidate.label}`
    );
    findings.push(
      makeFinding(
        "NREA-IL2CPP-004",
        "high",
        "IL2CPP global-metadata.dat could not be audited",
        "audit-coverage",
        candidate.label,
        `Metadata size ${st.size} bytes exceeds maxMetadataBytes ${limits.maxMetadataBytes}; it was not opened or hashed and no metadata or exposure claim is made.`,
        "Audit a smaller metadata file or raise --max-metadata-bytes deliberately; the file was not inspected."
      )
    );
    return { metadata: record, findings, notes };
  }

  try {
    record.sha256 = await sha256File(candidate.abs);
  } catch {
    return failClosed("metadata file could not be hashed", "io-error");
  }

  let parsed;
  try {
    parsed = readIl2CppMetadata(candidate.abs, { limits });
  } catch (err) {
    if (err instanceof Il2CppMetadataError) {
      const details = err.details || {};
      if (typeof details.magic_hex === "string") record.magic_hex = details.magic_hex;
      if (typeof details.metadata_version === "number") record.metadata_version = details.metadata_version;
      if (typeof details.supported_version === "boolean") record.supported_version = details.supported_version;
      if (typeof details.partial_version === "boolean") record.partial_version = details.partial_version;
      if (details.header_diagnostics && typeof details.header_diagnostics === "object") {
        record.header_diagnostics = details.header_diagnostics;
      }
      if (details.reason === "unsupported-version") record.supported_version = false;
      return failClosed(err.message, details.reason || "corrupt");
    }
    return failClosed("metadata could not be read or parsed", "read-error");
  }

  for (const key of Object.keys(parsed)) {
    record[key] = parsed[key];
  }

  const imageSample =
    record.image_names_sample.length > 0 ? record.image_names_sample.join(", ") : "(none)";
  const identifierSample =
    record.identifier_sample.length > 0 ? record.identifier_sample.join(", ") : "(none)";
  const literalSample =
    record.string_literal_sample.length > 0 ? record.string_literal_sample.join(" | ") : "(none)";

  const partialNote = record.partial_version
    ? ` Version 108 is observed partially: ${V108_SECTION_NAMES.length} header sections, bounded string table, string-literal offset/data sample, image definitions and bounded definition/parameter/event/property/generic/nested/interface/assembly/default-value/field-ref/static-constructor/invoker/marshaled-size/inline-array/attribute-range/unresolved-call/exported-type/method-spec/generic-method/rgctx records were checked; windows-runtime tables (non-empty tables fail closed), raw attribute-data/default-value payload interpretation and native code were not decoded.`
    : "";
  if (record.partial_version) {
    notes.push(
      `metadata ${candidate.label}: partial version 108 observation (header/section table, bounded string table, string-literal sample, image definitions and bounded structural metadata records; raw attribute/default-value bytes read and hashed, windows-runtime tables must be empty or fail closed; payload interpretation and native code not decoded; complete=false)`
    );
  }

  findings.push(
    makeFinding(
      "NREA-IL2CPP-001",
      "info",
      "Readable IL2CPP global-metadata.dat (plain metadata)",
      "metadata-exposure",
      candidate.label,
      `Unity IL2CPP global-metadata.dat is present and readable: metadata version ${record.metadata_version}, ` +
        `${record.bytes} bytes, SHA-256 ${record.sha256}. The header magic and section bounds are valid and the ` +
        `metadata is not encrypted or obfuscated by a non-standard scheme that this adapter can detect.${partialNote} ` +
        `IL2CPP metadata is readable by design; this is not by itself a vulnerability or a protection claim.`,
      "Treat global-metadata.dat as client-visible: keep authoritative game logic, pricing/business rules and secrets on a server you control. Metadata encryption/obfuscation tools exist but their client-side keys and decryption routines are extractable; do not rely on metadata secrecy as DRM."
    )
  );

  findings.push(
    makeFinding(
      "NREA-IL2CPP-002",
      "info",
      "IL2CPP metadata summary",
      "metadata-summary",
      candidate.label,
      (record.partial_version
        ? `Metadata version ${record.metadata_version} (partial observation; full versions 27/29/31): `
        : `Metadata version ${record.metadata_version} (supported subset 27/29/31): `) +
        `${record.string_count} string(s) (${record.string_table_bytes} bytes), ` +
        `${record.string_literal_count} string literal(s) (${record.string_literal_total_bytes} bytes, ` +
        `${record.string_literal_data_bytes} data bytes), ${record.image_count} image(s) ` +
        `(${record.image_type_count_total} declared type(s)). ` +
        `Image name sample (sanitized): ${imageSample}. Identifier sample (sanitized): ${identifierSample}. ` +
        (record.partial_version
          ? `Version-108 bounded records parsed: ${record.type_definition_records_parsed} type definition(s) (record size ${record.type_definition_record_size}), ${record.method_records_parsed} method(s) (record size ${record.method_record_size}), ${record.field_records_parsed} field(s) (record size ${record.field_record_size}), ${record.parameter_records_parsed} parameter(s), ${record.event_records_parsed} event(s), ${record.property_records_parsed} property(ies), ${record.generic_container_records_parsed} generic container(s), ${record.generic_parameter_records_parsed} generic parameter(s), ${record.nested_type_records_parsed} nested type(s), ${record.interface_records_parsed} interface(s), ${record.interface_offset_records_parsed} interface offset(s), ${record.vtable_method_records_parsed} vtable method(s), ${record.assembly_records_parsed} assembly(ies), ${record.referenced_assembly_records_parsed} referenced assembly(ies), ${record.field_default_value_records_parsed} field default(s), ${record.parameter_default_value_records_parsed} parameter default(s), ${record.field_ref_records_parsed} field ref(s), ${record.static_constructor_type_indices_parsed} static-constructor type index(es), ${record.invoker_indices_parsed} invoker index(es), ${record.field_marshaled_size_records_parsed} field marshaled size(s), ${record.generic_parameter_constraint_records_parsed} generic parameter constraint(s), ${record.type_inline_array_records_parsed} type inline array(s), ${record.attribute_data_range_records_parsed} attribute data range(s), ${record.unresolved_virtual_call_type_records_parsed} unresolved virtual-call type(s), ${record.unresolved_virtual_call_range_records_parsed} unresolved virtual-call range(s), ${record.exported_type_records_parsed} exported type(s), ${record.method_specs_on_generic_type_records_parsed} method spec(s) on generic type, ${record.generic_method_specs_on_type_records_parsed} generic method spec(s) on type, ${record.method_spec_records_parsed} method spec(s), ${record.generic_method_function_records_parsed} generic method function(s), ${record.generic_method_function_with_adjustor_records_parsed} generic method function(s) with adjustor, ${record.rgctx_range_records_parsed} rgctx range(s), ${record.rgctx_value_records_parsed} rgctx value(s); type name sample (sanitized): ${record.type_names_sample.length > 0 ? record.type_names_sample.join(", ") : "(none)"}; method name sample (sanitized): ${record.method_names_sample.length > 0 ? record.method_names_sample.join(", ") : "(none)"}; field name sample (sanitized): ${record.field_names_sample.length > 0 ? record.field_names_sample.join(", ") : "(none)"}; assembly name sample (sanitized): ${record.assembly_names_sample.length > 0 ? record.assembly_names_sample.join(", ") : "(none)"}. Header-declared counts: ${record.type_definition_count} type definition(s), ${record.method_count} method(s), ${record.field_count} field(s), ${record.property_count} property(ies), ${record.event_count} event(s), ${record.assembly_count} assembly(ies), ${record.generic_parameter_count} generic parameter(s). Windows-runtime tables (non-empty tables fail closed), raw attribute-data/default-value payload interpretation and native code were not decoded; other remaining tables were bounds-checked only.`
          : `Only header, string, string-literal and image tables were parsed; other definition tables were bounds-checked only.`),
      "Informational: use the counts and samples to understand what client-visible names and literals the player ships. No decompilation or full metadata parsing is performed."
    )
  );

  if (record.string_literal_count > 0) {
    findings.push(
      makeFinding(
        "NREA-IL2CPP-003",
        "info",
        "Readable string literals in IL2CPP metadata",
        "string-literal-exposure",
        candidate.label,
        `${record.string_literal_count} string literal(s) (${record.string_literal_total_bytes} bytes) are readable in global-metadata.dat. ` +
          `Bounded sanitized sample (${record.string_literal_sample.length} of ${record.string_literal_count}, redacted ${record.string_literal_sample_redacted}, truncated ${record.string_literal_sample_truncated}): ${literalSample}. ` +
          `Raw literal values are not logged when they look path-like, email-like or secret-like; redaction is heuristic.`,
        "Do not ship secrets, credentials, internal URLs or authoritative business rules in client string literals. Move authoritative logic and secret material to a server you control; client strings are extractable from a shipped player."
      )
    );
  } else {
    notes.push(`metadata ${candidate.label}: string literal table is empty`);
  }

  return { metadata: record, findings, notes };
}

function emptyLayoutRecord(label) {
  return {
    path: label,
    inspected: true,
    complete: true,
    truncated: false,
    truncation_reasons: [],
    entries_visited: 0,
    depth_limit_reached: false,
    native_binaries: [],
    has_game_assembly: false,
    has_unity_player: false,
    has_unity_framework: false,
    managed_dirs: [],
    managed_dll_count: 0,
    managed_dll_sample: [],
    debug_symbol_count: 0,
    debug_symbol_sample: [],
    debug_symbol_dir_count: 0,
    debug_symbol_dir_sample: [],
    backup_folders: [],
    il2cpp_output_dirs: [],
    source_file_count: 0,
    source_file_sample: [],
    source_exposure: false,
    il2cpp_resources_present: false,
    il2cpp_resources_dir: null,
    il2cpp_resources_file_count: 0,
    il2cpp_resources_bytes: 0,
    error: null
  };
}

function pushSample(list, value, cap) {
  if (list.length < cap) list.push(value);
}

function inspectLayout(rootAbs, label, limits) {
  const record = emptyLayoutRecord(label);
  const reasons = new Set();
  const budget = { visited: 0 };
  const nativeNames = new Set(["gameassembly.dll", "gameassembly.so", "gameassembly.dylib", "unityplayer.dll", "unityframework"]);
  const managedDirPrefixes = [];
  const backupPrefixes = [];
  const il2cppOutputPrefixes = [];

  const isUnderAnyPrefix = (relLower, prefixes) =>
    prefixes.some((prefix) => relLower === prefix || relLower.startsWith(`${prefix}/`));

  const walk = (dirAbs, relPrefix, depth) => {
    let entries;
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      reasons.add("unreadable-directory");
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const dirent of entries) {
      if (budget.visited >= limits.maxEntriesVisited) {
        reasons.add("max-entries-visited");
        return;
      }
      budget.visited += 1;
      if (dirent.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      const relLabel = sanitizeLabel(rel);
      const lowerName = dirent.name.toLowerCase();
      const lowerRel = rel.toLowerCase();

      if (dirent.isDirectory()) {
        if (lowerName === ".git") continue;
        if (lowerName.includes("backupthisfolder") || lowerName.includes("dontshipitwithyourgame")) {
          pushSample(record.backup_folders, relLabel, limits.maxReportedPaths);
          backupPrefixes.push(lowerRel);
          record.source_exposure = true;
        }
        if (lowerName === "il2cppoutput") {
          pushSample(record.il2cpp_output_dirs, relLabel, limits.maxReportedPaths);
          il2cppOutputPrefixes.push(lowerRel);
          record.source_exposure = true;
        }
        if (lowerName === "unityframework.framework") {
          pushSample(record.native_binaries, `${relLabel}/`, limits.maxReportedPaths);
          record.has_unity_framework = true;
        }
        if (lowerName === "managed") {
          const parentName = relPrefix ? relPrefix.split("/").pop().toLowerCase() : "";
          if (parentName.endsWith("_data")) {
            pushSample(record.managed_dirs, relLabel, limits.maxReportedPaths);
            managedDirPrefixes.push(lowerRel);
          }
        }
        if (lowerName === "resources") {
          const parentName = relPrefix ? relPrefix.split("/").pop().toLowerCase() : "";
          if (parentName === "il2cpp_data") {
            record.il2cpp_resources_present = true;
            record.il2cpp_resources_dir = relLabel;
          }
        }
        if (lowerName.endsWith(".dsym")) {
          record.debug_symbol_dir_count += 1;
          pushSample(record.debug_symbol_dir_sample, relLabel, limits.maxReportedPaths);
          // Do not descend into symbol bundles; their presence is the exposure.
          continue;
        }
        if (depth + 1 > limits.maxSearchDepth) {
          record.depth_limit_reached = true;
          reasons.add("max-search-depth");
          continue;
        }
        walk(abs, rel, depth + 1);
        continue;
      }

      if (!dirent.isFile()) continue;

      if (lowerName === "global-metadata.dat") continue;
      if (nativeNames.has(lowerName)) {
        pushSample(record.native_binaries, relLabel, limits.maxReportedPaths);
        if (lowerName.startsWith("gameassembly")) record.has_game_assembly = true;
        if (lowerName === "unityplayer.dll") record.has_unity_player = true;
        if (lowerName === "unityframework") record.has_unity_framework = true;
        continue;
      }
      if (lowerName.endsWith(".pdb") || lowerName.endsWith(".debug")) {
        record.debug_symbol_count += 1;
        pushSample(record.debug_symbol_sample, relLabel, limits.maxReportedPaths);
        continue;
      }
      if (lowerName.endsWith(".cpp") || lowerName.endsWith(".c") || lowerName.endsWith(".h")) {
        const inBackup = isUnderAnyPrefix(lowerRel, backupPrefixes);
        const inOutput = isUnderAnyPrefix(lowerRel, il2cppOutputPrefixes);
        if (inBackup || inOutput) {
          record.source_file_count += 1;
          record.source_exposure = true;
          pushSample(record.source_file_sample, relLabel, limits.maxReportedPaths);
        }
        continue;
      }
      if (lowerName.endsWith(".dll") && isUnderAnyPrefix(lowerRel, managedDirPrefixes)) {
        record.managed_dll_count += 1;
        pushSample(record.managed_dll_sample, relLabel, limits.maxReportedPaths);
        continue;
      }
      if (lowerRel.includes("il2cpp_data/resources/")) {
        record.il2cpp_resources_present = true;
        record.il2cpp_resources_file_count += 1;
        try {
          record.il2cpp_resources_bytes += statSync(abs).size;
        } catch {
          // ignore unreadable file sizes; the count is still recorded
        }
      }
    }
  };

  walk(rootAbs, "", 0);
  record.entries_visited = budget.visited;
  record.truncation_reasons = [...reasons].sort();
  record.truncated = record.truncation_reasons.length > 0;
  record.complete = !record.truncated;
  return record;
}

function layoutFindings(layout, hasMetadata, limits) {
  const findings = [];
  if (layout.source_exposure || layout.debug_symbol_count > 0 || layout.debug_symbol_dir_count > 0) {
    const severity = layout.source_exposure ? "high" : "medium";
    const parts = [];
    if (layout.debug_symbol_count > 0) {
      parts.push(
        `${layout.debug_symbol_count} debug symbol file(s) (${layout.debug_symbol_sample.slice(0, 6).join(", ")}${layout.debug_symbol_count > 6 ? ", ..." : ""})`
      );
    }
    if (layout.debug_symbol_dir_count > 0) {
      parts.push(
        `${layout.debug_symbol_dir_count} .dSYM symbol bundle(s) (${layout.debug_symbol_dir_sample.slice(0, 6).join(", ")}${layout.debug_symbol_dir_count > 6 ? ", ..." : ""})`
      );
    }
    if (layout.backup_folders.length > 0) {
      parts.push(
        `Unity IL2CPP backup folder(s) present (${layout.backup_folders.slice(0, 6).join(", ")}${layout.backup_folders.length > 6 ? ", ..." : ""})`
      );
    }
    if (layout.il2cpp_output_dirs.length > 0) {
      parts.push(
        `il2cppOutput folder(s) present (${layout.il2cpp_output_dirs.slice(0, 6).join(", ")}${layout.il2cpp_output_dirs.length > 6 ? ", ..." : ""})`
      );
    }
    if (layout.source_file_count > 0) {
      parts.push(
        `${layout.source_file_count} generated source file(s) (${layout.source_file_sample.slice(0, 6).join(", ")}${layout.source_file_count > 6 ? ", ..." : ""})`
      );
    }
    findings.push(
      makeFinding(
        "NREA-IL2CPP-005",
        severity,
        "Debug symbols or generated IL2CPP sources shipped in release layout",
        "debug-source-exposure",
        layout.path,
        `Release layout contains ${parts.join("; ")}. ` +
          `These artifacts can expose managed method/type names, generated C++ logic and file paths; ` +
          `source files are reported with high severity and symbol files alone with medium severity.`,
        "Remove Unity's *_BackUpThisFolder_ButDontShipItWithYourGame folder, generated il2cppOutput C/C++ sources and .pdb/.debug/.dSYM symbols from shipped release directories. Rebuild with release settings and strip symbols; do not ship debug symbols or generated sources."
      )
    );
  }

  const il2cppDetected = hasMetadata || layout.has_game_assembly || layout.has_unity_framework;
  if (layout.managed_dll_count > 0 && il2cppDetected) {
    findings.push(
      makeFinding(
        "NREA-IL2CPP-006",
        "medium",
        "Managed assemblies present alongside IL2CPP artifacts",
        "mixed-scripting-layout",
        layout.path,
        `${layout.managed_dll_count} managed DLL(s) found under ${layout.managed_dirs.slice(0, 4).join(", ") || "a Managed folder"} ` +
          `(${layout.managed_dll_sample.slice(0, 6).join(", ")}${layout.managed_dll_count > 6 ? ", ..." : ""}) ` +
          `while IL2CPP metadata or native IL2CPP binaries are also present. ` +
          `Managed DLLs are directly inspectable with .NET metadata readers.`,
        "Verify the build uses a consistent IL2CPP player and remove leftover Managed/*.dll assemblies from the shipped release directory if the player does not need them. Keep authoritative logic and secrets server-side."
      )
    );
  }

  if (layout.truncated) {
    findings.push(
      makeFinding(
        "NREA-IL2CPP-008",
        "medium",
        "IL2CPP release layout inspection incomplete (bounds reached)",
        "audit-coverage",
        layout.path,
        `Release layout inspection was incomplete (fail-closed): ${layout.truncation_reasons.join(", ")} ` +
          `(entries visited ${layout.entries_visited}, maxEntriesVisited ${limits.maxEntriesVisited}, ` +
          `maxSearchDepth ${limits.maxSearchDepth}). Missing findings do not mean the layout is clean.`,
        "Re-run the audit with higher --max-search-depth / --max-entries-visited deliberately on the release directory, or narrow the target to one player directory."
      )
    );
  }
  return findings;
}

function discoverMetadataFiles(targetAbs, limits) {
  const found = [];
  const reasons = new Set();
  const budget = { visited: 0 };
  const walk = (dirAbs, relPrefix, depth) => {
    let entries;
    try {
      entries = readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      reasons.add("unreadable-directory");
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, "en"));
    for (const dirent of entries) {
      if (budget.visited >= limits.maxEntriesVisited) {
        reasons.add("max-entries-visited");
        return;
      }
      budget.visited += 1;
      if (dirent.isSymbolicLink()) continue;
      const abs = path.join(dirAbs, dirent.name);
      const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
      if (dirent.isDirectory()) {
        if (dirent.name.toLowerCase() === ".git") continue;
        if (depth + 1 > limits.maxSearchDepth) {
          reasons.add("max-search-depth");
          continue;
        }
        walk(abs, rel, depth + 1);
      } else if (dirent.isFile() && dirent.name.toLowerCase() === "global-metadata.dat") {
        found.push({ abs, rel, label: sanitizeLabel(rel) });
      }
    }
  };
  walk(targetAbs, "", 0);
  found.sort((a, b) => a.label.localeCompare(b.label, "en"));
  return { found, truncation_reasons: [...reasons].sort(), entries_visited: budget.visited };
}

function releaseRootForMetadata(rel) {
  const segments = rel.split("/");
  const idx = segments.findIndex((seg) => seg.toLowerCase() === "il2cpp_data");
  if (idx > 0 && segments[idx - 1].toLowerCase().endsWith("_data")) {
    return {
      rootRel: segments.slice(0, idx - 1).join("/"),
      dataDirRel: segments.slice(0, idx).join("/")
    };
  }
  if (idx === 0) {
    return { rootRel: "", dataDirRel: "il2cpp_data" };
  }
  const dir = segments.slice(0, -1).join("/");
  return { rootRel: dir, dataDirRel: null };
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

export async function scanRelease(targetInput, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  validateLimits(limits);
  const target = path.resolve(targetInput);
  if (!existsSync(target)) throw new Error(`target not found: ${targetInput}`);
  const targetStat = statSync(target);
  if (!targetStat.isDirectory() && !targetStat.isFile()) {
    throw new Error("target must be a directory or a global-metadata.dat file");
  }

  const rootLabel = sanitizeLabel(path.basename(target));
  const findings = [];
  const notes = [];
  const metadataRecords = [];
  const layouts = [];
  const incompleteByPath = new Map();
  const addIncomplete = (findingPath, reason) => {
    if (!incompleteByPath.has(findingPath)) incompleteByPath.set(findingPath, new Set());
    incompleteByPath.get(findingPath).add(reason);
  };

  let targetKind;
  let metadataFound = 0;
  let metadataScanned = 0;
  let metadataTruncated = false;

  if (targetStat.isFile()) {
    targetKind = "metadata-file";
    metadataFound = 1;
    const candidate = { abs: target, rel: path.basename(target), label: sanitizeLabel(path.basename(target)) };
    const result = await scanMetadata(candidate, limits);
    metadataScanned = 1;
    metadataRecords.push(result.metadata);
    findings.push(...result.findings);
    notes.push(...result.notes);
    notes.push("single metadata file target: release layout (native binaries, symbols, managed assemblies) was not inspected");
  } else {
    targetKind = "release-directory";
    const discovery = discoverMetadataFiles(target, limits);
    for (const reason of discovery.truncation_reasons) addIncomplete(rootLabel, reason);
    if (discovery.truncation_reasons.length > 0) {
      notes.push(`metadata discovery was incomplete: ${discovery.truncation_reasons.join(", ")}`);
    }
    metadataFound = discovery.found.length;
    const selected = discovery.found.slice(0, limits.maxMetadataFiles);
    if (metadataFound > selected.length) {
      metadataTruncated = true;
      addIncomplete(rootLabel, "max-metadata-files");
      notes.push(
        `metadata file limit reached: scanned ${selected.length} of ${metadataFound} global-metadata.dat file(s) ` +
          `(--max-metadata-files ${limits.maxMetadataFiles})`
      );
    }

    const rootGroups = new Map();
    for (const candidate of selected) {
      const mapping = releaseRootForMetadata(candidate.rel);
      const key = mapping.rootRel;
      if (!rootGroups.has(key)) {
        rootGroups.set(key, { rootRel: key, dataDirRel: mapping.dataDirRel, candidates: [] });
      }
      if (!rootGroups.get(key).dataDirRel && mapping.dataDirRel) {
        rootGroups.get(key).dataDirRel = mapping.dataDirRel;
      }
      rootGroups.get(key).candidates.push(candidate);
    }

    for (const candidate of selected) {
      const result = await scanMetadata(candidate, limits);
      metadataScanned += 1;
      metadataRecords.push(result.metadata);
      findings.push(...result.findings);
      notes.push(...result.notes);
    }

    if (selected.length === 0) {
      const layout = inspectLayout(target, rootLabel, limits);
      layouts.push(layout);
      const hasManaged = layout.managed_dll_count > 0;
      findings.push(
        makeFinding(
          "NREA-IL2CPP-007",
          "low",
          "No IL2CPP global-metadata.dat found (layout uninspected)",
          "audit-coverage",
          rootLabel,
          `No global-metadata.dat was found under the target within --max-search-depth ${limits.maxSearchDepth} ` +
            `and --max-entries-visited ${limits.maxEntriesVisited}; IL2CPP metadata was not inspected (fail-closed, not a clean result). ` +
            `Layout entries visited: ${layout.entries_visited}; native binaries found: ${layout.native_binaries.length > 0 ? layout.native_binaries.join(", ") : "(none)"}; ` +
            `managed DLL count: ${layout.managed_dll_count}${hasManaged ? " (appears to be a Mono or mixed layout, not an IL2CPP metadata layout)" : ""}.`,
          "Point the adapter at a Unity IL2CPP release directory containing <Player>_Data/il2cpp_data/Metadata/global-metadata.dat (or at the metadata file itself), or verify the player uses the IL2CPP scripting backend."
        )
      );
      notes.push("no global-metadata.dat found under target directory");
      findings.push(...layoutFindings(layout, false, limits));
    } else {
      for (const [rootRel, group] of rootGroups) {
        const rootAbs = rootRel ? path.join(target, ...rootRel.split("/")) : target;
        const layoutLabel = rootRel ? sanitizeLabel(rootRel) : rootLabel;
        const layout = inspectLayout(rootAbs, layoutLabel, limits);
        layouts.push(layout);
        findings.push(...layoutFindings(layout, group.candidates.length > 0, limits));
        if (layout.depth_limit_reached) {
          notes.push(`layout ${layoutLabel}: search depth limit ${limits.maxSearchDepth} reached; deeper entries were not inspected`);
        }
      }
    }
  }

  // Deduplicate NREA-IL2CPP-008 findings emitted by layoutFindings and add any
  // discovery-level incompleteness for the same path.
  const deduped = [];
  const seenIds = new Set();
  for (const finding of findings) {
    if (finding.rule_id === "NREA-IL2CPP-008") {
      const extra = incompleteByPath.get(finding.path);
      if (extra && extra.size > 0) {
        const merged = new Set([...extra]);
        finding.evidence += ` Additional discovery bounds: ${[...merged].join(", ")}.`;
        incompleteByPath.delete(finding.path);
      }
    }
    if (seenIds.has(finding.id)) continue;
    seenIds.add(finding.id);
    deduped.push(finding);
  }
  for (const [findingPath, reasons] of incompleteByPath) {
    const id = `NREA-IL2CPP-008:${findingPath}`;
    if (seenIds.has(id)) continue;
    seenIds.add(id);
    deduped.push(
      makeFinding(
        "NREA-IL2CPP-008",
        "medium",
        "IL2CPP release layout inspection incomplete (bounds reached)",
        "audit-coverage",
        findingPath,
        `Discovery/inspection was incomplete (fail-closed): ${[...reasons].join(", ")}. ` +
          `Missing findings do not mean the target is clean.`,
        "Re-run the audit with higher --max-search-depth / --max-entries-visited / --max-metadata-files deliberately, or narrow the target to one player directory."
      )
    );
  }

  deduped.sort(
    (a, b) => a.path.localeCompare(b.path, "en") || a.rule_id.localeCompare(b.rule_id, "en")
  );

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: rootLabel,
    target_kind: targetKind,
    limits: { ...limits },
    metadata_files_found: metadataFound,
    metadata_files_scanned: metadataScanned,
    metadata_files_truncated: metadataTruncated,
    layouts,
    metadata: metadataRecords,
    findings: deduped,
    summary: summarizeFindings(deduped),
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
    "--max-metadata-files": ["maxMetadataFiles", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-entries-visited": ["maxEntriesVisited", false],
    "--max-metadata-bytes": ["maxMetadataBytes", false],
    "--max-string-table-bytes": ["maxStringTableBytes", false],
    "--max-strings": ["maxStrings", false],
    "--max-string-literal-table-bytes": ["maxStringLiteralTableBytes", false],
    "--max-string-literal-data-bytes": ["maxStringLiteralDataBytes", false],
    "--max-string-literals": ["maxStringLiterals", false],
    "--max-images": ["maxImages", false],
    "--max-type-definitions": ["maxTypeDefinitions", false],
    "--max-methods": ["maxMethods", false],
    "--max-fields": ["maxFields", false],
    "--max-definition-records": ["maxDefinitionRecords", false],
    "--max-definition-section-bytes": ["maxDefinitionSectionBytes", false],
    "--max-reported-paths": ["maxReportedPaths", false],
    "--max-identifier-samples": ["maxIdentifierSamples", false],
    "--max-literal-samples": ["maxLiteralSamples", false]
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
    process.stderr.write(`scan-il2cpp: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-il2cpp: missing <dir|global-metadata.dat>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-il2cpp: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `unity-il2cpp-adapter (experimental): ${report.metadata_files_scanned}/${report.metadata_files_found} metadata file(s), ` +
        `${report.layouts.length} layout(s), ${s.total} finding(s) ` +
        `[critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const meta of report.metadata) {
      const state = meta.error
        ? `error: ${meta.error}`
        : `version=${meta.metadata_version} strings=${meta.string_count} literals=${meta.string_literal_count} images=${meta.image_count} ${meta.complete ? "complete" : `partial (${meta.limited_reasons.join(", ")})`}`;
      process.stdout.write(`  metadata ${meta.path}: ${state}\n`);
    }
    for (const layout of report.layouts) {
      process.stdout.write(
        `  layout ${layout.path}: entries=${layout.entries_visited} gameAssembly=${layout.has_game_assembly} ` +
          `managedDlls=${layout.managed_dll_count} symbols=${layout.debug_symbol_count + layout.debug_symbol_dir_count} ` +
          `sourceExposure=${layout.source_exposure} ${layout.complete ? "complete" : `partial (${layout.truncation_reasons.join(", ")})`}\n`
      );
    }
    for (const finding of report.findings) {
      process.stdout.write(`  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`);
    }
    for (const note of report.notes) process.stdout.write(`  note: ${note}\n`);
    if (opts.json) process.stdout.write(`report: ${toPosix(opts.json)}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      process.stderr.write(
        `unity-il2cpp-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`unity-il2cpp-adapter: ${err.message}\n`);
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
