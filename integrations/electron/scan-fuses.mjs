#!/usr/bin/env node
// NREA optional Electron fuse audit adapter (experimental).
//
// Read-only, bounded scanner for Electron fuse wire bytes in shipped binaries.
// Fuse wire layout (verified 2026-12-16 from the official Electron Fuses docs
// and the @electron/fuses source):
//
//   | sentinel (32 ASCII bytes) | fuse_version (1 byte) | fuse_wire_length (1 byte) | fuse_wire (N bytes) |
//
// Sentinel: dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX
// State bytes: 0x30 ("0") disabled, 0x31 ("1") enabled, 0x72 ("r") removed.
// Schema v1 order matches @electron/fuses FuseV1Options and Electron's
// build/fuses/fuses.json5. Fuses are package-time flags, not encryption or
// signing: the OS code signature is what protects them from being flipped back.
//
// Usage:
//   node integrations/electron/scan-fuses.mjs <release-dir|binary> [options]
//
// Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const ADAPTER_NAME = "nrea-electron-fuse-adapter";
const ADAPTER_VERSION = "0.1.0";
const DEFAULT_FAIL_ON = "high";

export const FUSE_SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const SENTINEL_BYTES = Buffer.from(FUSE_SENTINEL, "ascii");
const HEADER_LEN = 2;
const MAX_WIRE_LEN = 255;

export const FUSE_STATE_BYTES = Object.freeze({
  disabled: 0x30,
  enabled: 0x31,
  removed: 0x72
});

export const DEFAULT_LIMITS = Object.freeze({
  maxBinaries: 8,
  maxSearchDepth: 5,
  maxBinaryBytes: 512 * 1024 * 1024,
  chunkBytes: 4 * 1024 * 1024,
  maxSentinels: 8
});

const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });

// Official Electron fuse schema v1. Index order is part of the wire format.
export const FUSE_V1_SCHEMA = Object.freeze([
  {
    index: 0,
    key: "runAsNode",
    electronOption: "RunAsNode",
    defaultState: "enabled",
    recommendedState: "disabled",
    insecureState: "enabled",
    ruleId: "NREA-EFUSE-001",
    severity: "high",
    title: "Electron runAsNode fuse is enabled (ELECTRON_RUN_AS_NODE accepted)",
    remediation:
      "Disable the runAsNode fuse at package time (FuseV1Options.RunAsNode = false via @electron/fuses) before code signing, then sign and notarize the packaged app."
  },
  {
    index: 1,
    key: "cookieEncryption",
    electronOption: "EnableCookieEncryption",
    defaultState: "disabled",
    recommendedState: "enabled",
    insecureState: "disabled",
    ruleId: "NREA-EFUSE-002",
    severity: "medium",
    title: "Electron cookieEncryption fuse is disabled (cookies stored without OS-level encryption)",
    remediation:
      "Enable the cookieEncryption fuse at package time (FuseV1Options.EnableCookieEncryption = true) before code signing; this is a one-way transition for existing cookie stores."
  },
  {
    index: 2,
    key: "nodeOptions",
    electronOption: "EnableNodeOptionsEnvironmentVariable",
    defaultState: "enabled",
    recommendedState: "disabled",
    insecureState: "enabled",
    ruleId: "NREA-EFUSE-003",
    severity: "high",
    title: "Electron nodeOptions fuse is enabled (NODE_OPTIONS and NODE_EXTRA_CA_CERTS respected)",
    remediation:
      "Disable the nodeOptions fuse at package time (FuseV1Options.EnableNodeOptionsEnvironmentVariable = false) before code signing."
  },
  {
    index: 3,
    key: "nodeCliInspect",
    electronOption: "EnableNodeCliInspectArguments",
    defaultState: "enabled",
    recommendedState: "disabled",
    insecureState: "enabled",
    ruleId: "NREA-EFUSE-004",
    severity: "high",
    title: "Electron nodeCliInspect fuse is enabled (--inspect CLI flags respected)",
    remediation:
      "Disable the nodeCliInspect fuse at package time (FuseV1Options.EnableNodeCliInspectArguments = false) before code signing."
  },
  {
    index: 4,
    key: "embeddedAsarIntegrityValidation",
    electronOption: "EnableEmbeddedAsarIntegrityValidation",
    defaultState: "disabled",
    recommendedState: "enabled",
    insecureState: "disabled",
    ruleId: "NREA-EFUSE-005",
    severity: "medium",
    title: "Electron embeddedAsarIntegrityValidation fuse is disabled (app.asar content not validated on load)",
    remediation:
      "Enable the embeddedAsarIntegrityValidation fuse at package time (FuseV1Options.EnableEmbeddedAsarIntegrityValidation = true) and configure ASAR integrity hashes before code signing."
  },
  {
    index: 5,
    key: "onlyLoadAppFromAsar",
    electronOption: "OnlyLoadAppFromAsar",
    defaultState: "disabled",
    recommendedState: "enabled",
    insecureState: "disabled",
    ruleId: "NREA-EFUSE-006",
    severity: "medium",
    title: "Electron onlyLoadAppFromAsar fuse is disabled (app search can fall back to app/ or default_app.asar)",
    remediation:
      "Enable the onlyLoadAppFromAsar fuse at package time (FuseV1Options.OnlyLoadAppFromAsar = true) together with embeddedAsarIntegrityValidation, before code signing."
  },
  {
    index: 6,
    key: "loadBrowserProcessSpecificV8Snapshot",
    electronOption: "LoadBrowserProcessSpecificV8Snapshot",
    defaultState: "disabled",
    recommendedState: "enabled",
    insecureState: "disabled",
    ruleId: "NREA-EFUSE-007",
    severity: "low",
    title: "Electron loadBrowserProcessSpecificV8Snapshot fuse is disabled (shared V8 snapshot)",
    remediation:
      "Consider enabling the loadBrowserProcessSpecificV8Snapshot fuse at package time (FuseV1Options.LoadBrowserProcessSpecificV8Snapshot = true) so the main process uses browser_v8_context_snapshot.bin."
  },
  {
    index: 7,
    key: "grantFileProtocolExtraPrivileges",
    electronOption: "GrantFileProtocolExtraPrivileges",
    defaultState: "enabled",
    recommendedState: "disabled",
    insecureState: "enabled",
    ruleId: "NREA-EFUSE-008",
    severity: "low",
    title: "Electron grantFileProtocolExtraPrivileges fuse is enabled (file:// pages receive extra privileges)",
    remediation:
      "If the app does not load pages from file://, disable the grantFileProtocolExtraPrivileges fuse at package time (FuseV1Options.GrantFileProtocolExtraPrivileges = false) before code signing."
  },
  {
    index: 8,
    key: "wasmTrapHandlers",
    electronOption: "WasmTrapHandlers",
    defaultState: "enabled",
    recommendedState: null,
    insecureState: null,
    ruleId: null,
    severity: null,
    title: null,
    remediation: null
  }
]);

const STRUCTURAL_RULES = Object.freeze({
  unknownState: {
    ruleId: "NREA-EFUSE-009",
    severity: "medium",
    title: "Unrecognized Electron fuse state byte in fuse wire",
    remediation:
      "Do not trust an unrecognized fuse state byte. Re-inspect the binary and repackage with a supported Electron and @electron/fuses version before code signing."
  },
  truncatedWire: {
    ruleId: "NREA-EFUSE-010",
    severity: "high",
    title: "Electron fuse wire is truncated or corrupt",
    remediation:
      "Do not ship this binary. Repackage it with @electron/fuses and verify the fuse wire is intact before code signing."
  },
  sentinelCopies: {
    ruleId: "NREA-EFUSE-011",
    severity: "high",
    title: "Electron fuse sentinel copies are excessive or inconsistent",
    remediation:
      "At most two identical sentinel copies are expected (one per slice of a universal macOS binary). Repackage the binary from a clean Electron release and re-apply fuses before code signing."
  },
  unsupportedVersion: {
    ruleId: "NREA-EFUSE-012",
    severity: "high",
    title: "Unsupported Electron fuse wire version",
    remediation:
      "Upgrade the adapter's fuse schema mapping for this fuse wire version; do not assume v1 defaults for an unknown version."
  },
  uninspected: {
    ruleId: "NREA-EFUSE-013",
    severity: "high",
    title: "Electron candidate binary could not be inspected for fuse states",
    remediation:
      "Verify the binary is a complete Electron >= 12 build within size bounds, or raise --max-binary-bytes if it was skipped. Do not treat an uninspected binary as clean."
  },
  shortWire: {
    ruleId: "NREA-EFUSE-014",
    severity: "low",
    title: "Electron fuse wire is shorter than the known v1 schema",
    remediation:
      "Confirm the Electron version; missing fuse slots mean later hardening fuses are absent from this build."
  }
});

const USAGE = `Usage: node scan-fuses.mjs <release-dir|binary> [options]

Options:
  --json <file>                  Write the JSON report to this path
  --fail-on <level>              info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  --max-binaries <n>             Maximum candidate binaries to scan (default: ${DEFAULT_LIMITS.maxBinaries})
  --max-search-depth <n>         Directory recursion depth when finding binaries (default: ${DEFAULT_LIMITS.maxSearchDepth})
  --max-binary-bytes <n>         Maximum binary file size in bytes before skipping (default: ${DEFAULT_LIMITS.maxBinaryBytes})
  --chunk-bytes <n>              Streaming read chunk size in bytes (default: ${DEFAULT_LIMITS.chunkBytes})
  --max-sentinels <n>            Stop searching after this many sentinel copies (default: ${DEFAULT_LIMITS.maxSentinels})
  -h, --help                     Show this help

Exit codes: 0 pass, 1 findings at/above threshold, 2 usage or IO error.
`;

function toPosix(value) {
  return String(value).split(path.sep).join("/");
}

function sanitizeLabel(raw) {
  let value = String(raw).replace(/\\/g, "/");
  // Strip drive prefix and control characters; drop traversal/dot segments before reporting.
  value = value.replace(/^[A-Za-z]:/, "").replace(/[\x00-\x1f\x7f]/g, "?");
  const segments = value
    .split("/")
    .filter((seg) => seg !== "" && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/:/g, "_"));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

function isMacAppBinary(label) {
  const segments = label.split("/");
  for (let i = 0; i < segments.length; i += 1) {
    if (!segments[i].toLowerCase().endsWith(".app")) continue;
    const rest = segments.slice(i + 1);
    if (
      rest.length === 3 &&
      rest[0] === "Contents" &&
      rest[1] === "MacOS"
    ) {
      return true;
    }
    if (
      rest.length === 4 &&
      rest[0] === "Contents" &&
      rest[1] === "Frameworks" &&
      rest[2] === "Electron Framework.framework" &&
      rest[3] === "Electron Framework"
    ) {
      return true;
    }
  }
  return false;
}

function isStrongElectronName(label) {
  const base = label.split("/").pop().toLowerCase();
  return base === "electron" || base === "electron.exe" || isMacAppBinary(label);
}

function discoverBinaries(target, limits) {
  const targetStat = statSync(target);
  if (targetStat.isFile()) {
    const label = sanitizeLabel(path.basename(target));
    return {
      targetKind: "binary",
      files: [
        {
          abs: target,
          label,
          candidate: isStrongElectronName(label) ? "strong" : "weak",
          explicit: true
        }
      ]
    };
  }
  const found = [];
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
        if (dirent.name === "node_modules" || dirent.name === ".git") continue;
        if (depth + 1 <= limits.maxSearchDepth) walk(abs, rel, depth + 1);
      } else if (dirent.isFile()) {
        const lower = dirent.name.toLowerCase();
        const label = sanitizeLabel(rel);
        const macBinary = isMacAppBinary(label);
        const electronName = lower === "electron" || lower === "electron.exe";
        const windowsExe = lower.endsWith(".exe");
        if (macBinary || electronName || windowsExe) {
          found.push({
            abs,
            label,
            candidate: macBinary || electronName ? "strong" : "weak",
            explicit: false
          });
        }
      }
    }
  };
  walk(target, "", 0);
  // Strong Electron names (electron.exe, electron, macOS bundle binaries) are
  // selected before generic *.exe candidates when maxBinaries is reached.
  found.sort((a, b) => {
    if (a.candidate !== b.candidate) return a.candidate === "strong" ? -1 : 1;
    return a.label.localeCompare(b.label, "en");
  });
  return { targetKind: "release-directory", files: found };
}

function validateLimits(limits) {
  const positive = ["maxBinaries", "maxBinaryBytes", "chunkBytes", "maxSentinels"];
  for (const key of positive) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  if (!Number.isInteger(limits.maxSearchDepth) || limits.maxSearchDepth < 0) {
    throw new Error("limit maxSearchDepth must be a non-negative integer");
  }
}

function makeFinding(rule, entryPath, evidence) {
  return {
    id: `${rule.ruleId}:${entryPath}`,
    rule_id: rule.ruleId,
    title: rule.title,
    severity: rule.severity,
    category: "electron-fuse",
    path: entryPath,
    origin: ADAPTER_NAME,
    evidence,
    remediation: rule.remediation
  };
}

async function findSentinelPositions(handle, size, limits, hash) {
  const overlap = SENTINEL_BYTES.length - 1;
  const positions = [];
  let truncated = false;
  let offset = 0;
  let carry = Buffer.alloc(0);

  while (offset < size) {
    const toRead = Math.min(limits.chunkBytes, size - offset);
    const buf = Buffer.allocUnsafe(toRead);
    let filled = 0;
    while (filled < toRead) {
      const { bytesRead } = await handle.read(buf, filled, toRead - filled, offset + filled);
      if (bytesRead <= 0) break;
      filled += bytesRead;
    }
    if (filled === 0) break;
    const slice = buf.subarray(0, filled);
    hash.update(slice);

    if (!truncated) {
      const combined = carry.length > 0 ? Buffer.concat([carry, slice]) : slice;
      const baseOffset = offset - carry.length;
      let idx = combined.indexOf(SENTINEL_BYTES);
      while (idx !== -1) {
        positions.push(baseOffset + idx);
        // Stop once more than maxSentinels copies are seen; finding exactly
        // maxSentinels copies is not truncation, it is a complete count.
        if (positions.length > limits.maxSentinels) {
          truncated = true;
          break;
        }
        idx = combined.indexOf(SENTINEL_BYTES, idx + 1);
      }
      if (!truncated) {
        carry = combined.subarray(Math.max(0, combined.length - overlap));
      }
    }
    offset += filled;
  }
  return { positions, truncated };
}

async function readWireCopy(handle, size, sentinelPos) {
  const wirePos = sentinelPos + SENTINEL_BYTES.length;
  const copy = {
    sentinel_offset: sentinelPos,
    fuse_version: null,
    wire_length: null,
    wire_bytes_read: 0,
    wire_truncated: false,
    fuses: [],
    extra_slots: 0,
    error: null
  };
  const remaining = size - wirePos;
  if (remaining < HEADER_LEN) {
    copy.wire_truncated = true;
    copy.error = "truncated fuse header";
    return copy;
  }
  const readLen = Math.min(HEADER_LEN + MAX_WIRE_LEN, remaining);
  const buf = Buffer.allocUnsafe(readLen);
  let filled = 0;
  while (filled < readLen) {
    const { bytesRead } = await handle.read(buf, filled, readLen - filled, wirePos + filled);
    if (bytesRead <= 0) break;
    filled += bytesRead;
  }
  if (filled < HEADER_LEN) {
    copy.wire_truncated = true;
    copy.error = "truncated fuse header";
    return copy;
  }
  const version = buf[0];
  const length = buf[1];
  copy.fuse_version = version;
  copy.wire_length = length;
  const available = Math.min(length, filled - HEADER_LEN);
  copy.wire_bytes_read = available;
  copy.wire_truncated = available < length;
  if (length === 0) copy.error = "fuse wire length is zero";
  const wire = buf.subarray(HEADER_LEN, HEADER_LEN + available);

  if (version === 1) {
    const knownCount = Math.min(FUSE_V1_SCHEMA.length, available);
    for (let i = 0; i < knownCount; i += 1) {
      const byte = wire[i];
      const schema = FUSE_V1_SCHEMA[i];
      let state = "unknown";
      if (byte === FUSE_STATE_BYTES.disabled) state = "disabled";
      else if (byte === FUSE_STATE_BYTES.enabled) state = "enabled";
      else if (byte === FUSE_STATE_BYTES.removed) state = "removed";
      copy.fuses.push({
        index: schema.index,
        key: schema.key,
        electron_option: schema.electronOption,
        state,
        state_byte: `0x${byte.toString(16).padStart(2, "0")}`,
        default_state: schema.defaultState,
        recommended_state: schema.recommendedState
      });
    }
    copy.extra_slots = copy.wire_truncated ? 0 : Math.max(0, length - FUSE_V1_SCHEMA.length);
  } else {
    copy.raw_wire_hex = Buffer.from(wire).toString("hex");
  }
  return copy;
}

function copySignature(copy) {
  return JSON.stringify({
    version: copy.fuse_version,
    length: copy.wire_length,
    truncated: copy.wire_truncated,
    states: copy.fuses.map((fuse) => [fuse.index, fuse.state, fuse.state_byte])
  });
}

function evaluateCopy(record, copy, copyIndex, addFinding) {
  const multi = record.sentinel_count > 1;
  const prefix = multi ? `sentinel copy ${copyIndex + 1}/${record.sentinel_count}: ` : "";

  if (copy.error === "truncated fuse header") {
    addFinding(
      STRUCTURAL_RULES.truncatedWire,
      `${prefix}fuse header after sentinel is truncated (binary ends before the version/length bytes).`
    );
    return;
  }
  if (copy.error === "fuse wire length is zero") {
    addFinding(STRUCTURAL_RULES.truncatedWire, `${prefix}declared fuse wire length is 0.`);
  }
  if (copy.wire_truncated && copy.fuse_version !== null) {
    addFinding(
      STRUCTURAL_RULES.truncatedWire,
      `${prefix}declared fuse wire length ${copy.wire_length} exceeds available bytes (${copy.wire_bytes_read} read before end of file).`
    );
  }
  if (copy.fuse_version !== null && copy.fuse_version !== 1) {
    addFinding(
      STRUCTURAL_RULES.unsupportedVersion,
      `${prefix}fuse wire version ${copy.fuse_version} is not supported (adapter maps schema version 1).`
    );
    return;
  }
  if (copy.fuse_version !== 1) return;

  if (!copy.wire_truncated && copy.wire_length > 0 && copy.wire_length < FUSE_V1_SCHEMA.length) {
    addFinding(
      STRUCTURAL_RULES.shortWire,
      `${prefix}fuse wire length ${copy.wire_length} is shorter than the known v1 schema (${FUSE_V1_SCHEMA.length} fuses).`
    );
  }

  const unknown = copy.fuses.filter((fuse) => fuse.state === "unknown");
  if (unknown.length > 0) {
    const labels = unknown
      .map((fuse) => `${fuse.index} (${fuse.key}, byte ${fuse.state_byte})`)
      .join(", ");
    addFinding(
      STRUCTURAL_RULES.unknownState,
      `${prefix}unrecognized fuse state byte at index ${labels}.`
    );
  }

  for (const fuse of copy.fuses) {
    const schema = FUSE_V1_SCHEMA[fuse.index];
    if (!schema || !schema.ruleId || fuse.state !== schema.insecureState) continue;
    addFinding(
      {
        ruleId: schema.ruleId,
        severity: schema.severity,
        title: schema.title,
        remediation: schema.remediation
      },
      `${prefix}fuse "${schema.key}" (index ${schema.index}, ${schema.electronOption}) is ${fuse.state} (byte ${fuse.state_byte}); Electron default is ${schema.defaultState}.`
    );
  }
}

async function scanBinary(file, limits) {
  const record = {
    path: file.label,
    candidate: file.candidate,
    explicit_target: file.explicit,
    bytes: 0,
    sha256: null,
    status: "inspected",
    sentinel_found: false,
    sentinel_count: 0,
    sentinel_scan_truncated: false,
    copies: [],
    error: null
  };
  const findings = [];
  const notes = [];

  let fileStat;
  try {
    fileStat = statSync(file.abs);
  } catch {
    record.status = "error";
    record.error = "binary could not be stat'ed";
    notes.push(`binary could not be stat'ed: ${file.label}`);
    if (file.explicit || file.candidate === "strong") {
      findings.push(
        makeFinding(
          STRUCTURAL_RULES.uninspected,
          file.label,
          "Binary could not be stat'ed, so fuse states were not inspected."
        )
      );
    }
    return { record, findings, notes };
  }

  record.bytes = fileStat.size;
  if (fileStat.size > limits.maxBinaryBytes) {
    record.status = "skipped";
    record.error = "binary exceeds maxBinaryBytes limit";
    notes.push(
      `binary skipped (${fileStat.size} bytes exceeds maxBinaryBytes ${limits.maxBinaryBytes}): ${file.label}`
    );
    if (file.explicit || file.candidate === "strong") {
      findings.push(
        makeFinding(
          STRUCTURAL_RULES.uninspected,
          file.label,
          `Binary was not inspected: ${fileStat.size} bytes exceeds maxBinaryBytes ${limits.maxBinaryBytes}.`
        )
      );
    }
    return { record, findings, notes };
  }

  let handle;
  try {
    handle = await open(file.abs, "r");
    const hash = createHash("sha256");
    const search = await findSentinelPositions(handle, fileStat.size, limits, hash);
    record.sha256 = hash.digest("hex");
    record.sentinel_scan_truncated = search.truncated;
    record.sentinel_count = search.positions.length;
    record.sentinel_found = search.positions.length > 0;

    if (!record.sentinel_found) {
      if (file.explicit || file.candidate === "strong") {
        record.status = "uninspected";
        record.error = "fuse sentinel not found";
        notes.push(`Electron candidate could not be inspected (no fuse sentinel found): ${file.label}`);
        findings.push(
          makeFinding(
            STRUCTURAL_RULES.uninspected,
            file.label,
            "Fuse sentinel not found in Electron candidate binary; it may be Electron < 12, corrupted, stripped, or not Electron. Uninspected is not clean."
          )
        );
      } else {
        record.status = "not-electron";
        notes.push(`not an Electron binary (no fuse sentinel): ${file.label}`);
      }
      return { record, findings, notes };
    }

    for (const position of search.positions) {
      record.copies.push(await readWireCopy(handle, fileStat.size, position));
    }

    const triggered = new Map();
    const addFinding = (rule, evidence) => {
      if (!triggered.has(rule.ruleId)) {
        triggered.set(rule.ruleId, makeFinding(rule, file.label, evidence));
      }
    };

    for (let i = 0; i < record.copies.length; i += 1) {
      evaluateCopy(record, record.copies[i], i, addFinding);
    }

    if (record.sentinel_scan_truncated) {
      addFinding(
        STRUCTURAL_RULES.sentinelCopies,
        `Sentinel search stopped after finding more than maxSentinels (${limits.maxSentinels}) copies (${record.sentinel_count} seen); excessive copies indicate a corrupt or unsupported binary.`
      );
    } else if (record.sentinel_count > 2) {
      addFinding(
        STRUCTURAL_RULES.sentinelCopies,
        `Found ${record.sentinel_count} sentinel copies; at most 2 identical copies are expected (one per slice of a universal macOS binary).`
      );
    } else if (record.sentinel_count === 2) {
      const first = copySignature(record.copies[0]);
      const second = copySignature(record.copies[1]);
      if (first !== second) {
        addFinding(
          STRUCTURAL_RULES.sentinelCopies,
          "Two sentinel copies disagree on fuse wire version, length, or fuse states."
        );
      } else {
        notes.push(`two identical sentinel copies observed (universal binary layout): ${file.label}`);
      }
    }

    if (record.copies.some((copy) => copy.extra_slots > 0)) {
      const maxExtra = Math.max(...record.copies.map((copy) => copy.extra_slots));
      notes.push(
        `fuse wire in ${file.label} has ${maxExtra} slot(s) beyond the known v1 schema (${FUSE_V1_SCHEMA.length} fuses); extra slots were not interpreted`
      );
    }

    for (const finding of triggered.values()) findings.push(finding);
    return { record, findings, notes };
  } catch {
    record.status = "error";
    record.error = "binary could not be read";
    notes.push(`binary could not be read: ${file.label}`);
    if (file.explicit || file.candidate === "strong") {
      findings.push(
        makeFinding(
          STRUCTURAL_RULES.uninspected,
          file.label,
          "Binary could not be read, so fuse states were not inspected."
        )
      );
    }
    return { record, findings, notes };
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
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
    throw new Error("target must be a release directory or a binary file");
  }

  const discovered = discoverBinaries(target, limits);
  const binariesFound = discovered.files.length;
  const selected = discovered.files.slice(0, limits.maxBinaries);
  const binariesTruncated = binariesFound > selected.length;
  const binaries = [];
  const findings = [];
  const notes = [];

  if (binariesTruncated) {
    notes.push(
      `binary limit reached: scanned ${selected.length} of ${binariesFound} candidate binaries ` +
        `(--max-binaries ${limits.maxBinaries})`
    );
  }
  if (binariesFound === 0) notes.push("no Electron candidate binaries found under target");

  for (const file of selected) {
    const result = await scanBinary(file, limits);
    binaries.push(result.record);
    findings.push(...result.findings);
    notes.push(...result.notes);
  }

  findings.sort(
    (a, b) =>
      a.path.localeCompare(b.path, "en") ||
      a.rule_id.localeCompare(b.rule_id, "en")
  );

  const statusCounts = { inspected: 0, not_electron: 0, uninspected: 0, skipped: 0, error: 0 };
  for (const record of binaries) {
    if (record.status === "not-electron") statusCounts.not_electron += 1;
    else if (Object.prototype.hasOwnProperty.call(statusCounts, record.status)) {
      statusCounts[record.status] += 1;
    }
  }

  return {
    schema_version: "1.0",
    tool: { name: ADAPTER_NAME, version: ADAPTER_VERSION },
    generated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    experimental: true,
    root_label: sanitizeLabel(path.basename(target)),
    target_kind: discovered.targetKind,
    fuse_schema: {
      version: 1,
      sentinel: FUSE_SENTINEL,
      state_bytes: { disabled: "0x30", enabled: "0x31", removed: "0x72" },
      fuses: FUSE_V1_SCHEMA.map((schema) => ({
        index: schema.index,
        key: schema.key,
        electron_option: schema.electronOption,
        default_state: schema.defaultState,
        recommended_state: schema.recommendedState
      }))
    },
    limits: { ...limits },
    binaries_found: binariesFound,
    binaries_scanned: binaries.length,
    binaries_truncated: binariesTruncated,
    binaries_inspected: statusCounts.inspected,
    status_counts: statusCounts,
    binaries,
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
    "--max-binaries": ["maxBinaries", false],
    "--max-search-depth": ["maxSearchDepth", true],
    "--max-binary-bytes": ["maxBinaryBytes", false],
    "--chunk-bytes": ["chunkBytes", false],
    "--max-sentinels": ["maxSentinels", false]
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
    process.stderr.write(`scan-fuses: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.target) {
    process.stderr.write(`scan-fuses: missing <release-dir|binary>\n\n${USAGE}`);
    return 2;
  }
  if (opts.failOn !== "none" && !Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
    process.stderr.write(
      "scan-fuses: unknown --fail-on (expected: info, low, medium, high, critical, none)\n"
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
      `electron-fuse-adapter (experimental): ${report.binaries_inspected}/${report.binaries_found} ` +
        `binary(ies) inspected (${report.binaries_scanned} scanned), ${s.total} finding(s) ` +
        `[critical=${s.critical} high=${s.high} medium=${s.medium} low=${s.low} info=${s.info}]\n`
    );
    for (const finding of report.findings) {
      process.stdout.write(
        `  - [${finding.severity}] ${finding.rule_id} ${finding.path}: ${finding.title}\n`
      );
    }
    for (const note of report.notes) process.stdout.write(`  note: ${note}\n`);
    if (opts.json) process.stdout.write(`report: ${toPosix(opts.json)}\n`);

    const failing = countAtOrAbove(report.findings, opts.failOn);
    if (failing > 0) {
      process.stderr.write(
        `electron-fuse-adapter: ${failing} finding(s) at or above severity "${opts.failOn}"\n`
      );
      return 1;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`electron-fuse-adapter: ${err.message}\n`);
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
