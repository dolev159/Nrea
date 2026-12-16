#!/usr/bin/env node
// NREA optional Unreal Engine IoStore container metadata inspector (experimental).
//
// Reads only the bounded .utoc header (144 bytes) and the bounded compression
// method-name table of an Unreal IoStore container. It never reads, extracts,
// decompresses or decrypts chunk data from the paired .ucas file, and it never
// parses the chunk directory index or chunk payloads. Findings are advisory:
// an unencrypted container is reported (NREA-IOSTORE-001), an encrypted or
// indeterminate container is reported as informational (NREA-IOSTORE-002), and
// a corrupt, truncated, oversized or unsupported container fails closed
// (NREA-IOSTORE-003).
//
// Supported header versions: 1..11 (little-endian, 144-byte TOC header).
// Version 12 (EncryptedTocSections) and AES-CTR encryption layouts are not
// parsed and fail closed. Format details were derived from the public Epic
// "Zen Loader" documentation and public Unreal IoStore format descriptions;
// no third-party code is vendored or imported.
//
// Usage: imported by integrations/unreal/scan-unreal.mjs.

import { createHash } from "node:crypto";
import { closeSync, createReadStream, existsSync, openSync, readSync, statSync } from "node:fs";
import path from "node:path";

export const IOSTORE_MAGIC = Buffer.from("-==--==--==--==-", "ascii");
export const IOSTORE_HEADER_SIZE = 144;
export const IOSTORE_MIN_VERSION = 1;
export const IOSTORE_MAX_VERSION = 11;

export const IOSTORE_FIXED_LIMITS = Object.freeze({
  maxCompressionMethods: 64,
  maxCompressionMethodNameLength: 128,
  maxPartitions: 64,
  maxCompressionBlockSize: 64 * 1024 * 1024,
  maxHashTableEntries: 4 * 200000
});

export const DEFAULT_IOSTORE_LIMITS = Object.freeze({
  maxContainers: 16,
  maxIostoreBytes: 512 * 1024 * 1024,
  maxIostoreReadBytes: 16 * 1024 * 1024,
  maxChunks: 200000,
  maxCompressionBlocks: 2000000
});

export class IostoreFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = "IostoreFormatError";
  }
}

function resolveLimits(limitsInput = {}) {
  const limits = { ...DEFAULT_IOSTORE_LIMITS, ...limitsInput };
  for (const key of Object.keys(DEFAULT_IOSTORE_LIMITS)) {
    if (!Number.isInteger(limits[key]) || limits[key] <= 0) {
      throw new Error(`limit ${key} must be a positive integer`);
    }
  }
  return limits;
}

function readExact(fd, offset, length) {
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(length) || length < 0) {
    throw new IostoreFormatError("read range is invalid");
  }
  if (length === 0) return Buffer.alloc(0);
  const buf = Buffer.alloc(length);
  let read = 0;
  while (read < length) {
    const n = readSync(fd, buf, read, length - read, offset + read);
    if (n <= 0) break;
    read += n;
  }
  if (read !== length) throw new IostoreFormatError("unexpected end of container");
  return buf;
}

function sanitizeMethodName(raw) {
  let text = "";
  for (const byte of raw) {
    if (byte === 0) break;
    if (
      (byte >= 0x30 && byte <= 0x39) ||
      (byte >= 0x41 && byte <= 0x5a) ||
      (byte >= 0x61 && byte <= 0x7a) ||
      byte === 0x20 ||
      byte === 0x5f ||
      byte === 0x2b ||
      byte === 0x2d
    ) {
      text += String.fromCharCode(byte);
    } else {
      text += "_";
    }
  }
  text = text.trim();
  return text.slice(0, IOSTORE_FIXED_LIMITS.maxCompressionMethodNameLength);
}

function parseMethodNames(buffer, count, length) {
  const names = [];
  for (let i = 0; i < count; i += 1) {
    const slot = buffer.subarray(i * length, (i + 1) * length);
    const name = sanitizeMethodName(slot);
    if (name !== "") names.push(name);
  }
  return names;
}

function parseHeaderFields(headerBuf, fileSize, limits) {
  if (headerBuf.length < IOSTORE_HEADER_SIZE) {
    throw new IostoreFormatError("file is too small to be an Unreal IoStore .utoc header");
  }
  if (!headerBuf.subarray(0, 16).equals(IOSTORE_MAGIC)) {
    throw new IostoreFormatError("Unreal IoStore .utoc magic not found");
  }
  const version = headerBuf.readUInt8(16);
  if (version < IOSTORE_MIN_VERSION || version > IOSTORE_MAX_VERSION) {
    throw new IostoreFormatError(`unsupported Unreal IoStore .utoc version ${version}`);
  }
  const headerSize = headerBuf.readUInt32LE(20);
  if (headerSize !== IOSTORE_HEADER_SIZE) {
    throw new IostoreFormatError(
      `unsupported IoStore TOC header size ${headerSize} (expected ${IOSTORE_HEADER_SIZE})`
    );
  }
  if (headerSize > limits.maxIostoreReadBytes) {
    throw new IostoreFormatError(
      `IoStore header size ${headerSize} exceeds maxIostoreReadBytes ${limits.maxIostoreReadBytes}`
    );
  }

  const chunkCount = headerBuf.readUInt32LE(24);
  const blockCount = headerBuf.readUInt32LE(28);
  const blockEntrySize = headerBuf.readUInt32LE(32);
  const methodNameCount = headerBuf.readUInt32LE(36);
  const methodNameLength = headerBuf.readUInt32LE(40);
  const compressionBlockSize = headerBuf.readUInt32LE(44);
  const directoryIndexSize = headerBuf.readUInt32LE(48);
  const partitionCountRaw = headerBuf.readUInt32LE(52);
  const containerId = headerBuf.readBigUInt64LE(56).toString(16).padStart(16, "0");
  const encryptionKeyGuid = headerBuf.subarray(64, 80).toString("hex");
  const flagsRaw = headerBuf.readUInt8(80);
  const encryptionMethodRaw = headerBuf.readUInt8(81);
  const perfectHashSeedsCount = headerBuf.readUInt32LE(84);
  const partitionSizeBig = headerBuf.readBigUInt64LE(88);
  if (partitionSizeBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new IostoreFormatError("header: partition size exceeds safe integer range");
  }
  const partitionSize = Number(partitionSizeBig);
  const chunksWithoutPerfectHashCount = headerBuf.readUInt32LE(96);

  if (chunkCount > limits.maxChunks) {
    throw new IostoreFormatError(`chunk count ${chunkCount} exceeds maxChunks ${limits.maxChunks}`);
  }
  if (blockCount > limits.maxCompressionBlocks) {
    throw new IostoreFormatError(
      `compression block count ${blockCount} exceeds maxCompressionBlocks ${limits.maxCompressionBlocks}`
    );
  }
  if (blockEntrySize !== 12) {
    throw new IostoreFormatError(
      `unsupported IoStore compression block entry size ${blockEntrySize} (expected 12)`
    );
  }
  if (methodNameCount > IOSTORE_FIXED_LIMITS.maxCompressionMethods) {
    throw new IostoreFormatError(
      `compression method count ${methodNameCount} exceeds supported maximum ${IOSTORE_FIXED_LIMITS.maxCompressionMethods}`
    );
  }
  if (methodNameLength > IOSTORE_FIXED_LIMITS.maxCompressionMethodNameLength) {
    throw new IostoreFormatError(
      `compression method name length ${methodNameLength} exceeds supported maximum ${IOSTORE_FIXED_LIMITS.maxCompressionMethodNameLength}`
    );
  }
  if (methodNameCount > 0 && methodNameLength === 0) {
    throw new IostoreFormatError("compression method name length is zero");
  }
  if (
    blockCount > 0 &&
    (compressionBlockSize === 0 ||
      compressionBlockSize > IOSTORE_FIXED_LIMITS.maxCompressionBlockSize)
  ) {
    throw new IostoreFormatError(`invalid IoStore compression block size ${compressionBlockSize}`);
  }
  if (directoryIndexSize > fileSize) {
    throw new IostoreFormatError(
      `directory index size ${directoryIndexSize} exceeds container file size ${fileSize}`
    );
  }
  if (perfectHashSeedsCount > IOSTORE_FIXED_LIMITS.maxHashTableEntries) {
    throw new IostoreFormatError(
      `perfect hash seed count ${perfectHashSeedsCount} exceeds supported maximum`
    );
  }
  if (chunksWithoutPerfectHashCount > IOSTORE_FIXED_LIMITS.maxHashTableEntries) {
    throw new IostoreFormatError(
      `perfect hash overflow count ${chunksWithoutPerfectHashCount} exceeds supported maximum`
    );
  }

  const compressed = (flagsRaw & 1) !== 0;
  const encrypted = (flagsRaw & 2) !== 0;
  const signed = (flagsRaw & 4) !== 0;
  const indexed = (flagsRaw & 8) !== 0;
  const onDemand = (flagsRaw & 16) !== 0;
  const patch = (flagsRaw & 32) !== 0;

  let partitionCount;
  let effectivePartitionSize = null;
  if (version < 3) {
    partitionCount = 1;
  } else {
    if (partitionCountRaw === 0) throw new IostoreFormatError("header: partition count is zero");
    if (partitionCountRaw > IOSTORE_FIXED_LIMITS.maxPartitions) {
      throw new IostoreFormatError(
        `partition count ${partitionCountRaw} exceeds supported maximum ${IOSTORE_FIXED_LIMITS.maxPartitions}`
      );
    }
    partitionCount = partitionCountRaw;
    effectivePartitionSize = partitionSize;
  }

  let encryptionMethod;
  let encryptionStatus;
  if (version < 10) {
    encryptionMethod = encrypted ? "aes" : "none";
    encryptionStatus = encrypted ? "encrypted" : "unencrypted";
  } else {
    if (![0, 1, 2].includes(encryptionMethodRaw)) {
      throw new IostoreFormatError(
        `unsupported IoStore encryption method value ${encryptionMethodRaw}`
      );
    }
    if (encryptionMethodRaw === 2) {
      throw new IostoreFormatError("IoStore AES-CTR encryption layout is not supported");
    }
    encryptionMethod = encryptionMethodRaw === 1 ? "aes" : "none";
    if (encrypted && encryptionMethodRaw === 1) encryptionStatus = "encrypted";
    else if (!encrypted && encryptionMethodRaw === 0) encryptionStatus = "unencrypted";
    else encryptionStatus = "unknown";
  }

  // Bounded section arithmetic up to the compression method name table.
  let cursor = IOSTORE_HEADER_SIZE;
  const advance = (bytes, label) => {
    if (!Number.isSafeInteger(bytes) || bytes < 0) {
      throw new IostoreFormatError(`${label}: invalid section size`);
    }
    if (!Number.isSafeInteger(cursor + bytes) || cursor + bytes > fileSize) {
      throw new IostoreFormatError(`${label} extends beyond container file bounds (truncated)`);
    }
    const start = cursor;
    cursor += bytes;
    return start;
  };

  advance(chunkCount * 12, "chunk ID table");
  advance(chunkCount * 10, "chunk offset/length table");
  if (version >= 4) advance(perfectHashSeedsCount * 4, "perfect hash seed table");
  if (version >= 5) {
    advance(chunksWithoutPerfectHashCount * 4, "perfect hash overflow table");
  }
  advance(blockCount * 12, "compression block table");

  const namesOffset = cursor;
  const namesSize = methodNameCount * methodNameLength;
  if (!Number.isSafeInteger(namesSize) || namesSize > limits.maxIostoreReadBytes) {
    throw new IostoreFormatError(
      `compression method name table size ${namesSize} exceeds maxIostoreReadBytes ${limits.maxIostoreReadBytes}`
    );
  }
  if (!Number.isSafeInteger(namesOffset + namesSize) || namesOffset + namesSize > fileSize) {
    throw new IostoreFormatError(
      "compression method name table extends beyond container file bounds (truncated)"
    );
  }

  return {
    version,
    headerSize,
    chunkCount,
    blockCount,
    blockEntrySize,
    methodNameCount,
    methodNameLength,
    compressionBlockSize,
    directoryIndexSize,
    partitionCount,
    partitionSize: effectivePartitionSize,
    containerId,
    encryptionKeyGuid,
    flagsRaw,
    compressed,
    encrypted,
    signed,
    indexed,
    onDemand,
    patch,
    encryptionMethod,
    encryptionStatus,
    namesOffset,
    namesSize
  };
}

// Exported for tests and fixture self-tests: parse a .utoc header and method
// names without extracting or decrypting any chunk data.
export function readIostoreHeader(filePath, options = {}) {
  const limits = resolveLimits(options.limits);
  const abs = path.resolve(filePath);
  const st = statSync(abs);
  if (st.size > limits.maxIostoreBytes) {
    throw new IostoreFormatError(
      `container size ${st.size} exceeds maxIostoreBytes ${limits.maxIostoreBytes}`
    );
  }
  if (st.size < IOSTORE_HEADER_SIZE) {
    throw new IostoreFormatError("file is too small to be an Unreal IoStore .utoc header");
  }
  const fd = openSync(abs, "r");
  try {
    const headerBuf = readExact(fd, 0, IOSTORE_HEADER_SIZE);
    const parsed = parseHeaderFields(headerBuf, st.size, limits);
    let compressionMethods = [];
    if (parsed.namesSize > 0) {
      const namesBuf = readExact(fd, parsed.namesOffset, parsed.namesSize);
      compressionMethods = parseMethodNames(namesBuf, parsed.methodNameCount, parsed.methodNameLength);
    }
    return {
      version: parsed.version,
      header_size: parsed.headerSize,
      container_id: parsed.containerId,
      encryption_key_guid: parsed.encryptionKeyGuid,
      container_flags_raw: parsed.flagsRaw,
      compressed: parsed.compressed,
      encrypted: parsed.encrypted,
      signed: parsed.signed,
      indexed: parsed.indexed,
      on_demand: parsed.onDemand,
      patch: parsed.patch,
      encryption_method: parsed.encryptionMethod,
      encryption_status: parsed.encryptionStatus,
      chunk_count: parsed.chunkCount,
      compression_block_count: parsed.blockCount,
      compression_block_size: parsed.compressionBlockSize,
      compression_methods: compressionMethods,
      directory_index_bytes: parsed.directoryIndexSize,
      partition_count: parsed.partitionCount,
      partition_size: parsed.partitionSize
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
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function makeFinding(origin, ruleId, severity, title, category, findingPath, evidence, remediation) {
  return {
    id: `${ruleId}:${findingPath}`,
    rule_id: ruleId,
    title,
    severity,
    category,
    path: findingPath,
    origin,
    evidence,
    remediation
  };
}

function methodsLabel(methods) {
  return methods.length > 0 ? methods.join(", ") : "none";
}

export async function scanIostoreContainer(container, limitsInput = {}, options = {}) {
  const limits = resolveLimits(limitsInput);
  const origin = options.origin ?? "nrea-unreal-pak-adapter";
  const label = container.label;
  const record = {
    path: label,
    bytes: 0,
    sha256: null,
    utoc_version: null,
    header_size: null,
    container_id: null,
    encryption_key_guid: null,
    container_flags_raw: null,
    compressed: false,
    encrypted: false,
    signed: false,
    indexed: false,
    on_demand: false,
    patch: false,
    encryption_method: null,
    encryption_status: null,
    chunk_count: 0,
    compression_block_count: 0,
    compression_block_size: 0,
    compression_methods: [],
    directory_index_bytes: 0,
    partition_count: null,
    partition_size: null,
    ucas_path: null,
    ucas_present: false,
    ucas_bytes: null
  };
  const findings = [];
  const notes = [];

  const fail = (message) => {
    record.error = message;
    notes.push(`container could not be audited: ${label} (${message})`);
    findings.push(
      makeFinding(
        origin,
        "NREA-IOSTORE-003",
        "high",
        "Unreal IoStore container could not be audited",
        "audit-coverage",
        label,
        `Container metadata was not audited: ${message}.`,
        "Re-run the audit on an intact .utoc built for a supported IoStore version, or inspect the release build pipeline that produced this container."
      )
    );
    return { container: record, findings, notes };
  };

  let st;
  try {
    st = statSync(container.abs);
  } catch {
    return fail("container could not be stat'ed");
  }
  record.bytes = st.size;

  if (st.size > limits.maxIostoreBytes) {
    record.error = "container exceeds maxIostoreBytes limit";
    notes.push(
      `container skipped (${st.size} bytes exceeds maxIostoreBytes ${limits.maxIostoreBytes}): ${label}`
    );
    findings.push(
      makeFinding(
        origin,
        "NREA-IOSTORE-003",
        "high",
        "Unreal IoStore container could not be audited",
        "audit-coverage",
        label,
        `Container size ${st.size} bytes exceeds maxIostoreBytes ${limits.maxIostoreBytes}; it was not hashed or inspected.`,
        "Audit a smaller/repacked container or raise --max-iostore-bytes deliberately; the container was not inspected."
      )
    );
    return { container: record, findings, notes };
  }

  try {
    record.sha256 = await sha256File(container.abs);
  } catch {
    return fail("container could not be hashed");
  }

  try {
    const parsed = readIostoreHeader(container.abs, { limits });
    Object.assign(record, {
      utoc_version: parsed.version,
      header_size: parsed.header_size,
      container_id: parsed.container_id,
      encryption_key_guid: parsed.encryption_key_guid,
      container_flags_raw: parsed.container_flags_raw,
      compressed: parsed.compressed,
      encrypted: parsed.encrypted,
      signed: parsed.signed,
      indexed: parsed.indexed,
      on_demand: parsed.on_demand,
      patch: parsed.patch,
      encryption_method: parsed.encryption_method,
      encryption_status: parsed.encryption_status,
      chunk_count: parsed.chunk_count,
      compression_block_count: parsed.compression_block_count,
      compression_block_size: parsed.compression_block_size,
      compression_methods: parsed.compression_methods,
      directory_index_bytes: parsed.directory_index_bytes,
      partition_count: parsed.partition_count,
      partition_size: parsed.partition_size
    });

    const ucasAbs = container.abs.replace(/\.utoc$/i, ".ucas");
    const ucasLabel = label.replace(/\.utoc$/i, ".ucas");
    record.ucas_path = ucasLabel;
    if (existsSync(ucasAbs)) {
      try {
        const ust = statSync(ucasAbs);
        if (ust.isFile()) {
          record.ucas_present = true;
          record.ucas_bytes = ust.size;
        }
      } catch {
        // treated as missing below
      }
    }
    if (!record.ucas_present) {
      notes.push(`container ${label}: paired .ucas not found (${ucasLabel})`);
    }
    if (record.partition_count > 1) {
      notes.push(
        `container ${label}: declares ${record.partition_count} partitions; only the primary .ucas presence was checked`
      );
    }

    const methods = methodsLabel(record.compression_methods);
    if (record.encryption_status === "unencrypted") {
      findings.push(
        makeFinding(
          origin,
          "NREA-IOSTORE-001",
          "medium",
          "Unencrypted Unreal IoStore container",
          "container-exposure",
          label,
          `IoStore .utoc version ${record.utoc_version} declares ${record.chunk_count} chunk(s), ` +
            `${record.compression_block_count} compression block(s), compression method(s): ${methods}; ` +
            "the ContainerFlags Encrypted bit is not set, so paired .ucas chunk data can be read without a decryption key. " +
            "Chunk contents were not extracted or inspected.",
          "Enable IoStore container encryption/signing where appropriate, ship only client-safe content, and keep authoritative logic and secrets on a server you control; a key shipped to clients is not secrecy."
        )
      );
    } else if (record.encryption_status === "encrypted") {
      findings.push(
        makeFinding(
          origin,
          "NREA-IOSTORE-002",
          "info",
          "Encrypted Unreal IoStore container",
          "container-encryption",
          label,
          `IoStore .utoc version ${record.utoc_version} declares ${record.chunk_count} chunk(s), ` +
            `${record.compression_block_count} compression block(s), compression method(s): ${methods}; ` +
            `ContainerFlags Encrypted is set (encryption method: ${record.encryption_method}). ` +
            "Chunk contents were not decrypted or inspected.",
          "Informational: verify the key is not embedded in client binaries or configuration and keep authoritative logic and secrets on a server you control."
        )
      );
      notes.push(`container ${label}: contents were not decrypted or inspected`);
    } else {
      findings.push(
        makeFinding(
          origin,
          "NREA-IOSTORE-002",
          "info",
          "Unreal IoStore container encryption status unknown",
          "container-encryption",
          label,
          `IoStore .utoc version ${record.utoc_version} declares ${record.chunk_count} chunk(s), ` +
            `${record.compression_block_count} compression block(s), compression method(s): ${methods}; ` +
            `the header reports Encrypted=${record.encrypted} with encryption method ${record.encryption_method}, ` +
            "which is inconsistent, so encryption status could not be determined. Chunk contents were not inspected.",
          "Inspect the release build pipeline that produced this container and re-export it with consistent IoStore encryption settings; the container contents were not inspected."
        )
      );
      notes.push(
        `container ${label}: encryption status could not be determined; contents were not inspected`
      );
    }

    return { container: record, findings, notes };
  } catch (err) {
    if (err instanceof IostoreFormatError) return fail(err.message);
    return fail("container could not be read or parsed");
  }
}
