#!/usr/bin/env node
// Deterministic synthetic Unity IL2CPP metadata/layout fixture builder for NREA.
//
// Creates small first-party synthetic fixtures (no real Unity binaries, assets,
// generated code or secrets) used by integrations/unity/scan-il2cpp.mjs tests,
// fixtures/unity-demo/il2cpp/test-fixture.mjs and
// scripts/unity-il2cpp-audit-e2e.ps1.
//
// The synthetic global-metadata.dat files have a valid header for the supported
// metadata versions 27, 29 or 31 (64-word / 256-byte header, magic 0xFAB11BAF),
// with consistent string-literal table, string-literal data, string table and
// image-definition sections. All strings, literals and names are invented demo
// placeholders. Other definition tables are empty (size 0). The placeholder
// GameAssembly.dll / UnityPlayer.dll / .pdb / Managed DLL / .cpp files are tiny
// text placeholders, NOT real binaries or generated Unity code.
//
// Usage (from repo root):
//   node fixtures/unity-demo/il2cpp/build-fixtures.mjs
//   node fixtures/unity-demo/il2cpp/build-fixtures.mjs --emit-case <name> <outfile>
// Cases: unsupported-version | corrupt-magic | truncated | bad-literal-range
// The build is deterministic (no timestamps, randomness or absolute paths).

import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const IL2CPP_METADATA_MAGIC = 0xfab11baf;
export const SUPPORTED_VERSIONS = Object.freeze([27, 29, 31]);
export const METADATA_HEADER_SIZE = 256;
export const IMAGE_DEFINITION_SIZE = 40;

export const DEFAULT_STRINGS = Object.freeze([
  "DemoPricingEngine",
  "DemoPricingEngine.ComputeQuote",
  "DemoPricingEngine+Quote",
  "ComputeQuote",
  "DemoQuoteRequest",
  "DemoPricingEngine.cs",
  "Assembly-CSharp.dll",
  "UnityEngine.CoreModule.dll"
]);

export const DEFAULT_LITERALS = Object.freeze([
  "NREA-DEMO-PRICING-ENGINE",
  "quote12=3199",
  "/home/ci/build/DemoPricingEngine.cs",
  "demo-user@example.invalid",
  "Demo pricing table: 12% tier"
]);

export const DEFAULT_IMAGES = Object.freeze([
  { name: "Assembly-CSharp.dll", typeCount: 2 },
  { name: "UnityEngine.CoreModule.dll", typeCount: 1 }
]);

const PLACEHOLDER_PREFIX = "NREA SYNTHETIC IL2CPP FIXTURE PLACEHOLDER (not a real Unity binary, asset, PDB or generated source)";

function align4(value) {
  return Math.ceil(value / 4) * 4;
}

function headerPairs(version) {
  if (!SUPPORTED_VERSIONS.includes(version)) {
    throw new Error(`unsupported fixture metadata version ${version}`);
  }
  // Offsets/sizes are written at the same word positions for 27, 29 and 31;
  // only the meaning of words 50-61 differs (attributes vs attribute data).
  return [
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
    ["referenced_assemblies", 48, 49],
    ["version_specific_50_51", 50, 51],
    ["version_specific_52_53", 52, 53],
    ["unresolved_virtual_call_parameter_types", 54, 55],
    ["unresolved_virtual_call_parameter_ranges", 56, 57],
    ["windows_runtime_type_names", 58, 59],
    ["windows_runtime_strings", 60, 61],
    ["exported_type_definitions", 62, 63]
  ];
}

// Build a synthetic global-metadata.dat buffer for version 27, 29 or 31.
export function buildMetadata(options = {}) {
  const version = options.version ?? 29;
  if (!SUPPORTED_VERSIONS.includes(version)) {
    throw new Error(`unsupported fixture metadata version ${version} (supported: ${SUPPORTED_VERSIONS.join(", ")})`);
  }
  const strings = options.strings ?? DEFAULT_STRINGS;
  const literals = options.literals ?? DEFAULT_LITERALS;
  const images = options.images ?? DEFAULT_IMAGES;

  const stringOffsets = new Map();
  const stringParts = [];
  let stringOffsetCursor = 0;
  for (const value of strings) {
    const bytes = Buffer.from(String(value), "utf8");
    stringOffsets.set(value, stringOffsetCursor);
    stringParts.push(bytes, Buffer.from([0]));
    stringOffsetCursor += bytes.length + 1;
  }
  const stringTable = Buffer.concat(stringParts);

  const literalEntries = [];
  const literalParts = [];
  let literalDataCursor = 0;
  for (const value of literals) {
    const bytes = Buffer.from(String(value), "utf8");
    literalEntries.push({ length: bytes.length, dataIndex: literalDataCursor });
    literalParts.push(bytes);
    literalDataCursor += bytes.length;
  }
  const literalData = Buffer.concat(literalParts);
  const literalTable = Buffer.alloc(literalEntries.length * 8);
  literalEntries.forEach((entry, index) => {
    literalTable.writeUInt32LE(entry.length, index * 8);
    literalTable.writeInt32LE(entry.dataIndex, index * 8 + 4);
  });

  const imagesBuf = Buffer.alloc(images.length * IMAGE_DEFINITION_SIZE);
  images.forEach((image, index) => {
    const nameIndex = stringOffsets.get(image.name);
    if (nameIndex === undefined) {
      throw new Error(`image name ${image.name} is not present in the string table`);
    }
    const base = index * IMAGE_DEFINITION_SIZE;
    imagesBuf.writeUInt32LE(nameIndex, base);
    imagesBuf.writeInt32LE(index, base + 4); // assemblyIndex
    imagesBuf.writeInt32LE(0, base + 8); // typeStart
    imagesBuf.writeUInt32LE(image.typeCount ?? 1, base + 12); // typeCount
    imagesBuf.writeInt32LE(0, base + 16); // exportedTypeStart
    imagesBuf.writeUInt32LE(0, base + 20); // exportedTypeCount
    imagesBuf.writeInt32LE(-1, base + 24); // entryPointIndex
    imagesBuf.writeUInt32LE(1, base + 28); // token (expected 1)
    imagesBuf.writeInt32LE(0, base + 32); // customAttributeStart
    imagesBuf.writeUInt32LE(0, base + 36); // customAttributeCount
  });

  // Layout mirrors generated metadata: blocks follow header order, 4-byte aligned.
  let cursor = METADATA_HEADER_SIZE;
  const literalTableOffset = cursor;
  cursor += literalTable.length;
  const literalDataOffset = cursor;
  cursor += literalData.length;
  cursor = align4(cursor);
  const stringTableOffset = cursor;
  cursor += stringTable.length;
  cursor = align4(cursor);
  const imagesOffset = cursor;
  cursor += imagesBuf.length;
  cursor = align4(cursor);

  const file = Buffer.alloc(cursor, 0);
  literalTable.copy(file, literalTableOffset);
  literalData.copy(file, literalDataOffset);
  stringTable.copy(file, stringTableOffset);
  imagesBuf.copy(file, imagesOffset);

  const sections = new Map([
    ["string_literal_table", [literalTableOffset, literalTable.length]],
    ["string_literal_data", [literalDataOffset, literalData.length]],
    ["string_table", [stringTableOffset, stringTable.length]],
    ["images", [imagesOffset, imagesBuf.length]]
  ]);

  const words = new Array(64).fill(0);
  words[0] = IL2CPP_METADATA_MAGIC;
  words[1] = version;
  for (const [name, offsetWord, sizeWord] of headerPairs(version)) {
    if (sections.has(name)) {
      const [offset, size] = sections.get(name);
      words[offsetWord] = offset;
      words[sizeWord] = size;
    }
  }
  words.forEach((word, index) => file.writeUInt32LE(word >>> 0, index * 4));
  return file;
}

export function buildEmitCase(name) {
  const base = buildMetadata({ version: 29 });
  if (name === "unsupported-version") {
    const copy = Buffer.from(base);
    copy.writeInt32LE(24, 4);
    return copy;
  }
  if (name === "unsupported-version-108") {
    const copy = Buffer.from(base);
    copy.writeInt32LE(108, 4);
    return copy;
  }
  if (name === "corrupt-magic") {
    const copy = Buffer.from(base);
    copy.writeUInt32LE(0xdeadbeef, 0);
    return copy;
  }
  if (name === "truncated") {
    return Buffer.from(base.subarray(0, 120));
  }
  if (name === "bad-literal-range") {
    const copy = Buffer.from(base);
    const literalTableOffset = copy.readUInt32LE(2 * 4);
    copy.writeInt32LE(0x7fffffff, literalTableOffset + 4);
    return copy;
  }
  throw new Error(`unknown emit case ${name}`);
}

export function expectedFixtureFiles() {
  const files = new Map();
  const placeholder = (kind) => Buffer.from(`${PLACEHOLDER_PREFIX}: ${kind}\n`, "utf8");

  // Clean IL2CPP layout: metadata version 29, native placeholders, resources,
  // no debug symbols, no generated sources, no Managed DLLs.
  files.set("clean/GameAssembly.dll", placeholder("GameAssembly.dll"));
  files.set("clean/UnityPlayer.dll", placeholder("UnityPlayer.dll"));
  files.set("clean/Demo_Data/boot.config", Buffer.from("nrea-demo-synthetic-boot-config\n", "utf8"));
  files.set("clean/Demo_Data/il2cpp_data/Metadata/global-metadata.dat", buildMetadata({ version: 29 }));
  files.set(
    "clean/Demo_Data/il2cpp_data/Resources/mscorlib.dll-resources.dat",
    placeholder("il2cpp_data/Resources/mscorlib.dll-resources.dat")
  );

  // Leaky IL2CPP layout: metadata version 31 plus synthetic placeholders for
  // debug symbols, managed DLL and Unity's generated backup source folder.
  files.set("leaky/GameAssembly.dll", placeholder("GameAssembly.dll"));
  files.set("leaky/UnityPlayer.dll", placeholder("UnityPlayer.dll"));
  files.set("leaky/GameAssembly.pdb", placeholder("GameAssembly.pdb debug symbol"));
  files.set("leaky/Demo_Data/il2cpp_data/Metadata/global-metadata.dat", buildMetadata({ version: 31 }));
  files.set(
    "leaky/Demo_Data/il2cpp_data/Resources/mscorlib.dll-resources.dat",
    placeholder("il2cpp_data/Resources/mscorlib.dll-resources.dat")
  );
  files.set("leaky/Demo_Data/Managed/Assembly-CSharp.dll", placeholder("Managed/Assembly-CSharp.dll"));
  files.set(
    "leaky/Demo_BackUpThisFolder_ButDontShipItWithYourGame/il2cppOutput/Generics__1.cpp",
    Buffer.from("// NREA synthetic placeholder generated-source file, not real Unity output.\nint nrea_demo_placeholder() { return 0; }\n", "utf8")
  );
  files.set(
    "leaky/Demo_BackUpThisFolder_ButDontShipItWithYourGame/GameAssembly.pdb",
    placeholder("backup folder GameAssembly.pdb debug symbol")
  );
  return files;
}

export function writeFixtures() {
  const files = expectedFixtureFiles();
  for (const [rel, buffer] of files) {
    const abs = path.join(HERE, ...rel.split("/"));
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, buffer);
  }
  return files;
}

function main(argv) {
  if (argv[0] === "--emit-case") {
    const name = argv[1];
    const outfile = argv[2];
    if (!name || !outfile) {
      process.stderr.write("usage: build-fixtures.mjs --emit-case <name> <outfile>\n");
      return 2;
    }
    try {
      const buf = buildEmitCase(name);
      const abs = path.resolve(outfile);
      mkdirSync(path.dirname(abs), { recursive: true });
      writeFileSync(abs, buf);
      return 0;
    } catch (err) {
      process.stderr.write(`build-fixtures: ${err.message}\n`);
      return 2;
    }
  }
  const files = writeFixtures();
  let total = 0;
  for (const [rel, buffer] of files) total += buffer.length;
  process.stdout.write(`wrote ${files.size} synthetic IL2CPP fixture files (${total} bytes) under fixtures/unity-demo/il2cpp\n`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase()) {
  process.exitCode = main(process.argv.slice(2));
}
