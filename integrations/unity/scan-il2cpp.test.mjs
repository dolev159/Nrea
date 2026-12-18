// Tests for the optional NREA Unity IL2CPP metadata/layout audit adapter.
// Usage (from repo root): node --test integrations/unity/scan-il2cpp.test.mjs

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LIMITS,
  IL2CPP_METADATA_MAGIC,
  Il2CppMetadataError,
  METADATA_HEADER_SIZE,
  PARTIAL_METADATA_VERSIONS,
  V108_HEADER_SIZE,
  V108_SECTION_NAMES,
  countAtOrAbove,
  headerPairsForVersion,
  normalizeEntry,
  readIl2CppMetadata,
  sanitizeDefinitionName,
  sanitizeLiteral,
  scanRelease,
  summarizeFindings
} from "./scan-il2cpp.mjs";
import {
  buildEmitCase,
  buildMetadata,
  DEFAULT_LITERALS,
  DEFAULT_STRINGS
} from "../../fixtures/unity-demo/il2cpp/build-fixtures.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..", "..");
const FIXTURE_ROOT = path.join(REPO_ROOT, "fixtures", "unity-demo", "il2cpp");
const CLEAN_DIR = path.join(FIXTURE_ROOT, "clean");
const LEAKY_DIR = path.join(FIXTURE_ROOT, "leaky");
const CLEAN_METADATA = path.join(CLEAN_DIR, "Demo_Data", "il2cpp_data", "Metadata", "global-metadata.dat");
const SCAN_SCRIPT = path.join(HERE, "scan-il2cpp.mjs");
const TEMP_PREFIX = "nrea-il2cpp-test-";

const TEMP_DIRS = [];

function makeTemp(t) {
  const dir = mkdtempSync(path.join(tmpdir(), TEMP_PREFIX));
  TEMP_DIRS.push(dir);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeFixtureFile(root, rel, buffer) {
  const abs = path.join(root, ...rel.split("/"));
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, buffer);
  return abs;
}

// Craft metadata with a string table made of `entries` consecutive NUL bytes
// (many empty strings), without materializing a huge JS strings array.
function buildNulStringTableMetadata(version, entries) {
  const base = buildMetadata({ version, strings: [], literals: [], images: [] });
  const buffer = Buffer.alloc(METADATA_HEADER_SIZE + entries, 0);
  base.copy(buffer, 0, 0, METADATA_HEADER_SIZE);
  buffer.writeUInt32LE(METADATA_HEADER_SIZE, 6 * 4); // string_table offset
  buffer.writeInt32LE(entries, 7 * 4); // string_table size
  return buffer;
}


function buildV108Metadata(options = {}) {
  const strings = options.strings ?? [
    "mscorlib",
    "mscorlib.dll",
    "<Module>",
    "DemoPricingEngine",
    "DemoPricingEngine.ComputeQuote",
    "Assembly-CSharp.dll"
  ];
  const literals = options.literals ?? [
    "synthetic literal",
    "/home/ci/build/DemoPricingEngine.cs",
    "demo-user@example.invalid"
  ];
  const imageNames = options.images ?? ["mscorlib.dll", "Assembly-CSharp.dll"];
  const stringOffsets = new Map();
  const parts = [];
  let stringBytes = 0;
  for (const text of strings) {
    stringOffsets.set(text, stringBytes);
    const raw = Buffer.from(text, "utf8");
    parts.push(raw, Buffer.from([0]));
    stringBytes += raw.length + 1;
  }
  const stringTable = Buffer.concat(parts);
  const literalBuffers = literals.map((text) => Buffer.from(text, "utf8"));
  const literalOffsets = [0];
  for (const raw of literalBuffers) literalOffsets.push(literalOffsets[literalOffsets.length - 1] + raw.length);
  const literalData = Buffer.concat(literalBuffers);
  const literalTable = Buffer.alloc(literalOffsets.length * 4);
  literalOffsets.forEach((offset, index) => literalTable.writeUInt32LE(offset, index * 4));
  const imageRecordSize = 52;
  const imageTable = Buffer.alloc(imageRecordSize * imageNames.length);
  imageNames.forEach((name, index) => {
    const nameIndex = stringOffsets.get(name);
    if (nameIndex === undefined) throw new Error(`test image name missing from strings: ${name}`);
    const base = index * imageRecordSize;
    imageTable.writeUInt32LE(nameIndex, base);
    imageTable.writeInt32LE(index, base + 4);
    imageTable.writeUInt16LE(index, base + 8);
    imageTable.writeUInt32LE(1, base + 10);
  });

  const typeNameIndex = stringOffsets.get("DemoPricingEngine");
  const methodNameIndex = stringOffsets.get("DemoPricingEngine.ComputeQuote");
  const namespaceIndex = stringOffsets.get("mscorlib");
  if (typeNameIndex === undefined || methodNameIndex === undefined || namespaceIndex === undefined) {
    throw new Error("test v108 strings missing required names");
  }
  const typeRecordSize = 58;
  const typeTable = Buffer.alloc(typeRecordSize * 300);
  for (let i = 0; i < 300; i += 1) {
    const base = i * typeRecordSize;
    typeTable.writeInt32LE(typeNameIndex, base + 0);
    typeTable.writeInt32LE(namespaceIndex, base + 4);
    typeTable.writeUInt16LE(0, base + 8);
    typeTable.writeUInt16LE(0xffff, base + 10);
    typeTable.writeUInt16LE(0xffff, base + 12);
    typeTable.writeUInt8(0xff, base + 14);
    typeTable.writeUInt32LE(0, base + 15);
    typeTable.writeUInt16LE(i, base + 19);
    typeTable.writeUInt16LE(i, base + 21);
    typeTable.writeUInt8(0xff, base + 23);
    typeTable.writeUInt8(0xff, base + 24);
    typeTable.writeUInt8(0xff, base + 25);
    typeTable.writeUInt16LE(0xffff, base + 26);
    typeTable.writeInt32LE(-1, base + 28);
    typeTable.writeUInt16LE(0xffff, base + 32);
    typeTable.writeUInt16LE(1, base + 34);
    typeTable.writeUInt16LE(0, base + 36);
    typeTable.writeUInt16LE(1, base + 38);
    typeTable.writeUInt16LE(0, base + 40);
    typeTable.writeUInt16LE(0, base + 42);
    typeTable.writeUInt16LE(0, base + 44);
    typeTable.writeUInt16LE(0, base + 46);
    typeTable.writeUInt16LE(0, base + 48);
    typeTable.writeUInt32LE(0, base + 50);
    typeTable.writeUInt32LE(0, base + 54);
  }
  const methodRecordSize = 26;
  const methodTable = Buffer.alloc(methodRecordSize * 300);
  for (let i = 0; i < 300; i += 1) {
    const base = i * methodRecordSize;
    methodTable.writeInt32LE(methodNameIndex, base + 0);
    methodTable.writeUInt16LE(i, base + 4);
    methodTable.writeUInt16LE(0xffff, base + 6);
    methodTable.writeUInt32LE(0, base + 8);
    methodTable.writeUInt8(0xff, base + 12);
    methodTable.writeUInt8(0xff, base + 13);
    methodTable.writeUInt32LE(0, base + 14);
    methodTable.writeUInt16LE(0, base + 18);
    methodTable.writeUInt16LE(0, base + 20);
    methodTable.writeUInt16LE(0, base + 22);
    methodTable.writeUInt16LE(0, base + 24);
  }
  const fieldRecordSize = 10;
  const fieldTable = Buffer.alloc(fieldRecordSize * 300);
  for (let i = 0; i < 300; i += 1) {
    const base = i * fieldRecordSize;
    fieldTable.writeInt32LE(typeNameIndex, base + 0);
    fieldTable.writeUInt16LE(0, base + 4);
    fieldTable.writeUInt32LE(0, base + 6);
  }
  const interfaceOffsetsTable = Buffer.alloc(6 * 300);
  for (let i = 0; i < 300; i += 1) {
    interfaceOffsetsTable.writeUInt16LE(0, i * 6);
    interfaceOffsetsTable.writeInt32LE(0, i * 6 + 2);
  }
  const parameterTable = Buffer.alloc(10 * 2);
  for (let i = 0; i < 2; i += 1) {
    const base = i * 10;
    parameterTable.writeInt32LE(methodNameIndex, base + 0);
    parameterTable.writeUInt32LE(0, base + 4);
    parameterTable.writeUInt16LE(0, base + 8);
  }
  const eventTable = Buffer.alloc(16);
  eventTable.writeInt32LE(typeNameIndex, 0);
  eventTable.writeUInt16LE(0, 4);
  eventTable.writeUInt16LE(0xffff, 6);
  eventTable.writeUInt16LE(0xffff, 8);
  eventTable.writeUInt16LE(0xffff, 10);
  eventTable.writeUInt32LE(0, 12);
  const propertyTable = Buffer.alloc(16 * 2);
  for (let i = 0; i < 2; i += 1) {
    const base = i * 16;
    propertyTable.writeInt32LE(methodNameIndex, base + 0);
    propertyTable.writeUInt16LE(0xffff, base + 4);
    propertyTable.writeUInt16LE(0xffff, base + 6);
    propertyTable.writeUInt32LE(0, base + 8);
    propertyTable.writeUInt32LE(0, base + 12);
  }
  const genericContainerTable = Buffer.alloc(8 * 2);
  for (let i = 0; i < 2; i += 1) {
    const base = i * 8;
    genericContainerTable.writeInt32LE(0, base + 0);
    genericContainerTable.writeUInt16LE(1, base + 4);
    genericContainerTable.writeUInt8(0, base + 6);
    genericContainerTable.writeUInt8(i, base + 7);
  }
  const genericParameterTable = Buffer.alloc(13 * 2);
  for (let i = 0; i < 2; i += 1) {
    const base = i * 13;
    genericParameterTable.writeUInt8(0, base + 0);
    genericParameterTable.writeInt32LE(typeNameIndex, base + 1);
    genericParameterTable.writeInt16LE(0, base + 5);
    genericParameterTable.writeInt16LE(0, base + 7);
    genericParameterTable.writeUInt16LE(i, base + 9);
    genericParameterTable.writeUInt16LE(0, base + 11);
  }
  const nestedTypeTable = Buffer.alloc(4);
  nestedTypeTable.writeInt32LE(0, 0);
  const assemblyTable = Buffer.alloc(68 * imageNames.length);
  imageNames.forEach((name, index) => {
    const base = index * 68;
    assemblyTable.writeInt32LE(index, base + 0);
    assemblyTable.writeUInt32LE(0, base + 4);
    assemblyTable.writeUInt32LE(0, base + 8);
    assemblyTable.writeInt32LE(0, base + 12);
    assemblyTable.writeInt32LE(0, base + 16);
    const nameIndex = stringOffsets.get(name);
    if (nameIndex === undefined) throw new Error(`test assembly name missing from strings: ${name}`);
    assemblyTable.writeInt32LE(nameIndex, base + 20);
    assemblyTable.writeInt32LE(namespaceIndex, base + 24);
  });
  const defaultValueData = Buffer.alloc(1, 0);
  const fieldDefaultTable = Buffer.alloc(5);
  fieldDefaultTable.writeUInt16LE(0, 0);
  fieldDefaultTable.writeUInt16LE(0, 2);
  fieldDefaultTable.writeUInt8(0, 4);
  const parameterDefaultTable = Buffer.alloc(4);
  parameterDefaultTable.writeUInt8(0, 0);
  parameterDefaultTable.writeUInt16LE(0, 1);
  parameterDefaultTable.writeUInt8(0, 3);
  const fieldRefTable = Buffer.alloc(4);
  fieldRefTable.writeUInt16LE(0, 0);
  fieldRefTable.writeUInt16LE(0, 2);
  const staticConstructorTable = Buffer.alloc(2);
  staticConstructorTable.writeUInt16LE(0, 0);
  const invokerTable = Buffer.alloc(2);
  invokerTable.writeUInt16LE(0, 0);
  const fieldMarshaledTable = Buffer.alloc(8);
  fieldMarshaledTable.writeUInt16LE(0, 0);
  fieldMarshaledTable.writeUInt16LE(0, 2);
  fieldMarshaledTable.writeUInt32LE(4, 4);
  const constraintsTable = Buffer.alloc(2);
  constraintsTable.writeUInt16LE(0, 0);
  const inlineArrayTable = Buffer.alloc(6);
  inlineArrayTable.writeUInt16LE(0, 0);
  inlineArrayTable.writeUInt32LE(4, 2);
  const attributeData = Buffer.alloc(4, 0);
  const attributeRangeTable = Buffer.alloc(8);
  attributeRangeTable.writeUInt32LE(0, 0);
  attributeRangeTable.writeUInt32LE(0, 4);
  const unresolvedTypeTable = Buffer.alloc(2);
  unresolvedTypeTable.writeUInt16LE(0, 0);
  const unresolvedRangeTable = Buffer.alloc(8);
  unresolvedRangeTable.writeInt32LE(0, 0);
  unresolvedRangeTable.writeInt32LE(1, 4);
  const exportedTypeTable = Buffer.alloc(4);
  exportedTypeTable.writeInt32LE(0, 0);
  const specOnGenericTypeTable = Buffer.alloc(4);
  specOnGenericTypeTable.writeUInt16LE(0, 0);
  specOnGenericTypeTable.writeUInt16LE(0, 2);
  const genericSpecOnTypeTable = Buffer.alloc(4);
  genericSpecOnTypeTable.writeUInt16LE(0, 0);
  genericSpecOnTypeTable.writeUInt16LE(0, 2);
  const methodSpecTable = Buffer.alloc(6);
  methodSpecTable.writeUInt16LE(0, 0);
  methodSpecTable.writeUInt16LE(0, 2);
  methodSpecTable.writeUInt16LE(0, 4);
  const genericMethodFuncTable = Buffer.alloc(5);
  genericMethodFuncTable.writeUInt8(0, 0);
  genericMethodFuncTable.writeUInt16LE(0, 1);
  genericMethodFuncTable.writeUInt16LE(0, 3);
  const genericMethodFuncAdjustorTable = Buffer.alloc(7);
  genericMethodFuncAdjustorTable.writeUInt8(0, 0);
  genericMethodFuncAdjustorTable.writeUInt16LE(0, 1);
  genericMethodFuncAdjustorTable.writeUInt16LE(0, 3);
  genericMethodFuncAdjustorTable.writeUInt16LE(0, 5);
  const rgctxRangeTable = Buffer.alloc(12);
  rgctxRangeTable.writeInt32LE(0, 0);
  rgctxRangeTable.writeInt32LE(0, 4);
  rgctxRangeTable.writeInt32LE(1, 8);
  const rgctxValueTable = Buffer.alloc(5);
  rgctxValueTable.writeUInt8(1, 0);
  rgctxValueTable.writeInt32LE(0, 1);

  const layout = [
    ["string_literal_table", literalTable, literalOffsets.length],
    ["string_literal_data", literalData, literals.length],
    ["string_table", stringTable, strings.length],
    ["generic_containers", genericContainerTable, 2],
    ["parameters", parameterTable, 2],
    ["events", eventTable, 1],
    ["properties", propertyTable, 2],
    ["nested_types", nestedTypeTable, 1],
    ["generic_parameters", genericParameterTable, 2],
    ["field_default_values", fieldDefaultTable, 1],
    ["field_and_parameter_default_value_data", defaultValueData, 1],
    ["field_marshaled_sizes", fieldMarshaledTable, 1],
    ["parameter_default_values", parameterDefaultTable, 1],
    ["generic_parameter_constraints", constraintsTable, 1],
    ["interface_offsets", interfaceOffsetsTable, 300],
    ["type_definitions", typeTable, 300],
    ["type_inline_arrays", inlineArrayTable, 1],
    ["methods", methodTable, 300],
    ["fields", fieldTable, 300],
    ["images", imageTable, imageNames.length],
    ["assemblies", assemblyTable, imageNames.length],
    ["field_refs", fieldRefTable, 1],
    ["attribute_data", attributeData, 4],
    ["attribute_data_ranges", attributeRangeTable, 1],
    ["unresolved_virtual_call_parameter_types", unresolvedTypeTable, 1],
    ["unresolved_virtual_call_parameter_ranges", unresolvedRangeTable, 1],
    ["exported_type_definitions", exportedTypeTable, 1],
    ["method_specs_on_generic_type", specOnGenericTypeTable, 1],
    ["generic_method_specs_on_type", genericSpecOnTypeTable, 1],
    ["method_specs", methodSpecTable, 1],
    ["generic_method_functions_definitions", genericMethodFuncTable, 1],
    ["generic_method_functions_definitions_with_adjustor", genericMethodFuncAdjustorTable, 1],
    ["rgctx_ranges", rgctxRangeTable, 1],
    ["rgctx_values", rgctxValueTable, 1],
    ["static_constructor_type_indices", staticConstructorTable, 1],
    ["invoker_indices", invokerTable, 1]
  ];
  let offset = V108_HEADER_SIZE;
  const sections = new Map();
  for (const [name, buffer, count] of layout) {
    sections.set(name, { offset, size: buffer.length, count });
    offset += buffer.length;
  }
  const file = Buffer.alloc(offset, 0);
  file.writeUInt32LE(IL2CPP_METADATA_MAGIC, 0);
  file.writeInt32LE(108, 4);
  for (let i = 0; i < V108_SECTION_NAMES.length; i += 1) {
    const name = V108_SECTION_NAMES[i];
    const section = sections.get(name) ?? { offset, size: 0, count: 0 };
    const base = 8 + i * 12;
    file.writeInt32LE(section.offset, base);
    file.writeInt32LE(section.size, base + 4);
    file.writeInt32LE(section.count, base + 8);
  }
  let cursor = V108_HEADER_SIZE;
  for (const [, buffer] of layout) {
    buffer.copy(file, cursor);
    cursor += buffer.length;
  }
  return file;
}

function v108SectionOffset(buffer, name) {
  const index = V108_SECTION_NAMES.indexOf(name);
  if (index < 0) throw new Error(`unknown v108 section ${name}`);
  return buffer.readInt32LE(8 + index * 12);
}

function runCli(args) {
  return spawnSync(process.execPath, [SCAN_SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8"
  });
}

function ruleIds(report) {
  return report.findings.map((finding) => finding.rule_id);
}

function findingByRule(report, ruleId) {
  return report.findings.find((finding) => finding.rule_id === ruleId);
}

function assertNoAbsolutePaths(value, extraForbidden = []) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  assert.ok(!text.includes(REPO_ROOT), "report must not contain the repository absolute path");
  assert.ok(!text.includes(tmpdir()), "report must not contain the temp directory path");
  assert.ok(!/[A-Za-z]:[\\/]/.test(text), "report must not contain a Windows drive path");
  for (const forbidden of extraForbidden) {
    assert.ok(!text.includes(forbidden), `report must not contain forbidden value ${forbidden}`);
  }
}

test("classifiers sanitize paths/literals and header pairs cover the 256-byte header", () => {
  assert.equal(normalizeEntry("../../etc/passwd"), "etc/passwd");
  const syntheticUserPath = ["C:", "Users", "demo", "secret.txt"].join("\\");
  assert.equal(normalizeEntry(syntheticUserPath), "Users/demo/secret.txt");

  const secretLike = ["pass", "word", "=", "SYNTHETIC_PLACEHOLDER"].join("");
  const secretResult = sanitizeLiteral(secretLike);
  assert.equal(secretResult.value, "[redacted-secret-like]");
  assert.equal(secretResult.redacted, true);
  assert.ok(!secretResult.value.includes("SYNTHETIC_PLACEHOLDER"));

  const pathResult = sanitizeLiteral("/home/ci/build/Demo.cs");
  assert.equal(pathResult.value, "[redacted-path]");
  assert.equal(pathResult.redacted, true);

  const winPathResult = sanitizeLiteral(syntheticUserPath);
  assert.equal(winPathResult.value, "[redacted-path]");

  const emailResult = sanitizeLiteral("demo-user@example.invalid");
  assert.equal(emailResult.value, "[redacted-email]");

  assert.equal(sanitizeDefinitionName("<Module>"), "<Module>");
  assert.equal(sanitizeDefinitionName("/home/ci/build/TypeName"), "[redacted-identifier]");
  assert.equal(sanitizeDefinitionName(["C:", "Users", "demo", "Type"].join("\\")), "[redacted-identifier]");
  assert.equal(sanitizeDefinitionName("Type\nName"), "[unprintable-identifier]");

  const controlResult = sanitizeLiteral("line1\nline2\t\x1b[31mred\x1b[0m");
  assert.equal(controlResult.value, "line1 line2 [31mred [0m");
  assert.ok(!/[\x00-\x1f\x7f]/.test(controlResult.value));

  const longResult = sanitizeLiteral("long demo text ".repeat(20), 40);
  assert.equal(longResult.truncated, true);
  assert.ok(longResult.value.length <= 40);
  assert.ok(longResult.value.endsWith("..."));

  assert.equal(IL2CPP_METADATA_MAGIC, 0xfab11baf);
  assert.equal(METADATA_HEADER_SIZE, 256);
  for (const version of [27, 29, 31]) {
    const pairs = headerPairsForVersion(version);
    assert.equal(pairs.length, 31);
    const words = new Set();
    for (const pair of pairs) {
      words.add(pair.offsetWord);
      words.add(pair.sizeWord);
    }
    assert.equal(words.size, 62);
    assert.equal(Math.max(...words), 63);
    assert.equal(pairs[0].offsetWord, 2);
  }
  assert.equal(headerPairsForVersion(24), null);
  assert.equal(headerPairsForVersion(32), null);
});

test("supported metadata versions 27, 29 and 31 parse with bounded counts and redacted samples", async (t) => {
  for (const version of [27, 29, 31]) {
    const dir = makeTemp(t);
    const file = writeFixtureFile(dir, "global-metadata.dat", buildMetadata({ version }));
    const report = await scanRelease(file);
    assert.equal(report.target_kind, "metadata-file");
    assert.equal(report.metadata.length, 1);
    const meta = report.metadata[0];
    assert.equal(meta.metadata_version, version);
    assert.equal(meta.supported_version, true);
    assert.equal(meta.header_valid, true);
    assert.equal(meta.complete, true);
    assert.equal(meta.magic_hex, "0xfab11baf");
    assert.equal(meta.string_count, DEFAULT_STRINGS.length);
    assert.equal(meta.string_literal_count, DEFAULT_LITERALS.length);
    assert.equal(meta.image_count, 2);
    assert.equal(meta.image_type_count_total, 3);
    assert.deepEqual(meta.image_names_sample, ["Assembly-CSharp.dll", "UnityEngine.CoreModule.dll"]);
    assert.ok(meta.identifier_sample.includes("DemoPricingEngine"));
    assert.ok(meta.string_literal_sample.includes("[redacted-path]"));
    assert.ok(meta.string_literal_sample.includes("[redacted-email]"));
    assert.ok(meta.string_literal_sample.includes("quote12=3199"));
    assert.equal(meta.string_literal_sample_redacted, 2);
    assert.equal(meta.string_literal_sample_truncated, 0);
    assert.ok(meta.sha256 && meta.sha256.length === 64);
    assert.deepEqual(ruleIds(report).sort(), ["NREA-IL2CPP-001", "NREA-IL2CPP-002", "NREA-IL2CPP-003"]);
    assert.equal(report.summary.high, 0);
    assert.equal(report.summary.info, 3);
    assert.equal(countAtOrAbove(report.findings, "high"), 0);
    assertNoAbsolutePaths(report, ["/home/ci/build", "demo-user@example.invalid"]);
  }
});

test("clean fixture release directory is recognized and passes the default high gate", async () => {
  const report = await scanRelease(CLEAN_DIR);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.root_label, "clean");
  assert.equal(report.metadata_files_found, 1);
  assert.equal(report.metadata_files_scanned, 1);
  assert.equal(report.metadata_files_truncated, false);
  assert.equal(report.metadata[0].path, "Demo_Data/il2cpp_data/Metadata/global-metadata.dat");
  assert.equal(report.metadata[0].metadata_version, 29);
  assert.equal(report.metadata[0].complete, true);
  assert.equal(report.layouts.length, 1);
  const layout = report.layouts[0];
  assert.equal(layout.path, "clean");
  assert.equal(layout.complete, true);
  assert.equal(layout.has_game_assembly, true);
  assert.equal(layout.has_unity_player, true);
  assert.equal(layout.has_unity_framework, false);
  assert.ok(layout.native_binaries.includes("GameAssembly.dll"));
  assert.ok(layout.native_binaries.includes("UnityPlayer.dll"));
  assert.equal(layout.managed_dll_count, 0);
  assert.equal(layout.debug_symbol_count, 0);
  assert.equal(layout.debug_symbol_dir_count, 0);
  assert.equal(layout.source_exposure, false);
  assert.equal(layout.il2cpp_resources_present, true);
  assert.equal(layout.il2cpp_resources_file_count, 1);
  assert.deepEqual(ruleIds(report).sort(), ["NREA-IL2CPP-001", "NREA-IL2CPP-002", "NREA-IL2CPP-003"]);
  assert.equal(report.summary.info, 3);
  assert.equal(report.summary.high, 0);
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAboveInfo(report), 3);
  assertNoAbsolutePaths(report);
});

function countAtOrAboveInfo(report) {
  return countAtOrAbove(report.findings, "info");
}

test("leaky fixture reports source/debug exposure high and managed DLL alongside IL2CPP medium", async () => {
  const report = await scanRelease(LEAKY_DIR);
  assert.equal(report.root_label, "leaky");
  assert.equal(report.metadata_files_found, 1);
  assert.equal(report.metadata[0].metadata_version, 31);
  assert.equal(report.metadata[0].complete, true);
  const layout = report.layouts[0];
  assert.equal(layout.path, "leaky");
  assert.equal(layout.has_game_assembly, true);
  assert.equal(layout.source_exposure, true);
  assert.equal(layout.debug_symbol_count, 2);
  assert.equal(layout.backup_folders.length, 1);
  assert.ok(layout.backup_folders[0].includes("BackUpThisFolder"));
  assert.equal(layout.il2cpp_output_dirs.length, 1);
  assert.equal(layout.source_file_count, 1);
  assert.equal(layout.managed_dll_count, 1);
  assert.deepEqual(layout.managed_dll_sample, ["Demo_Data/Managed/Assembly-CSharp.dll"]);
  const finding005 = findingByRule(report, "NREA-IL2CPP-005");
  assert.ok(finding005);
  assert.equal(finding005.severity, "high");
  assert.match(finding005.evidence, /backup folder/i);
  assert.match(finding005.evidence, /generated source/i);
  const finding006 = findingByRule(report, "NREA-IL2CPP-006");
  assert.ok(finding006);
  assert.equal(finding006.severity, "medium");
  assert.equal(findingByRule(report, "NREA-IL2CPP-007"), undefined);
  assert.equal(report.summary.high, 1);
  assert.equal(report.summary.medium, 1);
  assert.equal(countAtOrAbove(report.findings, "high"), 1);
  assertNoAbsolutePaths(report);
});

test("scanning the fixture parent directory discovers both layouts with relative paths", async () => {
  const report = await scanRelease(FIXTURE_ROOT);
  assert.equal(report.root_label, "il2cpp");
  assert.equal(report.metadata_files_found, 2);
  assert.equal(report.metadata_files_scanned, 2);
  assert.deepEqual(
    report.metadata.map((meta) => meta.path),
    [
      "clean/Demo_Data/il2cpp_data/Metadata/global-metadata.dat",
      "leaky/Demo_Data/il2cpp_data/Metadata/global-metadata.dat"
    ]
  );
  assert.deepEqual(report.layouts.map((layout) => layout.path), ["clean", "leaky"]);
  assert.equal(findingByRule(report, "NREA-IL2CPP-007"), undefined);
  assert.equal(report.summary.high, 1);
  assert.equal(report.summary.medium, 1);
  assert.equal(report.summary.info, 6);
  assertNoAbsolutePaths(report);
});

test("unsupported metadata version fails closed with a high finding", async (t) => {
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildEmitCase("unsupported-version"));
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.equal(meta.complete, false);
  assert.equal(meta.supported_version, false);
  assert.equal(meta.metadata_version, 24);
  assert.equal(meta.magic_hex, "0xfab11baf");
  assert.deepEqual(meta.limited_reasons, ["unsupported-version"]);
  assert.match(meta.error, /unsupported metadata version 24/);
  const finding = findingByRule(report, "NREA-IL2CPP-004");
  assert.ok(finding);
  assert.equal(finding.severity, "high");
  assert.match(finding.evidence, /unsupported metadata version 24/);
  assert.deepEqual(ruleIds(report), ["NREA-IL2CPP-004"]);
  assert.equal(report.summary.high, 1);
  assert.equal(countAtOrAbove(report.findings, "high"), 1);
  assertNoAbsolutePaths(report);
});

test("unsupported metadata version 999 records bounded header diagnostics", async (t) => {
  const dir = makeTemp(t);
  const base = Buffer.from(buildMetadata({ version: 29, strings: [], literals: [], images: [] }));
  base.writeInt32LE(999, 4);
  const tail = Buffer.from("PRIVATE-TAIL-MARKER-SHOULD-NOT-APPEAR", "utf8");
  const file = writeFixtureFile(dir, "global-metadata.dat", Buffer.concat([base, tail]));
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.equal(meta.complete, false);
  assert.equal(meta.supported_version, false);
  assert.equal(meta.metadata_version, 999);
  assert.equal(meta.magic_hex, "0xfab11baf");
  assert.deepEqual(meta.limited_reasons, ["unsupported-version"]);
  assert.match(meta.error, /unsupported metadata version 999/);
  assert.equal(meta.header_diagnostics.bytes_read, 256);
  assert.equal(
    meta.header_diagnostics.prefix_sha256,
    createHash("sha256").update(base.subarray(0, 256)).digest("hex")
  );
  assert.equal(meta.header_diagnostics.u32_le.length, 64);
  assert.equal(meta.header_diagnostics.u32_le[0], IL2CPP_METADATA_MAGIC);
  assert.equal(meta.header_diagnostics.u32_le[1], 999);
  assert.doesNotMatch(JSON.stringify(report), /PRIVATE-TAIL-MARKER/);
  assert.deepEqual(ruleIds(report), ["NREA-IL2CPP-004"]);
  assert.equal(report.summary.high, 1);
  assert.equal(findingByRule(report, "NREA-IL2CPP-001"), undefined);
  assertNoAbsolutePaths(report);
});

test("short version-108 metadata fails closed as truncated", async (t) => {
  const dir = makeTemp(t);
  const base = buildEmitCase("unsupported-version-108");
  const short = base.subarray(0, 120);
  const file = writeFixtureFile(dir, "global-metadata.dat", short);
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.equal(meta.complete, false);
  assert.equal(meta.metadata_version, 108);
  assert.deepEqual(meta.limited_reasons, ["truncated"]);
  assert.match(meta.error, /truncated/);
  assert.deepEqual(ruleIds(report), ["NREA-IL2CPP-004"]);
  assertNoAbsolutePaths(report);
});

test("version 108 partial observation parses header, strings, literals, images and bounded definitions", async (t) => {
  assert.deepEqual([...PARTIAL_METADATA_VERSIONS], [108]);
  assert.equal(V108_SECTION_NAMES.length, 41);
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildV108Metadata());
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.equal(meta.metadata_version, 108);
  assert.equal(meta.supported_version, true);
  assert.equal(meta.partial_version, true);
  assert.equal(meta.complete, false);
  assert.deepEqual(meta.limited_reasons, ["partial-version-108"]);
  assert.equal(meta.header_size, V108_HEADER_SIZE);
  assert.equal(meta.header_valid, true);
  assert.equal(meta.string_count, 6);
  assert.equal(meta.invalid_utf8_strings, 0);
  assert.equal(meta.string_literal_count, 3);
  assert.equal(meta.string_literal_total_bytes, 77);
  assert.equal(meta.image_count, 2);
  assert.equal(meta.image_record_size, 52);
  assert.equal(meta.image_type_count_total, 2);
  assert.deepEqual(meta.image_names_sample, ["mscorlib.dll", "Assembly-CSharp.dll"]);
  assert.ok(meta.identifier_sample.includes("DemoPricingEngine"));
  assert.ok(meta.string_literal_sample.includes("[redacted-path]"));
  assert.ok(meta.string_literal_sample.includes("[redacted-email]"));
  assert.equal(Object.keys(meta.sections).length, 41);
  assert.deepEqual(meta.sections.string_table.count, 6);
  assert.equal(meta.declared_section_counts.string_table, 6);
  assert.equal(meta.type_definition_count, 300);
  assert.equal(meta.method_count, 300);
  assert.equal(meta.image_count, 2);
  assert.equal(meta.type_definition_records_parsed, 300);
  assert.equal(meta.method_records_parsed, 300);
  assert.equal(meta.field_records_parsed, 300);
  assert.equal(meta.type_definition_record_size, 58);
  assert.equal(meta.method_record_size, 26);
  assert.equal(meta.field_record_size, 10);
  assert.equal(meta.variable_index_widths.type, 2);
  assert.equal(meta.variable_index_widths.type_definition, 2);
  assert.equal(meta.variable_index_widths.method_definition, 2);
  assert.equal(meta.variable_index_widths.field, 2);
  assert.ok(meta.type_names_sample.includes("DemoPricingEngine"));
  assert.ok(meta.method_names_sample.includes("DemoPricingEngine.ComputeQuote"));
  assert.ok(meta.field_names_sample.includes("DemoPricingEngine"));
  assert.equal(meta.parameter_records_parsed, 2);
  assert.equal(meta.parameter_record_size, 10);
  assert.ok(meta.parameter_names_sample.includes("DemoPricingEngine.ComputeQuote"));
  assert.equal(meta.event_records_parsed, 1);
  assert.equal(meta.event_record_size, 16);
  assert.ok(meta.event_names_sample.includes("DemoPricingEngine"));
  assert.equal(meta.property_records_parsed, 2);
  assert.equal(meta.property_record_size, 16);
  assert.ok(meta.property_names_sample.includes("DemoPricingEngine.ComputeQuote"));
  assert.equal(meta.generic_container_records_parsed, 2);
  assert.equal(meta.generic_container_record_size, 8);
  assert.equal(meta.generic_parameter_records_parsed, 2);
  assert.equal(meta.generic_parameter_record_size, 13);
  assert.ok(meta.generic_parameter_names_sample.includes("DemoPricingEngine"));
  assert.equal(meta.nested_type_records_parsed, 1);
  assert.equal(meta.interface_offset_records_parsed, 300);
  assert.equal(meta.vtable_method_records_parsed, 0);
  assert.equal(meta.assembly_records_parsed, 2);
  assert.equal(meta.assembly_record_size, 68);
  assert.ok(meta.assembly_names_sample.includes("mscorlib.dll"));
  assert.ok(meta.assembly_names_sample.includes("Assembly-CSharp.dll"));
  assert.equal(meta.referenced_assembly_records_parsed, 0);
  assert.equal(meta.field_default_value_records_parsed, 1);
  assert.equal(meta.parameter_default_value_records_parsed, 1);
  assert.equal(meta.field_ref_records_parsed, 1);
  assert.equal(meta.static_constructor_type_indices_parsed, 1);
  assert.equal(meta.invoker_indices_parsed, 1);
  assert.equal(meta.field_marshaled_size_records_parsed, 1);
  assert.equal(meta.field_marshaled_size_record_size, 8);
  assert.equal(meta.generic_parameter_constraint_records_parsed, 1);
  assert.equal(meta.type_inline_array_records_parsed, 1);
  assert.equal(meta.type_inline_array_record_size, 6);
  assert.equal(meta.attribute_data_range_records_parsed, 1);
  assert.equal(meta.attribute_data_range_record_size, 8);
  assert.equal(meta.unresolved_virtual_call_type_records_parsed, 1);
  assert.equal(meta.unresolved_virtual_call_range_records_parsed, 1);
  assert.equal(meta.exported_type_records_parsed, 1);
  assert.equal(meta.method_specs_on_generic_type_records_parsed, 1);
  assert.equal(meta.generic_method_specs_on_type_records_parsed, 1);
  assert.equal(meta.method_spec_records_parsed, 1);
  assert.equal(meta.generic_method_function_records_parsed, 1);
  assert.equal(meta.generic_method_function_with_adjustor_records_parsed, 1);
  assert.equal(meta.rgctx_range_records_parsed, 1);
  assert.equal(meta.rgctx_value_records_parsed, 1);
  assert.equal(meta.method_spec_index_widths.generic_inst, 2);
  assert.equal(meta.method_spec_index_widths.method_spec, 1);
  assert.equal(meta.method_spec_index_widths.invoker, 2);
  assert.equal(meta.method_spec_index_widths.generic_method_pointer, 2);
  assert.equal(meta.method_spec_index_widths.adjustor_thunk, 2);
  assert.equal(meta.attribute_data_bytes, 4);
  assert.match(meta.attribute_data_sha256, /^[0-9a-f]{64}$/);
  assert.equal(meta.default_value_data_bytes, 1);
  assert.match(meta.default_value_data_sha256, /^[0-9a-f]{64}$/);
  assert.equal(meta.windows_runtime_tables_empty, true);
  assert.equal(meta.error, null);
  assert.deepEqual(ruleIds(report).sort(), ["NREA-IL2CPP-001", "NREA-IL2CPP-002", "NREA-IL2CPP-003"]);
  assert.equal(report.summary.high, 0);
  assert.equal(findingByRule(report, "NREA-IL2CPP-002").evidence.includes("partial observation"), true);
  assert.ok(findingByRule(report, "NREA-IL2CPP-002").evidence.includes("Version-108 bounded records parsed: 300 type definition(s)"));
  assert.ok(report.notes.some((note) => note.includes("partial version 108 observation")));
  assertNoAbsolutePaths(report);
});

test("version 108 malformed headers, sections and bounds fail closed", async (t) => {
  const cases = [
    ["negative-size", (b) => b.writeInt32LE(-1, 8 + 4), /negative/],
    ["header-overlap", (b) => b.writeInt32LE(V108_HEADER_SIZE - 4, 8), /overlaps/],
    ["section-beyond-file", (b) => b.writeInt32LE(b.length, 8 + 4), /extends beyond/],
    ["section-overlap", (b) => {
      const second = 8 + 1 * 12;
      b.writeInt32LE(b.readInt32LE(8), second);
      b.writeInt32LE(4, second + 4);
    }, /overlap/],
    ["literal-count-mismatch", (b) => b.writeInt32LE(99, 8 + 8), /offset count/],
    ["literal-offset-span", (b) => b.writeUInt32LE(1, V108_HEADER_SIZE), /span/],
    ["image-size-mismatch", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("images");
      const base = 8 + idx * 12;
      b.writeInt32LE(3, base + 8);
    }, /multiple of declared count/],
    ["image-name-invalid", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("images");
      const off = b.readInt32LE(8 + idx * 12);
      b.writeUInt32LE(999999, off);
    }, /name index/],
    ["type-record-size-mismatch", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("type_definitions");
      b.writeInt32LE(300 * 57, 8 + idx * 12 + 4);
    }, /type_definitions record size 57 does not match version-108 layout 58/],
    ["method-record-size-mismatch", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("methods");
      b.writeInt32LE(300 * 25, 8 + idx * 12 + 4);
    }, /methods record size 25 does not match version-108 layout 26/],
    ["field-record-size-mismatch", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("fields");
      b.writeInt32LE(300 * 9, 8 + idx * 12 + 4);
    }, /fields record size 9 does not match version-108 layout 10/],
    ["type-name-invalid", (b) => {
      b.writeInt32LE(999999, v108SectionOffset(b, "type_definitions"));
    }, /type 0 name string index/],
    ["type-generic-out-of-range", (b) => {
      const off = v108SectionOffset(b, "type_definitions");
      b.writeUInt8(2, off + 14);
    }, /generic container index 2 exceeds/],
    ["type-field-range", (b) => {
      const off = v108SectionOffset(b, "type_definitions");
      b.writeUInt16LE(299, off + 19);
      b.writeUInt16LE(2, off + 38);
    }, /type 0 fields range 299\+2 exceeds/],
    ["method-declaring-type", (b) => {
      const off = v108SectionOffset(b, "methods");
      b.writeUInt16LE(300, off + 4);
    }, /method 0 declaring type index 300/],
    ["method-parameter-range", (b) => {
      const off = v108SectionOffset(b, "methods");
      b.writeUInt8(2, off + 12);
      b.writeUInt16LE(1, off + 24);
    }, /method 0 parameters range 2\+1 exceeds/],
    ["field-type-null", (b) => {
      const off = v108SectionOffset(b, "fields");
      b.writeUInt16LE(0xffff, off + 4);
    }, /field 0 type index is null/],
    ["interface-offsets-width", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("interface_offsets");
      b.writeInt32LE(200, 8 + idx * 12 + 8);
    }, /interface_offsets record size 9/],
    ["vtable-count-mismatch", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("vtable_methods");
      b.writeInt32LE(1, 8 + idx * 12 + 8);
    }, /vtable_methods section count/],
    ["parameter-record-size", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("parameters");
      b.writeInt32LE(2 * 9, 8 + idx * 12 + 4);
    }, /parameters record size 9 does not match version-108 layout 10/],
    ["nested-type-index", (b) => {
      b.writeInt32LE(999999, v108SectionOffset(b, "nested_types"));
    }, /nested type 0 value 999999/],
    ["assembly-image-index", (b) => {
      b.writeInt32LE(999, v108SectionOffset(b, "assemblies"));
    }, /assembly 0 image index 999/],
    ["field-default-data", (b) => {
      const off = v108SectionOffset(b, "field_default_values");
      b.writeUInt8(1, off + 4);
    }, /field default 0 data index 1 is outside/],
    ["generic-owner-index", (b) => {
      const off = v108SectionOffset(b, "generic_containers");
      b.writeInt32LE(999999, off);
    }, /generic container 0 type owner 999999/],
    ["attribute-range-start", (b) => {
      const off = v108SectionOffset(b, "attribute_data_ranges");
      b.writeUInt32LE(999, off + 4);
    }, /attribute data range 0 startOffset 999 exceeds attribute_data size 4/],
    ["exported-type-index", (b) => {
      const off = v108SectionOffset(b, "exported_type_definitions");
      b.writeInt32LE(999999, off);
    }, /exported type 0 value 999999/],
    ["method-spec-index", (b) => {
      const off = v108SectionOffset(b, "method_specs_on_generic_type");
      b.writeUInt16LE(999, off);
    }, /method spec on generic type 0 method index 999/],
    ["rgctx-range", (b) => {
      const off = v108SectionOffset(b, "rgctx_ranges");
      b.writeInt32LE(2, off + 8);
    }, /rgctx range 0 range 0\+2 exceeds declared rgctx_values count 1/],
    ["marshaled-field-index", (b) => {
      const off = v108SectionOffset(b, "field_marshaled_sizes");
      b.writeUInt16LE(999, off);
    }, /field marshaled size 0 field index 999/],
    ["windows-runtime-nonempty", (b) => {
      const idx = V108_SECTION_NAMES.indexOf("windows_runtime_type_names");
      b.writeInt32LE(1, 8 + idx * 12 + 8);
    }, /windows-runtime metadata tables are non-empty/]
  ];
  for (const [name, mutate, pattern] of cases) {
    const dir = makeTemp(t);
    const buffer = buildV108Metadata();
    mutate(buffer);
    const file = writeFixtureFile(dir, "global-metadata.dat", buffer);
    const report = await scanRelease(file);
    const meta = report.metadata[0];
    assert.equal(meta.complete, false, name);
    assert.equal(meta.supported_version, true, name);
    assert.equal(meta.partial_version, true, name);
    assert.equal(ruleIds(report).includes("NREA-IL2CPP-004"), true, name);
    assert.match(meta.error, pattern, name);
    assert.equal(report.summary.high, 1, name);
    assertNoAbsolutePaths(report);
  }

  const dir = makeTemp(t);
  const bounded = writeFixtureFile(dir, "global-metadata.dat", buildV108Metadata());
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxStringTableBytes: 4 } }),
    (error) => error instanceof Il2CppMetadataError && /bounds|exceeds/.test(error.message)
  );
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxImages: 1 } }),
    (error) => error instanceof Il2CppMetadataError && /exceeds maxImages/.test(error.message)
  );
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxTypeDefinitions: 1 } }),
    (error) => error instanceof Il2CppMetadataError && /exceeds maxTypeDefinitions/.test(error.message)
  );
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxMethods: 1 } }),
    (error) => error instanceof Il2CppMetadataError && /exceeds maxMethods/.test(error.message)
  );
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxFields: 1 } }),
    (error) => error instanceof Il2CppMetadataError && /exceeds maxFields/.test(error.message)
  );
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxDefinitionSectionBytes: 16 } }),
    (error) => error instanceof Il2CppMetadataError && /exceeds maxDefinitionSectionBytes/.test(error.message)
  );
  assert.throws(
    () => readIl2CppMetadata(bounded, { limits: { maxDefinitionRecords: 1 } }),
    (error) => error instanceof Il2CppMetadataError && /exceeds maxDefinitionRecords/.test(error.message)
  );
});

test("version 108 raw payload hashing is metadata-only and tamper-evident; windows-runtime tables fail closed", async (t) => {
  const dir = makeTemp(t);
  const baseBuf = buildV108Metadata();
  const attrOff = v108SectionOffset(baseBuf, "attribute_data");
  const attrSize = baseBuf.readInt32LE(8 + V108_SECTION_NAMES.indexOf("attribute_data") * 12 + 4);
  const defOff = v108SectionOffset(baseBuf, "field_and_parameter_default_value_data");
  const defSize = baseBuf.readInt32LE(8 + V108_SECTION_NAMES.indexOf("field_and_parameter_default_value_data") * 12 + 4);
  assert.equal(attrSize, 4);
  assert.equal(defSize, 1);

  const baseReport = await scanRelease(writeFixtureFile(dir, "base-v108.dat", baseBuf));
  const baseMeta = baseReport.metadata[0];
  assert.equal(baseMeta.error, null);
  assert.equal(baseMeta.attribute_data_sha256, createHash("sha256").update(baseBuf.subarray(attrOff, attrOff + attrSize)).digest("hex"));
  assert.equal(baseMeta.default_value_data_sha256, createHash("sha256").update(baseBuf.subarray(defOff, defOff + defSize)).digest("hex"));

  const attrTampered = Buffer.from(baseBuf);
  attrTampered[attrOff] = 0x7f;
  const attrMeta = (await scanRelease(writeFixtureFile(dir, "attr-tamper.dat", attrTampered))).metadata[0];
  assert.equal(attrMeta.error, null);
  assert.equal(attrMeta.complete, false);
  assert.equal(attrMeta.partial_version, true);
  assert.equal(attrMeta.windows_runtime_tables_empty, true);
  assert.notEqual(attrMeta.attribute_data_sha256, baseMeta.attribute_data_sha256);
  assert.equal(attrMeta.attribute_data_sha256, createHash("sha256").update(attrTampered.subarray(attrOff, attrOff + attrSize)).digest("hex"));
  assert.equal(attrMeta.default_value_data_sha256, baseMeta.default_value_data_sha256);

  const defTampered = Buffer.from(baseBuf);
  defTampered[defOff] = 0x7f;
  const defMeta = (await scanRelease(writeFixtureFile(dir, "def-tamper.dat", defTampered))).metadata[0];
  assert.equal(defMeta.error, null);
  assert.equal(defMeta.complete, false);
  assert.equal(defMeta.partial_version, true);
  assert.notEqual(defMeta.default_value_data_sha256, baseMeta.default_value_data_sha256);
  assert.equal(defMeta.default_value_data_sha256, createHash("sha256").update(defTampered.subarray(defOff, defOff + defSize)).digest("hex"));
  assert.equal(defMeta.attribute_data_sha256, baseMeta.attribute_data_sha256);

  const boundary = Buffer.from(baseBuf);
  const rangeOff = v108SectionOffset(boundary, "attribute_data_ranges");
  boundary.writeUInt32LE(attrSize, rangeOff + 4);
  const boundaryMeta = (await scanRelease(writeFixtureFile(dir, "range-boundary.dat", boundary))).metadata[0];
  assert.equal(boundaryMeta.error, null);
  assert.equal(boundaryMeta.attribute_data_range_records_parsed, 1);

  const oldLen = baseBuf.length;
  const windowsCases = [
    ["type-names-size", "windows_runtime_type_names", 1, 0],
    ["type-names-count", "windows_runtime_type_names", 0, 1],
    ["strings-size", "windows_runtime_strings", 1, 0],
    ["strings-count", "windows_runtime_strings", 0, 1]
  ];
  for (const [name, section, size, count] of windowsCases) {
    const buf = Buffer.concat([Buffer.from(baseBuf), Buffer.alloc(8)]);
    const secBase = 8 + V108_SECTION_NAMES.indexOf(section) * 12;
    buf.writeInt32LE(oldLen, secBase);
    buf.writeInt32LE(size, secBase + 4);
    buf.writeInt32LE(count, secBase + 8);
    const report = await scanRelease(writeFixtureFile(dir, `windows-${name}.dat`, buf));
    const meta = report.metadata[0];
    assert.equal(meta.complete, false, name);
    assert.equal(meta.partial_version, true, name);
    assert.equal(ruleIds(report).includes("NREA-IL2CPP-004"), true, name);
    assert.match(meta.error, /windows-runtime metadata tables are non-empty/, name);
    assert.equal(report.summary.high, 1, name);
    assertNoAbsolutePaths(report);
  }
});

test("version 108 raw payload section limits are enforced independently", async (t) => {
  const dir = makeTemp(t);
  const base = buildV108Metadata();
  const oldLen = base.length;
  for (const name of ["attribute_data", "field_and_parameter_default_value_data"]) {
    const buf = Buffer.concat([Buffer.from(base), Buffer.alloc(17401)]);
    const secBase = 8 + V108_SECTION_NAMES.indexOf(name) * 12;
    buf.writeInt32LE(oldLen, secBase);
    buf.writeInt32LE(17401, secBase + 4);
    buf.writeInt32LE(1, secBase + 8);
    const file = writeFixtureFile(dir, `size-${name}.dat`, buf);
    assert.throws(
      () => readIl2CppMetadata(file, { limits: { maxDefinitionSectionBytes: 17400 } }),
      (error) => error instanceof Il2CppMetadataError
        && error.message.includes(`${name} size 17401 exceeds maxDefinitionSectionBytes 17400`)
        && error.details.reason === "bounds-exceeded"
    );
  }
  const countBuf = Buffer.from(base);
  const attrBase = 8 + V108_SECTION_NAMES.indexOf("attribute_data") * 12;
  countBuf.writeInt32LE(301, attrBase + 8);
  const countFile = writeFixtureFile(dir, "count-attribute_data.dat", countBuf);
  assert.throws(
    () => readIl2CppMetadata(countFile, { limits: { maxDefinitionRecords: 300 } }),
    (error) => error instanceof Il2CppMetadataError
      && error.message.includes("attribute_data count 301 exceeds maxDefinitionRecords 300")
      && error.details.reason === "bounds-exceeded"
  );
  // Increasing default-value data count changes the derived index width and is
  // rejected by the layout check before any bounds-exceeded path.
  const defaultCountBuf = Buffer.from(base);
  const defaultBase = 8 + V108_SECTION_NAMES.indexOf("field_and_parameter_default_value_data") * 12;
  defaultCountBuf.writeInt32LE(301, defaultBase + 8);
  const defaultCountFile = writeFixtureFile(dir, "count-default-data.dat", defaultCountBuf);
  assert.throws(
    () => readIl2CppMetadata(defaultCountFile, { limits: { maxDefinitionRecords: 300 } }),
    (error) => error instanceof Il2CppMetadataError
      && error.message.includes("field_default_values record size 5 does not match version-108 layout 6")
  );
});

test("corrupt magic fails closed with a high finding", async (t) => {
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildEmitCase("corrupt-magic"));
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.equal(meta.complete, false);
  assert.equal(meta.header_valid, false);
  assert.equal(meta.magic_hex, "0xdeadbeef");
  assert.deepEqual(meta.limited_reasons, ["bad-magic"]);
  assert.match(meta.error, /magic 0xFAB11BAF not found/);
  const finding = findingByRule(report, "NREA-IL2CPP-004");
  assert.ok(finding);
  assert.equal(finding.severity, "high");
  assert.match(finding.evidence, /fail-closed/i);
  assert.deepEqual(ruleIds(report), ["NREA-IL2CPP-004"]);
  assertNoAbsolutePaths(report);
});

test("truncated metadata fails closed with a high finding", async (t) => {
  const cases = [];
  const dir = makeTemp(t);
  cases.push(writeFixtureFile(dir, "short-header.dat", buildEmitCase("truncated")));
  cases.push(writeFixtureFile(dir, "too-small.dat", Buffer.from([0xaf, 0x1b, 0xb1, 0xfa, 29, 0])));
  const badSection = buildMetadata({ version: 29 });
  badSection.writeInt32LE(badSection.length, 7 * 4); // string table extends past EOF
  cases.push(writeFixtureFile(dir, "section-past-eof.dat", badSection));
  const noMagic = buildMetadata({ version: 29 });
  noMagic.writeInt32LE(29, 4);
  cases.push(writeFixtureFile(dir, "too-small-for-version.dat", noMagic.subarray(0, 12)));

  for (const file of cases) {
    const report = await scanRelease(file);
    const meta = report.metadata[0];
    assert.equal(meta.complete, false, path.basename(file));
    const f004 = findingByRule(report, "NREA-IL2CPP-004");
    assert.ok(f004, path.basename(file));
    assert.equal(f004.severity, "high");
    assert.ok(["truncated", "corrupt"].includes(meta.limited_reasons[0]), path.basename(file));
    assert.equal(report.summary.high, 1);
  }
});

test("invalid section bounds and integrity sanity checks fail closed", async (t) => {
  const dir = makeTemp(t);
  const variants = [];

  const offsetMismatch = buildMetadata({ version: 29 });
  offsetMismatch.writeUInt32LE(260, 2 * 4);
  variants.push(["offset-mismatch.dat", offsetMismatch, /does not match the 256-byte header/]);

  const badTableSize = buildMetadata({ version: 29 });
  badTableSize.writeUInt32LE(7, 3 * 4);
  variants.push(["bad-table-size.dat", badTableSize, /not a multiple of 8/]);

  const badLiteralRange = buildEmitCase("bad-literal-range");
  variants.push(["bad-literal-range.dat", badLiteralRange, /exceeds string literal data size/]);

  const badToken = buildMetadata({ version: 29 });
  const badTokenImagesOffset = badToken.readUInt32LE(42 * 4);
  badToken.writeUInt32LE(2, badTokenImagesOffset + 28);
  variants.push(["bad-image-token.dat", badToken, /token 2 failed integrity sanity check/]);

  const badNameIndex = buildMetadata({ version: 29 });
  const badNameImagesOffset = badNameIndex.readUInt32LE(42 * 4);
  badNameIndex.writeUInt32LE(0xfffffff0, badNameImagesOffset);
  variants.push(["bad-image-name-index.dat", badNameIndex, /name index .* does not point/]);

  const badUtf8 = buildMetadata({ version: 29 });
  const badUtf8StringOffset = badUtf8.readUInt32LE(6 * 4);
  badUtf8.writeUInt8(0xff, badUtf8StringOffset);
  variants.push(["bad-utf8.dat", badUtf8, /invalid UTF-8/]);

  const negativeSize = buildMetadata({ version: 29 });
  negativeSize.writeInt32LE(-4, 5 * 4);
  variants.push(["negative-size.dat", negativeSize, /negative size/]);

  for (const [name, buffer, pattern] of variants) {
    const file = writeFixtureFile(dir, name, buffer);
    const report = await scanRelease(file);
    const meta = report.metadata[0];
    assert.equal(meta.complete, false, name);
    assert.equal(meta.header_valid, false, name);
    assert.match(meta.error, pattern, name);
    const finding = findingByRule(report, "NREA-IL2CPP-004");
    assert.ok(finding, name);
    assert.equal(finding.severity, "high", name);
    assert.deepEqual(ruleIds(report), ["NREA-IL2CPP-004"], name);
    assertNoAbsolutePaths(report);
  }
});

test("oversized metadata is skipped before hashing", async (t) => {
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildMetadata({ version: 29 }));
  const report = await scanRelease(file, { limits: { maxMetadataBytes: 100 } });
  const meta = report.metadata[0];
  assert.equal(meta.complete, false);
  assert.equal(meta.sha256, null);
  assert.ok(meta.bytes > 100);
  assert.deepEqual(meta.limited_reasons, ["bounds-exceeded"]);
  assert.match(meta.error, /exceeds maxMetadataBytes limit/);
  const finding = findingByRule(report, "NREA-IL2CPP-004");
  assert.ok(finding);
  assert.equal(finding.severity, "high");
  assert.match(finding.evidence, /was not opened or hashed/);
  assertNoAbsolutePaths(report);
});

test("section count and size caps fail closed", async (t) => {
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildMetadata({ version: 29 }));
  const cases = [
    [{ maxStringTableBytes: 16 }, /exceeds maxStringTableBytes 16/],
    [{ maxStrings: 2 }, /exceeds maxStrings 2/],
    [{ maxStringLiteralTableBytes: 16 }, /exceeds maxStringLiteralTableBytes 16/],
    [{ maxStringLiteralDataBytes: 16 }, /exceeds maxStringLiteralDataBytes 16/],
    [{ maxStringLiterals: 2 }, /exceeds maxStringLiterals 2/],
    [{ maxImages: 1 }, /exceeds maxImages 1/]
  ];
  for (const [limits, pattern] of cases) {
    const report = await scanRelease(file, { limits });
    const meta = report.metadata[0];
    assert.equal(meta.complete, false);
    assert.match(meta.error, pattern);
    assert.deepEqual(meta.limited_reasons, ["bounds-exceeded"]);
    const finding = findingByRule(report, "NREA-IL2CPP-004");
    assert.ok(finding);
    assert.equal(finding.severity, "high");
    assert.equal(report.summary.high, 1);
  }
});

test("missing metadata directory fails closed low with an uninspected note", async (t) => {
  const dir = makeTemp(t);
  writeFixtureFile(dir, "GameAssembly.dll", Buffer.from("synthetic placeholder\n"));
  const report = await scanRelease(dir);
  assert.equal(report.target_kind, "release-directory");
  assert.equal(report.metadata_files_found, 0);
  assert.equal(report.metadata_files_scanned, 0);
  assert.equal(report.metadata.length, 0);
  assert.equal(report.layouts.length, 1);
  assert.equal(report.layouts[0].path, path.basename(dir));
  assert.equal(report.layouts[0].has_game_assembly, true);
  const finding = findingByRule(report, "NREA-IL2CPP-007");
  assert.ok(finding);
  assert.equal(finding.severity, "low");
  assert.match(finding.evidence, /fail-closed/);
  assert.ok(report.notes.some((note) => note.includes("no global-metadata.dat found")));
  assert.equal(report.summary.low, 1);
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAbove(report.findings, "low"), 1);
  assertNoAbsolutePaths(report);

  const monoDir = makeTemp(t);
  writeFixtureFile(monoDir, "MonoDemo_Data/Managed/Assembly-CSharp.dll", Buffer.from("synthetic placeholder\n"));
  const monoReport = await scanRelease(monoDir);
  assert.equal(findingByRule(monoReport, "NREA-IL2CPP-007").severity, "low");
  assert.equal(findingByRule(monoReport, "NREA-IL2CPP-006"), undefined);
  assert.match(findingByRule(monoReport, "NREA-IL2CPP-007").evidence, /Mono or mixed layout/);
  assert.ok(monoReport.notes.some((note) => note.includes("no global-metadata.dat found")));
});

test("symbols-only layout reports medium 005 and no source exposure", async (t) => {
  const dir = makeTemp(t);
  writeFixtureFile(dir, "GameAssembly.dll", Buffer.from("synthetic placeholder\n"));
  writeFixtureFile(dir, "GameAssembly.pdb", Buffer.from("synthetic pdb placeholder\n"));
  writeFixtureFile(dir, "Demo_Data/il2cpp_data/Metadata/global-metadata.dat", buildMetadata({ version: 29 }));
  writeFixtureFile(dir, "Demo.dSYM/Contents/Info.plist", Buffer.from("synthetic dsym placeholder\n"));
  const report = await scanRelease(dir);
  const layout = report.layouts[0];
  assert.equal(layout.debug_symbol_count, 1);
  assert.equal(layout.debug_symbol_dir_count, 1);
  assert.equal(layout.source_exposure, false);
  const finding = findingByRule(report, "NREA-IL2CPP-005");
  assert.ok(finding);
  assert.equal(finding.severity, "medium");
  assert.match(finding.evidence, /1 debug symbol file/);
  assert.match(finding.evidence, /1 \.dSYM symbol bundle/);
  assert.equal(countAtOrAbove(report.findings, "high"), 0);
  assert.equal(countAtOrAbove(report.findings, "medium"), 1);
  assertNoAbsolutePaths(report);
});

test("directory traversal and metadata count bounds produce incomplete finding 008", async (t) => {
  const shallow = await scanRelease(CLEAN_DIR, { limits: { maxEntriesVisited: 2 } });
  assert.equal(shallow.metadata_files_found, 0);
  const shallow008 = findingByRule(shallow, "NREA-IL2CPP-008");
  assert.ok(shallow008);
  assert.equal(shallow008.severity, "medium");
  assert.match(shallow008.evidence, /max-entries-visited/);
  assert.ok(findingByRule(shallow, "NREA-IL2CPP-007"));
  assert.equal(shallow.metadata_files_scanned, 0);

  const depthLimited = await scanRelease(CLEAN_DIR, { limits: { maxSearchDepth: 1 } });
  const depth008 = findingByRule(depthLimited, "NREA-IL2CPP-008");
  assert.ok(depth008);
  assert.equal(depth008.severity, "medium");
  assert.match(depth008.evidence, /max-search-depth/);
  assert.equal(depthLimited.metadata_files_found, 0);

  const limitedFiles = await scanRelease(FIXTURE_ROOT, { limits: { maxMetadataFiles: 1 } });
  assert.equal(limitedFiles.metadata_files_found, 2);
  assert.equal(limitedFiles.metadata_files_scanned, 1);
  assert.equal(limitedFiles.metadata_files_truncated, true);
  const files008 = findingByRule(limitedFiles, "NREA-IL2CPP-008");
  assert.ok(files008);
  assert.equal(files008.severity, "medium");
  assert.match(files008.evidence, /max-metadata-files/);
  assert.ok(limitedFiles.notes.some((note) => note.includes("metadata file limit reached")));
  assert.equal(countAtOrAbove(limitedFiles.findings, "high"), 0);
  assert.equal(countAtOrAbove(limitedFiles.findings, "medium"), 1);

  // A layout-only bounds hit (metadata still parsed) must also fail closed.
  const dir = makeTemp(t);
  writeFixtureFile(dir, "Demo_Data/il2cpp_data/Metadata/global-metadata.dat", buildMetadata({ version: 29 }));
  writeFixtureFile(dir, "GameAssembly.dll", Buffer.from("synthetic placeholder\n"));
  writeFixtureFile(dir, "GameAssembly.pdb", Buffer.from("synthetic pdb placeholder\n"));
  writeFixtureFile(dir, "z1.txt", Buffer.from("synthetic extra\n"));
  writeFixtureFile(dir, "z2.txt", Buffer.from("synthetic extra\n"));
  const layoutLimited = await scanRelease(dir, { limits: { maxEntriesVisited: 6 } });
  assert.equal(layoutLimited.metadata_files_scanned, 1);
  assert.equal(layoutLimited.layouts[0].complete, false);
  assert.ok(layoutLimited.layouts[0].truncation_reasons.includes("max-entries-visited"));
  assert.ok(findingByRule(layoutLimited, "NREA-IL2CPP-008"));
  assert.ok(findingByRule(layoutLimited, "NREA-IL2CPP-005"));
});

test("hostile names and secret-like literals are sanitized in the report", async (t) => {
  const dir = makeTemp(t);
  const secretLike = ["pass", "word", "=", "SYNTHETIC_PLACEHOLDER"].join("");
  const windowsPath = ["C:", "Users", "victim", "secret.txt"].join("\\");
  const hostileImageName = ["C:", "Users", "victim", "evil.dll"].join("\\");
  const hostileStrings = [
    "SafeType",
    "SafeType.Run",
    "\x1b[31mHostileName\x1b[0m",
    hostileImageName,
    "Assembly-CSharp.dll"
  ];
  const literals = [
    secretLike,
    windowsPath,
    "/home/ci/build/secret.cs",
    "long demo text ".repeat(20),
    "line1\nline2\t\x1b[31mred\x1b[0m",
    "demo-user@example.invalid"
  ];
  const buffer = buildMetadata({
    version: 29,
    strings: hostileStrings,
    literals,
    images: [{ name: hostileImageName, typeCount: 1 }, { name: "Assembly-CSharp.dll", typeCount: 1 }]
  });
  const file = writeFixtureFile(dir, "global-metadata.dat", buffer);
  const report = await scanRelease(file, { limits: { maxLiteralSamples: 6 } });
  const meta = report.metadata[0];
  assert.equal(meta.complete, true);
  assert.equal(meta.string_literal_count, literals.length);
  assert.equal(meta.string_literal_sample_redacted, 4);
  assert.equal(meta.string_literal_sample_truncated, 1);
  assert.ok(meta.string_literal_sample.includes("[redacted-secret-like]"));
  assert.ok(meta.string_literal_sample.includes("[redacted-path]"));
  assert.ok(meta.string_literal_sample.includes("[redacted-email]"));
  assert.ok(meta.string_literal_sample.some((value) => value.endsWith("...")));
  assert.ok(meta.string_literal_sample.some((value) => value.startsWith("line1 line2")));
  assert.deepEqual(meta.image_names_sample, ["[redacted-identifier]", "Assembly-CSharp.dll"]);
  assert.ok(meta.identifier_sample.includes("SafeType"));
  assert.ok(!meta.identifier_sample.some((value) => value.includes("HostileName")));
  const text = JSON.stringify(report);
  assert.ok(!text.includes("SYNTHETIC_PLACEHOLDER"));
  assert.ok(!text.includes("victim"));
  assert.ok(!text.includes("secret.txt"));
  assert.ok(!text.includes("secret.cs"));
  assert.ok(!text.includes("HostileName"));
  assert.ok(!/[\x00-\x1f\x7f]/.test(JSON.stringify(meta.string_literal_sample)));
  assertNoAbsolutePaths(report, ["/home/ci/build"]);
});

test("single metadata file target notes that layout was not inspected", async () => {
  const report = await scanRelease(CLEAN_METADATA);
  assert.equal(report.target_kind, "metadata-file");
  assert.equal(report.root_label, "global-metadata.dat");
  assert.equal(report.metadata.length, 1);
  assert.equal(report.metadata[0].path, "global-metadata.dat");
  assert.equal(report.layouts.length, 0);
  assert.ok(report.notes.some((note) => note.includes("release layout") && note.includes("not inspected")));
  assert.equal(findingByRule(report, "NREA-IL2CPP-007"), undefined);
  assert.deepEqual(ruleIds(report).sort(), ["NREA-IL2CPP-001", "NREA-IL2CPP-002", "NREA-IL2CPP-003"]);
  assertNoAbsolutePaths(report);
});

test("metadata with zero string literals omits 003 and records a note", async (t) => {
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildMetadata({ version: 27, literals: [] }));
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.equal(meta.complete, true);
  assert.equal(meta.metadata_version, 27);
  assert.equal(meta.string_literal_count, 0);
  assert.equal(meta.string_literal_total_bytes, 0);
  assert.deepEqual(meta.string_literal_sample, []);
  assert.deepEqual(ruleIds(report).sort(), ["NREA-IL2CPP-001", "NREA-IL2CPP-002"]);
  assert.ok(report.notes.some((note) => note.includes("string literal table is empty")));
});

test("CLI exit codes, JSON output and report hygiene", async (t) => {
  const dir = makeTemp(t);
  const jsonPath = path.join(dir, "out", "clean-report.json");
  const cleanRun = runCli([CLEAN_DIR, "--json", jsonPath, "--fail-on", "high"]);
  assert.equal(cleanRun.status, 0, cleanRun.stderr);
  assert.match(cleanRun.stdout, /unity-il2cpp-adapter \(experimental\): 1\/1 metadata file/);
  const cleanReport = JSON.parse(readFileSync(jsonPath, "utf8"));
  assert.equal(cleanReport.experimental, true);
  assert.equal(cleanReport.root_label, "clean");
  assert.equal(cleanReport.summary.high, 0);
  assertNoAbsolutePaths(cleanReport);

  const infoGate = runCli([CLEAN_DIR, "--fail-on", "info"]);
  assert.equal(infoGate.status, 1);
  assert.match(infoGate.stderr, /finding\(s\) at or above severity "info"/);

  const leakyRun = runCli([LEAKY_DIR, "--fail-on", "high"]);
  assert.equal(leakyRun.status, 1);
  assert.match(leakyRun.stderr, /at or above severity "high"/);

  const mediumRun = runCli([LEAKY_DIR, "--fail-on", "medium"]);
  assert.equal(mediumRun.status, 1);

  const corruptFile = writeFixtureFile(dir, "corrupt.dat", buildEmitCase("corrupt-magic"));
  const corruptJson = path.join(dir, "corrupt.json");
  const corruptRun = runCli([corruptFile, "--json", corruptJson, "--fail-on", "high"]);
  assert.equal(corruptRun.status, 1);
  const corruptReport = JSON.parse(readFileSync(corruptJson, "utf8"));
  assert.equal(corruptReport.findings[0].rule_id, "NREA-IL2CPP-004");
  assertNoAbsolutePaths(corruptReport);

  const oversizedJson = path.join(dir, "oversized.json");
  const oversizedRun = runCli([CLEAN_METADATA, "--json", oversizedJson, "--max-metadata-bytes", "100", "--fail-on", "high"]);
  assert.equal(oversizedRun.status, 1);
  const oversizedReport = JSON.parse(readFileSync(oversizedJson, "utf8"));
  assert.equal(oversizedReport.metadata[0].sha256, null);
  assert.match(oversizedReport.metadata[0].error, /exceeds maxMetadataBytes/);
  assertNoAbsolutePaths(oversizedReport);

  assert.equal(runCli(["--help"]).status, 0);
  assert.equal(runCli([]).status, 2);
  assert.equal(runCli([path.join(dir, "missing")]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--bogus"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--fail-on", "bogus"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-search-depth"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-metadata-files", "0"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-string-table-bytes", "999999999"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-strings", "0"]).status, 2);
  assert.equal(runCli([CLEAN_DIR, "--max-strings", "1000001"]).status, 2);
});

test("hostile all-NUL string table is bounded by the maxStrings entry cap", async (t) => {
  const dir = makeTemp(t);
  const hostileFile = writeFixtureFile(
    dir,
    "all-nul-4mib.dat",
    buildNulStringTableMetadata(29, 4 * 1024 * 1024)
  );
  const started = Date.now();
  const report = await scanRelease(hostileFile);
  const elapsed = Date.now() - started;
  const meta = report.metadata[0];
  assert.equal(meta.bytes, METADATA_HEADER_SIZE + 4 * 1024 * 1024);
  assert.equal(meta.complete, false);
  assert.equal(meta.string_count, null);
  assert.deepEqual(meta.limited_reasons, ["bounds-exceeded"]);
  assert.match(meta.error, /exceeds maxStrings 100000/);
  assert.match(meta.error, /truncated after 100000 entries/);
  const finding = findingByRule(report, "NREA-IL2CPP-004");
  assert.ok(finding);
  assert.equal(finding.severity, "high");
  assert.match(finding.evidence, /maxStrings 100000/);
  assert.deepEqual(ruleIds(report), ["NREA-IL2CPP-004"]);
  assert.equal(report.summary.high, 1);
  assert.ok(report.notes.some((note) => note.includes("maxStrings 100000")));
  assert.ok(elapsed < 2000, `all-NUL string table took ${elapsed} ms`);
  assertNoAbsolutePaths(report);

  const smallFile = writeFixtureFile(dir, "small-nul.dat", buildNulStringTableMetadata(29, 16));
  const exact = await scanRelease(smallFile, { limits: { maxStrings: 16 } });
  assert.equal(exact.metadata[0].complete, true);
  assert.equal(exact.metadata[0].string_count, 16);
  assert.deepEqual(ruleIds(exact).sort(), ["NREA-IL2CPP-001", "NREA-IL2CPP-002"]);

  const overCap = await scanRelease(smallFile, { limits: { maxStrings: 15 } });
  assert.equal(overCap.metadata[0].complete, false);
  assert.deepEqual(overCap.metadata[0].limited_reasons, ["bounds-exceeded"]);
  assert.match(overCap.metadata[0].error, /exceeds maxStrings 15/);
  assert.throws(
    () => readIl2CppMetadata(smallFile, { limits: { maxStrings: 15 } }),
    (err) =>
      err instanceof Il2CppMetadataError &&
      /exceeds maxStrings 15/.test(err.message) &&
      err.details.reason === "bounds-exceeded"
  );
});

test("readIl2CppMetadata exposes header/limits errors and summarizeFindings counts severities", () => {
  assert.throws(
    () => readIl2CppMetadata(CLEAN_METADATA, { limits: { maxImages: 1 } }),
    (err) => err instanceof Il2CppMetadataError && /exceeds maxImages 1/.test(err.message) && err.details.reason === "bounds-exceeded"
  );
  assert.equal(DEFAULT_LIMITS.maxMetadataBytes, 512 * 1024 * 1024);
  assert.equal(DEFAULT_LIMITS.maxStrings, 100000);
  assert.throws(
    () => readIl2CppMetadata(CLEAN_METADATA, { limits: { maxStrings: 1000001 } }),
    /limit maxStrings must be at most 1000000/
  );
  const summary = summarizeFindings([
    { severity: "high" },
    { severity: "low" },
    { severity: "low" },
    { severity: "info" }
  ]);
  assert.deepEqual(summary, { critical: 0, high: 1, medium: 0, low: 2, info: 1, total: 4 });
});

test("temporary test directories were removed", () => {
  assert.ok(TEMP_DIRS.length > 0);
  for (const dir of TEMP_DIRS) {
    assert.equal(existsSync(dir), false, `temp dir left behind: ${dir}`);
  }
});

test("literal redaction covers common absolute paths and short secret query forms", async (t) => {
  const literals = [
    "/mnt/c/Users/bob",
    "/workspace/bob/x",
    "/Volumes/Data/bob",
    "//srv/share/bob",
    "see https://user:pass@example.invalid/path",
    "https://example.invalid/x?token=abc123",
    "token=abc123",
    "api_key: short"
  ];
  for (const literal of literals) {
    const result = sanitizeLiteral(literal);
    assert.equal(result.redacted, true, literal);
    assert.ok(!result.value.includes("bob") && !result.value.includes("abc123") && !result.value.includes("short"), literal);
  }
  const dir = makeTemp(t);
  const file = writeFixtureFile(dir, "global-metadata.dat", buildV108Metadata({ literals }));
  const report = await scanRelease(file);
  const meta = report.metadata[0];
  assert.ok(meta.string_literal_sample.every((value) => value.startsWith("[redacted-")));
  const serialized = JSON.stringify(report);
  for (const forbidden of ["bob", "abc123", "user:pass", "short"]) {
    assert.ok(!serialized.includes(forbidden), `report leaked ${forbidden}`);
  }
});
