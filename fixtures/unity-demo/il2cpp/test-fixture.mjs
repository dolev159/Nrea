// Self-test for the synthetic Unity IL2CPP metadata/layout fixtures.
// Usage (from repo root): node --test fixtures/unity-demo/il2cpp/test-fixture.mjs

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_IMAGES,
  DEFAULT_LITERALS,
  DEFAULT_STRINGS,
  IL2CPP_METADATA_MAGIC,
  SUPPORTED_VERSIONS,
  buildEmitCase,
  buildMetadata,
  expectedFixtureFiles
} from "./build-fixtures.mjs";
import { readIl2CppMetadata } from "../../../integrations/unity/scan-il2cpp.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

function fixturePath(rel) {
  return path.join(HERE, ...rel.split("/"));
}

test("builder is deterministic for all supported metadata versions", () => {
  for (const version of SUPPORTED_VERSIONS) {
    const a = buildMetadata({ version });
    const b = buildMetadata({ version });
    assert.equal(Buffer.compare(a, b), 0);
    assert.equal(a.readUInt32LE(0), IL2CPP_METADATA_MAGIC);
    assert.equal(a.readInt32LE(4), version);
    assert.equal(a.readUInt32LE(2 * 4), 256, "string literal table starts after 256-byte header");
  }
  assert.throws(() => buildMetadata({ version: 24 }), /unsupported fixture metadata version/);
});

test("committed fixture files match the deterministic builder", () => {
  const expected = expectedFixtureFiles();
  for (const [rel, buffer] of expected) {
    const actual = readFileSync(fixturePath(rel));
    assert.equal(Buffer.compare(actual, buffer), 0, `fixture ${rel} differs from builder output`);
  }
  const pdb = readFileSync(fixturePath("leaky/GameAssembly.pdb"), "utf8");
  assert.match(pdb, /^NREA SYNTHETIC IL2CPP FIXTURE PLACEHOLDER/);
});

test("clean fixture metadata parses with expected counts and sanitized samples", () => {
  const parsed = readIl2CppMetadata(fixturePath("clean/Demo_Data/il2cpp_data/Metadata/global-metadata.dat"));
  assert.equal(parsed.metadata_version, 29);
  assert.equal(parsed.string_count, DEFAULT_STRINGS.length);
  assert.equal(parsed.string_literal_count, DEFAULT_LITERALS.length);
  assert.equal(parsed.image_count, DEFAULT_IMAGES.length);
  assert.equal(parsed.image_type_count_total, 3);
  assert.deepEqual(parsed.image_names_sample, ["Assembly-CSharp.dll", "UnityEngine.CoreModule.dll"]);
  assert.ok(parsed.identifier_sample.includes("DemoPricingEngine"));
  assert.ok(parsed.string_literal_sample.includes("[redacted-path]"));
  assert.ok(parsed.string_literal_sample.includes("[redacted-email]"));
  assert.ok(!parsed.string_literal_sample.some((value) => value.includes("/home/ci/build")));
});

test("leaky fixture metadata uses version 31 and layout contains exposure placeholders", () => {
  const parsed = readIl2CppMetadata(fixturePath("leaky/Demo_Data/il2cpp_data/Metadata/global-metadata.dat"));
  assert.equal(parsed.metadata_version, 31);
  assert.equal(parsed.image_count, DEFAULT_IMAGES.length);
  assert.equal(readFileSync(fixturePath("leaky/GameAssembly.pdb"), "utf8").includes("PLACEHOLDER"), true);
  assert.equal(readFileSync(fixturePath("leaky/Demo_Data/Managed/Assembly-CSharp.dll"), "utf8").includes("PLACEHOLDER"), true);
  assert.equal(
    readFileSync(fixturePath("leaky/Demo_BackUpThisFolder_ButDontShipItWithYourGame/il2cppOutput/Generics__1.cpp"), "utf8").includes("synthetic placeholder"),
    true
  );
});

test("emit-case variants are deterministic and structurally distinct", () => {
  const unsupported = buildEmitCase("unsupported-version");
  assert.equal(unsupported.readInt32LE(4), 24);
  const corrupt = buildEmitCase("corrupt-magic");
  assert.notEqual(corrupt.readUInt32LE(0), IL2CPP_METADATA_MAGIC);
  const truncated = buildEmitCase("truncated");
  assert.equal(truncated.length, 120);
  const badLiteral = buildEmitCase("bad-literal-range");
  const literalTableOffset = badLiteral.readUInt32LE(2 * 4);
  assert.equal(badLiteral.readInt32LE(literalTableOffset + 4), 0x7fffffff);
});
