#!/usr/bin/env node
// Thin wrapper around @electron/asar (MIT) for the NREA Electron/ASAR demo.
// node_modules is git-ignored; install with: npm ci --prefix tools/electron-asar
//
// Usage:
//   node asar-cli.mjs pack <src-dir> <out.asar>
//   node asar-cli.mjs list <archive.asar> [--limit N]
//   node asar-cli.mjs extract <archive.asar> <dest-dir> [--max-bytes N]
//   node asar-cli.mjs version

import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync
} from "node:fs";
import path from "node:path";
import process from "node:process";
import { resolveAsarModule } from "../../integrations/electron/scan-asar.mjs";

const DEFAULT_LIST_LIMIT = 20000;
const DEFAULT_MAX_EXTRACT_BYTES = 256 * 1024 * 1024;

const USAGE = `Usage:
  node asar-cli.mjs pack <src-dir> <out.asar>
  node asar-cli.mjs list <archive.asar> [--limit N]
  node asar-cli.mjs extract <archive.asar> <dest-dir> [--max-bytes N]
  node asar-cli.mjs version

@electron/asar is resolved from tools/electron-asar/node_modules unless
NREA_ASAR_MODULE points at a trusted package directory or module file.
`;

function normalizeEntry(raw) {
  return String(raw).replace(/\\/g, "/").replace(/^\/+/, "");
}

function sha256File(filePath) {
  const hash = createHash("sha256");
  hash.update(readFileSync(filePath));
  return hash.digest("hex");
}

function parsePositiveInt(value, flag) {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`${flag} expects a positive integer`);
  return n;
}

function parseArgs(argv) {
  const opts = { command: null, positionals: [], limit: DEFAULT_LIST_LIMIT, maxBytes: DEFAULT_MAX_EXTRACT_BYTES };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const takeValue = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--limit") {
      opts.limit = parsePositiveInt(takeValue(), "--limit");
    } else if (arg === "--max-bytes") {
      opts.maxBytes = parsePositiveInt(takeValue(), "--max-bytes");
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown option ${arg}`);
    } else if (opts.command === null) {
      opts.command = arg;
    } else {
      opts.positionals.push(arg);
    }
  }
  return opts;
}

async function cmdPack(asar, args) {
  if (args.length !== 2) throw new Error("pack expects <src-dir> <out.asar>");
  const src = path.resolve(args[0]);
  const out = path.resolve(args[1]);
  if (!existsSync(src) || !statSync(src).isDirectory()) {
    throw new Error(`source directory not found: ${args[0]}`);
  }
  mkdirSync(path.dirname(out), { recursive: true });
  const tmp = `${out}.tmp-${process.pid}`;
  rmSync(tmp, { force: true });
  try {
    // dot: true keeps .env-like and dotfiles so the fixture mirrors a careless real build.
    await asar.createPackageWithOptions(src, tmp, { dot: true });
    rmSync(out, { force: true });
    renameSync(tmp, out);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
  const entries = asar.listPackage(out, { isPack: false });
  process.stdout.write(
    `packed ${path.basename(out)} (${statSync(out).size} bytes, ${entries.length} entries, ` +
      `sha256 ${sha256File(out)})\n`
  );
  return 0;
}

function cmdList(asar, opts) {
  if (opts.positionals.length !== 1) throw new Error("list expects <archive.asar>");
  const archive = path.resolve(opts.positionals[0]);
  if (!existsSync(archive) || !statSync(archive).isFile()) {
    throw new Error(`archive not found: ${opts.positionals[0]}`);
  }
  const entries = asar.listPackage(archive, { isPack: false }).map(normalizeEntry);
  const shown = entries.slice(0, opts.limit);
  for (const entry of shown) process.stdout.write(`${entry}\n`);
  if (entries.length > shown.length) {
    process.stderr.write(`list truncated: showing ${shown.length} of ${entries.length} entries\n`);
  }
  return 0;
}

function cmdExtract(asar, opts) {
  if (opts.positionals.length !== 2) throw new Error("extract expects <archive.asar> <dest-dir>");
  const archive = path.resolve(opts.positionals[0]);
  const dest = path.resolve(opts.positionals[1]);
  if (!existsSync(archive) || !statSync(archive).isFile()) {
    throw new Error(`archive not found: ${opts.positionals[0]}`);
  }
  const archiveBytes = statSync(archive).size;
  if (archiveBytes > opts.maxBytes) {
    throw new Error(`archive is ${archiveBytes} bytes, above --max-bytes ${opts.maxBytes}`);
  }
  if (existsSync(dest)) {
    if (!statSync(dest).isDirectory()) throw new Error("extract destination exists and is not a directory");
    if (readdirSync(dest).length > 0) throw new Error("extract destination must be empty");
  }
  mkdirSync(dest, { recursive: true });
  // @electron/asar validates every entry stays inside dest (ensureWithin).
  asar.extractAll(archive, dest);
  const entries = asar.listPackage(archive, { isPack: false });
  process.stdout.write(
    `extracted ${path.basename(archive)} to ${path.basename(dest)} (${entries.length} entries, ${archiveBytes} bytes)\n`
  );
  return 0;
}

function cmdVersion(info) {
  process.stdout.write(`@electron/asar ${info.version} (${info.license})\n`);
  return 0;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`asar-cli: ${err.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!opts.command) {
    process.stderr.write(USAGE);
    return 2;
  }
  try {
    const resolved = await resolveAsarModule();
    const asar = resolved.mod;
    switch (opts.command) {
      case "pack":
        return await cmdPack(asar, opts.positionals);
      case "list":
        return cmdList(asar, opts);
      case "extract":
        return cmdExtract(asar, opts);
      case "version":
        return cmdVersion(resolved);
      default:
        process.stderr.write(`asar-cli: unknown command "${opts.command}"\n\n${USAGE}`);
        return 2;
    }
  } catch (err) {
    process.stderr.write(`asar-cli: ${err.message}\n`);
    return 2;
  }
}

process.exitCode = await main();
