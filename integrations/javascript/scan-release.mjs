#!/usr/bin/env node
// Nrea release scan wrapper for Node 24+ pipelines. No external dependencies.
//
// CLI contract (see README.md):
//   nrea scan <dir> --profile <profile> --json <report.json> [--fail-on <severity>]
// The report is JSON with a findings array (or issues/results/vulnerabilities/items),
// each finding carrying a severity/level field. The CLI's own exit code is honored too.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";

const PROFILES = ["audit", "standard", "hardened"];
const DEFAULT_PROFILE = "standard";
const DEFAULT_FAIL_ON = "high";
const SEVERITY_RANK = {
  info: 0,
  informational: 0,
  note: 0,
  low: 1,
  medium: 2,
  moderate: 2,
  warn: 2,
  warning: 2,
  high: 3,
  error: 3,
  critical: 4
};
const FINDING_KEYS = ["findings", "issues", "results", "vulnerabilities", "items"];
// Severity names accepted by `nrea scan --fail-on`.
const CLI_SEVERITY = {
  info: "info",
  informational: "info",
  note: "info",
  low: "low",
  medium: "medium",
  moderate: "medium",
  warn: "medium",
  warning: "medium",
  high: "high",
  error: "high",
  critical: "critical"
};

const USAGE = `Usage: node scan-release.mjs <release-dir> [options]

Options:
  --profile <audit|standard|hardened>   Nrea policy profile (default: ${DEFAULT_PROFILE})
  --fail-on-severity <level>            info | low | medium | high | critical | none (default: ${DEFAULT_FAIL_ON})
  -o, --output <file>                   Write the JSON report to this path
  --nrea-bin <path>                     Nrea CLI binary (default: $NREA_BIN or "nrea")
  -h, --help                            Show this help

Exit codes: 0 pass, 1 findings at/above threshold or nrea failed, 2 usage or CLI launch error.
`;

function parseArgs(argv) {
  const envBin = process.env.NREA_BIN ? process.env.NREA_BIN.trim() : "";
  const opts = {
    target: null,
    profile: DEFAULT_PROFILE,
    failOn: DEFAULT_FAIL_ON,
    output: null,
    nreaBin: envBin || "nrea",
    help: false
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const takeValue = () => {
      if (i + 1 >= argv.length) throw new Error(`missing value for ${arg}`);
      i += 1;
      return argv[i];
    };

    switch (arg) {
      case "-h":
      case "--help":
        opts.help = true;
        break;
      case "--profile":
        opts.profile = takeValue().trim().toLowerCase();
        break;
      case "--fail-on-severity":
      case "--fail-on":
      case "--threshold":
        opts.failOn = takeValue().trim().toLowerCase();
        break;
      case "--output":
      case "-o":
        opts.output = takeValue();
        break;
      case "--nrea-bin":
        opts.nreaBin = takeValue().trim();
        break;
      default:
        if (arg.startsWith("-")) throw new Error(`unknown option ${arg}`);
        if (opts.target !== null) throw new Error(`unexpected argument ${arg}`);
        opts.target = arg;
    }
  }

  return opts;
}

function rankOf(severity) {
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, severity) ? SEVERITY_RANK[severity] : null;
}

function extractFindings(report) {
  if (Array.isArray(report)) return report;
  if (!report || typeof report !== "object") return null;
  for (const key of FINDING_KEYS) {
    if (Array.isArray(report[key])) return report[key];
  }
  return null;
}

function severityOf(finding) {
  if (typeof finding === "string") return finding.trim().toLowerCase();
  if (!finding || typeof finding !== "object") return "unknown";
  const raw = finding.severity ?? finding.level ?? finding.risk ?? finding.priority;
  return raw === undefined || raw === null ? "unknown" : String(raw).trim().toLowerCase();
}

function labelOf(finding) {
  if (!finding || typeof finding !== "object") return String(finding);
  const name = finding.title ?? finding.rule ?? finding.rule_id ?? finding.ruleId ?? finding.id ?? finding.kind;
  const where = finding.file ?? finding.path ?? finding.location;
  if (name && where) return `${name} (${where})`;
  if (name) return String(name);
  if (where) return String(where);
  return "(unnamed finding)";
}

function quoteCmdArg(value) {
  const s = String(value);
  if (s.length > 0 && !/[\s"&|<>^()%!]/.test(s)) return s;
  return `"${s.replace(/"/g, '""')}"`;
}

function buildSpawn(bin, args) {
  // .cmd/.bat shims (e.g. npm-style wrappers) need cmd.exe on Windows.
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(bin)) {
    const comspec = process.env.ComSpec || "cmd.exe";
    const line = [bin, ...args].map(quoteCmdArg).join(" ");
    // windowsVerbatimArguments keeps Node from re-escaping the quotes cmd.exe expects.
    return { command: comspec, args: ["/d", "/s", "/c", `"${line}"`], verbatim: true };
  }
  return { command: bin, args, verbatim: false };
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`scan-release: ${err.message}\n\n${USAGE}`);
    return 2;
  }

  if (opts.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  if (!opts.target) {
    process.stderr.write(`scan-release: missing <release-dir>\n\n${USAGE}`);
    return 2;
  }
  if (!PROFILES.includes(opts.profile)) {
    process.stderr.write(`scan-release: unknown profile "${opts.profile}" (expected: ${PROFILES.join(", ")})\n`);
    return 2;
  }
  if (opts.failOn !== "none" && rankOf(opts.failOn) === null) {
    process.stderr.write("scan-release: unknown --fail-on-severity (expected: info, low, medium, high, critical, none)\n");
    return 2;
  }
  if (!opts.nreaBin) {
    process.stderr.write("scan-release: empty nrea binary path\n");
    return 2;
  }

  const target = path.resolve(opts.target);
  if (!existsSync(target) || !statSync(target).isDirectory()) {
    process.stderr.write(`scan-release: not a directory: ${opts.target}\n`);
    return 2;
  }

  let tempDir = null;
  let reportPath = null;
  if (opts.output) {
    reportPath = path.resolve(opts.output);
    mkdirSync(path.dirname(reportPath), { recursive: true });
  } else {
    tempDir = mkdtempSync(path.join(tmpdir(), "nrea-scan-"));
    reportPath = path.join(tempDir, "nrea-report.json");
  }

  try {
    // Never read a stale report: the output path is always replaced by this run.
    if (existsSync(reportPath)) {
      try {
        if (statSync(reportPath).isDirectory()) {
          process.stderr.write(`scan-release: --output points to a directory: ${reportPath}\n`);
          return 2;
        }
        rmSync(reportPath, { force: true });
      } catch (err) {
        process.stderr.write(`scan-release: cannot replace report file ${reportPath}: ${err.message}\n`);
        return 2;
      }
    }

    const cliArgs = ["scan", target, "--profile", opts.profile, "--json", reportPath];
    if (opts.failOn !== "none") {
      cliArgs.push("--fail-on", CLI_SEVERITY[opts.failOn]);
    }
    const spawnSpec = buildSpawn(opts.nreaBin, cliArgs);
    const run = spawnSync(spawnSpec.command, spawnSpec.args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      windowsVerbatimArguments: spawnSpec.verbatim,
      maxBuffer: 64 * 1024 * 1024
    });

    if (run.error) {
      const hint = run.error.code === "ENOENT"
        ? ` (binary not found: ${opts.nreaBin}; install nrea, set NREA_BIN, or pass --nrea-bin)`
        : "";
      process.stderr.write(`scan-release: failed to start nrea${hint}: ${run.error.message}\n`);
      return 2;
    }

    const cliExit = typeof run.status === "number" ? run.status : 1;
    if (run.stdout) process.stdout.write(run.stdout);
    if (run.stderr) process.stderr.write(run.stderr);

    let report = null;
    let reportNote = "";
    if (existsSync(reportPath) && statSync(reportPath).size > 0) {
      try {
        report = JSON.parse(readFileSync(reportPath, "utf8"));
      } catch (err) {
        reportNote = `report is not valid JSON (${err.message})`;
      }
    } else {
      reportNote = "nrea did not write a report file";
    }

    const findings = extractFindings(report);
    const thresholdRank = opts.failOn === "none" ? Number.POSITIVE_INFINITY : rankOf(opts.failOn);
    let total = 0;
    let atOrAbove = 0;
    let maxSeverity = "none";
    let maxRank = -1;
    const failing = [];

    if (findings) {
      total = findings.length;
      for (const finding of findings) {
        const severity = severityOf(finding);
        const rank = rankOf(severity);
        if (rank !== null && rank > maxRank) {
          maxRank = rank;
          maxSeverity = severity;
        }
        if (thresholdRank !== Number.POSITIVE_INFINITY && (rank === null || rank >= thresholdRank)) {
          atOrAbove += 1;
          failing.push({ severity, label: labelOf(finding) });
        }
      }
      if (total > 0 && maxRank === -1) maxSeverity = "unknown";
    } else if (reportNote) {
      process.stderr.write(`scan-release: warning: ${reportNote}; falling back to the CLI exit code\n`);
    } else {
      process.stderr.write("scan-release: warning: report has no findings array; falling back to the CLI exit code\n");
    }

    if (findings) {
      process.stdout.write(
        `nrea scan summary: ${total} finding(s), ${atOrAbove} at/above "${opts.failOn}", ` +
        `max severity: ${maxSeverity}, profile: ${opts.profile}\n`
      );
      for (const item of failing.slice(0, 10)) {
        process.stdout.write(`  - [${item.severity}] ${item.label}\n`);
      }
      if (failing.length > 10) {
        process.stdout.write(`  ... and ${failing.length - 10} more\n`);
      }
    }
    if (opts.output) process.stdout.write(`report: ${reportPath}\n`);

    // When a report is parsed, the wrapper enforces the threshold from the report itself:
    // CLI exit 1 is the CLI's own policy gate and is not double-counted, while CLI errors
    // (exit >= 2) always fail. Without a parsed report, any non-zero CLI exit fails.
    const failed = findings ? (cliExit >= 2 || atOrAbove > 0) : (cliExit !== 0);
    if (failed) {
      if (cliExit >= 2 || (cliExit !== 0 && !findings)) {
        process.stderr.write(`scan-release: nrea exited with code ${cliExit}\n`);
      }
      if (atOrAbove > 0) {
        process.stderr.write(`scan-release: ${atOrAbove} finding(s) at or above severity "${opts.failOn}"\n`);
      }
      return 1;
    }

    process.stdout.write("scan-release: PASS\n");
    return 0;
  } finally {
    if (tempDir) rmSync(tempDir, { recursive: true, force: true });
  }
}

process.exitCode = main();
