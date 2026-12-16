#!/usr/bin/env python3
"""Prepare artifacts and task values for the Java functional reconstruction benchmark.

This is a deterministic, stdlib-only preparation script. It never calls a paid
LLM service and never modifies the source fixture.

Pipeline:
  1. Read the released JAR `fixtures/java-demo/release/app.jar` (read-only),
     list its `.class` entries, and run `javap -p -c -l` on every class.
  2. Write a bounded, sanitized bytecode/disassembly artifact:
       benchmarks/raw/java-reconstruction/javap/javap.txt
     Paths that could identify the local machine/user are scrubbed and any
     remaining personal/absolute path fails the script.
  3. Copy the sanitized first-party source files into a baseline artifact:
       benchmarks/raw/java-reconstruction/source/<Class>.java
  4. Compile a temporary Java probe against the real `app.jar` (in a temporary
     work directory; the fixture is never modified) and execute it to derive
     the exact expected values for the task suite. The fixture self-test and
     the real `demo.Main` CLI are also executed as cross-checks where the CLI
     supports the inputs (the CLI defaults annual=true and loyalty=true and has
     no flag to set them false).
  5. Write `benchmarks/tasks/java-demo-reconstruction.json` (3 tasks, 14 cases)
     and `benchmarks/raw/java-reconstruction/metrics.json` with hashes,
     versions, derivation notes, and path-scrubbing counts.

Requirements: JDK 21 (`javap`, `java`, `javac` on PATH or via flags).
The script is stdlib-only and makes no network/API calls.

Examples:
  python scripts/java-reconstruct-prep.py
  python scripts/java-reconstruct-prep.py --out-dir benchmarks/raw/java-reconstruction
  python scripts/java-reconstruct-prep.py --work-dir C:\\Temp\\nrea-java-recon
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_JAR = "fixtures/java-demo/release/app.jar"
DEFAULT_SOURCE_DIR = "fixtures/java-demo/src/demo"
DEFAULT_OUT_DIR = "benchmarks/raw/java-reconstruction"
DEFAULT_TASKS_OUT = "benchmarks/tasks/java-demo-reconstruction.json"
JAVAP_FLAGS = ["-p", "-c", "-l"]
# Must stay below scripts/run-ai-benchmark.py's default max artifact chars (60,000)
# so the javap artifact is never silently truncated in the LLM prompt.
MAX_JAVAP_CHARS = 60_000
MAX_JAVAP_LINES = 2_000

WINDOWS_USER_PATH_RE = re.compile(r"(?i)[A-Z]:\\{1,2}Users\\{1,2}")
WINDOWS_USER_PATH_SLASH_RE = re.compile(r"(?i)[A-Z]:/{1,2}Users/{1,2}")
POSIX_USER_PATH_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s\"'<>]+")

PROBE_JAVA = """\
import demo.Entitlements;
import demo.PricingEngine;
import java.io.BufferedReader;
import java.io.InputStreamReader;

public final class NreaJavaProbe {
    public static void main(String[] args) throws Exception {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while ((line = reader.readLine()) != null) {
            if (line.isEmpty()) {
                continue;
            }
            String[] parts = line.split("\\t", -1);
            switch (parts[0]) {
                case "quote":
                    System.out.println(PricingEngine.computeQuoteCents(
                        Integer.parseInt(parts[1]),
                        Boolean.parseBoolean(parts[2]),
                        Boolean.parseBoolean(parts[3])));
                    break;
                case "entitled":
                    System.out.println(Entitlements.isEntitled(parts[1], parts[2]));
                    break;
                case "fingerprint":
                    System.out.println(Entitlements.licenseFingerprint(parts[1], Integer.parseInt(parts[2])));
                    break;
                default:
                    throw new IllegalArgumentException("unknown request: " + parts[0]);
            }
        }
    }
}
"""

# Case definitions are fixed inputs; expected values are always derived at
# preparation time by executing the real released app.jar (never hard-coded).
QUOTE_CASES = [
    ("q1", [12, True, True]),
    ("q2", [7, True, False]),
    ("q3", [10, False, True]),
    ("q4", [25, False, False]),
    ("q5", [30, True, True]),
]
ENTITLEMENT_CASES = [
    ("e1", ["pro", "audit.export"]),
    ("e2", ["pro", "sso.saml"]),
    ("e3", ["starter", "audit.export"]),
    ("e4", ["enterprise", "custom.contracts"]),
    ("e5", ["platinum", "sso.saml"]),
]
FINGERPRINT_CASES = [
    ("f1", ["pro", 12]),
    ("f2", ["starter", 3]),
    ("f3", ["enterprise", 30]),
    ("f4", ["Pro", 7]),
]


class PrepError(RuntimeError):
    pass


def resolve_path(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = REPO_ROOT / path
    return path.resolve()


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return "<EXTERNAL>/" + path.name


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def decode_console_bytes(raw: bytes) -> tuple[str, str]:
    """Decode subprocess output that may be UTF-8 or BOM-prefixed UTF-16."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16"), "utf-16-with-bom"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-with-bom"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        try:
            return raw.decode("utf-16-le"), "utf-16-le"
        except UnicodeDecodeError:
            return raw.decode("latin-1"), "latin-1-fallback"


def run_command(
    argv: list[str], timeout: int = 180, input_text: str | None = None
) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(REPO_ROOT),
            input=input_text.encode("utf-8") if input_text is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise PrepError(f"command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PrepError(f"command timed out after {timeout}s: {argv[0]}") from exc
    return proc.returncode, proc.stdout, proc.stderr


def require_file(path: Path, label: str, hint: str = "") -> None:
    if not path.is_file():
        message = f"{label} not found: {display_path(path)}"
        if hint:
            message += f"\n{hint}"
        raise PrepError(message)


def path_variants(path: Path) -> list[str]:
    raw = str(path)
    variants = {
        raw,
        raw.replace("\\", "/"),
        raw.replace("\\", "\\\\"),
        raw.replace("/", "\\"),
    }
    return sorted((v for v in variants if v), key=len, reverse=True)


def scrub_personal_paths(
    text: str, repo_root: Path, home: Path, work_dir: Path | None = None
) -> tuple[str, int]:
    replacements: list[tuple[str, str]] = []
    seen: set[str] = set()
    paths: list[tuple[Path, str]] = []
    if work_dir is not None:
        paths.append((work_dir, "<WORK>"))
    paths.extend([(repo_root, "<REPO>"), (home, "<USERPROFILE>")])
    for path, placeholder in paths:
        for variant in path_variants(path):
            key = variant.lower()
            if key in seen:
                continue
            seen.add(key)
            replacements.append((variant, placeholder))
    replacements.sort(key=lambda item: len(item[0]), reverse=True)

    total = 0
    for literal, placeholder in replacements:
        text, count = re.subn(re.escape(literal), placeholder, text, flags=re.IGNORECASE)
        total += count

    generic_patterns = [
        (r"(?i)[A-Z]:\\{1,2}Users\\{1,2}[^\\/\s\"'<>\\]+", "<USERPROFILE>"),
        (r"(?i)[A-Z]:/{1,2}Users/{1,2}[^/\s\"'<>]+", "<USERPROFILE>"),
        (r"(?i)(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s\"'<>]+", "<USERPROFILE>"),
    ]
    for pattern, placeholder in generic_patterns:
        text, count = re.subn(pattern, placeholder, text)
        total += count
    return text, total


def assert_no_personal_paths(
    text: str, label: str, repo_root: Path, home: Path, work_dir: Path | None = None
) -> None:
    lower = text.lower()
    paths = [repo_root, home]
    if work_dir is not None:
        paths.append(work_dir)
    for path in paths:
        for variant in path_variants(path):
            if variant.lower() in lower:
                raise PrepError(f"personal/absolute path remained in {label}")
    if WINDOWS_USER_PATH_RE.search(text) or WINDOWS_USER_PATH_SLASH_RE.search(text):
        raise PrepError(f"Windows user-profile path remained in {label}")
    if POSIX_USER_PATH_RE.search(text):
        raise PrepError(f"POSIX user-profile path remained in {label}")
    if re.search(r"(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]", text) or re.search(
        r"(?<![A-Za-z0-9_])/(?:home|Users|root|tmp|mnt)/", text
    ):
        raise PrepError(f"generic absolute path remained in {label}")


def normalize_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    return text


def sanitize_text(
    text: str,
    label: str,
    repo_root: Path,
    home: Path,
    work_dir: Path | None = None,
    max_chars: int | None = None,
    max_lines: int | None = None,
) -> tuple[str, int]:
    text = normalize_text(text)
    text, count = scrub_personal_paths(text, repo_root, home, work_dir)
    assert_no_personal_paths(text, label, repo_root, home, work_dir)
    if max_chars is not None and len(text) > max_chars:
        raise PrepError(f"{label} exceeds bound of {max_chars} characters ({len(text)})")
    if max_lines is not None and len(text.splitlines()) > max_lines:
        raise PrepError(
            f"{label} exceeds bound of {max_lines} lines ({len(text.splitlines())})"
        )
    return text, count


def list_jar_classes(jar_path: Path) -> list[str]:
    try:
        with zipfile.ZipFile(jar_path) as archive:
            entries = archive.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        raise PrepError(f"could not read JAR archive {display_path(jar_path)}: {exc}") from exc
    classes = []
    for entry in entries:
        if not entry.endswith(".class"):
            continue
        name = entry[: -len(".class")].replace("/", ".")
        if name == "module-info" or name.endswith(".module-info"):
            continue
        classes.append(name)
    classes = sorted(set(classes))
    if not classes:
        raise PrepError(f"no .class entries found in {display_path(jar_path)}")
    return classes


def tool_version(argv: list[str], label: str) -> dict:
    code, stdout, stderr = run_command(argv)
    out_text, _ = decode_console_bytes(stdout)
    err_text, _ = decode_console_bytes(stderr)
    combined = (out_text + "\n" + err_text).strip()
    if code != 0:
        raise PrepError(f"{label} version check failed ({code}): {combined[:300]}")
    version = None
    for line in combined.splitlines():
        match = re.search(r'version\s+"([^"]+)"', line)
        if match:
            version = match.group(1)
            break
        if line.strip():
            version = line.strip()
            break
    if not version:
        raise PrepError(f"could not parse {label} version from: {combined!r}")
    return {"command": argv[0], "version": version}


def collect_javap(
    javap: str,
    jar: Path,
    classes: list[str],
    repo_root: Path,
    home: Path,
    work_dir: Path,
) -> tuple[str, int, dict]:
    argv = [javap, *JAVAP_FLAGS, "-classpath", str(jar), *classes]
    code, stdout, stderr = run_command(argv)
    stderr_text, stderr_encoding = decode_console_bytes(stderr)
    stdout_encoding = "utf-8"
    if code != 0:
        raise PrepError(
            f"javap failed with exit code {code}: {stderr_text.strip()[:1000]}"
        )
    raw_text, stdout_encoding = decode_console_bytes(stdout)
    if not raw_text.strip():
        raise PrepError("javap produced empty output")
    text, scrub_count = sanitize_text(
        raw_text,
        "javap/javap.txt",
        repo_root,
        home,
        work_dir,
        max_chars=MAX_JAVAP_CHARS,
        max_lines=MAX_JAVAP_LINES,
    )
    stderr_clean, _ = scrub_personal_paths(stderr_text, repo_root, home, work_dir)
    info = {
        "exit_code": code,
        "stdout_encoding": stdout_encoding,
        "stderr_encoding": stderr_encoding,
        "stderr": stderr_clean.strip()[:1000],
    }
    return text, scrub_count, info


def build_source_files(
    source_dir: Path, repo_root: Path, home: Path, work_dir: Path
) -> tuple[list[dict], int]:
    if not source_dir.is_dir():
        raise PrepError(f"source directory not found: {display_path(source_dir)}")
    java_files = sorted(p for p in source_dir.iterdir() if p.is_file() and p.suffix == ".java")
    if not java_files:
        raise PrepError(f"no .java source files found in {display_path(source_dir)}")
    results = []
    total_scrubs = 0
    for path in java_files:
        raw = path.read_text(encoding="utf-8")
        text, count = sanitize_text(
            raw, f"source/{path.name}", repo_root, home, work_dir
        )
        total_scrubs += count
        data = text.encode("utf-8")
        results.append(
            {
                "path": f"source/{path.name}",
                "filename": path.name,
                "text": text,
                "sha256": sha256_bytes(data),
                "bytes": len(data),
                "lines": len(text.splitlines()),
                "scrub_replacements": count,
            }
        )
    return results, total_scrubs


def compile_probe(
    javac: str, jar: Path, work_dir: Path
) -> Path:
    probe_dir = work_dir / "probe-src"
    classes_dir = work_dir / "probe-classes"
    probe_dir.mkdir(parents=True, exist_ok=True)
    classes_dir.mkdir(parents=True, exist_ok=True)
    probe_file = probe_dir / "NreaJavaProbe.java"
    probe_file.write_text(PROBE_JAVA, encoding="utf-8", newline="\n")
    code, stdout, stderr = run_command(
        [
            javac,
            "-cp",
            str(jar),
            "-d",
            str(classes_dir),
            str(probe_file),
        ]
    )
    out_text, _ = decode_console_bytes(stdout)
    err_text, _ = decode_console_bytes(stderr)
    if code != 0:
        raise PrepError(
            f"javac failed to compile the temporary probe ({code}): "
            f"{(out_text + err_text).strip()[:1000]}"
        )
    return classes_dir


def derive_expected_values(
    java: str,
    jar: Path,
    probe_classes: Path,
    repo_root: Path,
    home: Path,
    work_dir: Path,
) -> dict:
    requests: list[tuple[str, str]] = []
    for case_id, (seats, annual, loyalty) in QUOTE_CASES:
        requests.append(
            (
                case_id,
                f"quote\t{seats}\t{'true' if annual else 'false'}\t{'true' if loyalty else 'false'}",
            )
        )
    for case_id, (plan, feature) in ENTITLEMENT_CASES:
        requests.append((case_id, f"entitled\t{plan}\t{feature}"))
    for case_id, (plan, seats) in FINGERPRINT_CASES:
        requests.append((case_id, f"fingerprint\t{plan}\t{seats}"))
    payload = "\n".join(req for _, req in requests) + "\n"
    classpath = str(jar) + os.pathsep + str(probe_classes)
    code, stdout, stderr = run_command(
        [java, "-cp", classpath, "NreaJavaProbe"], input_text=payload
    )
    out_text, _ = decode_console_bytes(stdout)
    err_text, _ = decode_console_bytes(stderr)
    if code != 0:
        err_text, _ = scrub_personal_paths(err_text, repo_root, home, work_dir)
        raise PrepError(
            f"temporary Java probe failed ({code}): {err_text.strip()[:1000]}"
        )
    lines = [line.strip() for line in out_text.replace("\r\n", "\n").split("\n") if line.strip()]
    if len(lines) != len(requests):
        raise PrepError(
            f"probe returned {len(lines)} values for {len(requests)} requests"
        )
    values = {}
    for (case_id, _), value in zip(requests, lines):
        values[case_id] = value
    return values


def verify_self_test(
    java: str, jar: Path, repo_root: Path, home: Path, work_dir: Path
) -> str:
    code, stdout, stderr = run_command(
        [java, "-cp", str(jar), "demo.Main", "--self-test"]
    )
    out_text, _ = decode_console_bytes(stdout)
    err_text, _ = decode_console_bytes(stderr)
    combined = (out_text + "\n" + err_text).strip()
    if code != 0 or "PASS" not in out_text:
        combined, _ = scrub_personal_paths(combined, repo_root, home, work_dir)
        raise PrepError(f"app.jar self-test failed ({code}): {combined[:500]}")
    return out_text.strip()


def run_cli(
    java: str,
    jar: Path,
    args: list[str],
    repo_root: Path,
    home: Path,
    work_dir: Path,
) -> str:
    code, stdout, stderr = run_command(
        [java, "-cp", str(jar), "demo.Main", *args]
    )
    out_text, _ = decode_console_bytes(stdout)
    err_text, _ = decode_console_bytes(stderr)
    if code != 0:
        combined, _ = scrub_personal_paths(
            out_text + "\n" + err_text, repo_root, home, work_dir
        )
        raise PrepError(f"app.jar CLI failed ({code}) for {args}: {combined[:500]}")
    return out_text.strip()


def parse_cli_line(line: str) -> dict:
    fields = {}
    for token in line.split():
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields


def cross_check_with_cli(
    java: str,
    jar: Path,
    values: dict,
    repo_root: Path,
    home: Path,
    work_dir: Path,
) -> dict:
    checks = []
    # F1 quote cases where annual=true and loyalty=true are expressible via the
    # CLI (the CLI defaults both to true and has no false flag).
    for case_id, (seats, annual, loyalty) in QUOTE_CASES:
        if annual and loyalty:
            plan = "pro"
            line = run_cli(
                java,
                jar,
                ["--plan", plan, "--seats", str(seats), "--annual", "--loyalty"],
                repo_root,
                home,
                work_dir,
            )
            fields = parse_cli_line(line)
            cli_quote = fields.get("quoteCents")
            if cli_quote != values[case_id]:
                raise PrepError(
                    f"CLI quote mismatch for {case_id}: driver={values[case_id]} cli={cli_quote}"
                )
            checks.append({"case": case_id, "check": "cli_quoteCents", "value": cli_quote})
    # F2 entitlement cross-check for the feature the CLI prints.
    for case_id, (plan, feature) in ENTITLEMENT_CASES:
        if feature == "pricing.engine":
            line = run_cli(
                java,
                jar,
                ["--plan", plan, "--seats", "12"],
                repo_root,
                home,
                work_dir,
            )
            fields = parse_cli_line(line)
            if fields.get("entitledPricing") != values[case_id]:
                raise PrepError(
                    f"CLI entitlement mismatch for {case_id}: driver={values[case_id]} "
                    f"cli={fields.get('entitledPricing')}"
                )
            checks.append(
                {
                    "case": case_id,
                    "check": "cli_entitledPricing",
                    "value": fields.get("entitledPricing"),
                }
            )
    # F3 fingerprint cross-check for every fingerprint case.
    for case_id, (plan, seats) in FINGERPRINT_CASES:
        line = run_cli(
            java, jar, ["--plan", plan, "--seats", str(seats)], repo_root, home, work_dir
        )
        fields = parse_cli_line(line)
        if fields.get("fingerprint") != values[case_id]:
            raise PrepError(
                f"CLI fingerprint mismatch for {case_id}: driver={values[case_id]} "
                f"cli={fields.get('fingerprint')}"
            )
        checks.append(
            {
                "case": case_id,
                "check": "cli_fingerprint",
                "value": fields.get("fingerprint"),
            }
        )
    return {"checks": checks, "check_count": len(checks)}


def build_tasks(values: dict) -> dict:
    quote_cases = [
        {
            "id": case_id,
            "input": [seats, annual, loyalty],
            "expected": values[case_id],
        }
        for case_id, (seats, annual, loyalty) in QUOTE_CASES
    ]
    entitlement_cases = [
        {
            "id": case_id,
            "input": [plan, feature],
            "expected": values[case_id],
        }
        for case_id, (plan, feature) in ENTITLEMENT_CASES
    ]
    fingerprint_cases = [
        {
            "id": case_id,
            "input": [plan, seats],
            "expected": values[case_id],
        }
        for case_id, (plan, seats) in FINGERPRINT_CASES
    ]
    return {
        "schema_version": "1.0",
        "name": "java-demo-functional-reconstruction",
        "description": (
            "First-party synthetic Java release fixture (fixtures/java-demo, app.jar). "
            "Measures functional reconstruction of released Java code from two analysis "
            "artifacts: original first-party Java source (baseline) and a javap -p -c -l "
            "bytecode listing of the compiled classes in app.jar (compiled-bytecode proxy). "
            "Expected outputs were derived by compiling a temporary Java probe against the "
            "real app.jar and executing it, with the fixture self-test and demo.Main CLI "
            "cross-checking quote/fingerprint cases and pricing.engine entitlement. The CLI "
            "defaults annual=true and loyalty=true and has no flag to set them false, so "
            "cases with false flags and non-pricing.engine entitlements are derived by the "
            "probe against the same released app.jar. javap is a disassembler, not a Java "
            "source decompiler."
        ),
        "tasks": [
            {
                "id": "F1",
                "description": (
                    "Compute the exact return value of demo.PricingEngine.computeQuoteCents"
                    "(seats, annual, loyalty) for each input case [seats, annual, loyalty] "
                    "from the provided artifact."
                ),
                "type": "function_io",
                "call": "demo.PricingEngine.computeQuoteCents",
                "answer_format": (
                    "For each case output one line ANSWER <case_id>: <value> where <value> "
                    "is the exact integer number of cents (long) as a decimal string."
                ),
                "cases": quote_cases,
            },
            {
                "id": "F2",
                "description": (
                    "Compute the exact boolean return value of demo.Entitlements.isEntitled"
                    "(plan, feature) for each input case [plan, feature] from the provided "
                    "artifact."
                ),
                "type": "function_io",
                "call": "demo.Entitlements.isEntitled",
                "answer_format": (
                    "For each case output one line ANSWER <case_id>: <value> where <value> "
                    "is true or false (lowercase)."
                ),
                "cases": entitlement_cases,
            },
            {
                "id": "F3",
                "description": (
                    "Compute the exact return value of demo.Entitlements.licenseFingerprint"
                    "(plan, seats) for each input case [plan, seats] from the provided "
                    "artifact."
                ),
                "type": "function_io",
                "call": "demo.Entitlements.licenseFingerprint",
                "answer_format": (
                    "For each case output one line ANSWER <case_id>: <value> where <value> "
                    "is the 8-character lowercase hexadecimal fingerprint string."
                ),
                "cases": fingerprint_cases,
            },
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--jar", default=DEFAULT_JAR, help="Released JAR to analyze (read-only)")
    parser.add_argument(
        "--source-dir", default=DEFAULT_SOURCE_DIR, help="First-party Java source directory"
    )
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="Raw evidence output directory")
    parser.add_argument(
        "--tasks-out", default=DEFAULT_TASKS_OUT, help="Task suite JSON output path"
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Working directory for the temporary Java probe (kept when supplied; deleted otherwise)",
    )
    parser.add_argument("--javap", default="javap", help="javap executable")
    parser.add_argument("--java", default="java", help="java executable")
    parser.add_argument("--javac", default="javac", help="javac executable")
    args = parser.parse_args(argv)

    repo_root = REPO_ROOT.resolve()
    home = Path.home().resolve()
    jar = resolve_path(args.jar)
    source_dir = resolve_path(args.source_dir)
    out_dir = resolve_path(args.out_dir)
    tasks_out = resolve_path(args.tasks_out)

    require_file(jar, "released JAR")
    if not source_dir.is_dir():
        raise PrepError(f"source directory not found: {display_path(source_dir)}")

    keep_work_dir = args.work_dir is not None
    if args.work_dir is not None:
        work_dir = resolve_path(args.work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        work_dir = Path(tempfile.mkdtemp(prefix="nrea-java-recon-")).resolve()

    try:
        jar_bytes = jar.read_bytes()
        jar_sha = sha256_bytes(jar_bytes)
        classes = list_jar_classes(jar)
        javap_info = tool_version([args.javap, "-version"], "javap")
        java_info = tool_version([args.java, "-version"], "java")
        javac_info = tool_version([args.javac, "-version"], "javac")

        javap_text, javap_scrubs, javap_run = collect_javap(
            args.javap, jar, classes, repo_root, home, work_dir
        )
        source_files, source_scrubs = build_source_files(
            source_dir, repo_root, home, work_dir
        )

        self_test_output = verify_self_test(args.java, jar, repo_root, home, work_dir)
        probe_classes = compile_probe(args.javac, jar, work_dir)
        values = derive_expected_values(
            args.java, jar, probe_classes, repo_root, home, work_dir
        )
        cli_checks = cross_check_with_cli(
            args.java, jar, values, repo_root, home, work_dir
        )
        tasks = build_tasks(values)

        javap_bytes = javap_text.encode("utf-8")
        javap_sha = sha256_bytes(javap_bytes)
        tasks_text = json.dumps(tasks, indent=2, ensure_ascii=False) + "\n"
        tasks_text, tasks_scrubs = scrub_personal_paths(
            tasks_text, repo_root, home, work_dir
        )
        assert_no_personal_paths(tasks_text, "tasks", repo_root, home, work_dir)

        javap_display = display_path(Path(args.javap)) if Path(args.javap).exists() else args.javap
        javap_command = (
            f"{javap_display} {' '.join(JAVAP_FLAGS)} -classpath <JAR> " + " ".join(classes)
        )
        metrics = {
            "schema_version": "1.0",
            "generated_by": "scripts/java-reconstruct-prep.py",
            "measurement": (
                "MEASURED (javap disassembly of the real fixtures/java-demo/release/app.jar; "
                "temporary Java probe executed against the same app.jar to derive expected values)"
            ),
            "fixture": {
                "jar": display_path(jar),
                "jar_sha256": jar_sha,
                "jar_size_bytes": len(jar_bytes),
                "source_dir": display_path(source_dir),
                "self_test_output": self_test_output,
            },
            "tools": {
                "javap": javap_info,
                "java": java_info,
                "javac": javac_info,
            },
            "commands": {
                "javap": javap_command,
                "self_test": "java -cp <JAR> demo.Main --self-test",
                "probe": (
                    "javac -cp <JAR> -d <WORK>/probe-classes <WORK>/probe-src/NreaJavaProbe.java; "
                    "java -cp <JAR><PATHSEP><WORK>/probe-classes NreaJavaProbe < <requests>"
                ),
                "cli_cross_check": (
                    "java -cp <JAR> demo.Main --plan <plan> --seats <seats> [--annual] [--loyalty]"
                ),
            },
            "artifacts": {
                "source": {
                    "path": "source",
                    "files": [
                        {
                            "path": item["path"],
                            "sha256": item["sha256"],
                            "bytes": item["bytes"],
                            "lines": item["lines"],
                            "scrub_replacements": item["scrub_replacements"],
                        }
                        for item in source_files
                    ],
                    "total_scrub_replacements": source_scrubs,
                },
                "javap": {
                    "path": "javap/javap.txt",
                    "sha256": javap_sha,
                    "bytes": len(javap_bytes),
                    "characters": len(javap_text),
                    "lines": len(javap_text.splitlines()),
                    "classes": classes,
                    "flags": JAVAP_FLAGS,
                    "command": javap_command,
                    "path_scrub_replacements": javap_scrubs,
                    "bounds": {
                        "max_chars": MAX_JAVAP_CHARS,
                        "max_lines": MAX_JAVAP_LINES,
                    },
                    "disassembly": javap_run,
                    "note": (
                        "javap is a bytecode disassembler (with debug line/local-variable tables "
                        "when present), not a Java source decompiler. The JAR's packaged source, "
                        "config, and docs entries are intentionally excluded from this artifact; "
                        "only .class entries are disassembled."
                    ),
                },
            },
            "tasks": {
                "path": display_path(tasks_out),
                "sha256": sha256_bytes(tasks_text.encode("utf-8")),
                "task_count": len(tasks["tasks"]),
                "case_count": sum(len(task["cases"]) for task in tasks["tasks"]),
                "per_task_case_counts": {
                    task["id"]: len(task["cases"]) for task in tasks["tasks"]
                },
                "derivation": (
                    "Temporary Java probe compiled against and executed with the real app.jar; "
                    "self-test PASS and demo.Main CLI cross-checks passed."
                ),
                "self_test": self_test_output,
                "cli_cross_checks": cli_checks,
                "path_scrub_replacements": tasks_scrubs,
            },
            "reproducibility": {
                "script_deterministic": True,
                "note": (
                    "No timestamps or absolute work paths are written. javap output, copied "
                    "source, and derived task values are deterministic for the committed app.jar."
                ),
            },
            "limitations": [
                "javap is a disassembler, not a full Java decompiler; CFR/JADX/Fernflower might produce more readable Java source.",
                "Single model route (Fireworks Nexus Auto); text-only prompt; small first-party synthetic fixture.",
                "No Java obfuscation (R8/ProGuard) was tested in this benchmark; app.jar was built with javac -g and retains debug attributes.",
                "Functional reconstruction of a synthetic pricing/entitlement fixture does not prove that Java bytecode or this fixture's business logic is protected.",
                "javac -g:none removes debug attributes only; real protection requires minimizing/obfuscating non-authoritative client logic and keeping authoritative logic server-side.",
            ],
        }
        metrics_text = json.dumps(metrics, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        metrics_text, _ = scrub_personal_paths(metrics_text, repo_root, home, work_dir)
        assert_no_personal_paths(metrics_text, "metrics.json", repo_root, home, work_dir)

        source_out = out_dir / "source"
        javap_out = out_dir / "javap"
        source_out.mkdir(parents=True, exist_ok=True)
        javap_out.mkdir(parents=True, exist_ok=True)
        # Keep artifact directories to analysis text only (no provenance/expected values).
        for existing in source_out.iterdir():
            if existing.is_file():
                existing.unlink()
        for existing in javap_out.iterdir():
            if existing.is_file():
                existing.unlink()
        for item in source_files:
            (source_out / item["filename"]).write_text(
                item["text"], encoding="utf-8", newline="\n"
            )
        (javap_out / "javap.txt").write_text(javap_text, encoding="utf-8", newline="\n")
        (out_dir / "metrics.json").write_text(
            metrics_text, encoding="utf-8", newline="\n"
        )
        tasks_out.parent.mkdir(parents=True, exist_ok=True)
        tasks_out.write_text(tasks_text, encoding="utf-8", newline="\n")

        print(
            f"source: wrote {len(source_files)} files to {display_path(source_out)}"
        )
        print(
            f"javap: wrote {display_path(javap_out / 'javap.txt')} "
            f"({len(javap_bytes)} bytes, {len(javap_text.splitlines())} lines, "
            f"{len(classes)} classes)"
        )
        print(
            f"tasks: wrote {display_path(tasks_out)} "
            f"({len(tasks['tasks'])} tasks, "
            f"{sum(len(t['cases']) for t in tasks['tasks'])} cases)"
        )
        print(f"metrics: wrote {display_path(out_dir / 'metrics.json')}")
        print(f"self-test: {self_test_output}")
        print(f"cli cross-checks: {cli_checks['check_count']} passed")
        return 0
    finally:
        if not keep_work_dir and work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PrepError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
