# Replaying benchmark inputs across Git checkouts

A score can stay the same even when the inputs change. Compare input hashes **before**
comparing scores. NREA hashes actual bytes; it must not normalize a customer's release.
The development checkout instead pins LF for repository fixture text, tasks, the offline
sample's input notes, shell scripts and hooks. Binary exceptions still take precedence.
For an existing checkout with stale line endings, use a fresh checkout for measurements.

## MEASURED — first-party inputs, Linux, Git 2.47.3

Compared fresh Git index exports with `core.autocrlf=false` and `true`, first at `13a1c62`,
then with this branch's attributes and executable modes. Counts are files, not trials.

| Check | Before | After |
|---|---:|---:|
| Fixture files differing between exports | 226/300 | 0/300 |
| Benchmark task files differing | 10/10 | 0/10 |
| Offline input digests differing (tasks, answers, artifact aggregate) | 3/3 | 0/3 |
| Shell scripts failing `bash -n` with conversion enabled | 6/10 | 0/10 |
| Executable shell scripts / hooks on Linux | 1/10 and 0/2 | 10/10 and 2/2 |

All 319 distinct paths tested match their indexed bytes in both new exports, including
37 Git-classified binary fixtures. `generic-release` now totals 2,605 bytes in both
exports (formerly 2,605 vs 2,693); `javascript-demo` totals 3,127 (formerly 3,127 vs 3,207).
The hooks still need a Git installation configured to use them and `python` on PATH.
File modes alone do not enable hooks. No Git settings changed.

The [historical demo](../benchmarks/raw/offline-eval-demo/offline-demo.json) matches the old
CRLF input hashes, **not** the new LF inputs. Keep it as recorded. All exports scored the
same synthetic 1/3: one correct, one wrong and one missing. This is a scorer control, not
an AI protection measurement. Native Windows checkout behavior, build determinism, runtime
cost and new model results are NOT MEASURED. AgentRun / OpenAI assistance, not Nexus evidence.

## Regression check

Run from the root of a clean, trusted checkout with Bash, Git and Python 3 on Linux.
This checks the **index**, not untracked files. Outputs stay in a disposable directory.
The two reports need not be byte-identical: timing and timestamps vary.

```bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
scratch=$(mktemp -d /tmp/nrea-checkout.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
for mode in false true; do
  tree="$scratch/$mode"
  git -c core.autocrlf="$mode" checkout-index --all --prefix="$tree/"
  git ls-files -z fixtures benchmarks/tasks .githooks '*.sh' \
    benchmarks/raw/offline-eval-demo/precomputed-artifacts |
  while IFS= read -r -d '' path; do
    git cat-file blob ":$path" | cmp - "$tree/$path"
    case "$path" in
      *.sh|.githooks/*)
        test -x "$tree/$path" || { echo "Not executable: $path" >&2; exit 1; }
        bash -n "$tree/$path" ;;
    esac
  done
  (cd "$tree"
   ./scripts/verify-all.sh --help
   python3 scripts/test_offline_eval.py
   python3 scripts/evaluate-offline.py --variant synthetic-demo \
     --tasks benchmarks/tasks/js-protect-demo.json \
     --answers benchmarks/tasks/offline-eval-demo-answers.json \
     --artifacts benchmarks/raw/offline-eval-demo/precomputed-artifacts \
     --out "$scratch/$mode.json")
done
python3 - "$scratch" <<'PY'
import json, pathlib, sys
reports = [json.loads((pathlib.Path(sys.argv[1]) / name).read_bytes())
           for name in ('false.json', 'true.json')]
for report in reports:
    if (report['passed'], report['total_tasks']) != (1, 3):
        sys.exit('unexpected demo score')
    if [row['failure_class'] for row in report['results']] != ['none', 'wrong_answer', 'parse_error']:
        sys.exit('unexpected demo classifications')
    if report['precomputed_artifacts']['truncated']:
        sys.exit('incomplete demo artifacts')
    report['aggregate'] = report['precomputed_artifacts']['aggregate_sha256']
for key in ('tasks_file_sha256', 'answers_manifest_sha256', 'aggregate'):
    if not reports[0][key] or reports[0][key] != reports[1][key]:
        sys.exit('input drift: ' + key)
    print(key, reports[0][key])
PY
```
