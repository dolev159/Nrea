"""Replay the trusted Java benchmark in scratch space, without model calls."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile


PREP = runpy.run_path(str(Path(__file__).with_name('java-reconstruct-prep.py')))
ROOT = PREP['REPO_ROOT']
JAR = ROOT / PREP['DEFAULT_JAR']
SUITE = ROOT / PREP['DEFAULT_TASKS_OUT']
EVIDENCE = ROOT / PREP['DEFAULT_OUT_DIR']


def require(condition, label):
    if not condition:
        raise ValueError(label)


def check_inputs(jar, suite, expected):
    require(hashlib.sha256(jar.read_bytes()).hexdigest() == expected['fixture']['jar_sha256'],
            'fixture JAR digest mismatch')
    normalized = suite.read_bytes().replace(b'\r\n', b'\n')
    require(hashlib.sha256(normalized).hexdigest() == expected['tasks']['sha256'],
            'task suite digest mismatch')


def check_replay(actual, expected, disassembly):
    require(actual['fixture'] == expected['fixture'], 'fixture or self-test changed')
    require(actual['artifacts']['source'] == expected['artifacts']['source'], 'source drift')
    for field in ('sha256', 'case_count', 'per_task_case_counts', 'cli_cross_checks', 'self_test'):
        require(actual['tasks'][field] == expected['tasks'][field], f'task drift: {field}')
    observed = actual['artifacts']['javap']
    recorded = expected['artifacts']['javap']
    for field in ('classes', 'flags'):
        require(observed[field] == recorded[field], f'javap drift: {field}')
    digest = hashlib.sha256(disassembly).hexdigest()
    require(digest == observed['sha256'], 'javap output digest mismatch')
    matched = digest == recorded['sha256']
    if actual['tools']['javap']['version'] == expected['tools']['javap']['version']:
        require(matched, 'same-version javap drift')
    for method in (b'computeQuoteCents(', b'isEntitled(', b'licenseFingerprint('):
        require(method in disassembly, 'missing fixture method in javap output')
    return matched


def replay():
    expected = json.loads((EVIDENCE / 'metrics.json').read_bytes())
    check_inputs(JAR, SUITE, expected)
    missing = [name for name in ('java', 'javac', 'javap') if not shutil.which(name)]
    require(not missing, 'full JDK required; missing: ' + ', '.join(missing))
    with tempfile.TemporaryDirectory(prefix='nrea-jdk-') as temp:
        output = Path(temp) / 'out'
        tasks = Path(temp) / 'suite.json'
        with contextlib.redirect_stdout(io.StringIO()):
            status = PREP['main'](['--out-dir', str(output), '--tasks-out', str(tasks)])
        require(status == 0, 'Java preparation failed')
        actual = json.loads((output / 'metrics.json').read_bytes())
        check_inputs(JAR, tasks, expected)
        matched = check_replay(actual, expected, (output / 'javap/javap.txt').read_bytes())
        return {'measurement': 'MEASURED', 'cases': actual['tasks']['case_count'],
                'cli_checks': actual['tasks']['cli_cross_checks']['check_count'],
                'self_test': actual['fixture']['self_test_output'], 'javap_hash_match': matched,
                'versions': {name: tool['version'] for name, tool in actual['tools'].items()}}


if __name__ == '__main__':
    try:
        print(json.dumps(replay(), sort_keys=True))
    except ValueError as error:
        sys.exit(f'JDK replay failed: {error}')
    except (OSError, KeyError, PREP['PrepError']):
        sys.exit('JDK replay failed: check fixture evidence and Java toolchain')
