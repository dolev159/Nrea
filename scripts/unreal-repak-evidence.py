#!/usr/bin/env python3
"""Reproduce third-party repak PAK fixture validation without vendoring the fixtures.

Downloads pinned files from the manifest's repository commit (or reads a caller-supplied
source directory), verifies byte size and SHA-256, runs `nrea scan --no-config --profile standard`,
checks expected findings/notes per file, and writes a path-free JSON result.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / 'benchmarks' / 'raw' / 'unreal-pak-thirdparty' / 'repak-355b5f6-manifest.json'
DEFAULT_NREA = ROOT / 'target' / 'release' / ('nrea.exe' if sys.platform == 'win32' else 'nrea')
SCHEMA = 'nrea-unreal-thirdparty-pak-manifest-v1'
RESULT_SCHEMA = 'nrea-unreal-thirdparty-pak-result-v1'
MAX_FILES = 32
MAX_FILE_BYTES = 8 * 1024 * 1024


def load_manifest(path):
    raw = Path(path).read_bytes()
    if len(raw) > 1024 * 1024:
        raise ValueError('manifest exceeds size limit')
    data = json.loads(raw.decode('utf-8'))
    if not isinstance(data, dict) or data.get('schema') != SCHEMA:
        raise ValueError('unsupported manifest schema')
    for key in ('name', 'repository', 'commit', 'license', 'expected_complete', 'files'):
        if key not in data:
            raise ValueError(f'manifest missing field: {key}')
    if not isinstance(data['commit'], str) or len(data['commit']) != 40 or any(c not in '0123456789abcdef' for c in data['commit']):
        raise ValueError('invalid manifest commit')
    files = data['files']
    if not isinstance(files, list) or not files or len(files) > MAX_FILES:
        raise ValueError('manifest files must be a non-empty bounded list')
    names = set()
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError('manifest file entry must be an object')
        name = entry.get('name')
        rel = entry.get('path')
        if not isinstance(name, str) or not name or '/' in name or '\\' in name or name in ('.', '..'):
            raise ValueError(f'unsafe manifest file name: {name!r}')
        if name in names:
            raise ValueError(f'duplicate manifest file: {name}')
        names.add(name)
        if not isinstance(rel, str) or not rel.startswith('repak/tests/packs/') or '..' in rel or rel.startswith('/'):
            raise ValueError(f'unsafe manifest path: {rel!r}')
        if not isinstance(entry.get('bytes'), int) or not 0 < entry['bytes'] <= MAX_FILE_BYTES:
            raise ValueError(f'invalid byte size for {name}')
        sha = entry.get('sha256')
        if not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
            raise ValueError(f'invalid sha256 for {name}')
        expected = entry.get('expected_findings')
        if not isinstance(expected, list) or any(not isinstance(rule, str) or not rule.startswith('NREA-PAK-') for rule in expected):
            raise ValueError(f'invalid expected_findings for {name}')
        note = entry.get('expected_note_substring')
        if note is not None and not isinstance(note, str):
            raise ValueError(f'invalid expected_note_substring for {name}')
    return data, hashlib.sha256(raw).hexdigest()


def fetch_bytes(url, limit):
    request = urllib.request.Request(url, headers={'User-Agent': 'nrea-unreal-evidence'})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('downloaded file exceeds size limit')
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument('--nrea', type=Path, default=DEFAULT_NREA)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, help='optional directory containing pre-downloaded file names')
    args = parser.parse_args(argv)
    manifest, manifest_sha = load_manifest(args.manifest)
    nrea = Path(args.nrea).resolve()
    if not nrea.is_file():
        raise SystemExit(f'nrea binary not found: {nrea}')
    per_file = []
    findings_total = 0
    with tempfile.TemporaryDirectory(prefix='nrea-repak-') as temp:
        temp_root = Path(temp)
        for entry in manifest['files']:
            if args.source_dir is not None:
                data = (args.source_dir / entry['name']).read_bytes()
            else:
                url = f'https://raw.githubusercontent.com/{manifest["repository"]}/{manifest["commit"]}/{entry["path"]}'
                data = fetch_bytes(url, entry['bytes'])
            if len(data) != entry['bytes']:
                raise SystemExit(f'{entry["name"]}: byte size mismatch')
            if hashlib.sha256(data).hexdigest() != entry['sha256']:
                raise SystemExit(f'{entry["name"]}: sha256 mismatch')
            (temp_root / entry['name']).write_bytes(data)
        report_path = temp_root / 'scan.json'
        result = subprocess.run(
            [str(nrea), 'scan', str(temp_root), '--no-config', '--profile', 'standard', '--json', str(report_path)],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
        if not report_path.is_file():
            raise SystemExit(f'scan did not write report (exit {result.returncode}): {result.stderr[-300:]}')
        report = json.loads(report_path.read_text(encoding='utf-8'))
        if report.get('files_scanned') != len(manifest['files']):
            raise SystemExit(f'files_scanned mismatch: {report.get("files_scanned")} != {len(manifest["files"])}')
        by_path = {}
        for finding in report.get('findings', []):
            by_path.setdefault(finding.get('path'), []).append(finding.get('rule_id'))
        notes = list(report.get('completeness', {}).get('notes', []))
        if str(temp_root) in json.dumps(report) or str(temp_root) in ' '.join(notes):
            raise SystemExit('report leaked temporary path')
        for entry in manifest['files']:
            name = entry['name']
            actual_rules = sorted(rule for rule in by_path.get(name, []) if isinstance(rule, str) and rule.startswith('NREA-PAK-'))
            expected_rules = sorted(entry['expected_findings'])
            if actual_rules != expected_rules:
                raise SystemExit(f'{name}: findings {actual_rules} != expected {expected_rules}')
            file_notes = [note for note in notes if name in note]
            expected_note = entry.get('expected_note_substring')
            if expected_note is None:
                if file_notes:
                    raise SystemExit(f'{name}: unexpected notes {file_notes}')
            elif not any(expected_note in note for note in file_notes):
                raise SystemExit(f'{name}: missing note containing {expected_note!r}; got {file_notes}')
            findings_total += len(actual_rules)
            per_file.append({
                'name': name,
                'bytes': entry['bytes'],
                'sha256': entry['sha256'],
                'rule_ids': actual_rules,
                'notes': sorted(file_notes),
            })
        complete = bool(report.get('completeness', {}).get('complete'))
        if complete != bool(manifest['expected_complete']):
            raise SystemExit(f'completeness.complete {complete} != expected {manifest["expected_complete"]}')
    output = {
        'schema': RESULT_SCHEMA,
        'measurement': 'MEASURED',
        'manifest_sha256': manifest_sha,
        'source': {
            'repository': manifest['repository'],
            'commit': manifest['commit'],
            'license': manifest['license'],
            'source_url': manifest.get('source_url'),
        },
        'files': len(per_file),
        'findings_total': findings_total,
        'completeness': {'complete': bool(manifest['expected_complete']), 'notes': sorted(notes)},
        'per_file': per_file,
        'passed': True,
    }
    payload = json.dumps(output, indent=2, sort_keys=True) + '\n'
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(payload, encoding='utf-8', newline='\n')
    print(f'MEASURED third-party repak PAK fixtures: {len(per_file)} files, {findings_total} findings, passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
