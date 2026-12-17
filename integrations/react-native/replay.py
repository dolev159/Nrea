"""Build first-party fixtures with an explicitly selected local Hermes compiler."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory


PUBLIC = 'NREA_PUBLIC_BUILD_CONTROL'
ROOT_MARKER = 'NREA_CHECKOUT_CANARY'
RULE = 'NREA_PRIVATE_PRICE_BAND'
CLIENT = f'globalThis.build = "{PUBLIC}";\n'
EMBEDDED = CLIENT + f'globalThis.priceBand = "{RULE}";\n'
THIN = CLIENT + 'globalThis.render = function (serverReply) { return serverReply.display; };\n'
VARIANTS = [
    ('debug', EMBEDDED, ['-g2'], False),
    ('published_map', EMBEDDED, ['-g2', '-output-source-map'], False),
    ('private_map', EMBEDDED, ['-g2', '-output-source-map'], True),
    ('no_debug', EMBEDDED, ['-g0'], False),
    ('thin', THIN, ['-g0'], False),
]


def build(compiler, directory, checkout, variant):
    label, source, flags, archive_map = variant
    work = directory / label / checkout
    release = work / 'release'
    release.mkdir(parents=True)
    relative = Path(f'{ROOT_MARKER}_{checkout}') / 'index.android.js'
    (work / relative.parent).mkdir()
    (work / relative).write_bytes(source.encode())
    bundle = release / 'index.android.bundle'
    subprocess.run([compiler, '-O', *flags, '-emit-binary', '-out', bundle.relative_to(work), relative],
                   cwd=work, check=True, timeout=30, capture_output=True)
    sidecar = bundle.with_suffix('.bundle.map')
    if archive_map:
        sidecar.rename(work / 'private.map')
    process = subprocess.run([sys.executable, Path(__file__).with_name('check_hermes.py'), release,
                              '--control', PUBLIC, '--forbid', ROOT_MARKER, '--forbid', RULE],
                             capture_output=True, timeout=15)
    result = json.loads(process.stdout)
    expected = [int(label == 'debug'), int(label == 'published_map'), int(label != 'thin'), 0]
    counts = [record[key] for record in result.get('hits', []) for key in ('bundle_files', 'other_files')]
    if (process.returncode != int(label != 'thin') or counts != expected
            or result['map_files'] != int(label == 'published_map') or result['bundles'] != 1):
        raise RuntimeError(f'unexpected outcome for {label}')
    return {'checkout': checkout, 'sha256': hashlib.sha256(bundle.read_bytes()).hexdigest(),
            'report': result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('hermesc', type=Path)
    compiler = parser.parse_args().hermesc.resolve(strict=True)
    version = subprocess.check_output([compiler, '-version'], text=True, timeout=10)
    rows = []
    with TemporaryDirectory() as temp:
        for variant in VARIANTS:
            builds = [build(compiler, Path(temp), checkout, variant) for checkout in ('A', 'B')]
            rows.append({'variant': variant[0], 'flags': variant[2], 'builds': builds,
                         'same_bundle': builds[0]['sha256'] == builds[1]['sha256']})
    print(json.dumps({'measurement': 'MEASURED', 'python': platform.python_version(),
                      'compiler': [line.strip() for line in version.splitlines() if 'version:' in line],
                      'compiler_sha256': hashlib.sha256(compiler.read_bytes()).hexdigest(),
                      'marker_order': ['checkout', 'price_band'], 'rows': rows}, indent=2))


if __name__ == '__main__':
    main()
