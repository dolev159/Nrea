"""Compare NREA on AAPT2 binary XML and a bundle-layout copy of its protobuf output."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

SCANNER = Path(__file__).resolve().parents[1] / 'integrations/android/scan-apk.mjs'
ATTRIBUTES = {'name': 0x03, 'debuggable': 0x0F, 'exported': 0x10,
              'allowBackup': 0x280, 'usesCleartextTraffic': 0x4EC}
BASE = 'base/manifest/AndroidManifest.xml'


def framework(run, root, integer_attributes=None):
    values = root / 'res/values'
    values.mkdir(parents=True)
    resources = []
    integer_attributes = integer_attributes or {}
    for name, number in {**ATTRIBUTES, **integer_attributes}.items():
        kind = 'string' if name == 'name' else 'boolean'
        if name in integer_attributes:
            kind = 'integer'
        resources.append(f'<attr name="{name}" format="{kind}"/>'
                         f'<public type="attr" name="{name}" id="0x0101{number:04x}"/>')
    (values / 'attrs.xml').write_text('<resources>' + ''.join(resources) + '</resources>', encoding='utf-8')
    (root / 'framework.xml').write_text('<manifest package="android"/>', encoding='utf-8')
    run('compile', '--dir', 'res', '-o', 'attributes.zip')
    run('link', '-x', '--manifest', 'framework.xml', '-o', 'stub.apk', 'attributes.zip')


def inspect(root, target, enabled, proto):
    report = root / 'report.json'
    scan = subprocess.run(['node', SCANNER, target, '--json', report], cwd=root,
                          capture_output=True, timeout=30)
    if scan.returncode != int(enabled):
        raise RuntimeError(f'unexpected adapter exit {scan.returncode} for {target.name}')
    data = json.loads(report.read_bytes())
    archive = data['archives'][0]
    parsed = archive['manifest']
    rules = sorted(finding['rule_id'] for finding in data['findings'])
    expected = ['NREA-APK-008', 'NREA-APK-013', 'NREA-APK-014', 'NREA-APK-015'] if enabled else []
    origin = BASE if proto else 'AndroidManifest.xml'
    if (rules != expected or archive['entries_uninspected'] or not parsed['parsed']
            or parsed['format'] != ('protobuf-xml' if proto else 'binary-axml')
            or parsed['package'] != 'org.example.nrea'
            or any(parsed[key] is not enabled for key in ('debuggable', 'uses_cleartext_traffic', 'allow_backup'))
            or parsed['exported_components'] != ([{'type': 'activity', 'name': '.Main'}] if enabled else [])
            or any(not finding['path'].startswith(f'{target.name}!{origin}') for finding in data['findings'])):
        raise RuntimeError(f'unexpected manifest result for {target.name}')
    with zipfile.ZipFile(target) as archive_file:
        payload = archive_file.read(origin)
    return {'flags_enabled': enabled, 'format': parsed['format'], 'manifest_bytes': len(payload),
            'manifest_sha256': hashlib.sha256(payload).hexdigest(), 'rules': rules, 'exit': scan.returncode}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--aapt2', default='aapt2', help='trusted local Android resource compiler')
    args = parser.parse_args()
    binary = shutil.which(args.aapt2)
    if not binary:
        parser.error('install AAPT2 or pass --aapt2')
    tool = Path(binary).resolve()
    with tempfile.TemporaryDirectory(prefix='nrea-android-') as temp:
        root = Path(temp)

        def run(*command):
            return subprocess.run([tool, *command], cwd=root, check=True, timeout=30,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()

        framework(run, root)
        results = []
        for enabled in (True, False):
            value = str(enabled).lower()
            source = ('<manifest package="org.example.nrea" xmlns:android="http://schemas.android.com/apk/res/android">'
                      f'<application android:debuggable="{value}" android:allowBackup="{value}" '
                      f'android:usesCleartextTraffic="{value}"><activity android:name=".Main" '
                      f'android:exported="{value}"/></application></manifest>')
            (root / 'app.xml').write_text(source, encoding='utf-8')
            for proto in (False, True):
                output = root / (value + ('.zip' if proto else '.apk'))
                options = ['--proto-format'] if proto else []
                run('link', *options, '-I', 'stub.apk', '--manifest', 'app.xml', '-o', output.name)
                if proto:
                    bundle = output.with_suffix('.aab')
                    with zipfile.ZipFile(output) as compiled, zipfile.ZipFile(bundle, 'w', zipfile.ZIP_DEFLATED) as container:
                        container.writestr(BASE, compiled.read('AndroidManifest.xml'))
                    output = bundle
                results.append(inspect(root, output, enabled, proto))
        print(json.dumps({'measurement': 'MEASURED: AAPT2 with first-party framework stub; synthetic bundle container, no device',
                          'aapt2': run('version'), 'node': subprocess.check_output(['node', '--version'], text=True).strip(),
                          'results': results}, indent=2))


if __name__ == '__main__':
    main()
