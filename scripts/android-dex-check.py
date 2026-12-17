"""Check real D8 metadata in first-party APK and bundletool AAB builds without javap."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
ANDROID = runpy.run_path(str(ROOT / 'scripts/android-manifest-check.py'))
SOURCES = sorted((ROOT / 'fixtures/java-demo/src/demo').glob('*.java'))
MANIFEST = ('<manifest package="org.example.nrea" xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:debuggable="false" android:allowBackup="false" '
            'android:usesCleartextTraffic="false"/></manifest>')


def run(root, *command):
    return subprocess.run(command, cwd=root, check=True, timeout=60,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()


def inspect(root, target, debug, payload):
    bundle = target.suffix == '.aab'
    entry = 'base/dex/classes.dex' if bundle else 'classes.dex'
    with zipfile.ZipFile(target) as package:
        if package.read(entry) != payload:
            raise RuntimeError(f'DEX bytes changed in {target.name}')
    output = target.with_name(target.name + '.json')
    result = subprocess.run(['node', ANDROID['SCANNER'], target, '--json', output, '--fail-on', 'medium'],
                            cwd=root, capture_output=True, timeout=30)
    if result.returncode != int(debug):
        raise RuntimeError(f'unexpected adapter exit {result.returncode} for {target.name}')
    report = json.loads(output.read_bytes())
    archive, = report['archives']
    manifest = archive['manifest']
    dex = archive['dex']
    record, = dex['files']
    rules = sorted(item['rule_id'] for item in report['findings'])
    if (archive['entries_uninspected'] or archive['entries_truncated'] or not manifest['parsed']
            or manifest['format'] != ('protobuf-xml' if bundle else 'binary-axml')
            or manifest['package'] != 'org.example.nrea'
            or any(manifest[key] is not False for key in ('debuggable', 'allow_backup', 'uses_cleartext_traffic'))
            or dex['files_total'] != 1 or dex['files_scanned'] != 1 or dex['parse_errors']
            or not record['parsed'] or not record['complete'] or record['path'] != entry
            or not record['checksum_valid'] or not record['signature_valid']
            or dex['classes'] != len(SOURCES) or not dex['methods_with_code']
            or dex['methods_with_debug_info'] != (dex['methods_with_code'] if debug else 0)
            or dex['source_file_classes'] != (len(SOURCES) if debug else 0)
            or sorted(record['source_files']) != ([source.name for source in SOURCES] if debug else [])
            or rules != (['NREA-DEX-001', 'NREA-DEX-002'] if debug else [])
            or any(item['path'] != f'{target.name}!{entry}' for item in report['findings'])):
        raise RuntimeError(f'unexpected package coverage or findings for {target.name}')
    return {'package': target.name, 'manifest': manifest['format'], 'entry': entry,
            'dex_version': record['version'], 'methods_with_code': dex['methods_with_code'],
            'methods_with_debug_info': dex['methods_with_debug_info'], 'classes': dex['classes'],
            'source_file_classes': dex['source_file_classes'], 'rules': rules, 'exit': result.returncode}


def build(root, compiler, dexer, bundletool, debug):
    flag = '-g' if debug else '-g:none'
    work = root / ('debug' if debug else 'no-debug')
    work.mkdir()
    run(work, *compiler, '-proc:none', '-encoding', 'UTF-8', flag, '-d', '.', *SOURCES)
    self_test = run(work, 'java', '-cp', '.', 'demo.Main', '--self-test')
    if self_test != 'PASS 17/17 checks':
        raise RuntimeError('Java fixture self-test failed')
    classes = sorted((work / 'demo').glob('*.class'))
    run(work, *dexer, '--debug', '--min-api', '26', '--output', '.', *classes)
    payload = (work / 'classes.dex').read_bytes()
    apk = work / 'fixture.apk'
    shutil.copyfile(root / 'binary.apk', apk)
    with zipfile.ZipFile(apk, 'a') as package:
        package.writestr('classes.dex', payload)
    with zipfile.ZipFile(root / 'proto.zip') as proto, zipfile.ZipFile(work / 'base.zip', 'w') as module:
        module.writestr('manifest/AndroidManifest.xml', proto.read('AndroidManifest.xml'))
        module.writestr('resources.pb', proto.read('resources.pb'))
        module.writestr('dex/classes.dex', payload)
    bundle = work / 'fixture.aab'
    run(work, *bundletool, 'build-bundle', '--modules=base.zip', '--output=fixture.aab')
    run(work, *bundletool, 'validate', '--bundle=fixture.aab')
    return {'java_debug_flag': flag, 'jvm_self_test': self_test, 'dex_bytes': len(payload),
            'dex_sha256': hashlib.sha256(payload).hexdigest(), 'bundletool_validate': 'pass',
            'scans': [inspect(work, target, debug, payload) for target in (apk, bundle)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundletool', required=True, type=Path, help='trusted bundletool all-in-one JAR')
    parser.add_argument('--ecj', type=Path, help='trusted Eclipse compiler JAR instead of javac')
    parser.add_argument('--d8-jar', type=Path, help='trusted D8 JAR if not included in bundletool')
    parser.add_argument('--aapt2', default='aapt2')
    args = parser.parse_args()
    aapt = shutil.which(args.aapt2)
    if not aapt:
        parser.error('install AAPT2 or pass --aapt2')
    compiler = ['java', '-jar', args.ecj.resolve(), '-17'] if args.ecj else ['javac', '--release', '17']
    bundletool = ['java', '-jar', args.bundletool.resolve()]
    dexer = ['java', '-cp', (args.d8_jar or args.bundletool).resolve(), 'com.android.tools.r8.D8']
    with tempfile.TemporaryDirectory(prefix='nrea-dex-') as temp:
        root = Path(temp)

        def aapt2(*command):
            return run(root, Path(aapt).resolve(), *command)

        ANDROID['framework'](aapt2, root, {'minSdkVersion': 0x20C, 'versionCode': 0x21B})
        (root / 'app.xml').write_text(MANIFEST, encoding='utf-8')
        for name, flags in [('binary.apk', []), ('proto.zip', ['--proto-format'])]:
            aapt2('link', *flags, '--min-sdk-version', '26', '--version-code', '1',
                  '-I', 'stub.apk', '--manifest', 'app.xml', '-o', name)
        results = [build(root, compiler, dexer, bundletool, debug) for debug in (True, False)]
        print(json.dumps({'measurement': 'MEASURED: Java fixture, D8 --debug --min-api 26, stub framework; no device',
                          'java': run(root, 'java', '--version').splitlines()[0],
                          'compiler': run(root, *compiler, '-version'), 'd8': run(root, *dexer, '--version'),
                          'bundletool': run(root, *bundletool, 'version'), 'aapt2': aapt2('version'),
                          'node': run(root, 'node', '--version'), 'results': results}, indent=2))


if __name__ == '__main__':
    main()
