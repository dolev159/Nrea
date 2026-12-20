"""Exercise the Bash verifier against an offline first-party release double."""
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import release_ledger
import release_metadata

SCRIPT = Path(__file__).with_name('verify-release.sh').resolve()
BASH = os.environ.get('NREA_TEST_BASH', 'bash')
LINUX = 'nrea-linux-x86_64'
WINDOWS = 'nrea-windows-x86_64.exe'
MACOS = 'nrea-macos-x86_64'
FAKE_CLI = b'''#!/bin/sh
set -eu
echo "$1" >> "$STUB/calls"
case "$1" in
    --version) echo "nrea ${STUB_VERSION:-0.9.0}" ;;
    doctor) cp "$STUB/doctor.json" "$3" ;;
    scan) cp "$STUB/scan.json" "$4" ;;
    *) exit 1 ;;
esac
'''
FAKE_CURL = '''#!/bin/sh
set -eu
while [ "$1" != -o ]; do url=$1; shift; done
case "$url" in
    https://api.github.com/repos/dolev159/Nrea/releases/*) name=release.json ;;
    https://github.com/dolev159/Nrea/releases/download/v0.9.0/*) name=${url##*/} ;;
    *) exit 1 ;;
esac
echo "$name" >> "$STUB/downloads"
cp "$STUB/$name" "$2"
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.calls = self.root / 'calls'
        self.downloads = self.root / 'downloads'
        self.metadata = {'tag_name': 'v0.9.0', 'draft': False, 'prerelease': False, 'assets': []}
        for name, data in [(LINUX, FAKE_CLI), (WINDOWS, b'win'), (MACOS, b'mac'),
                           ('nrea-linux-aarch64', b'linux-arm'), ('nrea-macos-aarch64', b'mac-arm')]:
            self.add_asset(name, data)
            self.add_asset(name + '.sha256', f'{digest(data).upper()}  {name}\r\n'.encode())
        tool = {'name': 'nrea', 'version': '0.9.0'}
        self.doctor = {'schema_version': '1.0', 'tool': tool, 'os': 'linux', 'arch': 'x86_64',
                       'tools': [], 'notes': []}
        (self.root / 'doctor.json').write_text(json.dumps(self.doctor))
        baseline = SCRIPT.parents[1] / 'benchmarks/raw/generic-release/scan-baseline.json'
        self.scan = json.loads(baseline.read_bytes())
        self.scan['tool'] = tool
        for name, content in [('curl', FAKE_CURL), ('uname', '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n')]:
            path = self.root / name
            path.write_text(content, newline='\n')
            path.chmod(0o700)

    def add_asset(self, name, data):
        (self.root / name).write_bytes(data)
        self.metadata['assets'].append({'name': name, 'size': len(data), 'digest': 'sha256:' + digest(data)})

    def verify(self, *args, success=False, calls=(), raw=None, default_tag=False, **settings):
        if not default_tag and '--version' not in args:
            args = ('--version', 'v0.9.0', *args)
        (self.root / 'release.json').write_text(raw or json.dumps(self.metadata, indent=2))
        (self.root / 'scan.json').write_text(json.dumps(self.scan))
        self.calls.write_text('')
        self.downloads.write_text('')
        result = subprocess.run(
            [BASH, str(SCRIPT), *args], cwd=self.root, text=True, timeout=10,
            env={'PATH': str(self.root) + os.pathsep + os.environ['PATH'], 'STUB': str(self.root), **settings},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        self.assertEqual(result.returncode, 0 if success else 1, result.stdout)
        self.assertEqual(self.calls.read_text().splitlines(), list(calls), result.stdout)
        self.assertEqual('RESULT: PASS' in result.stdout, success)
        return result.stdout

    def test_default_verifies_installer_release_not_previous_tag(self):
        self.verify('--skip-smoke', default_tag=True)
        self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])
        tag = 'v1.2.0'
        self.metadata['tag_name'] = tag
        curl = FAKE_CURL.replace('releases/*)', f'releases/tags/{tag})').replace('/v0.9.0/', f'/{tag}/')
        (self.root / 'curl').write_text(curl, newline='\n')
        out = self.verify('--skip-smoke', default_tag=True, success=True)
        self.assertIn(f'RESULT: PASS - release {tag} ', out)
        help_text = subprocess.check_output([BASH, str(SCRIPT), '--help'], text=True, timeout=10)
        self.assertIn(f'default: {tag};', help_text)
        self.assertIn('[string]$Version = "v1.2.0"', SCRIPT.with_name('verify-release.ps1').read_text(encoding='utf-8'))
        # The installers default to the latest published release, v1.3.0. Its binaries
        # print `nrea 1.2.0`, so the verifier smoke default stays at v1.2.0.
        installer_tag = 'v1.3.0'
        self.assertIn(f'DEFAULT_VERSION="{installer_tag}"', SCRIPT.with_name('install.sh').read_text())
        self.assertIn(f'[string]$Version = "{installer_tag}"', SCRIPT.with_name('install.ps1').read_text(encoding='utf-8'))

    def test_valid_pin_smoke_and_extras(self):
        self.metadata['assets'].append({'name': 'unrelated'})
        out = self.verify('--linux-sha256', digest(FAKE_CLI).upper(), success=True, calls=['--version', 'doctor', 'scan'])
        self.assertIn('WARNING', out)
        self.assertNotIn('unrelated', self.downloads.read_text())

    def test_latest_skip_smoke_with_optional_digests(self):
        for item in self.metadata['assets']:
            item.pop('digest')
        self.metadata['assets'][0]['digest'] = None
        self.verify('--version', 'latest', '--skip-smoke', success=True)

    def test_latest_requires_explicit_stable_channel_before_asset_download(self):
        for marker in (True, None, 0, 'false', 'missing'):
            with self.subTest(marker=marker):
                if marker == 'missing':
                    self.metadata.pop('prerelease')
                else:
                    self.metadata['prerelease'] = marker
                self.verify('--version', 'latest', '--skip-smoke')
                self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])

    def test_latest_requires_canonical_stable_tag_but_explicit_preview_is_allowed(self):
        for tag in ('v00.9.0', 'v0.9.0+build', 'v0.9.0-rc.1'):
            with self.subTest(tag=tag):
                self.metadata['tag_name'] = tag
                (self.root / 'curl').write_text(FAKE_CURL.replace('/v0.9.0/', f'/{tag}/'), newline='\n')
                self.verify('--version', 'latest', '--skip-smoke')
                self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])
        self.metadata['prerelease'] = True
        self.verify('--version', 'v0.9.0-rc.1', '--skip-smoke', success=True)


    def test_latest_requires_explicit_stable_release_before_asset_download(self):
        without_flag = self.metadata.copy()
        del without_flag['prerelease']
        for record in [without_flag, *(dict(self.metadata, prerelease=value)
                                       for value in (True, None, 0, 'false'))]:
            with self.subTest(record=record.get('prerelease', 'absent')):
                output = self.verify('--version', 'latest', raw=json.dumps(record))
                self.assertIn('latest requires an explicit non-prerelease', output)
                self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])
        for tag in ('v0.9.0-rc.1', 'v0.9.0+build', 'v0.09.0'):
            with self.subTest(tag=tag):
                output = self.verify('--version', 'latest', raw=json.dumps(dict(self.metadata, tag_name=tag)))
                self.assertIn('canonical stable', output)
                self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])

    def test_explicit_prerelease_remains_inspectable(self):
        tag = 'v0.9.0-rc.1'
        self.metadata.update(tag_name=tag, prerelease=True)
        (self.root / 'curl').write_text(FAKE_CURL.replace('/v0.9.0/', f'/{tag}/'), newline='\n')
        self.verify('--version', tag, '--skip-smoke', success=True)

    def test_reject_missing_values_and_invalid_pins_before_network(self):
        for args in [('--repo',), ('--version',), ('--work-dir',), ('--linux-sha256',),
                     ('--linux-sha256', ''), ('--linux-sha256', 'z' * 64),
                     ('--version', 'latest', '--linux-sha256', digest(FAKE_CLI))]:
            with self.subTest(args=args):
                self.verify(*args)
                self.assertEqual(self.downloads.read_text(), '')

    def test_repeated_policy_options_fail_before_download(self):
        for args in [('--linux-sha256', digest(b'wrong'), '--linux-sha256', digest(FAKE_CLI)),
                     ('--minimum-tag', 'v1.0.0', '--minimum-tag', 'v0.9.0'),
                     ('--publisher-key', 'first', '--publisher-key', 'second'),
                     ('--metadata-floor', 'first', '--metadata-floor', 'second'),
                     ('--metadata-now', 'first', '--metadata-now', 'second'),
                     ('-Version', 'v1.0.0', '--version', 'v0.9.0'),
                     ('--repo', 'other/repo', '-Repo', 'dolev159/Nrea'),
                     ('-WorkDir', 'first', '--work-dir', 'second'),
                     ('--skip-smoke', '-SkipSmoke'), ('-KeepDownloads', '--keep-downloads')]:
            with self.subTest(option=args[0]):
                output = self.verify(*args)
                self.assertIn('Duplicate option:', output)
                self.assertEqual(self.downloads.read_text(), '')
        self.assertFalse((self.root / 'second').exists())

    def test_distinct_aliases_still_work(self):
        self.verify('-Version', 'v0.9.0', '-Repo', 'dolev159/Nrea', '-SkipSmoke',
                    '-WorkDir', 'empty dir', default_tag=True, success=True)

    def test_ambiguous_or_unpublished_metadata(self):
        assets = self.metadata['assets']
        for change in [{'assets': assets + assets[:1]}, {'draft': True}, {'draft': 0},
                       {'tag_name': 'v0.7.0'}, {'assets': assets[1:], 'other': assets[0]}]:
            self.verify(raw=json.dumps({**self.metadata, **change}))
            self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])
        self.verify(raw='{"draft":true,' + json.dumps(self.metadata)[1:])
        self.verify(raw='not JSON')

    def test_invalid_json_constants_stop_before_asset_downloads(self):
        for token in ('NaN', 'Infinity', '-Infinity', '1e309', '-1e309'):
            with self.subTest(token=token):
                raw = '{"extra":[' + token + '],' + json.dumps(self.metadata)[1:]
                self.assertIn('non-finite JSON number', self.verify('--skip-smoke', raw=raw))
                self.assertEqual(self.downloads.read_text().splitlines(), ['release.json'])
        self.metadata['extra'] = ['NaN', 'Infinity', '-Infinity', 1.25]
        self.verify('--skip-smoke', success=True)

    def test_invalid_json_constant_in_doctor_stops_before_scan(self):
        self.doctor['notes'] = [float('nan')]
        (self.root / 'doctor.json').write_text(json.dumps(self.doctor))
        self.assertIn('non-finite JSON number', self.verify(calls=['--version', 'doctor']))

    def test_invalid_json_constant_in_scan_blocks_success(self):
        self.scan['extra'] = {'measurement': float('inf')}
        self.assertIn('non-finite JSON number', self.verify(calls=['--version', 'doctor', 'scan']))

    def test_metadata_sizes_and_hashes_gate_the_whole_set(self):
        for item in self.metadata['assets']:
            for key, value in [('size', True), ('size', 0), ('size', item['size'] + 1),
                               ('digest', 'bad'), ('digest', 'sha256:' + '0' * 64)]:
                with self.subTest(name=item['name'], key=key, value=value):
                    original = item[key]
                    item[key] = value
                    self.verify()
                    item[key] = original

    def test_same_channel_replacement_cannot_override_pin(self):
        self.assertIn('pin mismatch', self.verify('--linux-sha256', digest(b'other build')))

    def test_checksum_must_be_one_exact_record(self):
        entry = self.metadata['assets'][-1]
        line = f'{digest(b"mac")}  {MACOS}'
        for bad in [line + '\n\n', line + '\x00', line + '\n' + line, line.replace(MACOS, WINDOWS), '0' * 64 + line[64:]]:
            (self.root / entry['name']).write_bytes(bad.encode())
            entry.update(size=len(bad), digest=None)
            self.verify()

    def test_doctor_requires_linux_target_before_scan(self):
        for field, wrong in [('os', 'windows'), ('arch', 'ppc64le'), ('schema_version', '2.0')]:
            for value in (None, wrong, [self.doctor[field]], ''):
                with self.subTest(field=field, value=value):
                    report = self.doctor.copy()
                    if value is None:
                        del report[field]
                    else:
                        report[field] = value
                    (self.root / 'doctor.json').write_text(json.dumps(report))
                    result = self.verify(calls=['--version', 'doctor'])
                    self.assertIn('Invalid doctor output', result)

    def test_scan_privacy_checks_json_escaped_roots(self):
        report = self.root / 'scan.json'
        for root in ('/tmp/plain', '/tmp/a"b', '/tmp/a\\b', '/tmp/a\tb'):
            command = ['python3', '-I', SCRIPT.with_name('release_checks.py'), 'smoke',
                       report, '0.9.0', '/other', root]
            for extra in ([{'note': f'found {root}/file'}], [{root: 'key'}], ['relative/file']):
                with self.subTest(root=root, extra=extra):
                    report.write_text(json.dumps(dict(self.scan, extra=extra)))
                    result = subprocess.run(command, text=True, capture_output=True, timeout=10)
                    if extra == ['relative/file']:
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertEqual(result.returncode, 1, result.stdout)
                        self.assertIn('local path in scan report', result.stderr)
                        self.assertNotIn(root, result.stderr)

    def test_scan_and_version_require_exact_values(self):
        self.verify(STUB_VERSION='0x8x0', calls=['--version'])
        valid = self.scan
        for change in [{'files_scanned': 0}, {'findings': []}, {'schema_version': None},
                       {'tool': {}, 'other': valid['tool']}]:
            self.scan = {**valid, **change}
            self.verify(calls=['--version', 'doctor', 'scan'])

    def test_smoke_requires_known_fixture_detections(self):
        findings = self.scan['findings']
        calls = ['--version', 'doctor', 'scan']
        for missing in ('NREA-MAP-001', 'NREA-CFG-001', 'NREA-SRC-001'):
            with self.subTest(missing=missing):
                self.scan['findings'] = [item for item in findings if item['rule_id'] != missing]
                self.verify(calls=calls)
        for extra in (None, {}, {'path': 'src/main.c', 'rule_id': [], 'severity': 'high'},
                      dict(findings[0], severity='critical')):
            with self.subTest(extra=extra):
                self.scan['findings'] = [*findings, extra]
                self.verify(calls=calls)
        self.scan['findings'] = [dict(item, path='other') for item in findings]
        self.verify(calls=calls)
        self.scan['findings'] = [dict(item, severity='info') for item in findings]
        self.verify(calls=calls)
        self.scan['findings'] = list(reversed(findings))
        self.verify(success=True, calls=calls)
        self.scan['files_scanned'] = 1
        self.verify(calls=calls)

    def test_scan_smoke_reconciles_summary_with_findings(self):
        calls = ['--version', 'doctor', 'scan']
        summary = self.scan.pop('summary')
        self.assertIn('fixture summary', self.verify(calls=calls))
        for invalid in (None, [], {}, dict(summary, critical=False), dict(summary, high=float(summary['high'])),
                        dict(summary, critical=1), dict(summary, high=summary['high'] - 1, medium=summary['medium'] + 1),
                        dict(summary, total=summary['total'] + 1)):
            with self.subTest(summary=invalid):
                self.scan['summary'] = invalid
                self.assertIn('fixture summary', self.verify(calls=calls))
        self.scan['findings'].append(dict(self.scan['findings'][0], severity='info'))
        self.scan['summary'] = dict(summary, info=summary['info'] + 1, total=summary['total'] + 1)
        self.verify(success=True, calls=calls)

    def test_scan_smoke_requires_explicit_complete_coverage(self):
        del self.scan['completeness']
        for coverage in (None, [], {}, {'complete': True}, {'complete': 1, 'skipped': []},
                         {'complete': False, 'skipped': []}, {'complete': True, 'skipped': None},
                         {'complete': True, 'skipped': [{'path': 'unreadable'}]}):
            with self.subTest(coverage=coverage):
                if coverage is not None:
                    self.scan['completeness'] = coverage
                result = self.verify(calls=['--version', 'doctor', 'scan'])
                self.assertIn('expected a complete fixture scan', result)

    def test_incomplete_policy_rejected_before_network(self):
        for option in ('--publisher-key', '--signature', '--minimum-tag', '--metadata', '--revocation-list',
                       '--revocation-public-key', '--metadata-floor'):
            for args in [(option,), (option, ''), (option, 'value'), ('--repo', option, 'value')]:
                self.verify(*args)
                self.assertEqual(self.downloads.read_text(), '')

    def signing_policy(self, signed_tag=None, expires=None):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        private = Ed25519PrivateKey.generate()
        public = self.root / 'trust anchor'
        public.write_bytes(private.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        signature = self.root / 'release.sig'
        message = subprocess.check_output([
            'python3', '-I', SCRIPT.with_name('release_checks.py'), 'statement', self.root, 'v0.9.0',
        ], timeout=10)
        expected = 'nrea-release-v1\ndolev159/Nrea\nv0.9.0\n' + ''.join(
            f'{digest((self.root / name).read_bytes())}  {name}\n'
            for name in sorted((LINUX, 'nrea-linux-aarch64', MACOS, 'nrea-macos-aarch64', WINDOWS)))
        self.assertEqual(message, expected.encode('ascii'))
        signature.write_bytes(private.sign(message))
        policy = ['--publisher-key', str(public), '--signature', str(signature), '--minimum-tag', 'v0.9.0']
        if signed_tag:
            import release_metadata as metadata

            assets = self.root / 'signed assets'
            assets.mkdir(exist_ok=True)
            for entry in self.metadata['assets']:
                name = entry['name']
                (assets / name).write_bytes((self.root / name).read_bytes())
            document = metadata.build_metadata(metadata.scan_assets(assets), signed_tag, private,
                                               '2020-01-01T00:00:00Z', expires)
            path = self.root / 'signed metadata.json'
            path.write_bytes(metadata.serialize_metadata(document))
            policy += ['--metadata', str(path)]
        return policy

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_signed_metadata_authenticates_before_smoke(self):
        both = self.signing_policy('v0.9.0')
        policy = both[:2] + both[4:]
        out = self.verify(*policy, '--version', 'latest', success=True, calls=['--version', 'doctor', 'scan'])
        self.assertIn('Signed release metadata verified for v0.9.0', out)
        self.verify(*both, '--skip-smoke', success=True)
        self.verify(*policy, '--linux-sha256', digest(b'other'))
        self.verify(*policy, '--minimum-tag', 'v0.10.0')
        self.verify(*policy[:3], 'v0.10.0', *policy[4:])
        self.assertTrue(self.downloads.read_text())
        self.verify(*policy, '--repo', 'other/repo')
        self.assertEqual(self.downloads.read_text(), '')
        self.verify(*both[:6], '--revocation-list', 'local.json')
        self.assertEqual(self.downloads.read_text(), '')
        Path(both[3]).unlink()
        self.verify(*both)
        self.verify(*policy, '--skip-smoke', success=True)
        sidecar = WINDOWS + '.sha256'
        changed = (self.root / sidecar).read_bytes().replace(b'\r\n', b'\n')
        (self.root / sidecar).write_bytes(changed)
        entry = next(item for item in self.metadata['assets'] if item['name'] == sidecar)
        entry.update(size=len(changed), digest='sha256:' + digest(changed))
        self.assertIn('asset size mismatch', self.verify(*policy))

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_signed_metadata_checks_tag_time_and_revocations(self):
        self.assertIn('tag does not match', self.verify(*self.signing_policy('v0.10.0'), '--version', 'latest'))
        expired = self.signing_policy('v0.9.0', '2020-01-02T00:00:00Z')
        self.assertIn('expired', self.verify(*expired, '--skip-smoke'))
        policy = self.signing_policy('v0.9.0')
        revoked = self.root / 'publisher policy.json'
        key_id = json.loads(Path(policy[-1]).read_bytes())['key_id']
        options = [*policy, '--revocation-list', str(revoked)]
        self.verify(*options)
        for extra in ({'revoked_tags': ['v0.9.0']}, {'revoked_key_ids': [key_id]}, {}):
            revoked.write_text(json.dumps({'schema': 'nrea-revocation-list-v1', **extra}))
            with self.subTest(field=list(extra)):
                out = self.verify(*options, '--skip-smoke', success=not extra)
                if extra:
                    self.assertIn('revoked', out)
        Path(policy[-1]).unlink()
        self.verify(*policy)

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_signed_revocations_and_read_only_floor(self):
        import release_metadata as metadata
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        policy = self.signing_policy('v0.9.0')
        authority = Ed25519PrivateKey.generate()
        public = self.root / 'revocation authority.pem'
        public.write_bytes(authority.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
        revoked = self.root / 'signed list.json'
        floor = self.root / 'accepted floor.json'
        self.verify(*policy, '--revocation-public-key', str(public))
        self.assertEqual(self.downloads.read_text(), '')
        options = [*policy, '--revocation-list', str(revoked), '--revocation-public-key', str(public),
                   '--metadata-floor', str(floor)]
        revoked.write_text(json.dumps(metadata.build_signed_revocation_list([], [], authority)))
        self.assertIn('floor file is missing', self.verify(*options))
        self.assertFalse(floor.exists())
        document = json.loads(Path(policy[-1]).read_bytes())
        metadata.record_metadata_floor(floor, {**document, 'tag': 'v0.8.0'})
        original = floor.read_bytes()
        self.verify(*options, success=True, calls=['--version', 'doctor', 'scan'])
        self.assertEqual(floor.read_bytes(), original)
        self.verify(*options, '--revocation-public-key', policy[1])
        revoked.write_text(json.dumps(metadata.build_signed_revocation_list([], ['v0.9.0'], authority)))
        self.assertIn('release tag is revoked', self.verify(*options))
        metadata.record_metadata_floor(floor, {**document, 'tag': 'v0.10.0'})
        self.assertIn('below the persisted', self.verify(*policy, '--metadata-floor', str(floor)))

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_signature_precedes_smoke_and_requires_stable_floor(self):
        policy = self.signing_policy()
        out = self.verify(*policy, success=True, calls=['--version', 'doctor', 'scan'])
        self.assertIn('Authenticated v0.9.0', out)
        self.verify(*policy[:-1], 'v0.8.99', '--version', 'latest', '--skip-smoke', success=True)
        for floor in ['v0.10.0', 'v1.0.0', 'v0.9.1', 'v0.09.0', 'v0.9.0-rc', 'v0.9.0+build']:
            self.verify(*policy[:-1], floor)
        self.verify(*policy, '--linux-sha256', digest(b'different'))
        self.verify(*policy, '--repo', 'other/repo')
        self.assertEqual(self.downloads.read_text(), '')

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_wrong_signer_and_malformed_signatures(self):
        policy = self.signing_policy()
        path = Path(policy[3])
        original = path.read_bytes()
        self.signing_policy()
        for data in [original, original[:-1], original + b'x', b'']:
            path.write_bytes(data)
            self.verify(*policy)
        path.unlink()
        self.verify(*policy)

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_rewritten_metadata_checksums_and_platform_swap_do_not_authenticate(self):
        policy = self.signing_policy()
        for replacement in [(WINDOWS, b'mac', MACOS, b'win'), (LINUX, FAKE_CLI + b'\n', MACOS, b'mac')]:
            for name, data in [replacement[:2], replacement[2:]]:
                self.metadata['assets'] = [item for item in self.metadata['assets']
                                           if item['name'] not in (name, name + '.sha256')]
                self.add_asset(name, data)
                self.add_asset(name + '.sha256', f'{digest(data)}  {name}\n'.encode())
            self.assertIn('signature mismatch', self.verify(*policy))
            self.assertIn('signature mismatch', self.verify(*policy, '--skip-smoke'))

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed mode requires cryptography')
    def test_relabelled_release_rejected(self):
        policy = self.signing_policy()
        curl = self.root / 'curl'
        for tag in ['v0.10.0', 'v0.9.0-beta', 'v0.09.0', 'v0.9.0+local']:
            curl.write_text(FAKE_CURL.replace('/v0.9.0/', '/' + tag + '/'))
            self.metadata['tag_name'] = tag
            self.verify(*policy, '--version', 'latest')

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed metadata requires cryptography')
    def metadata_policy(self, tags=None, expires='2027-01-01T00:00:00Z', name='signed-metadata.json'):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private = Ed25519PrivateKey.generate()
        public = self.root / 'metadata-public.pem'
        public.write_bytes(private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        signing_dir = self.root / 'metadata-assets'
        signing_dir.mkdir(exist_ok=True)
        for asset in (LINUX, 'nrea-linux-aarch64', WINDOWS, MACOS, 'nrea-macos-aarch64'):
            for suffix in ('', '.sha256'):
                source = self.root / (asset + suffix)
                (signing_dir / (asset + suffix)).write_bytes(source.read_bytes())
        assets = release_metadata.scan_assets(signing_dir)
        metadata = release_metadata.build_metadata(
            assets, 'v0.9.0', private, issued_utc='2026-12-01T00:00:00Z', expires_utc=expires)
        metadata_path = self.root / name
        metadata_path.write_bytes(release_metadata.serialize_metadata(metadata))
        clean = release_metadata.build_signed_revocation_list(
            [], tags or ['v1.0.0'], private,
            issued_utc='2026-12-01T00:00:00Z', expires_utc='2027-01-01T00:00:00Z')
        clean_path = self.root / 'signed-revocations.json'
        clean_path.write_text(json.dumps(clean, sort_keys=True), encoding='utf-8')
        revoked = release_metadata.build_signed_revocation_list(
            [], ['v0.9.0'], private,
            issued_utc='2026-12-01T00:00:00Z', expires_utc='2027-01-01T00:00:00Z')
        revoked_path = self.root / 'revoked-signed-revocations.json'
        revoked_path.write_text(json.dumps(revoked, sort_keys=True), encoding='utf-8')
        floor = self.root / 'metadata-floor.json'
        return {
            'private': private,
            'public': public,
            'metadata': metadata_path,
            'clean': clean_path,
            'revoked': revoked_path,
            'floor': floor,
        }

    def metadata_args(self, policy, *, revocation=None, update=True, now='2026-12-15T00:00:00Z'):
        args = ['--metadata', str(policy['metadata']), '--metadata-public-key', str(policy['public']),
                '--metadata-now', now, '--revocation-list', str(revocation or policy['clean']),
                '--revocation-public-key', str(policy['public']),
                '--metadata-floor', str(policy['floor'])]
        if update:
            args.append('--update-metadata-floor')
        return args

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed metadata requires cryptography')
    def test_signed_metadata_revocation_and_freshness_integration(self):
        policy = self.metadata_policy()
        out = self.verify(*self.metadata_args(policy), '--skip-smoke', success=True)
        self.assertIn('Signed release metadata verified for v0.9.0', out)
        self.assertTrue(policy['floor'].is_file())
        self.verify(*self.metadata_args(policy, update=False), '--skip-smoke', success=True)
        # Revoked tag fails before any smoke execution.
        out = self.verify(*self.metadata_args(policy, revocation=policy['revoked']), '--skip-smoke')
        self.assertIn('Signed release metadata verification failed', out)
        # Expired/future metadata windows fail closed.
        self.verify(*self.metadata_args(policy, update=False, now='2020-01-01T00:00:00Z'), '--skip-smoke')
        # A floor from a newer release rejects the older metadata.
        signing_dir = self.root / 'metadata-assets'
        assets = release_metadata.scan_assets(signing_dir)
        newer = release_metadata.build_metadata(
            assets, 'v1.0.0', policy['private'], issued_utc='2026-12-10T00:00:00Z', expires_utc='2027-01-01T00:00:00Z')
        release_metadata.record_metadata_floor(policy['floor'], newer)
        out = self.verify(*self.metadata_args(policy, update=False), '--skip-smoke')
        self.assertIn('below the persisted freshness floor', out)
        self.assertEqual(self.calls.read_text(), '')

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed metadata requires cryptography')
    def test_independent_signers_and_unambiguous_policy(self):
        detached = self.signing_policy()
        metadata = self.metadata_policy()
        options = self.metadata_args(metadata)
        self.verify(*detached, *options, '--skip-smoke', success=True)
        self.verify(*detached, *options, '--metadata-public-key', detached[1])
        self.verify(*detached[:2], *detached[4:], *options)
        self.assertEqual(self.downloads.read_text(), '')
        self.verify(*options, '--repo', 'other/repo')
        self.assertEqual(self.downloads.read_text(), '')

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed metadata requires cryptography')
    def test_metadata_keyring_integration(self):
        from cryptography.hazmat.primitives import serialization

        policy = self.metadata_policy()
        raw = policy['private'].public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        key_id = release_metadata.key_id_for(policy['private'].public_key())
        ring = self.root / 'metadata-keyring.json'
        ring.write_text(json.dumps({
            'schema': release_metadata.KEYRING_SCHEMA,
            'keys': [{'key_id': key_id, 'public_key': raw}],
        }, sort_keys=True), encoding='utf-8')
        args = ['--metadata', str(policy['metadata']), '--metadata-keyring', str(ring),
                '--metadata-now', '2026-12-15T00:00:00Z', '--revocation-list', str(policy['clean']),
                '--revocation-public-key', str(policy['public']), '--metadata-floor', str(policy['floor']),
                '--update-metadata-floor']
        out = self.verify(*args, '--skip-smoke', success=True)
        self.assertIn('Signed release metadata verified for v0.9.0', out)
        detached = self.signing_policy()
        self.verify(*detached, *args, '--skip-smoke', success=True)
        self.verify(*detached[:2], *detached[4:], *args, '--skip-smoke')
        self.assertEqual(self.downloads.read_text(), '')
        self.verify(*args, '--metadata-public-key', str(policy['public']), '--skip-smoke')
        self.assertEqual(self.downloads.read_text(), '')

        floor2 = self.root / 'metadata-floor-keyring-rev.json'
        keyring_rev_args = ['--metadata', str(policy['metadata']), '--metadata-keyring', str(ring),
                            '--metadata-now', '2026-12-15T00:00:00Z',
                            '--revocation-list', str(policy['clean']),
                            '--revocation-keyring', str(ring),
                            '--metadata-floor', str(floor2), '--update-metadata-floor']
        out = self.verify(*keyring_rev_args, '--skip-smoke', success=True)
        self.assertIn('Signed release metadata verified for v0.9.0', out)
        self.verify(*keyring_rev_args, '--revocation-public-key', str(policy['public']),
                    '--skip-smoke')
        self.assertEqual(self.downloads.read_text(), '')

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'signed metadata requires cryptography')
    def test_metadata_ledger_integration(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        policy = self.metadata_policy()
        ledger_key = Ed25519PrivateKey.generate()
        ledger_public = self.root / 'ledger-public.pem'
        ledger_public.write_bytes(ledger_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        ledger = self.root / 'transparency.jsonl'
        first = release_ledger.append_entry(
            ledger, policy['metadata'], ledger_key, recorded_utc='2026-12-10T00:00:00Z', create=True)
        args = ['--metadata', str(policy['metadata']), '--metadata-public-key', str(policy['public']),
                '--metadata-now', '2026-12-15T00:00:00Z', '--metadata-ledger', str(ledger),
                '--metadata-ledger-public-key', str(ledger_public),
                '--metadata-ledger-require-latest']
        startup = self.root / 'sitecustomize.py'
        startup.write_text("from pathlib import Path\nPath('startup-ran').touch()\n")
        out = self.verify(*args, '--skip-smoke', success=True, PYTHONPATH=str(self.root))
        self.assertFalse((self.root / 'startup-ran').exists(), out)
        self.assertIn('Release metadata recorded in transparency ledger for v0.9.0', out)
        checkpoint = '--metadata-ledger-expected-head'
        snapshot = ledger.read_bytes()
        self.verify(*args, checkpoint, first['entry_hash'], '--skip-smoke', success=True)
        second = release_ledger.append_entry(
            ledger, policy['metadata'], ledger_key, recorded_utc='2026-12-11T00:00:00Z')
        extended = ledger.read_bytes()
        for content, stale in [(extended, first), (snapshot, second)]:
            ledger.write_bytes(content)
            out = self.verify(*args, checkpoint, stale['entry_hash'], '--metadata-floor',
                              str(policy['floor']), '--update-metadata-floor')
            self.assertIn('Release transparency ledger verification failed', out)
            self.assertFalse(policy['floor'].exists())
        ledger.write_bytes(extended)
        for tail in [[], [''], ['A' * 64], ['a' * 63], ['a' * 64 + '\n'],
                     [first['entry_hash'], checkpoint, second['entry_hash']]]:
            with self.subTest(tail=tail):
                self.verify(*args, checkpoint, *tail)
                self.assertEqual(self.downloads.read_text(), '')
        self.verify(*args[:-1], checkpoint, second['entry_hash'], '--skip-smoke', success=True)
        other = Ed25519PrivateKey.generate()
        other_public = self.root / 'other-ledger-public.pem'
        other_public.write_bytes(other.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        bad_args = ['--metadata', str(policy['metadata']), '--metadata-public-key', str(policy['public']),
                    '--metadata-now', '2026-12-15T00:00:00Z', '--metadata-ledger', str(ledger),
                    '--metadata-ledger-public-key', str(other_public)]
        out = self.verify(*bad_args, '--skip-smoke')
        self.assertIn('Release transparency ledger verification failed', out)

        floor = policy['floor']
        update = ['--metadata-floor', str(floor), '--update-metadata-floor']
        self.verify(*bad_args, *update)
        self.assertFalse(floor.exists())
        previous = release_metadata.build_metadata(
            release_metadata.scan_assets(self.root / 'metadata-assets'), 'v0.8.0', policy['private'],
            issued_utc='2026-11-01T00:00:00Z')
        release_metadata.record_metadata_floor(floor, previous)
        original = floor.read_bytes()
        self.verify(*bad_args, *update)
        self.assertEqual(floor.read_bytes(), original)
        self.verify(*args, *update, '--skip-smoke', success=True)
        self.assertEqual(json.loads(floor.read_bytes())['tag'], 'v0.9.0')

    def test_metadata_options_require_complete_policy_before_network(self):
        for args in [('--metadata',), ('--metadata-public-key',), ('--metadata-keyring',),
                     ('--metadata-floor',), ('--update-metadata-floor',), ('--revocation-public-key',),
                     ('--metadata', 'x'), ('--metadata-keyring', 'x'),
                     ('--revocation-keyring',), ('--revocation-keyring', 'x'),
                     ('--revocation-list', 'x', '--revocation-public-key', 'y'),
                     ('--revocation-list', 'x', '--revocation-keyring', 'y'),
                     ('--revocation-list', 'x', '--revocation-public-key', 'y',
                      '--revocation-keyring', 'z'),
                     ('--metadata-ledger',), ('--metadata-ledger-public-key',),
                     ('--metadata-ledger', 'x'), ('--metadata-ledger-expected-head', 'a' * 64),
                     ('--metadata', 'x', '--metadata-public-key', 'y', '--metadata-ledger', 'z'),
                     ('--metadata', 'x', '--metadata-public-key', 'y',
                      '--metadata-ledger-public-key', 'z'),
                     ('--metadata', 'x', '--metadata-public-key', 'y',
                      '--metadata-ledger-require-latest'),
                     ('--metadata', 'x', '--metadata-public-key', 'y', '--metadata-ledger', 'z',
                      '--metadata-ledger-public-key', 'a', '--metadata-ledger-keyring', 'b'),
                     ('--metadata', 'x', '--metadata-public-key', 'y', '--metadata-keyring', 'z'),
                     ('--metadata-floor', 'x', '--update-metadata-floor')]:
            with self.subTest(args=args):
                self.verify(*args)
                self.assertEqual(self.downloads.read_text(), '')

    def test_work_dir_is_preserved(self):
        directory = self.root / 'empty work dir'
        self.verify('--work-dir', str(directory), '--skip-smoke', success=True)
        self.assertEqual(list(directory.iterdir()), [])
        (directory / 'keep').touch()
        self.verify('--work-dir', str(directory))
        self.assertTrue((directory / 'keep').exists())


if __name__ == '__main__':
    unittest.main()
