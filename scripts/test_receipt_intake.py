"""Check the boundary between offline review and staging without producing native receipts."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

import receipt_attempt
import receipt_intake as gate
import receipt_jobs
import stage_receipt_pair


class ApprovalOptions(unittest.TestCase):
    def test_attempt_pins_are_canonical_before_reading_exports(self):
        for module, paths in (
            (receipt_jobs, ['jobs']),
            (receipt_attempt, ['run', 'artifacts']),
            (gate, ['exports', '--out', 'pair', '--windows-sha256', 'b' * 64, '--macos-sha256', 'c' * 64]),
        ):
            for flag in ('--run-id', '--attempt'):
                for value in ('0', '-1', '+2', '01', '1_23', ' 2', '2\n', '１２', '1' * 33, 'private'):
                    options = {'--commit': 'a' * 40, '--run-id': '123', '--attempt': '2', flag: value}
                    args = paths + [f'{key}={item}' for key, item in options.items()]
                    with self.subTest(command=module.__name__, flag=flag, value=value), \
                            patch.object(module.metadata, 'load_json_object') as load, \
                            contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as exit_code:
                        module.main(args)
                    self.assertEqual(exit_code.exception.code, 2)
                    self.assertIn('positive decimal', error.getvalue())
                    self.assertNotIn('private', error.getvalue())
                    load.assert_not_called()

    def test_no_last_value_wins_before_export_or_archive_access(self):
        identity = {'--commit': 'a' * 40, '--run-id': '123', '--attempt': '9876'}
        hashes = {'--windows-sha256': 'b' * 64, '--macos-sha256': 'c' * 64}
        for module, paths, options in (
            (receipt_jobs, ['jobs'], identity),
            (receipt_attempt, ['run', 'artifacts'], identity),
            (gate, ['exports'], {**identity, **hashes, '--out': 'private-output'}),
            (stage_receipt_pair, [], {**hashes, '--windows': 'win.zip', '--macos': 'mac.zip', '--out': 'private-output'}),
        ):
            args = paths + [value for pair in options.items() for value in pair]
            for flag, original in options.items():
                for value in (original, '999'):
                    with self.subTest(command=module.__name__, flag=flag, value=value):
                        with contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as exit_code:
                            module.main([*args, f'{flag}={value}'])
                        self.assertEqual(exit_code.exception.code, 2)
                        self.assertIn(f'supply {flag} only once', error.getvalue())
                        self.assertNotIn(original, error.getvalue())


class OfflineReplay(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.output = self.root / 'pair'
        commit = 'ab' * 20
        repository = dict(id=1499273379, full_name='dolev159/Nrea')
        self.run_export = dict(id=123, run_attempt=2, head_sha=commit, event='workflow_dispatch',
                               repository=repository, head_repository=repository,
                               path='.github/workflows/desktop-receipts.yml',
                               status='completed', conclusion='success', private='export-only')
        self.command = [sys.executable, '-I', '-B', str(Path(gate.__file__).resolve()), '.',
                        '--out', 'pair', '--commit', commit, '--run-id', '123', '--attempt', '2']
        self.jobs, self.items, self.payloads = [], [], {}
        for host, runner, number in [('windows', 'windows-2025', 81), ('macos', 'macos-15-intel', 37)]:
            steps = [dict(number=index, name=name, status='completed', conclusion='success')
                     for index, name in enumerate(receipt_jobs.STEPS, 1)]
            job_id = number + 100
            self.jobs.append(dict(id=job_id, run_id=123, run_attempt=2, head_sha=commit,
                                  workflow_name='Desktop receipt collection', labels=[runner],
                                  html_url=f'https://github.com/dolev159/Nrea/actions/runs/123/job/{job_id}',
                                  status='completed', conclusion='success', steps=steps))
            self.payloads[host] = (json.dumps({'host': host, 'fixture': 'synthetic-only'}) + '\r\n').encode()
            archive = self.root / f'{number}.zip'
            with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as package:
                package.writestr(host + '.json', self.payloads[host])
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.command.extend(['--' + host + '-sha256', digest])
            self.items.append(dict(id=number, name=f'native-{host}-{commit}-123-2', expired=False,
                                   digest='sha256:' + digest,
                                   workflow_run=dict(id=123, head_sha=commit, repository_id=repository['id'],
                                                     head_repository_id=repository['id'])))

    def replay(self):
        for name, data in [('run', self.run_export), ('jobs', dict(total_count=2, jobs=self.jobs)),
                           ('artifacts', dict(total_count=2, artifacts=self.items[::-1]))]:
            (self.root / (name + '.json')).write_text(json.dumps(data), encoding='utf-8')
        result = subprocess.run(self.command, cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertNotIn('export-only', result.stdout + result.stderr)
        self.assertNotIn('synthetic-only', result.stdout + result.stderr)
        return result

    def reject(self):
        result = self.replay()
        self.assertEqual(result.returncode, 1)
        self.assertIn('Intake failed', result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertFalse(self.output.exists())

    def test_isolated_cli_stages_exact_bytes_without_authentication(self):
        result = self.replay()
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(result.stdout)
        self.assertTrue(record['staged'])
        self.assertFalse(record['receipts_authenticated'])
        self.assertFalse(record['release_verified'])
        for host, item, job in zip(('windows', 'macos'), self.items, self.jobs):
            self.assertEqual(record['jobs'][host]['job_url'], job['html_url'])
            self.assertEqual(record['artifacts'][host], {'id': item['id'], 'digest': item['digest']})
            self.assertEqual((self.output / (host + '.json')).read_bytes(), self.payloads[host])
            self.assertEqual(record['receipt_sha256'][host], hashlib.sha256(self.payloads[host]).hexdigest())

    def test_other_attempt_cannot_supply_run_job_or_artifact(self):
        for export in (self.run_export, *self.jobs):
            with patch.dict(export, run_attempt=1):
                self.reject()
        for item in self.items:
            with patch.dict(item, name=item['name'][:-1] + '1'):
                self.reject()

    def test_changed_archive_or_listing_cannot_override_upload_pin(self):
        for item in self.items:
            path = self.root / f"{item['id']}.zip"
            original = path.read_bytes()
            path.write_bytes(original + b'changed')
            self.reject()
            with patch.dict(item, digest='sha256:' + hashlib.sha256(path.read_bytes()).hexdigest()):
                self.reject()
            path.write_bytes(original)
class IsolatedReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for name in ('release_metadata', 'receipt_options', 'prepare_release_assets'):
            (self.root / (name + '.py')).write_text('raise RuntimeError("untrusted import")')

    def invoke(self, script, *args, status=0):
        result = subprocess.run([sys.executable, '-I', gate.HERE / (script + '.py'), *args],
                                cwd=self.root, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, status, result.stderr)
        return result.stdout

    def test_signed_checker_starts_outside_checkout(self):
        self.assertIn('--signed-desktop-pair', self.invoke('check_native_receipts', '--help'))

    def test_modeled_exports_through_original_zip_handoff(self):
        commit = 'a' * 40
        pins = ['--commit', commit, '--run-id', '123', '--attempt', '2']
        repo = dict(id=receipt_attempt.REPO_ID, full_name=receipt_attempt.REPO)
        success = dict(status='completed', conclusion='success')
        run = dict(id=123, run_attempt=2, head_sha=commit, path=receipt_attempt.WORKFLOW,
                   repository=repo, head_repository=repo, event='workflow_dispatch', **success)
        jobs, artifacts, hashes, archives = [], [], [], []
        records = {}
        for number, (runner, host) in enumerate(receipt_jobs.RUNNERS.items(), 1):
            steps = [dict(number=index, name=name, **success) for index, name in enumerate(receipt_jobs.STEPS, 1)]
            jobs.append(dict(id=number, run_id=123, run_attempt=2, head_sha=commit, steps=steps,
                             workflow_name='Desktop receipt collection', labels=[runner],
                             html_url=f'https://github.com/dolev159/Nrea/actions/runs/123/job/{number}', **success))
            archive = self.root / f'{number}.zip'
            records[host] = json.dumps({'host': host, 'fixture': True}, indent=2).encode() + b'\n'
            with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as package:
                package.writestr(host + '.json', records[host])
            digest = 'sha256:' + hashlib.sha256(archive.read_bytes()).hexdigest()
            parent = dict(id=123, head_sha=commit, repository_id=repo['id'], head_repository_id=repo['id'])
            artifacts.append(dict(id=number, name=f'native-{host}-{commit}-123-2', expired=False,
                                  workflow_run=parent, digest=digest))
            hashes.extend(['--' + host + '-sha256', digest])
            archives.extend(['--' + host, archive.name])
        for name, export in [('run', run), ('jobs', dict(total_count=2, jobs=jobs)),
                             ('artifacts', dict(total_count=2, artifacts=artifacts))]:
            (self.root / (name + '.json')).write_text(json.dumps(export), encoding='utf-8')
        reviewed = json.loads(self.invoke('receipt_jobs', 'jobs.json', *pins))
        selected = json.loads(self.invoke('receipt_attempt', 'run.json', 'artifacts.json', *pins))
        staged = json.loads(self.invoke('stage_receipt_pair', *archives, *hashes, '--out', 'manual'))
        result = json.loads(self.invoke('receipt_intake', '.', *pins, *hashes, '--out', 'pair'))
        self.assertEqual(result['jobs'], reviewed['jobs'])
        self.assertEqual(result['artifacts'], selected['artifacts'])
        self.assertEqual(result['receipt_sha256'], staged['receipt_sha256'])
        self.assertFalse(result['receipts_authenticated'])
        self.assertFalse(result['release_verified'])
        for host, raw in records.items():
            self.assertEqual(result['receipt_sha256'][host], hashlib.sha256(raw).hexdigest())
            for folder in ('manual', 'pair'):
                self.assertEqual((self.root / folder / (host + '.json')).read_bytes(), raw)
        archive.write_bytes(b'changed after review')
        self.assertEqual(self.invoke('receipt_intake', '.', *pins, *hashes, '--out', 'bad', status=1), '')
        self.assertFalse((self.root / 'bad').exists())


class Intake(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.root / 'pair'
        self.args = [str(self.root), '--out', str(self.output), '--commit', 'a' * 40,
                     '--run-id', '123', '--attempt', '2',
                     '--windows-sha256', 'b' * 64, '--macos-sha256', 'sha256:' + 'c' * 64]
        self.helpers = {name: Mock() for name in ('receipt_attempt', 'receipt_jobs', 'stage_receipt_pair')}
        self.enterContext(patch.dict(sys.modules, self.helpers))
        self.enterContext(patch.object(gate, 'HERE', self.root))
        for name in self.helpers:
            (self.root / (name + '.py')).touch()
        for name in ('run', 'jobs', 'artifacts'):
            (self.root / (name + '.json')).write_text(json.dumps({'private': name}))
        self.review = self.helpers['receipt_jobs'].review
        self.select = self.helpers['receipt_attempt'].select
        self.stage = self.helpers['stage_receipt_pair'].stage
        self.review.return_value = {'jobs': {}}
        self.select.return_value = {'artifacts': {'macos': {'id': 73, 'digest': 'sha256:' + 'c' * 64},
                                                   'windows': {'id': 29, 'digest': 'sha256:' + 'b' * 64}}}
        self.stage.return_value = {}
        self.stdout = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def reject(self):
        self.assertEqual(gate.main(self.args), 1)
        self.assertEqual(self.stdout.getvalue(), '')
        self.assertNotIn('private', self.stderr.getvalue())
        self.assertFalse(self.output.exists())

    def test_common_pins_and_id_based_mapping(self):
        self.assertEqual(gate.main(self.args), 0)
        pins = ('a' * 40, 123, 2)
        self.review.assert_called_once_with({'private': 'jobs'}, *pins)
        self.select.assert_called_once_with({'private': 'run'}, {'private': 'artifacts'}, *pins)
        self.stage.assert_called_once_with({'windows': (self.root / '29.zip', 'sha256:' + 'b' * 64),
                                            'macos': (self.root / '73.zip', 'sha256:' + 'c' * 64)}, self.output)
        result = json.loads(self.stdout.getvalue())
        self.assertTrue(result['staged'])
        self.assertFalse(result['receipts_authenticated'])
        self.assertFalse(result['release_verified'])
        self.assertNotIn('private', self.stdout.getvalue())

    def test_missing_sibling_does_not_use_installed_module(self):
        (self.root / 'receipt_jobs.py').unlink()
        self.reject()
        self.assertIn('Integrate', self.stderr.getvalue())
        self.review.assert_not_called()

    def test_duplicate_export_fields_fail_before_review(self):
        (self.root / 'jobs.json').write_bytes(b'{"private":1,"private":2}')
        self.reject()
        self.review.assert_not_called()

    def test_failed_job_or_selection_never_stages(self):
        for helper in (self.review, self.select):
            with self.subTest(helper=helper), patch.object(helper, 'side_effect', ValueError('private')):
                self.reject()
                self.stage.assert_not_called()

    def test_swapped_or_changed_upload_pins_never_stage(self):
        for windows, macos in [('c' * 64, 'b' * 64), ('d' * 64, 'c' * 64), ('b' * 64, 'd' * 64)]:
            with self.subTest(windows=windows, macos=macos):
                self.args[-3], self.args[-1] = windows, macos
                self.reject()
                self.stage.assert_not_called()

    def test_malformed_pin_rejected_even_if_export_agrees(self):
        for value in ('', 'z' * 64, 'a' * 63, 'a' * 64 + ' '):
            self.args[-1] = value
            self.select.return_value['artifacts']['macos']['digest'] = 'sha256:' + value
            self.reject()
            self.stage.assert_not_called()

    def test_all_exports_must_be_bounded_strict_objects_before_review(self):
        for name in ('run', 'jobs', 'artifacts'):
            path = self.root / (name + '.json')
            original = path.read_bytes()
            for data in (b'[]', b'\xef\xbb\xbf{}', b'{"private":NaN}', b'{"nested":{"id":1,"id":2}}',
                         original.ljust(gate.MAX_EXPORT + 1, b' ')):
                with self.subTest(export=name, size=len(data)):
                    path.write_bytes(data)
                    self.reject()
                    self.review.assert_not_called()
                    self.select.assert_not_called()
                    self.stage.assert_not_called()
            path.write_bytes(original)

    def test_exact_export_limits_keep_review_and_archive_digests_separate(self):
        for name in ('run', 'jobs', 'artifacts'):
            path = self.root / (name + '.json')
            path.write_bytes(path.read_bytes().ljust(gate.MAX_EXPORT, b' '))
        self.review.return_value = {'jobs': {'windows': 71, 'macos': 72}}
        self.stage.return_value = {'windows': 'd' * 64, 'macos': 'e' * 64}
        self.assertEqual(gate.main(self.args), 0)
        result = json.loads(self.stdout.getvalue())
        self.assertEqual(result['jobs'], self.review.return_value['jobs'])
        self.assertEqual(result['artifacts'], self.select.return_value['artifacts'])
        self.assertEqual(result['receipt_sha256'], self.stage.return_value)
        self.assertFalse(result['receipts_authenticated'])
        self.assertFalse(result['release_verified'])

    def test_zip_failure_never_prints_selection(self):
        self.stage.side_effect = zipfile.BadZipFile('private')
        self.reject()


if __name__ == '__main__':
    unittest.main()
