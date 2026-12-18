"""Check the boundary between offline review and staging without producing native receipts."""
import contextlib
import io
import json
from pathlib import Path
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
