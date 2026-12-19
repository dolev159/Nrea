"""Modeled sequencing only. No native programs or real receipts."""
import argparse
import contextlib
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import offline_desktop_capture as capture
import preserve_capture_build as keep


class CaptureArguments(unittest.TestCase):
    def test_conflicting_and_identical_inputs_stop_before_workspace_creation(self):
        options = {'--commit': 'a' * 40, '--wheels': 'incoming', '--out': 'private-output',
                   '--intel-lock': 'approved-lock', '--approved-sha256': 'b' * 64}
        args = ['macos', *(item for pair in options.items() for item in pair)]
        for module in (keep, capture):
            for flag, original in options.items():
                for value in (original, 'replacement'):
                    with self.subTest(module=module.__name__, flag=flag, repeated=value == original):
                        with patch.object(tempfile, 'TemporaryDirectory', side_effect=AssertionError('workspace created')):
                            with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit) as exit_code:
                                module.main([*args, f'{flag}={value}'])
                        self.assertEqual(exit_code.exception.code, 2)
                        self.assertIn(f'supply {flag} only once', errors.getvalue())
                        self.assertNotIn(original, errors.getvalue())
                        self.assertNotIn('replacement', errors.getvalue())

    def test_both_commands_parse_the_same_host_policy(self):
        for module, operation in ((keep, 'preserve'), (capture, 'collect')):
            for host in ('windows', 'macos'):
                args = [host, '--commit', 'a' * 40, '--out', 'private', '--wheels', 'offline']
                if host == 'macos':
                    args.extend(['--intel-lock', 'approved', '--approved-sha256', 'b' * 64])
                with self.subTest(host=host, operation=operation), patch.object(module, operation, return_value={}) as run:
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(module.main(args), 0)
                    parsed = run.call_args.args[0]
                    self.assertEqual(parsed.host, host)
                    self.assertEqual(parsed.commit, 'a' * 40)
                    self.assertEqual(parsed.wheels, Path('offline'))
                    self.assertEqual(parsed.out, Path('private'))
                    self.assertEqual(parsed.intel_lock, Path('approved') if host == 'macos' else None)
                    self.assertEqual(parsed.approved_sha256, 'b' * 64 if host == 'macos' else None)


class PreserveBuild(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.work = self.root / 'work'
        self.work.mkdir()
        self.args = argparse.Namespace(host='windows', commit='a' * 40, out=self.root / 'private')
        self.checkout = Mock()
        self.capture = Mock()
        self.enterContext(patch.dict(sys.modules, check_checkout_bytes=self.checkout,
                                     offline_desktop_capture=self.capture))
        self.capture.collect.side_effect = self.inert_outputs

    def inert_outputs(self, args, work):
        source = work / 'target' / 'release'
        source.mkdir(parents=True)
        (source / keep.HOSTS[args.host][0]).write_bytes(b'inert')
        (args.out / (args.host + '.json')).write_bytes(b'{"fixture": true}\n')

    def test_preserves_original_bytes_only_after_validation(self):
        with patch.object(keep, 'validate') as validate:
            result = keep.preserve(self.args, self.work)
        self.assertEqual(validate.call_args.args[-1], hashlib.sha256(b'inert').hexdigest())
        self.assertEqual((self.args.out / keep.release.WINDOWS).read_bytes(), b'inert')
        self.assertEqual((self.args.out / 'windows.json').read_bytes(), b'{"fixture": true}\n')
        self.assertEqual(result['receipt_sha256'], hashlib.sha256(b'{"fixture": true}\n').hexdigest())
        self.assertFalse(result['receipts_authenticated'])
        self.assertEqual(self.checkout.compare.call_count, 2)

    def test_intel_output_pins_the_preserved_bytes(self):
        self.args.host = 'macos'
        with patch.object(keep, 'validate'):
            result = keep.preserve(self.args, self.work)
        self.assertEqual(result['asset'], keep.release.MACOS)
        self.assertEqual(result['sha256'], hashlib.sha256((self.args.out / keep.release.MACOS).read_bytes()).hexdigest())
        self.assertEqual(result['receipt_sha256'], hashlib.sha256((self.args.out / 'macos.json').read_bytes()).hexdigest())
        self.assertFalse(result['receipts_authenticated'])

    def test_changed_export_never_yields_success(self):
        write = keep.metadata.write_exclusive
        for change in ('binary', 'json', 'extra', 'directory'):
            with self.subTest(change=change):
                self.args.out = self.root / change
                work = self.work / change
                work.mkdir()

                def modify(path, data, mode):
                    write(path, data, mode)
                    if path.suffix != '.json':
                        return
                    if change == 'binary':
                        (path.parent / keep.release.WINDOWS).write_bytes(b'other')
                    elif change == 'json':
                        path.write_bytes(data.replace(b'true', b'null'))
                    elif change == 'extra':
                        (path.parent / 'extra').touch()
                    else:
                        path.parent.rename(self.root / 'moved')
                        path.parent.mkdir()
                        (path.parent / keep.release.WINDOWS).write_bytes(b'inert')
                        path.write_bytes(data)

                with patch.object(keep, 'validate'), patch.object(keep.metadata, 'write_exclusive', modify):
                    with self.assertRaisesRegex(ValueError, 'preserved output changed'):
                        keep.preserve(self.args, work)

    def test_rejects_invalid_capture_without_export(self):
        with self.assertRaises(ValueError):
            keep.preserve(self.args, self.work)
        self.assertFalse(self.args.out.exists())

    def test_rechecks_tree_before_publishing_on_mac(self):
        self.args.host = 'macos'
        self.checkout.compare.side_effect = [None, ValueError('drift')]
        with patch.object(keep, 'validate'), self.assertRaisesRegex(ValueError, 'drift'):
            keep.preserve(self.args, self.work)
        self.assertFalse(self.args.out.exists())

    def test_existing_output_blocks_capture(self):
        self.args.out.mkdir()
        with self.assertRaises(ValueError):
            keep.preserve(self.args, self.work)
        self.capture.collect.assert_not_called()

    def test_bounds_and_open_identity(self):
        source = self.work / 'bytes'
        source.write_bytes(b'inert')
        with self.assertRaises(ValueError):
            keep.snapshot(source, 4)
        with patch('os.path.samestat', return_value=False), self.assertRaises(ValueError):
            keep.snapshot(source, 5)

    def test_strict_types_host_controls_and_digest(self):
        fields = dict(host='macos', arch='x86_64', checkout_sha256='fixture', version='test', verified=1,
                      modified_rejected=True, wrong_publisher_rejected=True, installer='test-signed')
        keep.validate(fields, 'macos', 'test', 'fixture')
        for key, value in [('verified', True), ('verified', 0), ('host', 'windows'), ('version', 'other'),
                           ('wrong_publisher_rejected', 1), ('modified_rejected', False), ('extra', 'field'),
                           ('checkout_sha256', 'different'), ('installer', 'local-checksum')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                keep.validate({**fields, key: value}, 'macos', 'test', 'fixture')


if __name__ == '__main__':
    unittest.main()
