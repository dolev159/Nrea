import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import desktop_preflight as preflight


class Preflight(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_architecture_rejection_before_creating_files(self):
        with mock.patch.object(preflight.native_checkout, 'check_host', side_effect=RuntimeError('private')), \
                mock.patch.object(tempfile, 'TemporaryDirectory') as temp, \
                contextlib.redirect_stderr(io.StringIO()) as error:
            self.assertEqual(preflight.main(['macos']), 1)
            temp.assert_not_called()
            self.assertNotIn('private', error.getvalue())

    def test_crypto_failures_stop_before_files_and_hide_backend_details(self):
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        for failure in (UnsupportedAlgorithm, InvalidSignature):
            with self.subTest(failure=failure), mock.patch.object(preflight.native_checkout, 'check_host'), \
                    mock.patch.object(Ed25519PrivateKey, 'generate') as generate, \
                    mock.patch.object(tempfile, 'TemporaryDirectory') as temp, \
                    contextlib.redirect_stderr(io.StringIO()) as error:
                if failure is UnsupportedAlgorithm:
                    generate.side_effect = failure('private')
                else:
                    generate.return_value.public_key.return_value.verify.side_effect = failure('private')
                self.assertEqual(preflight.main(['windows']), 1)
                temp.assert_not_called()
                self.assertIn('Ed25519 dependency', error.getvalue())
                self.assertNotIn('private', error.getvalue())

    def test_windows_probe_orders_controls_and_cleans_up(self):
        with mock.patch.object(preflight.installer, 'check_windows_acl') as acl, \
                mock.patch.object(preflight.installer, 'check_download_mark', side_effect=[
                    None, preflight.installer.DownloadMarkedError('marked')]) as inspect, \
                mock.patch.object(preflight, 'mark_fixture') as mark:
            preflight.probe(self.root, True)
            self.assertEqual(acl.call_count, 3)
            fixture = inspect.call_args_list[0].args[0]
            mark.assert_called_once_with(fixture, True)
            self.assertEqual(inspect.call_args_list, [mock.call(fixture)] * 2)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_missing_or_unrelated_rejection_cannot_pass(self):
        for outcomes in ([None, None], [None, ValueError('other')], [PermissionError('acl')]):
            with self.subTest(outcomes=outcomes), mock.patch.object(preflight.installer, 'check_windows_acl'), \
                    mock.patch.object(preflight.installer, 'check_download_mark', side_effect=outcomes), \
                    mock.patch.object(preflight, 'mark_fixture'), self.assertRaises((RuntimeError, ValueError, OSError)):
                preflight.probe(self.root, True)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_quarantine_requires_readback(self):
        for names in (b'', b'com.apple.quarantine.other\n'):
            with mock.patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, names)), \
                    self.assertRaisesRegex(RuntimeError, 'readback'):
                preflight.mark_fixture(self.root / 'fixture', False)

    def test_macos_inspection_error_is_not_positive_detection(self):
        with mock.patch.object(preflight.sys, 'platform', 'darwin'), \
                mock.patch.object(subprocess, 'run') as run:
            run.return_value = subprocess.CompletedProcess([], 1, b'com.apple.quarantine\n')
            with self.assertRaises(ValueError) as failure:
                preflight.installer.check_download_mark(self.root)
            self.assertNotIsInstance(failure.exception, preflight.installer.DownloadMarkedError)
            run.return_value = subprocess.CompletedProcess([], 0, b'com.apple.quarantine\n')
            with self.assertRaises(preflight.installer.DownloadMarkedError):
                preflight.installer.check_download_mark(self.root)

    def test_no_receipt_or_installation_claim(self):
        with mock.patch.object(preflight.native_checkout, 'check_host'), mock.patch.object(preflight, 'probe') as probe, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(preflight.main(['macos']), 0)
            self.assertFalse(probe.call_args.args[0].exists())
            result = json.loads(output.getvalue())
            self.assertFalse(result['receipt_created'])
            self.assertFalse(result['installation_tested'])


if __name__ == '__main__':
    unittest.main()
