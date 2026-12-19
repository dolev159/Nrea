import contextlib
import io
import json
import unittest
from unittest import mock

import offline_release_evidence as runner


class EvidenceTests(unittest.TestCase):
    def replay(self, modules):
        output = io.StringIO()
        with mock.patch.object(runner, 'SUITES', dict.fromkeys(modules, 'fixture')):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                status = runner.main()
        return status, json.loads(output.getvalue())

    def test_release_and_checkout_coverage(self):
        required = {'test_release_metadata', 'test_release_workflow', 'test_release_ledger',
                    'test_release_provenance', 'test_native_checkout', 'test_install_signed',
                    'test_signed_desktop', 'test_verify_release', 'test_receipt_attempt',
                    'test_receipt_jobs', 'test_stage_receipt_pair', 'test_receipt_intake'}
        self.assertIn('not native receipts', runner.SUITES['test_receipt_intake'])
        self.assertTrue(required.issubset(runner.SUITES))
        self.assertIn('not native receipts', runner.SUITES['test_native_checkout'])

    def test_summary_identifies_every_incomplete_suite_in_order(self):
        modules = [__name__ + '.' + name for name in ('empty', 'passing', 'skipped', 'failing', 'errored')]
        status, report = self.replay(modules)
        self.assertEqual(status, 1)
        self.assertEqual(report['incomplete_suites'], [modules[0], *modules[2:]])
        self.assertEqual(report['ran'], 4)
        for field in ('skipped', 'failures', 'errors'):
            self.assertEqual(report[field], 1)

    def test_summary_keeps_expected_failures_and_unexpected_successes_incomplete(self):
        modules = [__name__ + '.expectations']
        status, report = self.replay(modules)
        self.assertEqual(status, 1)
        self.assertEqual(report['incomplete_suites'], modules)
        self.assertEqual(report['suites'][0]['expected_failures'], 1)
        self.assertEqual(report['suites'][0]['unexpected_successes'], 1)

    def test_success_keeps_stdout_machine_readable(self):
        status, report = self.replay([__name__ + '.passing'])
        self.assertEqual(status, 0)
        self.assertTrue(report['complete'])
        self.assertEqual(report['ran'], 1)
        self.assertNotIn('fixture noise', str(report))

    def test_failed_suite_does_not_hide_later_results(self):
        status, report = self.replay([__name__ + '.failing', __name__ + '.passing'])
        self.assertEqual(status, 1)
        self.assertEqual(report['suites'][0]['failures'], 1)
        self.assertTrue(report['suites'][1]['complete'])

    def test_missing_module_is_an_error(self):
        status, report = self.replay(['missing_nrea_fixture_module'])
        self.assertEqual(status, 1)
        self.assertEqual(report['suites'][0]['errors'], 1)

    def test_empty_or_skipped_is_incomplete(self):
        for modules in ([], [__name__ + '.empty'], [__name__ + '.skipped']):
            with self.subTest(modules=modules):
                status, report = self.replay(modules)
                self.assertEqual(status, 1)
                self.assertFalse(report['complete'])


def passing():
    return unittest.FunctionTestCase(lambda: print('fixture noise'))


def failing():
    def fail():
        raise AssertionError('fixture')
    return unittest.FunctionTestCase(fail)


def skipped():
    def skip():
        raise unittest.SkipTest('fixture')
    return unittest.FunctionTestCase(skip)


def errored():
    def error():
        raise RuntimeError('fixture')
    return unittest.FunctionTestCase(error)


def expectations():
    class Cases(unittest.TestCase):
        @unittest.expectedFailure
        def test_expected(self):
            self.fail('fixture')

        @unittest.expectedFailure
        def test_unexpected(self):
            self.assertTrue(True)

    return unittest.defaultTestLoader.loadTestsFromTestCase(Cases)


def empty():
    return unittest.TestSuite()


if __name__ == '__main__':
    unittest.main()
