import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from dll_contract import Rejected, contract, verify


HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / 'fixtures/native-exports-demo/release'
SOURCE = FIXTURES / 'baseline/win/native-exports-pe.dll'
EXPORTS = ['1:DemoPricingEngine', '2:ComputeQuote', '3:InternalSeatRate']


class ExportContract(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.dll = Path(work.name) / 'demo-pricing.dll'
        self.dll.write_bytes(SOURCE.read_bytes())

    def test_named_exports_are_matched_by_ordinal(self):
        self.assertEqual(verify(self.dll, 'x64', EXPORTS[::-1]),
                         {'ok': True, 'machine': 'x64', 'exports': 3})
        with self.assertRaisesRegex(Rejected, 'export_mismatch'):
            verify(self.dll, 'x64', [EXPORTS[0], '2:InternalSeatRate', '3:ComputeQuote'])
        with self.assertRaisesRegex(Rejected, 'export_count'):
            verify(self.dll, 'x64', EXPORTS[:2])
        with self.assertRaisesRegex(Rejected, 'ordinal_base'):
            verify(self.dll, 'x64', ['2:a', '3:b', '4:c'])

    def test_reject_wrong_image(self):
        with self.assertRaisesRegex(Rejected, 'machine_mismatch'):
            verify(self.dll, 'arm64', EXPORTS)
        with self.assertRaisesRegex(Rejected, 'library_name'):
            verify(SOURCE, 'x64', EXPORTS)

    def test_reject_ambiguous_or_invalid_contract(self):
        for records in ([], ['1:a', '1:b'], ['1:a', '2:a'], ['1:a', '3:b'], ['1:'], ['0:a'],
                        ['65536:a'], ['1:a:b'], ['1:é'], ['1:0'], ['1:' + 'x' * 256]):
            with self.subTest(records=records), self.assertRaises(Rejected):
                contract(records)

    def test_cli_rejects_incomplete_inputs_without_exporting_names(self):
        for path in (FIXTURES / 'corrupt/native-exports-bad-export.dll',
                     FIXTURES / 'stripped/win/native-exports-clean.dll', self.dll):
            if path == self.dll:
                path.write_bytes(b'MZ')
            result = subprocess.run([sys.executable, HERE / 'dll_contract.py', path,
                                     '--machine', 'x64', '--export', '1:Example'],
                                    timeout=10, text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, '')
            report = json.loads(result.stdout)
            self.assertFalse(report['ok'])
            self.assertRegex(report['reason'], '^[a-z_]+$')
            self.assertEqual(set(report), {'ok', 'reason'})


if __name__ == '__main__':
    unittest.main()
