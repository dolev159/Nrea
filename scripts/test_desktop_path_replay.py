"""Negative controls for cross-linked desktop fixture evidence."""
import json
from pathlib import Path
import unittest

from desktop_path_replay import WINDOWS, check, describe


EVIDENCE = Path(__file__).resolve().parents[1] / 'benchmarks/raw/native-demo/path-remap/desktop.json'


class DesktopReplay(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(EVIDENCE.read_text(encoding='utf-8'))['builds']

    def test_recorded_matrix(self):
        check(self.rows)

    def test_missing_or_duplicate_control(self):
        for rows in (self.rows[:-1], self.rows[:-1] + self.rows[:1]):
            with self.assertRaisesRegex(ValueError, 'missing or duplicate'):
                check(rows)

    def test_changed_code_in_any_target(self):
        for index, row in enumerate(self.rows):
            changed = self.rows.copy()
            changed[index] = {**row, 'text_sha256': '0' * 64}
            with self.assertRaisesRegex(ValueError, 'code section'):
                check(changed)

    def test_lost_control_or_reintroduced_path(self):
        for index, row in enumerate(self.rows):
            for field in ('object', 'binary', 'pdb'):
                if field not in row:
                    continue
                with self.subTest(index=index, field=field):
                    changed = self.rows.copy()
                    paths = [] if row[field]['roots'] else [row['source']]
                    changed[index] = {**row, field: {**row[field], 'roots': paths}}
                    with self.assertRaisesRegex(ValueError, 'path exposure'):
                        check(changed)

    def test_missing_pdb_is_not_clean(self):
        row = next(item for item in self.rows if item['target'] == WINDOWS)
        del row['pdb']
        with self.assertRaisesRegex(ValueError, 'pdb'):
            check(self.rows)

    def test_byte_probe_distinguishes_source_and_stage(self):
        roots = [Path('/synthetic/agent-alpha'), Path('/synthetic/stage')]
        data = b'\0/synthetic/stage/quote.c\0/synthetic/agent-alpha\0'
        self.assertEqual(describe(data, roots)['roots'], ['agent-alpha', 'stage'])
        self.assertEqual(describe(b'agent-alpha/quote.c', roots)['roots'], [])


if __name__ == '__main__':
    unittest.main()
