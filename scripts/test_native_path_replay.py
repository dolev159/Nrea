"""Mutation controls for the first-party ELF replay's acceptance checks."""
import json
from pathlib import Path
import unittest

from native_path_replay import check


EVIDENCE = Path(__file__).resolve().parents[1] / 'benchmarks/raw/native-demo/path-remap/stage-replay.json'


class NativePathRegression(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(EVIDENCE.read_text(encoding='utf-8'))['builds']

    def test_recorded_comparison(self):
        check(self.rows)

    def test_missing_or_duplicate_build(self):
        for invalid in (self.rows[:-1], self.rows[:-1] + self.rows[:1]):
            with self.assertRaisesRegex(ValueError, 'missing or duplicate'):
                check(invalid)

    def test_changed_paths_and_lost_controls(self):
        for index, field, value in [(0, 'object_roots', []), (1, 'exe_roots', []),
                                    (1, 'object_roots', ['agent-alpha']), (2, 'exe_roots', ['agent-bravo']),
                                    (2, 'stage_roots', []), (3, 'relative_comp_dir', False)]:
            with self.subTest(index=index, field=field):
                rows = self.rows.copy()
                rows[index] = {**rows[index], field: value}
                with self.assertRaisesRegex(ValueError, 'path exposure'):
                    check(rows)

    def test_changed_code_or_lost_debug_data(self):
        for field in ('sha256', 'object_sha256', 'text_sha256', 'line_table_rows'):
            with self.subTest(field=field):
                rows = self.rows.copy()
                rows[2] = {**rows[2], field: 0 if field == 'line_table_rows' else '0' * 64}
                with self.assertRaises(ValueError):
                    check(rows)

    def test_indistinguishable_stages(self):
        for row in self.rows:
            if row['variant'] == 'stage-west':
                row['sha256'] = self.rows[2]['sha256']
        with self.assertRaisesRegex(ValueError, 'changing the stage'):
            check(self.rows)


if __name__ == '__main__':
    unittest.main()
