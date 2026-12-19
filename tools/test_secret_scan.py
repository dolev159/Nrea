"""Regression tests for the public-repository secret scan."""
import contextlib
import io
import re
import sys
import unittest
from unittest.mock import patch

import secret_scan


class SecretScanTests(unittest.TestCase):
    def run_scan(self, *args):
        output = io.StringIO()
        with patch.object(sys, 'argv', ['secret_scan.py', *args]), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = secret_scan.main()
        return code, output.getvalue()

    def test_unknown_revision_is_not_a_clean_scan(self):
        code, output = self.run_scan('--range', 'not-a-valid-ref:..HEAD')
        self.assertEqual(code, 2)
        self.assertIn('INCOMPLETE', output)
        self.assertNotIn('not-a-valid-ref', output)
        self.assertNotIn('scan ok', output)

    def test_reject_invalid_scope_before_git(self):
        with patch.object(secret_scan, 'git_lines') as git:
            for args in (('--oops',), ('--all', 'extra'), ('--range',), ('--range', ''),
                         ('--range', '--max-count=0'), ('--rev',), ('--worktree', 'extra')):
                with self.subTest(args=args):
                    self.assertEqual(self.run_scan(*args)[0], 2)
            git.assert_not_called()

    def test_late_failure_in_either_stream_fails_closed(self):
        def broken():
            yield 'partial'
            raise RuntimeError('private diagnostic')

        for streams in [(broken(), iter([])), (iter([]), broken())]:
            with patch.object(secret_scan, 'git_lines', side_effect=streams):
                code, output = self.run_scan('--all')
                self.assertEqual(code, 2)
                self.assertNotIn('private diagnostic', output)
                self.assertNotIn('scan ok', output)

    def test_added_lines_do_not_reset_diff_headers(self):
        lines = iter(['diff --git a/a b/a', '+++ b/a', '@@ -0,0 +4,3 @@',
                      '+++ literal', '+marker', '+++ b/marker',
                      'diff --git a/b b/b', '+++ b/b', '@@ -3 +2 @@', '-marker', '+marker'])
        hits = secret_scan.scan_diff(lines, [('test', re.compile('marker'))])
        self.assertEqual(hits, ['a:5: test', 'a:6: test', 'b:2: test'])

    def test_blocked_names_and_private_values_report_only_locations(self):
        lines = iter(['+++ b/example', '@@ -0,0 +1 @@', '+fictional-marker'])
        with patch.object(secret_scan, 'git_lines', side_effect=[lines, iter(['.env', '.env'])]), \
                patch.object(secret_scan, 'private_rules', return_value=[('Private value', 'fictional-marker')]):
            code, output = self.run_scan()
        self.assertEqual(code, 1)
        self.assertNotIn('fictional-marker', output)
        self.assertIn('example:1: Private value', output)
        self.assertEqual(output.count('blocked path'), 1)

    def test_empty_range_succeeds(self):
        self.assertEqual(self.run_scan('--range', 'HEAD..HEAD')[0], 0)

    def test_rev_head_and_worktree_succeed_on_clean_tree(self):
        self.assertEqual(self.run_scan('--rev', 'HEAD')[0], 0)
        self.assertEqual(self.run_scan('--worktree')[0], 0)


if __name__ == '__main__':
    unittest.main()
