import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import check_checkout_bytes as checker


class CheckoutBytes(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.file = self.root / 'src' / 'name with spaces'
        self.file.parent.mkdir()
        self.file.write_bytes(b'abc')
        self.commit = 'a' * 40
        self.tree = b'100644 blob ' + hashlib.sha1(b'blob 3\0abc', usedforsecurity=False).hexdigest().encode()
        self.tree += b'    3\tsrc/name with spaces\0'
        self.git = self.enterContext(patch.object(subprocess, 'check_output'))
        self.prepare()

    def prepare(self, *, tree=None, after=b''):
        self.git.side_effect = [b'\n', self.commit.encode(), b'', self.tree if tree is None else tree,
                                b'\n', self.commit.encode(), after]

    def compare(self):
        return checker.compare(self.root, self.commit)

    def test_raw_bytes_with_spaces(self):
        result = self.compare()
        self.assertEqual((result['tracked_files'], result['tracked_bytes']), (1, 3))
        self.assertFalse(result['receipt_created'])
        for call in self.git.call_args_list:
            self.assertIn('--no-replace-objects', call.args[0])

    def test_clean_status_cannot_hide_mutations(self):
        for payload in (b'ABC', b'ab', b'abc\r\n'):
            self.prepare()
            self.file.write_bytes(payload)
            with self.assertRaises(ValueError):
                self.compare()

    def test_no_ignored_drift_at_end(self):
        self.prepare(after=b'!! cache')
        with self.assertRaises(ValueError):
            self.compare()

    def test_invalid_commit_never_reaches_git(self):
        for revision in ('--help', self.commit[:7], self.commit.upper()):
            with self.assertRaises(ValueError):
                checker.compare(self.root, revision)
        self.git.assert_not_called()

    def test_incomplete_tree_and_non_regular_modes(self):
        for tree in (b'', self.tree[:-1], self.tree.replace(b'100644', b'120000'),
                     self.tree.replace(b'src/', b'../'), self.tree.replace(b'src/', b'/')):
            self.prepare(tree=tree)
            with self.assertRaises(ValueError):
                self.compare()

    @unittest.skipIf(os.name == 'nt', 'symlink privileges vary')
    def test_symlink_parent_even_if_content_matches(self):
        target = self.file.parent.rename(self.root / 'alternate')
        self.file.parent.symlink_to(target, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.compare()


if __name__ == '__main__':
    unittest.main()
