from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import compare_intel_builds as builds


class CompareBuilds(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.first = root / 'cryptography-51.0.1-cp311-abi3-macosx_13_0_x86_64.whl'
        self.second = root / 'other' / self.first.name
        self.second.parent.mkdir()
        for path in (self.first, self.second):
            path.write_bytes(b'inert')

    def check(self, second, expected=False):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(builds.main([str(self.first), str(second)]), 0 if expected else 1)
        result = {'matched': expected, 'approved': False}
        if expected:
            result['wheel_sha256'] = hashlib.sha256(b'inert').hexdigest()
        self.assertEqual(json.loads(output.getvalue()), result)

    def test_matching_bytes_never_approve(self):
        self.check(self.second, True)

    def test_mismatch_empty_missing_and_oversized(self):
        with mock.patch.object(builds, 'LIMIT', 4):
            self.check(self.second)
        for raw in (b'other', b''):
            self.second.write_bytes(raw)
            self.check(self.second)
        self.second.unlink()
        self.check(self.second)

    def test_recheck_both_paths_after_the_second_snapshot(self):
        snapshot = builds.snapshot

        def change_input(path):
            result = snapshot(path)
            if path == self.second:
                before = target.stat()
                if change == 'replace':
                    replacement = target.with_name('replacement')
                    replacement.write_bytes(b'inert')
                    os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
                    replacement.replace(target)
                elif change == 'rewrite':
                    target.write_bytes(b'other')
                    os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns - 2_000_000_000))
                elif change == 'grow':
                    target.write_bytes(b'longer')
                    os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
                else:
                    target.unlink()
            return result

        for target in (self.first, self.second):
            for change in ('replace', 'rewrite', 'grow', 'remove'):
                with self.subTest(target=target, change=change), mock.patch.object(builds, 'snapshot', change_input):
                    self.first.write_bytes(b'inert')
                    self.second.write_bytes(b'inert')
                    self.check(self.second)

    def test_aliases(self):
        self.check(self.first)
        self.second.unlink()
        self.second.hardlink_to(self.first)
        self.check(self.second)

    def test_wrong_architecture_or_different_name(self):
        self.check(self.second.with_name('other.whl'))
        self.first = self.first.rename(self.first.with_name(self.first.name.replace('x86_64', 'arm64')))
        self.check(self.second.rename(self.second.with_name(self.first.name)))


if __name__ == '__main__':
    unittest.main()
