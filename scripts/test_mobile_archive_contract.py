"""Compare scanner results across equivalent first-party mobile ZIP layouts."""

from collections import Counter
import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'fixtures'
CASES = (
    ('android-demo/release/nrea-android-demo.apk', 'android/scan-apk.mjs', 14, 19),
    ('ios-demo/release/nrea-ios-demo.ipa', 'ios/scan-ipa.mjs', 12, 18),
)


class StreamingBuffer(BytesIO):
    def seek(self, *args):
        raise OSError('non-seekable ZIP output')


def repack(members, method, streaming):
    output = StreamingBuffer() if streaming else BytesIO()
    with ZipFile(output, 'w') as archive:
        archive.comment = b'first-party packaging replay'
        for name, data in reversed(members):
            archive.writestr(ZipInfo(name), data, compress_type=method)
    return output.getvalue()


class MobileArchiveContract(unittest.TestCase):
    def scan(self, source, adapter, count, total):
        output = source.with_suffix('.json')
        subprocess.run(
            ['node', ROOT / 'integrations' / adapter, source, '--json', output, '--fail-on', 'none'],
            cwd=ROOT, stdout=subprocess.DEVNULL, timeout=20, check=True,
        )
        report = json.loads(output.read_bytes())
        output.unlink()
        self.assertEqual((report['archives_found'], report['archives_scanned']), (1, 1))
        self.assertFalse(report['archives_truncated'])
        archive, = report['archives']
        self.assertEqual((archive['entries_total'], archive['entries_scanned']), (count, count))
        self.assertFalse(archive['entries_truncated'])
        self.assertEqual(archive['entries_uninspected'], 0)
        self.assertEqual(archive['entries_read_errors'], 0)
        self.assertEqual(len(report['findings']), total)
        self.assertEqual(report['summary']['total'], total)
        return Counter((row['rule_id'], row['path'], row['severity'], row['category'])
                       for row in report['findings'])

    def test_layout_preserves_coverage_and_findings(self):
        inventory = json.loads((FIXTURES / 'archive-contract/nrea-manifest.json').read_bytes())
        digests = {record['path']: record['sha256'] for record in inventory['files']}
        for name, adapter, count, total in CASES:
            with self.subTest(name=name), TemporaryDirectory() as work:
                with (FIXTURES / name).open('rb') as stream:
                    original = stream.read(8193)
                self.assertLessEqual(len(original), 8192)
                self.assertEqual(hashlib.sha256(original).hexdigest(), digests[name])
                with ZipFile(BytesIO(original)) as archive:
                    self.assertEqual(len(archive.infolist()), count)
                    self.assertLessEqual(sum(item.file_size for item in archive.infolist()), 8192)
                    members = [(item.filename, archive.read(item)) for item in archive.infolist()]
                source = Path(work) / Path(name).name
                source.write_bytes(original)
                baseline = self.scan(source, adapter, count, total)
                for method in (ZIP_STORED, ZIP_DEFLATED):
                    for streaming in (False, True):
                        with self.subTest(method=method, streaming=streaming):
                            data = repack(members, method, streaming)
                            self.assertNotEqual(hashlib.sha256(data).hexdigest(), digests[name])
                            with ZipFile(BytesIO(data)) as archive:
                                self.assertEqual(archive.namelist(), [key for key, _ in reversed(members)])
                                for item, (_, payload) in zip(archive.infolist(), reversed(members), strict=True):
                                    self.assertEqual(item.compress_type, method)
                                    self.assertEqual(bool(item.flag_bits & 8), streaming)
                                    self.assertEqual(archive.read(item), payload)
                            source.write_bytes(data)
                            self.assertEqual(self.scan(source, adapter, count, total), baseline)


if __name__ == '__main__':
    unittest.main()
