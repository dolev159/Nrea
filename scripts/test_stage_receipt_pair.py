"""Transport-only tests with incomplete JSON markers, never native execution evidence."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest import mock
import zipfile

import stage_receipt_pair as transport


class StagingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.root / 'pair'
        self.inputs = {}
        self.markers = {}
        for host in transport.HOSTS:
            self.markers[host] = json.dumps({'host': host, 'transport_test': True}, indent=2).encode() + b'\r\n'
            self.pack(host, host + '.json', self.markers[host])

    def pack(self, host, name, data, extra=False, compression=zipfile.ZIP_DEFLATED):
        path = self.root / (host + '.zip')
        with zipfile.ZipFile(path, 'w', compression=compression) as archive:
            archive.writestr(name, data)
            if extra:
                archive.writestr('extra', b'')
        self.inputs[host] = path, 'sha256:' + hashlib.sha256(path.read_bytes()).hexdigest()

    def denied(self):
        with self.assertRaises((OSError, ValueError, zipfile.BadZipFile)):
            transport.stage(self.inputs, self.output)
        self.assertFalse(self.output.exists())

    def test_cli_preserves_bytes_and_separates_trust(self):
        self.pack('macos', 'macos.json', self.markers['macos'], compression=zipfile.ZIP_STORED)
        args = ['--out', str(self.output)]
        for host, (path, digest) in self.inputs.items():
            args.extend(['--' + host, str(path), '--' + host + '-sha256', digest])
        with redirect_stdout(io.StringIO()) as result:
            self.assertEqual(transport.main(args), 0)
        report = json.loads(result.getvalue())
        self.assertTrue(report['staged'])
        self.assertFalse(report['release_verified'])
        self.assertFalse(report['receipts_authenticated'])
        for host, data in self.markers.items():
            self.assertEqual((self.output / (host + '.json')).read_bytes(), data)
            self.assertEqual(report['receipt_sha256'][host], hashlib.sha256(data).hexdigest())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(transport.main(args), 1)
        self.assertEqual((self.output / 'windows.json').read_bytes(), self.markers['windows'])

    def test_both_digests_required_before_parsing(self):
        for digest in ('', '0' * 64, self.inputs['windows'][1]):
            self.inputs['macos'] = self.inputs['macos'][0], digest
            with self.subTest(pin=digest[:4]), mock.patch.object(transport, 'receipt_bytes') as parser:
                self.denied()
                parser.assert_not_called()

    def test_wrong_member_extra_entry_and_symlink(self):
        link = zipfile.ZipInfo('macos.json')
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for name, extra in [('macos.json', True), ('nested/macos.json', False), ('../macos.json', False),
                            ('windows.json', False), (link, False)]:
            with self.subTest(name=name):
                self.pack('macos', name, self.markers['macos'], extra)
                self.denied()
        self.assertFalse((self.root / 'macos.json').exists())

    def test_ambiguous_malformed_or_oversize_document(self):
        for data in (b'{"host":"windows"}', b'{"host":"macos","host":"macos"}', b'[]', b'\xff',
                     self.markers['macos'].ljust(transport.MAX_RECEIPT + 1, b' ')):
            with self.subTest(size=len(data)):
                self.pack('macos', 'macos.json', data)
                self.denied()

    def test_declared_prefix_cannot_hide_more_receipt_bytes(self):
        marker = self.markers['macos']
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(method=method):
                self.output = self.root / f'pair-{method}'
                self.pack('macos', 'macos.json', marker + b' ' * transport.MAX_RECEIPT, compression=method)
                path, _ = self.inputs['macos']
                raw = bytearray(path.read_bytes())
                central = raw.index(b'PK\x01\x02')
                for offset in (14, central + 16):
                    struct.pack_into('<I', raw, offset, zipfile.crc32(marker))
                    struct.pack_into('<I', raw, offset + 8, len(marker))
                path.write_bytes(raw)
                self.inputs['macos'] = path, hashlib.sha256(raw).hexdigest()
                self.denied()

    def test_conflicting_local_header_rejected(self):
        path, _ = self.inputs['macos']
        original = path.read_bytes()
        for offset, value in ((6, 1), (8, zipfile.ZIP_STORED)):
            with self.subTest(offset=offset):
                raw = bytearray(original)
                struct.pack_into('<H', raw, offset, value)
                path.write_bytes(raw)
                self.inputs['macos'] = path, hashlib.sha256(raw).hexdigest()
                self.denied()

    def test_streamed_upload_with_data_descriptor(self):
        class Upload(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation('stream')

        upload = Upload()
        with zipfile.ZipFile(upload, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('windows.json', self.markers['windows'])
        raw = upload.getvalue()
        self.assertTrue(raw[6] & 8)
        self.assertEqual(transport.receipt_bytes(raw, 'windows'), self.markers['windows'])

    def test_incomplete_deflate_stream_is_not_a_receipt(self):
        path, _ = self.inputs['macos']
        raw = bytearray(path.read_bytes())
        central = raw.index(b'PK\x01\x02')
        size, = struct.unpack_from('<I', raw, 18)
        for offset in (18, central + 20):
            struct.pack_into('<I', raw, offset, size - 1)
        path.write_bytes(raw)
        self.inputs['macos'] = path, hashlib.sha256(raw).hexdigest()
        self.denied()

    def test_corrupt_or_oversized_archive(self):
        path = self.inputs['macos'][0]
        for data in (b'not a zip', bytes(transport.MAX_ARCHIVE + 1)):
            path.write_bytes(data)
            self.inputs['macos'] = path, hashlib.sha256(data).hexdigest()
            self.denied()

    def test_exact_receipt_limit_and_uppercase_bare_pins_preserve_padding(self):
        for host, marker in self.markers.items():
            self.pack(host, host + '.json', marker.ljust(transport.MAX_RECEIPT, b' '))
            path, digest = self.inputs[host]
            self.inputs[host] = path, digest.removeprefix('sha256:').upper()
        digests = transport.stage(self.inputs, self.output)
        for host, marker in self.markers.items():
            expected = marker.ljust(transport.MAX_RECEIPT, b' ')
            self.assertEqual((self.output / (host + '.json')).read_bytes(), expected)
            self.assertEqual(digests[host], hashlib.sha256(expected).hexdigest())

    def test_replacement_after_stat_rejected_even_with_identical_bytes(self):
        path, _ = self.inputs['macos']
        replacement = self.root / 'replacement.zip'
        replacement.write_bytes(path.read_bytes())
        inspect = transport.metadata.regular_file_info

        def replace_after_stat(candidate, label):
            info = inspect(candidate, label)
            if candidate == path:
                replacement.replace(path)
            return info

        with mock.patch.object(transport.metadata, 'regular_file_info', side_effect=replace_after_stat):
            with self.assertRaisesRegex(ValueError, 'artifact changed before open'):
                transport.stage(self.inputs, self.output)
        self.assertFalse(self.output.exists())

    def test_archive_replaced_after_read_never_stages_original_bytes(self):
        path, _ = self.inputs['macos']
        replacement = self.root / 'replacement.zip'
        replacement.write_bytes(path.read_bytes())
        fdopen = transport.os.fdopen

        @contextmanager
        def replace_on_close(descriptor, mode):
            with fdopen(descriptor, mode) as stream:
                selected = transport.os.path.samestat(path.stat(), transport.os.fstat(descriptor))
                yield stream
            if selected:
                replacement.replace(path)

        with mock.patch.object(transport.os, 'fdopen', side_effect=replace_on_close):
            with self.assertRaisesRegex(ValueError, 'artifact changed during read'):
                transport.stage(self.inputs, self.output)
        self.assertFalse(self.output.exists())

    def test_rollback_preserves_replacement_and_original_failure(self):
        write = transport.metadata.write_exclusive
        first = self.output / 'windows.json'
        replacement = self.root / 'replacement'
        replacement.write_bytes(b'keep')

        def fail_second(path, data, mode):
            if path.name == 'macos.json':
                replacement.replace(first)
                raise OSError('write failed')
            return write(path, data, mode)

        with mock.patch.object(transport.metadata, 'write_exclusive', side_effect=fail_second):
            with self.assertRaisesRegex(OSError, 'write failed'):
                transport.stage(self.inputs, self.output)
        self.assertEqual(first.read_bytes(), b'keep')

    def test_rollback_does_not_follow_replaced_directory(self):
        write = transport.metadata.write_exclusive
        moved = self.root / 'moved'

        def fail_second(path, data, mode):
            if path.name == 'macos.json':
                self.output.rename(moved)
                self.output.mkdir()
                (self.output / 'windows.json').hardlink_to(moved / 'windows.json')
                raise OSError('interrupted')
            return write(path, data, mode)

        with mock.patch.object(transport.metadata, 'write_exclusive', side_effect=fail_second):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                transport.stage(self.inputs, self.output)
        self.assertTrue((self.output / 'windows.json').samefile(moved / 'windows.json'))

    def test_changed_file_survives_rollback(self):
        write = transport.metadata.write_exclusive
        first = self.output / 'windows.json'

        def fail_second(path, data, mode):
            if path.name == 'macos.json':
                first.write_bytes(b'changed')
                raise OSError('interrupted')
            return write(path, data, mode)

        with mock.patch.object(transport.metadata, 'write_exclusive', side_effect=fail_second):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                transport.stage(self.inputs, self.output)
        self.assertEqual(first.read_bytes(), b'changed')

    def test_shared_writer_requires_single_component_names(self):
        for name in ('', '.', '..', '../other', 'nested/file'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                transport.private_stage.write_set(self.output, {name: b'inert'})
            self.assertFalse(self.output.exists())

    def test_second_write_failure_cleans_partial_pair(self):
        write = transport.metadata.write_exclusive

        def fail_second(path, data, mode):
            if path.name == 'macos.json':
                raise OSError('write failed')
            write(path, data, mode)

        with mock.patch.object(transport.metadata, 'write_exclusive', side_effect=fail_second):
            self.denied()


if __name__ == '__main__':
    unittest.main()
