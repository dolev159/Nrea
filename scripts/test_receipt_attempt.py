import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import receipt_attempt as review


class Attempt(unittest.TestCase):
    def setUp(self):
        self.commit = 'a' * 40
        self.repository = dict(id=1499273379, full_name='dolev159/Nrea')
        self.run = dict(id=123, run_attempt=2, head_sha=self.commit, event='workflow_dispatch',
                        repository=self.repository.copy(), head_repository=self.repository.copy(),
                        path='.github/workflows/desktop-receipts.yml', status='completed', conclusion='success')
        self.items = [dict(id=index, name=f'native-{host}-{self.commit}-123-2', expired=False,
                           digest='sha256:' + str(index) * 64,
                           workflow_run=dict(id=123, head_sha=self.commit, repository_id=self.repository['id'],
                                             head_repository_id=self.repository['id']))
                      for index, host in enumerate(('windows', 'macos'), 1)]
        self.listing = dict(total_count=2, artifacts=self.items)

    def select(self):
        return review.select(self.run, self.listing, self.commit, 123, 2)

    def test_prior_attempt_ignored(self):
        self.items.append(dict(name=self.items[0]['name'][:-1] + '1'))
        self.listing['total_count'] += 1
        result = self.select()
        self.assertEqual(result['artifacts']['windows']['id'], 1)
        self.assertEqual(result['artifacts']['macos']['digest'], self.items[1]['digest'])
        self.assertFalse(result['receipts_authenticated'])
        self.assertFalse(result['release_verified'])

    def test_reported_zip_size_matches_staging_bounds_for_each_host(self):
        expected = self.select()
        for item in self.items:
            for size in (1, review.MAX_ARCHIVE):
                item['size_in_bytes'] = size
                self.assertEqual(self.select(), expected)
            for size in (0, -1, True, None, 1.0, '1', review.MAX_ARCHIVE + 1):
                with self.subTest(host=item['name'], size=size), self.assertRaises(ValueError):
                    item['size_in_bytes'] = size
                    self.select()
            del item['size_in_bytes']

    def test_selected_id_cannot_also_identify_another_artifact(self):
        self.listing['total_count'] = 3
        for selected in self.items.copy():
            for name in (selected['name'][:-1] + '1', 'unrelated'):
                for position in (0, 2):
                    with self.subTest(name=name, position=position, artifact=selected['id']):
                        self.items.insert(position, dict(selected, name=name, digest='sha256:' + 'e' * 64))
                        with self.assertRaisesRegex(ValueError, 'unique desktop artifact IDs'):
                            self.select()
                        self.items.pop(position)

    def test_previous_attempt_may_have_identical_bytes_under_another_id(self):
        self.listing['total_count'] = 3
        self.items.append(dict(self.items[0], id=3, name=self.items[0]['name'][:-1] + '1'))
        self.assertEqual(self.select()['artifacts']['windows']['id'], 1)

    def test_wrong_run_or_authority(self):
        for field, value in dict(id=124, run_attempt=1, head_sha='b' * 40, event='push', path='other',
                                 repository={'full_name': 'other'}, head_repository={'full_name': 'other'},
                                 status='queued', conclusion='failure').items():
            with self.subTest(field=field), self.assertRaises(ValueError):
                review.select({**self.run, field: value}, self.listing, self.commit, 123, 2)

    def test_repository_identity_on_run_and_each_artifact(self):
        records = [(self.run[key], 'id') for key in ('repository', 'head_repository')]
        records.extend((item['workflow_run'], field) for item in self.items
                       for field in ('repository_id', 'head_repository_id'))
        for index, (record, field) in enumerate(records):
            expected = record[field]
            for value in (expected + 1, str(expected), float(expected), True, None):
                with self.subTest(index=index, field=field, value=value):
                    record[field] = value
                    with self.assertRaises(ValueError):
                        self.select()
                    record[field] = expected
            del record[field]
            with self.assertRaises(ValueError):
                self.select()
            record[field] = expected

    def test_matching_foreign_ids_do_not_override_repository_pin(self):
        for key in ('repository', 'head_repository'):
            self.run[key]['id'] = 9
        for item in self.items:
            item['workflow_run'].update(repository_id=9, head_repository_id=9)
        with self.assertRaises(ValueError):
            self.select()

    def test_artifact_binding(self):
        original = self.items[0].copy()
        for field, value in [('name', original['name'][:-1] + '1'), ('expired', True), ('expired', 0),
                             ('id', True), ('id', 2), ('digest', self.items[1]['digest']), ('digest', 'x'),
                             ('workflow_run', dict(id=124, head_sha=self.commit)),
                             ('workflow_run', dict(id=123, head_sha='b' * 40))]:
            self.items[0] = {**original, field: value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.select()

    def test_duplicate_and_truncated(self):
        self.listing['total_count'] = 3
        with self.assertRaises(ValueError):
            self.select()
        self.items.append(self.items[0])
        with self.assertRaises(ValueError):
            self.select()

    def test_cli_rejects_duplicate_json_without_printing_private_input(self):
        with tempfile.TemporaryDirectory() as temp:
            run, listing = Path(temp) / 'run', Path(temp) / 'listing'
            run.write_text(json.dumps(self.run))
            listing.write_text(json.dumps(self.listing))
            args = [str(run), str(listing), '--commit', self.commit, '--run-id', '123', '--attempt', '2']
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(review.main(args), 0)
                self.assertEqual(json.loads(output.getvalue()), self.select())
            run.write_text('{"private":1,"private":2}')
            with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as error:
                self.assertEqual(review.main(args), 1)
                self.assertEqual(output.getvalue(), '')
                self.assertNotIn('private', error.getvalue())


if __name__ == '__main__':
    unittest.main()
