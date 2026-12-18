"""Modeled job metadata, never native execution evidence."""
import contextlib
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

import receipt_jobs as gate


class JobReview(unittest.TestCase):
    def setUp(self):
        self.commit = 'a' * 40
        proposal = Path(__file__).resolve().parents[1] / 'docs/proposals/desktop-receipts.patch'
        self.sequence = [f'Run {value}' if kind == 'uses' else value for kind, value in re.findall(
            r'^\+      - (uses|name): (.+)$', proposal.read_text(encoding='utf-8'), re.MULTILINE)]
        self.jobs = []
        for number, runner in enumerate(('windows-2025', 'macos-15-intel'), 10):
            steps = [dict(number=index, name=name, status='completed', conclusion='success')
                     for index, name in enumerate(self.sequence, 2)]
            self.jobs.append(dict(id=number, run_id=123, run_attempt=1, head_sha=self.commit,
                                  workflow_name='Desktop receipt collection', labels=[runner],
                                  html_url=f'https://github.com/dolev159/Nrea/actions/runs/123/job/{number}',
                                  status='completed', conclusion='success', steps=steps))
        self.listing = dict(total_count=2, jobs=self.jobs)

    def review(self):
        return gate.review(self.listing, self.commit, 123, 1)

    def test_both_hosts_in_either_order(self):
        expected = self.review()
        self.jobs.reverse()
        self.assertEqual(self.review(), expected)
        self.assertEqual(set(expected['jobs']), {'windows', 'macos'})
        self.assertFalse(expected['receipts_authenticated'])
        self.assertFalse(expected['release_verified'])

    def test_attempt_identity_and_runner(self):
        original = self.jobs[0]
        for field, value in [('id', 11), ('run_attempt', True), ('run_attempt', 2), ('run_id', 124),
                             ('head_sha', 'b' * 40), ('workflow_name', 'ci'), ('labels', ['macos-15-intel']),
                             ('labels', ['macos-latest']), ('labels', ['windows-2025', 'self-hosted']),
                             ('html_url', 'elsewhere'), ('status', 'queued'), ('conclusion', 'cancelled')]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.jobs[0] = {**original, field: value}
                self.review()

    def test_partial_listing(self):
        self.listing['total_count'] = 3
        with self.assertRaises(ValueError):
            self.review()
        self.listing['total_count'] = 2
        self.jobs.pop()
        with self.assertRaises(ValueError):
            self.review()

    def test_missing_reordered_or_skipped_steps(self):
        steps = self.jobs[1]['steps']
        for candidate in (steps[:-1], steps[::-1], steps + steps, [dict(steps[0], number=4), *steps[1:]],
                          [*steps[:-1], dict(steps[-1], conclusion='skipped')],
                          [*steps[:-1], dict(steps[-1], name='Run actions/upload-artifact@main')]):
            with self.subTest(steps=candidate), self.assertRaises(ValueError):
                self.jobs[1]['steps'] = candidate
                self.review()

    def test_missing_or_unpinned_actions_on_either_host(self):
        for job in self.jobs:
            steps = job['steps']
            for index, step in enumerate(steps):
                if '@' not in step['name']:
                    continue
                replacement = dict(step, name=step['name'].split('@')[0] + '@main')
                for changed in ([], [replacement], [step, replacement]):
                    with self.subTest(host=job['labels'], action=index, count=len(changed)):
                        job['steps'] = steps[:index] + changed + steps[index + 1:]
                        with self.assertRaises(ValueError):
                            self.review()
            job['steps'] = steps

    def test_runner_bookkeeping_and_number_gaps(self):
        steps = self.jobs[0]['steps']
        steps.insert(0, dict(steps[0], name='Set up job', number=1))
        steps.append(dict(steps[-1], name='Post ' + self.sequence[0], number=14))
        steps.append(dict(steps[-1], name='Complete job', number=15))
        self.assertIn('windows', self.review()['jobs'])
        for number in (True, 0, 14, 2):
            with self.subTest(number=number), self.assertRaises(ValueError):
                steps[-1]['number'] = number
                self.review()

    def test_only_known_post_actions_after_upload(self):
        job = self.jobs[0]
        steps = job['steps']
        post = dict(steps[0], number=12, name='Post ' + self.sequence[0])
        for tail in ([dict(post, name='Post Run other@main')], [post, dict(post, number=13)],
                     [dict(post, name='Run another tool')]):
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                job['steps'] = steps + tail
                self.review()

    def test_cli_rejects_duplicate_fields_and_redacts_private_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'jobs.json'
            args = [str(path), '--commit', self.commit, '--run-id', '123', '--attempt', '1']
            path.write_text(json.dumps(self.listing))
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(gate.main(args), 0)
            self.assertEqual(json.loads(output.getvalue()), self.review())
            for data in ('{"private":1,"private":2}', '{"jobs":null}', 'x' * (1024 * 1024 + 1)):
                path.write_text(data)
                with contextlib.redirect_stderr(io.StringIO()) as error, contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(gate.main(args), 1)
                self.assertNotIn('private', error.getvalue())
                self.assertEqual(out.getvalue(), '')


if __name__ == '__main__':
    unittest.main()
