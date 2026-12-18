"""Offline regression tests; these do not claim a compiler run."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import jdk_fixture_contract as gate


class JdkFixtureContract(unittest.TestCase):
    def setUp(self):
        self.expected = json.loads((gate.EVIDENCE / 'metrics.json').read_bytes())
        self.actual = copy.deepcopy(self.expected)
        self.output = (gate.EVIDENCE / 'javap/javap.txt').read_bytes().replace(b'\r\n', b'\n')

    def test_committed_evidence(self):
        gate.check_inputs(gate.JAR, gate.SUITE, self.expected)
        self.assertTrue(gate.check_replay(self.actual, self.expected, self.output))

    def test_missing_jdk_does_not_skip(self):
        with patch.object(gate.shutil, 'which', return_value=None), self.assertRaisesRegex(ValueError, 'javac'):
            gate.replay()

    def test_changed_inputs_stop_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            changed = Path(temp) / 'changed'
            changed.write_bytes(b'drift')
            for target in ('JAR', 'SUITE'):
                with self.subTest(target=target), patch.object(gate, target, changed), \
                        patch.dict(gate.PREP, main=self.fail), self.assertRaisesRegex(ValueError, 'digest'):
                    gate.replay()

    def test_rejects_semantic_drift_across_versions(self):
        for group, field in [('tasks', 'sha256'), ('tasks', 'cli_cross_checks'),
                             ('fixture', 'self_test_output'), ('artifacts', 'source')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                actual = copy.deepcopy(self.expected)
                actual['tools']['javap']['version'] = 'different'
                actual[group][field] = None
                gate.check_replay(actual, self.expected, self.output)

    def test_version_changes_allow_formatting_not_missing_methods(self):
        changed = self.output + b'\n'
        self.actual['artifacts']['javap']['sha256'] = hashlib.sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError, 'same-version'):
            gate.check_replay(self.actual, self.expected, changed)
        self.actual['tools']['javap']['version'] = 'different'
        self.assertFalse(gate.check_replay(self.actual, self.expected, changed))
        self.actual['artifacts']['javap']['sha256'] = hashlib.sha256(b'').hexdigest()
        with self.assertRaisesRegex(ValueError, 'missing fixture method'):
            gate.check_replay(self.actual, self.expected, b'')


if __name__ == '__main__':
    unittest.main()
