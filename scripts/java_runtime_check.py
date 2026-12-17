"""Replay the trusted Java fixture without a compiler, javap or model calls."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest


PREP = runpy.run_path(str(Path(__file__).with_name('java-reconstruct-prep.py')))
ROOT = PREP['REPO_ROOT']
JAR = ROOT / PREP['DEFAULT_JAR']
TASKS = ROOT / PREP['DEFAULT_TASKS_OUT']
METRICS = ROOT / PREP['DEFAULT_OUT_DIR'] / 'metrics.json'


class JavaRuntime(unittest.TestCase):
    def test_committed_cases(self):
        metrics = json.loads(METRICS.read_bytes())
        self.assertEqual(hashlib.sha256(JAR.read_bytes()).hexdigest(), metrics['fixture']['jar_sha256'])
        suite = TASKS.read_bytes().replace(b'\r\n', b'\n')
        self.assertEqual(hashlib.sha256(suite).hexdigest(), metrics['tasks']['sha256'])

        try:
            import jpype
        except ImportError:
            self.fail('Install JPype1 in the test environment; see docs/java-reconstruction.md')
        jpype.startJVM(classpath=[str(JAR)])
        self.addCleanup(jpype.shutdownJVM)

        pricing = jpype.JClass('demo.PricingEngine')
        entitlements = jpype.JClass('demo.Entitlements')
        values = {}
        for case_id, inputs in PREP['QUOTE_CASES']:
            values[case_id] = str(pricing.computeQuoteCents(*inputs))
        for case_id, inputs in PREP['ENTITLEMENT_CASES']:
            values[case_id] = str(bool(entitlements.isEntitled(*inputs))).lower()
        for case_id, inputs in PREP['FINGERPRINT_CASES']:
            values[case_id] = str(entitlements.licenseFingerprint(*inputs))
        self.assertEqual(len(values), metrics['tasks']['case_count'])
        self.assertEqual(PREP['build_tasks'](values), json.loads(suite))

        with tempfile.TemporaryDirectory() as temp:
            paths = (ROOT, Path.home().resolve(), Path(temp).resolve())
            self_test = PREP['verify_self_test']('java', JAR, *paths)
            self.assertEqual(self_test, metrics['fixture']['self_test_output'])
            checks = PREP['cross_check_with_cli']('java', JAR, values, *paths)
            self.assertEqual(checks, metrics['tasks']['cli_cross_checks'])

        version = jpype.JClass('java.lang.System').getProperty('java.version')
        print(f"MEASURED: JVM {version}, JPype {jpype.__version__}; {len(values)} cases, "
              f"{checks['check_count']} CLI cross-checks, {self_test}")


if __name__ == '__main__':
    unittest.main(verbosity=2)
