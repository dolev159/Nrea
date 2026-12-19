"""Run offline release suites and supplemental checkout controls and emit a compact JSON record on stdout."""
import contextlib
import json
import platform
import sys
import unittest

SUITES = {
    'test_release_metadata': 'metadata',
    'test_release_workflow': 'workflow fixtures',
    'test_release_ledger': 'local ledger',
    'test_release_provenance': 'signed release provenance',
    'test_native_checkout': 'checkout harness controls, not native receipts',
    'test_receipt_attempt': 'modeled attempt and artifact selection',
    'test_receipt_jobs': 'modeled collection job review',
    'test_stage_receipt_pair': 'synthetic ZIP staging',
    'test_receipt_intake': 'offline intake replay, not native receipts',
    'test_install_signed': 'Linux installer fixtures',
    'test_signed_desktop': 'modeled desktop fixtures',
    'test_verify_release': 'Bash download double',
}


def measure(module, scope):
    suite = unittest.TestLoader().loadTestsFromName(module)
    result = unittest.TextTestRunner(stream=sys.stderr).run(suite)
    complete = (result.testsRun > 0 and result.wasSuccessful()
                and not result.skipped and not result.expectedFailures)
    return {
        'module': module, 'scope': scope, 'complete': complete,
        'ran': result.testsRun, 'skipped': len(result.skipped),
        'failures': len(result.failures), 'errors': len(result.errors),
        'expected_failures': len(result.expectedFailures),
        'unexpected_successes': len(result.unexpectedSuccesses),
    }


def main():
    with contextlib.redirect_stdout(sys.stderr):
        rows = [measure(module, scope) for module, scope in SUITES.items()]
    complete = bool(rows) and all(row['complete'] for row in rows)
    print(json.dumps({
        'schema': 'nrea-offline-release-evidence-v1',
        'system': platform.system(), 'machine': platform.machine(),
        'python': platform.python_version(), 'complete': complete,
        'suites': rows, 'ran': sum(row['ran'] for row in rows),
        'incomplete_suites': [row['module'] for row in rows if not row['complete']],
        'skipped': sum(row['skipped'] for row in rows),
        'failures': sum(row['failures'] for row in rows),
        'errors': sum(row['errors'] for row in rows),
    }, sort_keys=True))
    return 0 if complete else 1


if __name__ == '__main__':
    sys.exit(main())
