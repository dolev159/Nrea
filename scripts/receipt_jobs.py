"""Review a trusted desktop collection attempt's GitHub jobs export offline."""
import argparse
import json
import re
import sys

import release_metadata as metadata


RUNNERS = {'windows-2025': 'windows', 'macos-15-intel': 'macos'}
STEPS = (
    'Run actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
    'Run actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065',
    'Require approved revision and native process',
    'Run dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1',
    'Build local CLI and collect a test-signed receipt',
    'Run actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
)


def positive(value):
    return type(value) is int and value > 0


def succeeded(record):
    return record['status'] == 'completed' and record['conclusion'] == 'success'


def review(listing, commit, run_id, attempt):
    jobs = listing['jobs']
    if (not re.fullmatch('[a-f0-9]{40}', commit) or not positive(run_id) or not positive(attempt)
            or not positive(listing['total_count']) or listing['total_count'] != len(RUNNERS)
            or not isinstance(jobs, list) or len(jobs) != len(RUNNERS)):
        raise ValueError('expected the complete approved matrix')
    hosts = {}
    seen = set()
    for job in jobs:
        if (not positive(job['id']) or job['id'] in seen or not positive(job['run_id'])
                or job['run_id'] != run_id or not positive(job['run_attempt']) or job['run_attempt'] != attempt
                or job['head_sha'] != commit or job['workflow_name'] != 'Desktop receipt collection'
                or not succeeded(job) or not isinstance(job['labels'], list) or len(job['labels']) != 1):
            raise ValueError('unexpected job or attempt')
        runner = job['labels'][0]
        host = RUNNERS.get(runner)
        url = f"https://github.com/dolev159/Nrea/actions/runs/{run_id}/job/{job['id']}"
        if not host or host in hosts or job['html_url'] != url:
            raise ValueError('unexpected runner or repository')
        seen.add(job['id'])
        steps = job['steps']
        if not isinstance(steps, list) or not all(succeeded(step) for step in steps):
            raise ValueError('incomplete job steps')
        names = [step['name'] for step in steps]
        numbers = [step['number'] for step in steps]
        if names and names[0] == 'Set up job':
            names.pop(0)
        if names and names[-1] == 'Complete job':
            names.pop()
        cleanup = {'Post ' + name for name in STEPS if name.startswith('Run ')}
        if (tuple(names[:len(STEPS)]) != STEPS or any(name not in cleanup for name in names[len(STEPS):])
                or len(set(names)) != len(names) or not all(map(positive, numbers))
                or numbers != sorted(set(numbers))):
            raise ValueError('missing, repeated or out-of-order collection steps')
        hosts[host] = {'job_url': url, 'runner_label': runner}
    return {'commit': commit, 'run_id': run_id, 'attempt': attempt, 'jobs': hosts,
            'receipts_authenticated': False, 'release_verified': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('jobs')
    parser.add_argument('--commit', required=True)
    parser.add_argument('--run-id', type=int, required=True)
    parser.add_argument('--attempt', type=int, required=True)
    args = parser.parse_args(argv)
    try:
        listing = metadata.load_json_object(args.jobs, 1024 * 1024)
        result = review(listing, args.commit, args.run_id, args.attempt)
    except (OSError, ValueError, KeyError, TypeError):
        print('Check the complete desktop jobs export, successful steps and approved attempt.', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
