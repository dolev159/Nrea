"""Select desktop artifact IDs and ZIP digests from trusted GitHub API exports, offline."""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as metadata
import receipt_options
from stage_receipt_pair import MAX_ARCHIVE


REPO = 'dolev159/Nrea'
REPO_ID = 1499273379
WORKFLOW = '.github/workflows/desktop-receipts.yml'


def positive(value):
    return type(value) is int and value > 0


def expected_repository(value):
    return type(value) is int and value == REPO_ID


def select(run, listing, commit, run_id, attempt):
    if (not re.fullmatch('[0-9a-f]{40}', commit) or not positive(run_id) or not positive(attempt)
            or not positive(run['id']) or run['id'] != run_id or not positive(run['run_attempt'])
            or run['run_attempt'] != attempt or run['head_sha'] != commit
            or run['repository']['full_name'] != REPO or run['head_repository']['full_name'] != REPO
            or not expected_repository(run['repository'].get('id'))
            or not expected_repository(run['head_repository'].get('id'))
            or run['event'] != 'workflow_dispatch' or run['path'] != WORKFLOW
            or run['status'] != 'completed' or run['conclusion'] != 'success'):
        raise ValueError('require the approved successful desktop workflow attempt')
    artifacts = listing['artifacts']
    if (not isinstance(artifacts, list) or not positive(listing['total_count'])
            or len(artifacts) != listing['total_count'] or len(artifacts) > 100):
        raise ValueError('require a complete artifact listing')
    selected = {}
    for host in ('windows', 'macos'):
        name = f'native-{host}-{commit}-{run_id}-{attempt}'
        matches = [item for item in artifacts if item['name'] == name]
        if len(matches) != 1:
            raise ValueError('expected one artifact per host from this attempt')
        item = matches[0]
        if 'size_in_bytes' in item:
            size = item['size_in_bytes']
            if not positive(size) or size > MAX_ARCHIVE:
                raise ValueError('artifact size outside receipt staging limits')
        parent = item['workflow_run']
        if (not positive(item['id']) or item['expired'] is not False
                or not positive(parent['id']) or parent['id'] != run_id or parent['head_sha'] != commit
                or not expected_repository(parent.get('repository_id'))
                or not expected_repository(parent.get('head_repository_id'))
                or not re.fullmatch('sha256:[a-f0-9]{64}', item['digest'])):
            raise ValueError('invalid or expired artifact')
        selected[host] = {'id': item['id'], 'digest': item['digest']}
    for artifact in selected.values():
        if sum(item.get('id') == artifact['id'] for item in artifacts) != 1:
            raise ValueError('expected unique desktop artifact IDs across all attempts')
    if selected['windows']['digest'] == selected['macos']['digest']:
        raise ValueError('expected distinct desktop artifacts')
    return {'commit': commit, 'run_id': run_id, 'attempt': attempt, 'artifacts': selected,
            'receipts_authenticated': False, 'release_verified': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('run')
    parser.add_argument('artifacts')
    receipt_options.add_attempt(parser)
    args = parser.parse_args(argv)
    try:
        result = select(metadata.load_json_object(args.run, 1024 * 1024),
                        metadata.load_json_object(args.artifacts, 1024 * 1024),
                        args.commit, args.run_id, args.attempt)
    except (OSError, ValueError, TypeError, KeyError):
        print('Check trusted API exports, approved revision, successful attempt and both artifacts.',
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
