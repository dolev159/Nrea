"""Stage original desktop ZIPs by artifact ID after reviewing one approved attempt offline."""
import argparse
import json
from pathlib import Path
import re
import sys
import zipfile
import zlib


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_metadata as metadata


HOSTS = ('windows', 'macos')
MAX_EXPORT = 1024 * 1024


def intake(directory, output, commit, run_id, attempt, approved):
    for name in ('receipt_attempt', 'receipt_jobs', 'stage_receipt_pair'):
        if not (HERE / (name + '.py')).is_file():
            raise ImportError('missing desktop review helpers')
    import receipt_attempt
    import receipt_jobs
    import stage_receipt_pair

    metadata.real_directory(directory, 'private export directory')
    run = metadata.load_json_object(directory / 'run.json', MAX_EXPORT)
    jobs = metadata.load_json_object(directory / 'jobs.json', MAX_EXPORT)
    listing = metadata.load_json_object(directory / 'artifacts.json', MAX_EXPORT)
    reviewed = receipt_jobs.review(jobs, commit, run_id, attempt)
    selection = receipt_attempt.select(run, listing, commit, run_id, attempt)
    artifacts = selection['artifacts']
    for host in HOSTS:
        digest = approved[host].removeprefix('sha256:')
        if not re.fullmatch('[a-f0-9]{64}', digest) or artifacts[host]['digest'] != 'sha256:' + digest:
            raise ValueError('original upload digest mismatch')
    inputs = {host: (directory / f"{artifacts[host]['id']}.zip", artifacts[host]['digest'])
              for host in HOSTS}
    digests = stage_receipt_pair.stage(inputs, output)
    return {'commit': commit, 'run_id': run_id, 'attempt': attempt, 'jobs': reviewed['jobs'],
            'artifacts': artifacts, 'receipt_sha256': digests, 'staged': True,
            'receipts_authenticated': False, 'release_verified': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path, help='private directory with API exports and ID.zip files')
    parser.add_argument('--out', type=Path, required=True, help='new pair directory under a trusted parent')
    parser.add_argument('--commit', required=True)
    parser.add_argument('--run-id', required=True, type=int)
    parser.add_argument('--attempt', required=True, type=int)
    for host in HOSTS:
        parser.add_argument(f'--{host}-sha256', required=True, help='independently retained upload digest')
    args = parser.parse_args(argv)
    try:
        result = intake(args.directory, args.out, args.commit, args.run_id, args.attempt,
                        {host: getattr(args, host + '_sha256') for host in HOSTS})
    except ImportError:
        print('Integrate the attempt, jobs and ZIP staging helpers first. See docs/receipt-intake.md.',
              file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, zipfile.BadZipFile, EOFError, zlib.error):
        print('Intake failed: review the attempt, complete exports, upload hashes, original ID.zip files and new output path.',
              file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
