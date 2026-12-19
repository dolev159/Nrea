"""Optional release-workflow signing helper for nrea-release-metadata-v1.

Reads the signing key and pinned verification key from environment variables
(never from the repository), signs the exact release asset directory and
verifies the resulting metadata before writing it outside the assets directory.
Without --require-signing, a missing signing key prints a skip notice so the
release remains explicitly unsigned. --require-signing-for-stable makes signing
mandatory for canonical stable tags (vMAJOR.MINOR.PATCH) while pre-release tags
such as v1.1.0-rc.1 may still publish as explicitly unsigned development builds; a configured signing key without a public
verification key fails closed.
"""
import argparse
import hashlib
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_metadata as rm
import release_provenance as provenance
import release_checks as release


PRIVATE_ENV = 'NREA_RELEASE_METADATA_KEY_PEM'
PUBLIC_ENV = 'NREA_RELEASE_METADATA_PUBLIC_KEY_PEM'


def write_private_file(directory, name, data):
    path = Path(directory) / name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, 'O_BINARY'):
        flags |= os.O_BINARY
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path


def sign_release(assets_dir, tag, out_path, env, issued_utc=None, expires_utc=None,
                 provenance_out=None, commit=None, run_id=None, *, require_signing=False):
    private_pem = env.get(PRIVATE_ENV, '')
    public_pem = env.get(PUBLIC_ENV, '')
    if not private_pem and require_signing:
        raise ValueError('release signing is required but the signing key is missing')
    for label, path in (('metadata', out_path), ('provenance', provenance_out)):
        if path is not None:
            try:
                Path(path).lstat()
            except FileNotFoundError:
                continue
            raise ValueError(f'{label} output path already exists')
    if not private_pem:
        print('No release metadata signing key configured; skipping signed metadata '
              '(release remains unsigned).')
        return False
    if not public_pem:
        raise ValueError(f'{PUBLIC_ENV} is required when {PRIVATE_ENV} is configured')
    try:
        release.stable_version(tag)
    except ValueError as exc:
        raise ValueError('invalid release tag: expected canonical stable vMAJOR.MINOR.PATCH') from exc
    rm.ensure_outside_assets(out_path, assets_dir)
    if provenance_out is not None:
        if commit is None or run_id is None:
            raise ValueError('--provenance-out requires --commit and --run-id')
        provenance.validate_commit(commit)
        provenance.validate_run_id(run_id)
        rm.ensure_outside_assets(provenance_out, assets_dir)
        if Path(provenance_out).resolve() == Path(out_path).resolve():
            raise ValueError('metadata and provenance output paths must differ')
    assets = rm.scan_assets(assets_dir)
    issued = issued_utc or rm.format_utc(datetime.now(timezone.utc).replace(microsecond=0))
    written = {}
    with tempfile.TemporaryDirectory(prefix='nrea-release-sign-') as temp:
        key_path = write_private_file(temp, 'private.pem', private_pem.encode('utf-8'))
        public_path = write_private_file(temp, 'public.pem', public_pem.encode('utf-8'))
        private_key = rm.load_private_key(key_path)
        metadata = rm.build_metadata(assets, tag, private_key, issued, expires_utc)
        serialized = rm.serialize_metadata(metadata)
        written[Path(out_path)] = rm.write_exclusive(out_path, serialized)
        try:
            verified, metadata_hash = rm.verify_metadata_snapshot(out_path, assets_dir, public_path, require_tag=tag)
            if metadata_hash != hashlib.sha256(serialized).hexdigest():
                raise ValueError('metadata changed after signing')
            if provenance_out is not None:
                prov_data = provenance.build_provenance(
                    tag, commit, run_id, metadata_hash, private_key, issued)
                written[Path(provenance_out)] = rm.write_exclusive(
                    provenance_out, provenance.serialize_provenance(prov_data))
                provenance.verify_provenance_file(
                    provenance_out, out_path, assets_dir, public_key_path=public_path,
                    require_tag=tag, require_commit=commit, require_run_id=run_id)
            for path, identity in written.items():
                rm.check_created_output(path, identity)
        except BaseException:
            for path, identity in written.items():
                rm.remove_created_output(path, identity)
            raise
    print(f'Signed and verified release metadata for {verified["tag"]} '
          f'({len(verified["assets"])} assets, key_id {verified["key_id"]})')
    if provenance_out is not None:
        print(f'Signed and verified release provenance for {tag} commit {commit[:12]} '
              f'(run {run_id}, key_id {prov_data["key_id"]})')
    return True


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    option = partial(parser.add_argument, action=provenance.SingleValue)
    option('--assets-dir', required=True, type=Path)
    option('--tag', required=True)
    option('--out', required=True, type=Path)
    parser.add_argument('--require-signing', action='store_true',
                        help='fail instead of skipping when the release signing key is missing')
    parser.add_argument('--require-signing-for-stable', action='store_true',
                        help='fail closed when a canonical stable tag has no signing key; '
                             'pre-release tags may stay unsigned')
    option('--issued-utc')
    option('--expires-utc')
    option('--provenance-out', type=Path)
    option('--commit')
    option('--run-id')
    return parser


def is_stable_tag(tag):
    core, marker, suffix = tag.partition('-')
    try:
        release.stable_version(core)
    except ValueError as exc:
        raise ValueError('invalid release tag: expected a canonical stable or pre-release tag') from exc
    if not marker:
        return True
    prerelease, plus, build = suffix.partition('+')
    identifiers = prerelease.split('.')
    fields = identifiers + (build.split('.') if plus else [])
    if (not all(re.fullmatch('[0-9A-Za-z-]+', field) for field in fields)
            or any(field.isdigit() and len(field) > 1 and field.startswith('0') for field in identifiers)):
        raise ValueError('invalid release tag: malformed pre-release suffix')
    return False


def main(argv=None, env=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if hasattr(args, 'repeated_option'):
        parser.error(f'supply {args.repeated_option} only once')
    try:
        require = args.require_signing or (args.require_signing_for_stable and is_stable_tag(args.tag))
        sign_release(args.assets_dir, args.tag, args.out, os.environ if env is None else env,
                     args.issued_utc, args.expires_utc, args.provenance_out,
                     args.commit, args.run_id, require_signing=require)
    except (ValueError, OSError, RecursionError) as exc:
        print(f'Release metadata signing failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
