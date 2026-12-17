"""Rebuild a temporary first-party Vite project and independently check its stamped HTML."""
import base64
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess
import sys
import tempfile


class Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.pins = {}

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'link'):
            fields = dict(attrs)
            name = fields['src' if tag == 'script' else 'href']
            self.pins[name] = fields['integrity']


def invoke(root, *args, status=0):
    result = subprocess.run(['node', *map(str, args)], cwd=root, capture_output=True,
                            text=True, timeout=60)
    if result.returncode != status:
        raise RuntimeError(f'Expected status {status}, got {result.returncode}')
    return result.stdout.strip()


def build(vite, cli):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'index.html').write_text('<!doctype html><meta charset="utf-8"><title>Demo</title>'
                                         '<script type="module" src="/main.js"></script>', encoding='utf-8')
        (root / 'main.js').write_text('import "./style.css"; document.title = "NREA demo";', encoding='utf-8')
        (root / 'style.css').write_text('body { color: #134; }', encoding='utf-8')
        invoke(root, vite, 'build')
        output = root / 'dist'
        before = (output / 'index.html').read_bytes()
        if json.loads(invoke(output, cli, 'check', 'index.html', status=1))['reason'] != 'missing_integrity':
            raise RuntimeError('Expected a clean unpinned build')
        report = json.loads(invoke(output, cli, 'stamp', 'index.html', 'final.html'))
        if report != {'ok': True, 'added': 2, 'files': 2, 'references': 2}:
            raise RuntimeError('Unexpected Vite resources')
        invoke(output, cli, 'check', 'final.html')
        after = (output / 'final.html').read_bytes()
        parser = Resources()
        parser.feed(after.decode('utf-8'))
        parser.close()
        assets = sorted((output / 'assets').iterdir())
        if len(assets) != 2 or {path.suffix for path in assets} != {'.css', '.js'}:
            raise RuntimeError('Expected a stylesheet and a script')
        results = {}
        for path in assets:
            data = path.read_bytes()
            digest = base64.b64encode(hashlib.sha384(data).digest()).decode('ascii')
            if parser.pins['/assets/' + path.name] != 'sha384-' + digest:
                raise RuntimeError('Digest mismatch')
            path.write_bytes(data + b' ')
            rejection = json.loads(invoke(output, cli, 'check', 'final.html', status=1))
            if rejection != {'ok': False, 'reason': 'integrity_mismatch'}:
                raise RuntimeError('Unexpected failure mode')
            path.write_bytes(data)
            results[path.name] = {'bytes': len(data), 'sha384_verified': True, 'change_rejected': True}
        invoke(output, cli, 'check', 'final.html')
        return {'assets': results, 'html_bytes_before': len(before), 'html_bytes_after': len(after),
                'final_html_sha256': hashlib.sha256(after).hexdigest()}


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python replay_vite.py <path-to-vite/bin/vite.js>')
    executable = Path(sys.argv[1]).resolve(strict=True)
    tool = Path(__file__).resolve().with_name('sri.mjs')
    first = build(executable, tool)
    if first != build(executable, tool):
        raise SystemExit('Build results differed')
    print(json.dumps({'label': 'MEASURED', 'matching_builds': 2,
                      'toolchain': invoke(tool.parent, executable, '--version'), **first}, indent=2))
