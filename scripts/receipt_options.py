"""Unambiguous approval inputs shared by the offline receipt commands."""
import argparse
from pathlib import Path
import re


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f'supply {option_string} only once')
        setattr(namespace, self.dest, values)


def positive_decimal(value):
    if not re.fullmatch(r'[1-9][0-9]{0,31}', value):
        raise argparse.ArgumentTypeError('expected a positive decimal ID (up to 32 ASCII digits, no leading zeros)')
    return int(value)


def add_attempt(parser):
    parser.add_argument('--commit', action=Once, required=True)
    parser.add_argument('--run-id', action=Once, type=positive_decimal, required=True)
    parser.add_argument('--attempt', action=Once, type=positive_decimal, required=True)


def add_capture(parser):
    parser.add_argument('host', choices=('macos', 'windows'))
    parser.add_argument('--commit', action=Once, required=True)
    parser.add_argument('--wheels', action=Once, type=Path, required=True)
    parser.add_argument('--out', action=Once, type=Path, required=True)
    parser.add_argument('--intel-lock', action=Once, type=Path)
    parser.add_argument('--approved-sha256', action=Once)
