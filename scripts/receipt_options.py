"""Unambiguous approval inputs shared by the offline receipt commands."""
import argparse


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f'supply {option_string} only once')
        setattr(namespace, self.dest, values)


def add_attempt(parser):
    parser.add_argument('--commit', action=Once, required=True)
    parser.add_argument('--run-id', action=Once, type=int, required=True)
    parser.add_argument('--attempt', action=Once, type=int, required=True)
