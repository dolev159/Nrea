"""Fail closed before running an integration suite with missing tools."""
import shutil


def require_tools(label, *tools):
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        raise AssertionError(f'{label} required on PATH; missing: ' + ', '.join(missing))


def require_jdk():
    require_tools('Full JDK', 'java', 'javac', 'javap')
