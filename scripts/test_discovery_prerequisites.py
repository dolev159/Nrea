"""Discovery must not need a compiler; real toolchain tests still must."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from test_toolchains import require_jdk, require_tools


class DiscoveryPrerequisites(unittest.TestCase):
    def test_path_checks_import_without_build_packages(self):
        subprocess.run(
            [sys.executable, '-S', '-c',
             'import sys; sys.modules.update(ziglang=None, elftools=None); '
             'import test_native_path_replay, test_desktop_path_replay'],
            cwd=Path(__file__).resolve().parent, check=True, timeout=15,
        )

    def test_missing_jdk_lists_every_required_tool(self):
        with patch('shutil.which', return_value=None), self.assertRaisesRegex(
            AssertionError, 'Full JDK required on PATH; missing: java, javac, javap$'
        ):
            require_jdk()

    def test_runtime_is_not_a_jdk(self):
        with patch('shutil.which', side_effect=lambda tool: tool == 'java'), self.assertRaisesRegex(
            AssertionError, 'missing: javac, javap$'
        ):
            require_jdk()

    def test_managed_suite_reports_all_missing_sdks(self):
        with patch('shutil.which', return_value=None), self.assertRaisesRegex(
            AssertionError, 'JDK and .NET SDK required on PATH; missing: java, javac, dotnet$'
        ):
            require_tools('JDK and .NET SDK', 'java', 'javac', 'dotnet')

    def test_present_tools_are_accepted(self):
        with patch('shutil.which', return_value='available'):
            require_jdk()
