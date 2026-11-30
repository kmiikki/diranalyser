"""Portable launcher, native SID resolution and diagnostic projection contracts."""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from diranalyser_core import cli, windows_security as windows
from diranalyser_core.model import ScanRequest
from diranalyser_core.permissions import Permissions
from diranalyser_core.policy import Policy

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "S-1-5-21-2038298172-1297133386-"


class IdentityTests(unittest.TestCase):
    def test_exact_unix_permission_namespace(self):
        for suffix, expected in (
            ("11111-0", {"unix_kind": "user", "unix_id": 0}),
            ("22222-4294967295", {"unix_kind": "group", "unix_id": 4294967295}),
            ("33333", {"unix_kind": "other"}),
            ("33333-0", {}),
            ("22222-004", {}),
            ("11111-4294967296", {}),
            ("11111--2", {}),
        ):
            self.assertEqual(windows.unix_identity(PREFIX + suffix), expected)
        self.assertEqual(windows.unix_identity("S-1-5-21-1-2-11111-37"), {})
        self.assertEqual(windows.unix_identity(37), {})

    def test_unc_server_and_scoped_positive_negative_caches(self):
        self.assertEqual(windows.smb_server(r"\\Synthetic-A\share\subdir"), "synthetic-a")
        self.assertEqual(windows.smb_server(r"\\?\UNC\Synthetic-A\share"), "synthetic-a")
        for path in (r"C:\path", r"\\.\PhysicalDrive0", r"\\?\C:\path", r"\\host"):
            self.assertIsNone(windows.smb_server(path))
        sid = PREFIX + "11111-77"
        first, second = (
            Permissions(
                ScanRequest(
                    "synthetic",
                    policy=Policy.personal(),
                    acl=True,
                    identity=True,
                    options={"identity_budget": 1},
                )
            )
            for _ in range(2)
        )
        first.server, second.server = "synthetic-a", "synthetic-b"
        first.diagnostic = Mock()
        missing = OSError("Unmapped synthetic ID")
        missing.winerror = 1332
        with (
            patch("diranalyser_core.permissions.resolve_identifier", side_effect=missing) as local,
            patch(
                "diranalyser_core.permissions.account_name", side_effect=["Example user", missing]
            ) as remote,
        ):
            primary = first.principal("user", sid)
            self.assertEqual(primary["name"], "Example user")
            self.assertEqual(primary["name_source"], "SMB server")
            self.assertEqual(primary["unix_id"], 77)
            self.assertEqual(first.principal("sid", sid), primary)
            self.assertEqual(first.principal("sid", PREFIX + "33333")["resolution"], "BUDGET_LIMIT")
            other = second.principal("user", sid)
            self.assertEqual(other["resolution"], "UNRESOLVED")
            self.assertNotIn("name", other)
            self.assertEqual(second.principal("user", sid), other)
            self.assertEqual([x.args[1] for x in remote.call_args_list], [first.server, second.server])
            self.assertEqual(local.call_count, 2)
            self.assertEqual(first.diagnostic.call_count, 1)
            self.assertLessEqual(len(first.cache), 1)
        with (
            patch("diranalyser_core.permissions.resolve_identifier", return_value="Example AD user"),
            patch("diranalyser_core.permissions.account_name", side_effect=AssertionError),
        ):
            third = Permissions(ScanRequest("synthetic", acl=True, policy=Policy.personal()))
            third.server = first.server
            self.assertEqual(third.principal("sid", "S-1-5-21-1-2-3-7")["name"], "Example AD user")

    def test_native_account_name_receives_same_computer_for_both_calls(self):
        systems = []

        def lookup(system, pointer, name, size, domain, dsize, use):
            systems.append(system)
            if name is None:
                size._obj.value, dsize._obj.value = 6, 8
                return 0
            name.value, domain.value = "Label", "Example"
            return 1

        bindings = {"lookup": lookup, "tosid": Mock(return_value=1), "free": Mock()}
        with patch.object(windows, "_bindings", return_value=bindings):
            self.assertEqual(windows.account_name("S-1-5-0", "synthetic"), "Example\\Label")
        self.assertEqual(systems, ["synthetic", "synthetic"])
        bindings["free"].assert_called_once()

    def test_cli_partial_and_redacted_diagnostics(self):
        summary = {"logical_bytes": None, "files": None, "directories": None}
        result = dict(
            status="failed",
            coverage="unknown",
            summary=summary,
            reasons={},
            candidate_count=0,
            diagnostics=[
                {
                    "name": "Private",
                    "source": "Private",
                    "relative_path": "Private",
                    "message": "Private",
                    "operation": "directory open",
                    "winerror": 5,
                }
            ],
        )
        self.assertIn("N/A", cli.summary(result))
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(cli, "wait_job", return_value=(result, False)),
            patch("diranalyser_core.presentation.batch_findings", return_value=""),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()) as err,
        ):
            config = Path(temp, "prefs.json")
            config.write_text('{"schema_version": 1}', encoding="utf-8")
            self.assertEqual(
                cli.main(
                    [
                        "scan",
                        temp,
                        "--config",
                        str(config),
                        "--quiet",
                        "--error-details",
                        "--pseudonymise",
                    ]
                ),
                4,
            )
            self.assertNotIn("Private", err.getvalue())
            self.assertEqual(json.loads(err.getvalue().splitlines()[0])["winerror"], 5)


@unittest.skipUnless(os.name == "nt", "Windows cmd.exe required")
class LauncherTests(unittest.TestCase):
    def test_arguments_default_dispatch_and_missing_python(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            install = base / "Portable Å space"
            install.mkdir()
            launcher = install / "diranalyser.cmd"
            shutil.copyfile(ROOT / "diranalyser.cmd", launcher)
            # Exercise the no-argument GUI dispatch without entering a blocking Qt event loop.
            (install / "diranalyser.py").write_text(
                "import json,sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(17)\n", encoding="utf-8"
            )
            env = dict(os.environ, PATH=str(Path(sys.executable).parent), PYTHONDONTWRITEBYTECODE="1")

            def launch(*args, environment=env):
                command = subprocess.list2cmdline([str(launcher), *args])
                return subprocess.run(
                    f'"{os.environ["COMSPEC"]}" /d /s /c "{command}"',
                    cwd=base,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )

            for args in ([], ["--help"], ["scan", "Tree Å space"]):
                result = launch(*args)
                self.assertEqual(result.returncode, 17, result.stderr)
                self.assertEqual(json.loads(result.stdout), args)
            missing = launch(environment=dict(env, PATH=str(base)))
            self.assertEqual(missing.returncode, 9009)
            self.assertIn("Python was not found", missing.stderr)
