"""Synthetic mount boundaries remain navigable without contributing to scanned totals."""

import io
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from diranalyser_core.engine import NativeFS, mounted_volume, scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.presentation import MOUNT_COVERAGE, directory_rows
from diranalyser_core.report_renderer import html_file, mount_exclusion_note, pdf_file
from diranalyser_core.reports import report_view
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings
from diranalyser_core.shell import Browser


@unittest.skipUnless(
    sys.platform.startswith("linux") and NativeFS.anchored, "Linux mount-table simulation"
)
class MountNavigation(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.root = self.base / "source"
        self.parent = self.root / "volumes"
        self.mount = self.parent / "fixture-mount"
        self.nested = self.mount / "fixture-nested"
        self.nested.mkdir(parents=True)
        (self.nested / "ignored").write_bytes(b"deep mount")
        (self.mount / "payload").write_bytes(b"mounted bytes")
        (self.parent / "fixture-local").mkdir()
        (self.parent / "local").write_bytes(b"local")
        self.key = "volumes/fixture-mount"
        self.request = ScanRequest(str(self.root), policy=Policy.personal())

        def topology(paths, *, descendants=False):
            scope = Path(paths[0])
            children = {
                mount.relative_to(scope).as_posix()
                for mount in (self.mount, self.nested)
                if mount != scope and mount.is_relative_to(scope)
            }
            return [("fixture", Path("."), "tmpfs")], children if descendants else set()

        self.table = patch("diranalyser_core.engine.mount_view", side_effect=topology)
        self.table.start()
        self.addCleanup(self.table.stop)

    def initial(self):
        session = Session(self.request)
        opened = []
        native_open = NativeFS.open

        def track(fs, frame, absolute, parent, name, st):
            opened.append(absolute)
            return native_open(fs, frame, absolute, parent, name, st)

        with patch.object(NativeFS, "open", track):
            original = scan(self.request)
        self.assertTrue(session.integrate(original))
        self.assertEqual(original["summary"]["logical_bytes"], 5)
        self.assertEqual(original["summary"]["files"], 1)
        self.assertEqual(original["summary"]["directories"], 2)
        self.assertEqual(original["exclusions"]["FILESYSTEM_BOUNDARY"], 1)
        self.assertNotIn(str(self.mount), opened)
        self.assertNotIn(str(self.nested), opened)
        self.assertFalse(any(row["path"] == self.key for row in original["nodes"]))
        return session, original

    def test_missing_values_and_explicit_separate_mount_observations(self):
        session, original = self.initial()
        markers = [r for r in directory_rows(session, "volumes") if r.get("mount_boundary")]
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0]["coverage"], MOUNT_COVERAGE)
        self.assertTrue(all(markers[0][key] is None for key in ("bytes", "files", "directories")))
        self.assertTrue(session.needs_navigation(self.key))
        with self.assertRaises(PermissionError):
            session.navigation_request(self.key, "volumes")
        with self.assertRaises(PermissionError):
            session.request_for(self.key)
        mount = scan(session.navigation_request(self.key, "volumes", enter_mount=True))
        self.assertTrue(session.integrate(mount))
        self.assertEqual(mount["summary"]["logical_bytes"], len(b"mounted bytes"))
        self.assertNotEqual(mount["result_id"], original["result_id"])
        self.assertEqual(mount["exclusions"]["FILESYSTEM_BOUNDARY"], 1)
        self.assertEqual(session.report_result(self.key), mount)
        self.assertFalse(session.needs_navigation(self.key))
        nested = f"{self.key}/fixture-nested"
        with self.assertRaises(PermissionError):
            session.navigation_request(nested, self.key)
        observation = scan(session.navigation_request(nested, self.key, enter_mount=True))
        self.assertTrue(session.integrate(observation))
        self.assertEqual(observation["summary"]["logical_bytes"], len(b"deep mount"))
        self.assertEqual(observation["exclusions"].get("FILESYSTEM_BOUNDARY", 0), 0)
        self.assertTrue(session.integrate(scan(session.request_for(self.key))))
        self.assertIs(session.report_result("."), original)
        self.assertEqual(session.node(".")["logical_bytes"], 5)
        self.assertEqual(directory_rows(session, "volumes")[-1]["coverage"], MOUNT_COVERAGE)

    def test_mount_must_still_match_and_unexpected_mount_is_refused(self):
        session, _ = self.initial()
        approved = session.navigation_request(self.key, "volumes", enter_mount=True)
        with patch("diranalyser_core.engine.mount_view", return_value=([None], set())):
            no_mount = scan(approved)
        self.assertEqual(no_mount["status"], "failed")
        self.assertFalse(session.integrate(no_mount))
        ordinary = session.request_for("volumes/fixture-local")
        with patch(
            "diranalyser_core.engine.mount_view", return_value=([None], {"volumes/fixture-local"})
        ):
            changed = scan(ordinary)
        self.assertEqual(changed["status"], "failed")
        self.assertEqual(changed["counters"].get("metadata_calls", 0), 0)

    def test_desktop_confirm_parent_and_cached_reopen(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core import gui

        app = gui.W.QApplication.instance() or gui.W.QApplication([])
        session, original = self.initial()
        window = gui.Window(self.request.policy, Settings(self.base), str(self.root))
        self.addCleanup(window.close)
        window.session, window.last = session, original
        window.navigate("volumes")
        model = window.model
        idx = next(i for i, row in enumerate(model.rows) if row["key"] == self.key)
        for col in (1, 2, 3):
            self.assertEqual(model.data(model.index(idx, col)), "N/A")
        self.assertEqual(model.data(model.index(idx, 4)), MOUNT_COVERAGE)
        with (
            patch.object(window, "run") as start,
            patch.object(gui.W.QMessageBox, "question") as confirm,
        ):
            confirm.return_value = gui.W.QMessageBox.StandardButton.No
            window.navigate(self.key)
            start.assert_not_called()
            self.assertEqual(window.current, "volumes")
            confirm.return_value = gui.W.QMessageBox.StandardButton.Yes
            window.navigate(self.key)
            self.assertIn("separate observation", confirm.call_args.args[2])
            window.completed(scan(start.call_args.args[0]))
            self.assertEqual(window.current, self.key)
            self.assertIn("Storage observation", window.storage_observation.text())
            window.up.click()
            self.assertEqual(window.current, "volumes")
            self.assertEqual(window.address.text(), str(self.root))
            window.navigate(self.key)
            self.assertEqual(start.call_count, 1)
            self.assertEqual(confirm.call_count, 2)
            self.assertIs(window.last, original)
        app.processEvents()

    def test_shell_and_reports_keep_exclusions_visible(self):
        session, original = self.initial()
        browser = Browser(self.request.policy, Settings(self.base))
        browser.session, browser.result, browser.path = session, original, "volumes"
        with redirect_stdout(io.StringIO()) as output:
            browser.listing()
            self.assertIn(MOUNT_COVERAGE, output.getvalue())
            self.assertIn("N/A", output.getvalue())
            with (
                patch("builtins.input", return_value="y") as consent,
                patch(
                    "diranalyser_core.shell.wait_job",
                    side_effect=lambda request, **_: (scan(request), False),
                ) as job,
            ):
                browser.navigate(self.key)
                self.assertIn("separate observation", consent.call_args.args[0])
                self.assertEqual(job.call_count, 1)
            browser.execute(["up"])
        self.assertEqual(browser.path, "volumes")
        self.assertIs(browser.result, original)
        for profile in ("executive", "standard", "technical", "performance"):
            view = report_view(original, policy=self.request.policy, profile=profile, identified=False)
            self.assertEqual(view["exclusions"]["FILESYSTEM_BOUNDARY"], 1)
            self.assertTrue(
                mount_exclusion_note(view).startswith("Filesystem boundary entries skipped: 1.")
            )
            self.assertNotIn("fixture-mount", str(view))
        from pypdf import PdfReader

        pdf, html = self.base / "exclusions.pdf", self.base / "exclusions.html"
        pdf_file(view, pdf)
        html_file(view, html, "size")
        self.assertIn("Filesystem boundary entries skipped: 1", PdfReader(pdf).pages[0].extract_text())
        self.assertIn("Filesystem boundary entries skipped: 1", html.read_text())


class MountProviders(unittest.TestCase):
    def test_windows_probe_only_accepts_confirmed_mounted_folder(self):
        from diranalyser_core import windows_security

        with (
            patch.object(windows_security, "mounted_volume_name", return_value="volume") as probe,
            patch("diranalyser_core.engine.os.name", "nt"),
        ):
            mount = SimpleNamespace(st_reparse_tag=0xA0000003)
            link = SimpleNamespace(st_reparse_tag=0xA000000C)
            self.assertIsNone(mounted_volume("fixture-link", link))
            probe.assert_not_called()
            self.assertEqual(mounted_volume("fixture-mount", mount), "volume")
            probe.return_value = None
            self.assertIsNone(mounted_volume("fixture-junction", mount))

    def test_path_based_provider_verifies_the_approved_volume(self):
        base = Path.cwd() / "synthetic-volume-root"
        target = base / "fixture-mount"
        ordinary = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1, st_ino=11, st_file_attributes=0)
        marker = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1, st_ino=12, st_file_attributes=0x400)
        volume = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=2, st_ino=21, st_file_attributes=0)
        fs = NativeFS()
        fs.anchored = False
        with (
            patch(
                "diranalyser_core.engine.os.lstat",
                side_effect=lambda path: marker if Path(path) == target else ordinary,
            ),
            patch("diranalyser_core.engine.os.stat", return_value=volume) as followed,
            patch(
                "diranalyser_core.engine.mounted_volume",
                side_effect=lambda path, st: "volume-guid" if st is marker else None,
            ) as identify,
        ):
            with self.assertRaises(OSError):
                fs.navigation_stat(str(target), (str(base), (1, 11), None, {}))
            followed.assert_not_called()
            routes = {"fixture-mount": {"object_key": (1, 12), "volume": "volume-guid"}}
            anchor = (str(base), (1, 11), None, routes)
            self.assertIs(fs.navigation_stat(str(target), anchor), volume)
            followed.assert_called_once_with(target)
            routes["fixture-mount"]["volume"] = "old-volume"
            with self.assertRaises(OSError):
                fs.navigation_stat(str(target), anchor)
            identify.side_effect = None
            identify.return_value = None
            with self.assertRaises(OSError):
                fs.navigation_stat(str(target), anchor)
            self.assertEqual(followed.call_count, 1)

    def test_device_changes_and_windows_markers_are_retained_within_budget(self):
        from test_core import Generated

        class Filesystems(Generated):
            def open(self, frame, absolute, parent, name, st):
                if frame.depth:
                    raise AssertionError("Unexpected filesystem traversal")
                return (
                    SimpleNamespace(
                        name=name,
                        info=SimpleNamespace(
                            st_mode=mode,
                            st_dev=device,
                            st_ino=i + 5,
                            st_file_attributes=attr,
                            st_reparse_tag=tag,
                            st_mtime_ns=1,
                        ),
                    )
                    for i, (name, mode, device, attr, tag) in enumerate(
                        (
                            ("device", stat.S_IFDIR, 2, 0, 0),
                            ("volume", stat.S_IFDIR, 1, 0x400, 0xA0000003),
                            ("junction", stat.S_IFDIR, 1, 0x400, 0xA0000003),
                            ("symlink", stat.S_IFLNK, 1, 0x400, 0xA000000C),
                        )
                    )
                )

        request = ScanRequest(".", max_nodes=1)
        with patch(
            "diranalyser_core.engine.mounted_volume",
            side_effect=lambda path, _: "volume-guid" if path.endswith("volume") else None,
        ):
            result = scan(request, fs=Filesystems())
        self.assertEqual(result["exclusions"]["FILESYSTEM_BOUNDARY"], 2)
        self.assertEqual(result["exclusions"]["LINK"], 2)
        self.assertEqual(result["summary"]["directories"], 0)
        self.assertEqual(result["summary"]["direct_mounts"], 2)
        self.assertEqual(len(result["mounts"]), 1)
        session = Session(request)
        self.assertTrue(session.integrate(result))
        self.assertEqual(directory_rows(session, ".")[-1]["label"], "Other mount boundaries (1)")
