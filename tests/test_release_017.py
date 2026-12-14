"""Branch navigation and source-field regressions on synthetic trees."""

import os
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path, PurePosixPath
from unittest.mock import patch

from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings
from diranalyser_core.shell import Browser


class NavigationAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core import gui

        cls.gui = gui
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.root = self.base / "Synthetic root"
        self.root.mkdir()
        parent = self.root
        self.paths = ["."]
        for i in range(1, 13):
            parent /= f"level-{i:02}"
            parent.mkdir()
            child = parent / "sibling"
            child.mkdir()
            (child / "sample.bin").write_bytes(b"test")
            self.paths.append(parent.relative_to(self.root).as_posix())

    def window(self, profile):
        settings = Settings(self.base)
        settings.values.update(profile=profile, largest_files=1)
        window = self.gui.Window(Policy.administration(), settings, str(self.root))
        self.addCleanup(window.close)
        return window

    def finish(self, window):
        deadline = time.monotonic() + 10
        while window.job:
            self.app.processEvents()
            self.assertLess(time.monotonic(), deadline, window.state_text.text())
            time.sleep(0.005)
        self.app.processEvents()

    def test_quick_and_detailed_twelve_levels_and_return(self):
        for profile in ("quick", "detailed"):
            with self.subTest(profile=profile):
                w = self.window(profile)
                with (
                    patch.object(w, "run", wraps=w.run) as jobs,
                    patch.object(
                        self.gui.W.QMessageBox,
                        "question",
                        return_value=self.gui.W.QMessageBox.StandardButton.Yes,
                    ) as confirm,
                ):
                    w.start.click()
                    self.finish(w)
                    session = w.session
                    original = session.report_result(".")
                    w.navigate(self.paths[1])
                    self.assertEqual(jobs.call_count, 1)
                    self.assertTrue(w.session.needs_navigation(self.paths[2]))
                    late_file = self.root / self.paths[2] / "additional-synthetic.bin"
                    late_file.write_bytes(b"later observation")
                    self.addCleanup(late_file.unlink, missing_ok=True)

                    for path in self.paths[2:]:
                        w.navigate(path)
                        self.finish(w)
                        self.assertEqual(w.current, path, w.state_text.text())
                        self.assertEqual(w.address.text(), str(self.root))
                        self.assertTrue(any(r["label"] == "sibling" for r in w.model.rows))
                        if path == self.paths[2]:
                            branch = session.report_result(path)
                            self.assertNotEqual(branch["result_id"], original["result_id"])
                            self.assertGreater(session.node(path)["logical_bytes"], 44)
                            self.assertIn("Storage observation", w.storage_observation.text())

                    count = jobs.call_count
                    w.back()
                    self.assertEqual(w.current, self.paths[-2])
                    w.next()
                    self.assertEqual(w.current, self.paths[-1])
                    self.assertEqual(jobs.call_count, count)

                    for parent in reversed(self.paths[:-1]):
                        w.up.click()
                        self.finish(w)
                        self.assertEqual(w.current, parent)
                    self.assertEqual(w.address.text(), str(self.root))
                    self.assertIs(w.last, original)
                    self.assertIs(session.report_result("."), original)
                    self.assertFalse(session.node(".")["mixed_counts"])
                    self.assertTrue(original["largest_files"])
                    self.assertLessEqual(len(session._navigation), 3)
                    self.assertGreater(confirm.call_count, 0)
                    requests = [call.args[0] for call in jobs.call_args_list]
                    self.assertEqual([r.root for r in requests].count(str(self.root)), 1)
                    for request in requests[1:]:
                        self.assertEqual(request.profile, profile)
                        self.assertTrue(Path(request.root).is_relative_to(self.root))
                        self.assertIsNone(request.sink)
                        self.assertFalse(request.acl or request.identity or request.directory_service)
                    w.close()
                    late_file.unlink()

    def test_decline_and_cancel_keep_selection_and_analysis(self):
        w = self.window("quick")
        w.start.click()
        self.finish(w)
        w.navigate(self.paths[1])
        prior = w.session.report_result(".")
        with patch.object(
            self.gui.W.QMessageBox, "question", return_value=self.gui.W.QMessageBox.StandardButton.No
        ):
            w.navigate(self.paths[2])
        self.assertEqual(w.current, self.paths[1])
        self.assertIsNone(w.job)
        request = w.session.navigation_request
        with (
            patch.object(
                w.session,
                "navigation_request",
                side_effect=lambda *args: replace(request(*args), rate_limit=1),
            ),
            patch.object(
                self.gui.W.QMessageBox,
                "question",
                return_value=self.gui.W.QMessageBox.StandardButton.Yes,
            ),
        ):
            w.navigate(self.paths[2])
            self.assertTrue(w.cancel.isEnabled())
            w.cancel.click()
            self.finish(w)
        self.assertEqual(w.current, self.paths[1])
        self.assertIs(w.session.report_result("."), prior)
        self.assertIsNone(w.session.report_result(self.paths[2]))

    def test_use_current_path_sticks_until_an_explicit_edit(self):
        w = self.window("quick")
        self.assertEqual(
            w.use_current.toolTip(),
            "Use the currently displayed directory as the source for the next scan.",
        )
        with (
            patch.object(w, "run", wraps=w.run) as jobs,
            patch.object(
                self.gui.W.QMessageBox,
                "question",
                return_value=self.gui.W.QMessageBox.StandardButton.Yes,
            ),
        ):
            w.start.click()
            self.finish(w)
            original = w.session
            root_observation = original.report_result(".")
            w.navigate(self.paths[1])
            self.assertEqual(w.address.text(), str(self.root))
            w.address.setText(str(self.base / "edited before copy"))
            w.use_current.click()
            copied = str(self.root / self.paths[1])
            self.assertEqual(w.address.text(), copied)
            self.assertEqual(jobs.call_count, 1)
            self.assertIs(w.session, original)
            self.assertIs(w.last, root_observation)

            w.navigate(self.paths[2])
            self.finish(w)
            self.assertEqual(w.address.text(), copied)
            w.up.click()
            self.assertEqual(w.address.text(), copied)
            w.tabs.setCurrentIndex(1)
            w.tabs.setCurrentIndex(w.reports_index)
            w.profile.setCurrentText("detailed")
            self.assertEqual(w.address.text(), copied)
            w.refresh_btn.click()
            self.finish(w)
            self.assertEqual(w.address.text(), copied)
            self.assertIs(w.session, original)
            self.assertEqual(w.session.base.root, str(self.root))
            self.assertEqual(jobs.call_args.args[0].root, copied)

            w.tabs.setCurrentIndex(0)
            w.start.click()
            self.finish(w)
            self.assertEqual(w.address.text(), copied)
            self.assertEqual(w.session.base.root, copied)
            self.assertEqual(w.session.base.profile, "detailed")
            self.assertEqual(w.current, ".")
            w.address.setText(str(self.root))
            self.assertEqual(w.address.text(), str(self.root))

    def test_partial_cached_children_and_original_exclusion_scope(self):
        branch = self.paths[1]
        req = ScanRequest(str(self.root), max_nodes=3, excludes=(f"{branch}/excluded",))
        (self.root / branch / "excluded").mkdir()
        session = Session(req)
        original = scan(req)
        self.assertTrue(session.integrate(original))
        self.assertEqual(len(session.children(branch)), 1)
        self.assertTrue(session.needs_navigation(branch))
        focus = scan(session.navigation_request(branch, "."))
        self.assertTrue(session.integrate(focus))
        self.assertFalse(session.needs_navigation(branch))
        self.assertCountEqual(
            [Path(row["path"]).name for row in session.children(branch)], ["level-02", "sibling"]
        )
        self.assertEqual(focus["exclusions"]["PATTERN"], 1)
        self.assertIs(session.report_result("."), original)

    def test_navigation_continues_when_frame_cap_prevented_listing(self):
        req = ScanRequest(str(self.root), max_frames=2)
        session = Session(req)
        self.assertTrue(session.integrate(scan(req)))
        path = self.paths[2]
        self.assertFalse(session.node(path)["direct_complete"])
        self.assertTrue(session.needs_navigation(path))
        self.assertTrue(session.integrate(scan(session.navigation_request(path, self.paths[1]))))
        self.assertFalse(session.needs_navigation(path))
        self.assertEqual(len(session.children(path)), 2)

    def test_shell_uses_cached_branches_and_explicit_collection(self):
        req = ScanRequest(str(self.root))
        shell = Browser(req.policy, Settings(self.base))
        shell.session = Session(req)
        shell.result = scan(req)
        self.assertTrue(shell.session.integrate(shell.result))
        original = shell.result
        with (
            patch("builtins.print"),
            patch("builtins.input", return_value="y") as consent,
            patch(
                "diranalyser_core.shell.wait_job",
                side_effect=lambda request, **_: (scan(request), False),
            ) as job,
        ):
            shell.navigate(self.paths[1])
            shell.navigate(self.paths[2])
            self.assertEqual(job.call_count, 1)
            self.assertEqual(consent.call_count, 1)
            shell.navigate(self.paths[1])
            shell.navigate(self.paths[2])
            self.assertEqual(job.call_count, 1)
        self.assertEqual(shell.path, self.paths[2])
        self.assertIs(shell.result, original)

    @unittest.skipUnless(os.name == "posix", "POSIX symlink replacement fixture")
    def test_navigation_rejects_replaced_symlink_ancestor(self):
        req = ScanRequest(str(self.root))
        session = Session(req)
        self.assertTrue(session.integrate(scan(req)))
        target = self.paths[2]
        request = session.navigation_request(target, self.paths[1])
        head = self.root / PurePosixPath(target).parts[0]
        external = self.base / "Moved fixture"
        head.rename(external)
        head.symlink_to(external, target_is_directory=True)
        result = scan(request)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["counters"].get("metadata_calls", 0), 0)
        self.assertFalse(session.integrate(result))
