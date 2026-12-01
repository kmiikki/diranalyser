"""Portable source paths and offline desktop presentation regressions."""

import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from diranalyser_core import __release_status__, __version__
from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest, source_path
from diranalyser_core.policy import Policy
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings
from diranalyser_core.shell import Browser
from test_release_016 import Survey

ROOT = Path(__file__).resolve().parents[1]


class BetaPresentation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core import gui

        cls.gui = gui
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])
        cls.app.setQuitOnLastWindowClosed(False)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name).resolve()
        self.home = self.base / "Synthetic home"
        self.projects = self.home / "projects"
        (self.projects / "branch").mkdir(parents=True)
        (self.projects / "payload").write_bytes(b"fixture")
        self.settings = Settings(self.base)
        self.policy = Policy.administration()

    def window(self):
        win = self.gui.Window(self.policy, self.settings)
        self.addCleanup(win.close)
        return win

    def finish(self, win):
        deadline = time.monotonic() + 10
        while win.job:
            self.app.processEvents()
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)
        self.app.processEvents()

    def test_batch_shell_and_desktop_source_paths(self):
        win = self.window()
        shell = Browser(self.policy, self.settings)
        config = self.base / "isolated.json"
        config.write_text('{"schema_version":1}', encoding="utf-8")
        with (
            patch.dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home)),
            chdir(self.home),
            redirect_stdout(io.StringIO()),
        ):
            for value, expected in (
                ("~", self.home),
                ("~/projects", self.projects),
                ("~/projects/", self.projects),
                (str(self.projects), self.projects),
                ("./projects", self.projects),
            ):
                with self.subTest(value=value):
                    batch = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(ROOT / "diranalyser.py"),
                            "scan",
                            value,
                            "--config",
                            str(config),
                            "--quiet",
                            "--json",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=15,
                    )
                    self.assertEqual(batch.returncode, 0, batch.stderr)
                    report = json.loads(batch.stdout)
                    self.assertEqual(report["scope"], str(expected))
                    self.assertEqual(report["application_version"], __version__)
                    shell.scan(value)
                    self.assertEqual(shell.result["root"], str(expected))
                    win.address.setText(value)
                    win.start.click()
                    self.finish(win)
                    self.assertEqual(win.session.base.root, str(expected))
                    self.assertEqual(win.address.text(), value)
            picker = self.gui.SourcePicker("~/projects/", win)
            picker.list_button.click()
            self.finish_picker(picker)
            self.assertEqual(picker.list.count(), 1)
            picker.descend(picker.list.item(0))
            self.finish_picker(picker)
            self.assertEqual(picker.path.text(), str(self.projects / "branch"))
            picker.close()
            with patch.object(win, "start_root", side_effect=AssertionError("replaced the session")):
                win.address.setText("~/projects/")
                win.analyse()
            previous, observation = win.session, win.last
            win.address.setText("~/missing")
            win.start.click()
            self.finish(win)
            self.assertIs(win.session, previous)
            self.assertIs(win.last, observation)
            self.assertIn("prior observation", win.state_text.text())
            self.assertEqual(
                source_path("~/projects/$(literal)$HOME"), str(self.projects / "$(literal)$HOME")
            )

    def finish_picker(self, picker):
        deadline = time.monotonic() + 10
        while picker.worker:
            self.app.processEvents()
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)

    def test_permission_details_leave_incomplete_coverage_and_omissions_visible(self):
        fs = Survey()
        native_open = fs.open

        def incomplete(frame, *args):
            if frame.rel == "d000":
                raise PermissionError(13, "Synthetic denied directory")
            return native_open(frame, *args)

        request = ScanRequest(
            self.projects,
            policy=self.policy,
            acl=True,
            identity=False,
            options={
                "acl_scope": "directories",
                "permission_limit": 4,
                "permission_filters": {"native": "750"},
            },
        )
        with (
            patch.object(fs, "open", side_effect=incomplete),
            patch("diranalyser_core.permissions.native_descriptor", side_effect=fs.descriptor),
        ):
            result = scan(request, fs=fs)
        self.assertEqual(result["coverage"], "partial")
        win = self.window()
        win.session = Session(request)
        self.assertTrue(win.session.integrate(result))
        win.last = result
        win.tabs.setCurrentIndex(1)
        win.find_view.setCurrentText("Permissions and identity")
        win.show()
        self.app.processEvents()
        self.assertTrue(win.analysis_details_toggle.isVisible())
        self.assertFalse(win.analysis_details.isVisible())
        summary = win.find_note.text()
        for expected in (
            "partial",
            "1 filesystem error recorded.",
            "Traversal did not cover",
            "retained",
            "native: 750",
            "confirmed matches omitted",
            "Selection order",
            "Exact Top N",
        ):
            self.assertIn(expected, summary)
        self.assertNotIn("Descendant directories:", summary)
        with patch.object(win, "run", side_effect=AssertionError("unexpected collection")):
            win.analysis_details_toggle.click()
            self.assertTrue(win.analysis_details.isVisible())
            self.assertIn("Descendant directories:", win.analysis_details.toPlainText())
            win.analysis_details_toggle.click()
            self.assertFalse(win.analysis_details.isVisible())
        self.assertEqual(win.find_note.text(), summary)
        self.assertIs(win.last, result)

    def test_offline_help_button_f1_and_active_scan_from_another_cwd(self):
        import importlib

        gui = self.gui
        qt_test = importlib.import_module(f"{gui.W.__name__.split('.')[0]}.QtTest")
        win = self.window()
        win.show()
        self.app.processEvents()
        win.address.setText(str(self.projects))
        win.start.click()
        self.finish(win)
        prior = win.session, win.last, dict(self.settings.values)
        self.settings.values["rate_limit"] = 10
        for i in range(50):
            (self.projects / f"fixture-{i}").touch()
        win.start.click()
        worker = win.job
        self.assertIsNotNone(worker)
        with chdir(self.base):
            win.help_button.click()
            help_window = win.help_dialog
            self.assertTrue(help_window.isVisible())
            self.assertFalse(help_window.isModal())
            self.assertEqual(win.job, worker)
            self.assertEqual((win.session, win.last), prior[:2])
            browser = help_window.browser
            self.assertIn("Operating guide", browser.toPlainText())
            self.assertIn("<h2", browser.toHtml())
            help_window.follow_link(gui.C.QUrl("#ownership-and-native-permissions"))
            self.assertEqual(browser.textCursor().block().text(), "Ownership and native permissions")
            self.assertFalse(
                browser.loadResource(
                    gui.G.QTextDocument.ResourceType.ImageResource, gui.C.QUrl("examples/storage.png")
                ).isNull()
            )
            help_window.follow_link(gui.C.QUrl("reports.md"))
            self.assertTrue(browser.document().baseUrl().toLocalFile().endswith("reports.md"))
            text = browser.toPlainText()
            url = gui.C.QUrl("https://example.invalid/private")
            help_window.follow_link(url)
            self.assertEqual(browser.toPlainText(), text)
            self.assertTrue(help_window.note.isVisible())
            self.assertTrue(
                browser.loadResource(gui.G.QTextDocument.ResourceType.ImageResource, url).isEmpty()
            )
            help_window.back.click()
            browser.selectAll()
            self.assertTrue(browser.textCursor().hasSelection())
            help_window.close()
            win.activateWindow()
            win.address.setFocus()
            self.app.processEvents()
            qt_test.QTest.keyClick(win.address, gui.Qt.Key.Key_F1)
            self.app.processEvents()
            self.assertIs(win.help_dialog, help_window)
            self.assertTrue(help_window.isVisible())
            self.assertEqual(win.windowTitle(), "Diranalyser")
            self.assertEqual(help_window.windowTitle(), "Diranalyser Help")
            help_window.close()
            menus = win.menuBar().actions()
            self.assertEqual([menu.text() for menu in menus], ["Settings", "Help"])
            guide_action, separator, about_action = menus[-1].menu().actions()
            self.assertEqual(guide_action.text(), "User guide")
            self.assertTrue(separator.isSeparator())
            guide_action.trigger()
            self.assertIs(win.help_dialog, help_window)
            self.assertTrue(help_window.isVisible())
            help_window.close()
            about_action.trigger()
            self.assertTrue(win.about_dialog.isVisible())
            self.assertEqual(win.about_dialog.windowTitle(), "About Diranalyser")
            labels = [widget.text() for widget in win.about_dialog.findChildren(gui.W.QLabel)]
            self.assertIn(f"Version {__version__} · {__release_status__}", labels)
            self.assertIn(platform.python_version(), labels)
            self.assertIn(f"{gui.BINDING} {gui.BINDING_VERSION} (Qt {gui.C.qVersion()})", labels)
            self.assertIn(gui.C.QSysInfo.prettyProductName(), labels)
            self.assertIn(platform.machine() or gui.C.QSysInfo.currentCpuArchitecture(), labels)
            self.assertIn("MIT License · See LICENSE in the distribution.", labels)
            self.assertTrue(any(line.startswith("Copyright (c) 2026 ") for line in labels))
            win.about_dialog.close()
            self.assertEqual(self.settings.values, {**prior[2], "rate_limit": 10})
            help_window.close()
            win.cancel_job()
            self.finish(win)
        self.assertEqual((win.session, win.last), prior[:2])

    def test_missing_bundled_guide_is_reported_in_dialog(self):
        dialog = self.gui.GuideDialog(self.window(), self.base)
        self.assertIn("Could not open the bundled help document: guide.md", dialog.browser.toPlainText())

    def test_help_images_fit_the_viewport_at_device_resolution(self):
        gui = self.gui
        dialog = gui.GuideDialog(self.window(), gui.APP_DIR / "docs")
        self.addCleanup(dialog.close)
        dialog.show()
        browser = dialog.browser
        doc = browser.document()
        urls = [
            gui.C.QUrl(f"examples/{name}.png")
            for name in ("storage", "lifecycle", "error-details", "reports")
        ]
        self.assertEqual(browser.images[urls[0]].width(), 2660)

        for window_width in (800, 540, 800):
            dialog.resize(window_width, 660)
            self.app.processEvents()
            self.app.processEvents()
            for url in urls:
                original = browser.images[url]
                rendered = doc.resource(gui.G.QTextDocument.ResourceType.ImageResource, url)
                self.assertEqual(rendered.devicePixelRatio(), browser.devicePixelRatioF())
                self.assertLessEqual(rendered.width(), original.width())
                width = min(
                    browser.viewport().width() - 2 * doc.documentMargin(),
                    original.width() / rendered.devicePixelRatio(),
                )
                self.assertAlmostEqual(rendered.width() / rendered.devicePixelRatio(), width, delta=1)
                self.assertAlmostEqual(
                    rendered.width() / rendered.height(),
                    original.width() / original.height(),
                    delta=0.01,
                )
