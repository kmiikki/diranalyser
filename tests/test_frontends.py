"""Synthetic integration checks of real entry points and the offscreen Qt client."""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

APP = Path(__file__).resolve().parents[1]


class EntryTests(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("PySide6"), "requires PySide6")
    def test_portable_gui_first_close_readback_and_scanned_installation_guard(self):
        from scripts.package import build

        with tempfile.TemporaryDirectory(prefix="diranalyser-portable-settings-") as td:
            base = Path(td).resolve()
            archive = base / "portable.zip"
            build(archive)
            workspace = base / "Other working directory"
            workspace.mkdir()
            fixture = base / "Outside fixture"
            fixture.mkdir()
            (fixture / "entry").write_bytes(b"synthetic")
            hook = base / "hook"
            hook.mkdir()
            (hook / "sitecustomize.py").write_text(
                """import os
import traceback
from pathlib import Path
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMainWindow

run_loop = QApplication.exec

def checked_exec():
    app = QApplication.instance()
    window = next(w for w in app.topLevelWidgets() if isinstance(w, QMainWindow))
    source = os.environ["FIXTURE_SOURCE"]

    def close():
        try:
            if source:
                assert window.last and window.last["root"] == source, window.state_text.text()
            assert window.close()
            QTimer.singleShot(0, app.quit)
        except Exception:
            traceback.print_exc()
            app.exit(3)

    def start():
        try:
            target = Path(os.environ["EXPECTED_SETTINGS"])
            assert window.settings.target == target
            assert window.settings.warning is None
            if target.exists():
                assert window.unit.currentText() == "IEC"
                assert not window.compact_layout.isChecked()
                window.unit.setCurrentText("SI")
            else:
                assert window.settings.auto
                assert window.compact_layout.isChecked()
                window.unit.setCurrentText("IEC")
                window.compact_layout.setChecked(False)
            if source:
                window.address.setText(source)
                window.start.click()
                window.job.finished.connect(lambda: QTimer.singleShot(0, close))
            else:
                close()
        except Exception:
            traceback.print_exc()
            app.exit(3)

    QTimer.singleShot(0, start)
    QTimer.singleShot(12000, lambda: app.exit(2))
    return run_loop()

QApplication.exec = staticmethod(checked_exec)
""",
                encoding="utf-8",
            )
            env = dict(
                os.environ,
                PYTHONPATH=str(hook),
                PYTHONDONTWRITEBYTECODE="1",
                DIRANALYSER_QT="PySide6",
                QT_QPA_PLATFORM="offscreen",
            )
            env.pop("DIRANALYSER_POLICY", None)

            def launch(install, cwd, source=None):
                proc = subprocess.run(
                    [sys.executable, "-B", str(install / "diranalyser.py")],
                    cwd=cwd,
                    env=dict(
                        env,
                        FIXTURE_SOURCE=str(source or ""),
                        EXPECTED_SETTINGS=str(install / "diranalyser.json"),
                    ),
                    capture_output=True,
                    text=True,
                    timeout=16,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertFalse((workspace / "diranalyser.json").exists())
                return proc.stdout

            parent = base / "Protected source"
            install = parent / "Portable Å"
            with ZipFile(archive) as portable:
                portable.extractall(install)
            settings = install / "diranalyser.json"
            self.assertFalse(settings.exists())
            output = launch(install, install, parent)
            self.assertIn("Output is inside an analysed scope", output)
            self.assertIn("Save settings as", output)
            self.assertNotIn("ValueError", output)
            self.assertFalse(settings.exists())

            self.assertNotIn("Could not create", launch(install, workspace, fixture))
            original = settings.read_bytes()
            saved = json.loads(original)
            self.assertEqual(saved["schema_version"], 1)
            self.assertEqual(saved["size_system"], "IEC")
            self.assertFalse(saved["compact_layout"])
            self.assertEqual(saved["output_directory"], "")
            self.assertNotIn(str(fixture), original.decode())
            self.assertNotIn("Could not create", launch(install, workspace, parent))
            self.assertEqual(settings.read_bytes(), original)
            self.assertFalse(list(install.glob(".diranalyser-settings-*")))

    def test_batch_and_redirection(self):
        with tempfile.TemporaryDirectory() as td:
            fixture = Path(td, "source")
            branch = fixture / "private-name-canary"
            branch.mkdir(parents=True)
            (branch / "=another-canary").write_bytes(b"1234")
            run = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(APP / "diranalyser.py"),
                    "scan",
                    str(fixture),
                    "--json",
                    "--pseudonymise",
                    "--largest-files",
                    "3",
                ],
                cwd=td,
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(run.stdout)
            self.assertNotIn("canary", run.stdout + run.stderr)
            self.assertEqual(data["totals"]["logical_bytes"], 4)
            self.assertEqual(list(Path(td).iterdir()), [fixture])

    def test_required_policy_all_entry_modes(self):
        for mode in (["scan", "."], ["cli"], ["gui"], ["inspect", "summary.json"]):
            run = subprocess.run(
                [sys.executable, "-B", str(APP / "diranalyser.py"), *mode, "--policy", "no-policy.json"],
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(run.returncode, 2)
            self.assertNotIn(b"Traceback", run.stderr)

    def test_shell_protects_restricted_stdout(self):
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings
        from diranalyser_core.shell import Browser

        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()) as out:
            root = Path(td, "hidden-source-canary")
            root.mkdir()
            (root / "hidden-file-canary").write_bytes(b"protected")
            state = Browser(Policy(aggregates=False), Settings(td))
            state.scan(str(root))
            state.execute(["ls"])
            for command in (["summary"], ["quota", "1000"]):
                with self.assertRaises(ValueError):
                    state.execute(command)
            self.assertNotIn("canary", out.getvalue())
            self.assertNotIn("9 B", out.getvalue())

    @unittest.skipUnless(importlib.util.find_spec("PyQt5"), "alternative installed Qt binding")
    def test_pyqt5_scan_and_chart(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td, "Tree")
            (source / "branch").mkdir(parents=True)
            (source / "branch" / "item").write_bytes(b"123")
            script = """from PyQt5 import QtCore,QtWidgets
from diranalyser_core.gui import Window
from diranalyser_core.policy import Policy
from diranalyser_core.settings import Settings
import sys
app=QtWidgets.QApplication([])
window=Window(Policy(),Settings(sys.argv[1]),sys.argv[2])
window.show()
window.start_root()
def check():
    if window.job is not None:
        return
    assert window.last and window.last['summary']['logical_bytes']==3
    window.select_key('branch')
    window.chart.repaint()
    assert window.chart.key=='branch' and window.chart.hit
    window.close()
timer=QtCore.QTimer()
timer.timeout.connect(check)
timer.start(30)
QtCore.QTimer.singleShot(6000,lambda:app.exit(2))
sys.exit(app.exec())
"""
            env = dict(
                os.environ,
                DIRANALYSER_QT="PyQt5",
                QT_QPA_PLATFORM="offscreen",
                PYTHONDONTWRITEBYTECODE="1",
            )
            p = subprocess.run(
                [sys.executable, "-B", "-c", script, td, str(source)],
                cwd=APP,
                env=env,
                capture_output=True,
                timeout=12,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

    def test_offline_refuses_inapplicable_output_profile(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td, "private.json")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(APP / "diranalyser.py"),
                    "report",
                    "saved.json",
                    "--report",
                    "performance",
                    "--format",
                    "json",
                    "--output",
                    str(target),
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(target.exists())

    def test_shell_cache_navigation(self):
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings
        from diranalyser_core.shell import Browser

        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()):
            root = Path(td, "root")
            (root / "one" / "two").mkdir(parents=True)
            (root / "one" / "two" / "item").write_bytes(b"x")
            browser = Browser(Policy(), Settings(td))
            browser.scan(str(root))
            result = browser.result["result_id"]
            browser.execute(["cd", "one"])
            self.assertEqual(browser.path, "one")
            self.assertEqual(browser.result["result_id"], result)
            browser.execute(["up"])
            self.assertEqual(browser.path, ".")
            browser.execute(["quota", "100"])

    @unittest.skipUnless(
        os.name == "posix" and importlib.util.find_spec("PySide6"), "native isolated Qt cache test"
    )
    def test_gui_start_and_shutdown_have_no_hidden_profile(self):
        with tempfile.TemporaryDirectory(prefix="diranalyser-qt-privacy-") as td:
            home = Path(td, "empty-home")
            home.mkdir()
            runtime = Path(td, "runtime")
            runtime.mkdir(mode=0o700)
            config = Path(td, "explicit.json")
            config.write_text('{"schema_version":1}')
            env = dict(
                os.environ,
                HOME=str(home),
                XDG_CONFIG_HOME=str(home / "config"),
                XDG_CACHE_HOME=str(home / "cache"),
                XDG_DATA_HOME=str(home / "data"),
                XDG_RUNTIME_DIR=str(runtime),
                QT_QPA_PLATFORM="offscreen",
                PYTHONDONTWRITEBYTECODE="1",
            )
            script = """from PySide6 import QtCore, QtWidgets
from diranalyser_core.gui import Window
from diranalyser_core.settings import Settings
from diranalyser_core.policy import Policy
import sys
app=QtWidgets.QApplication([])
win=Window(Policy(),Settings('.',sys.argv[1]))
win.show()
QtCore.QTimer.singleShot(100,win.close)
sys.exit(app.exec())
"""
            run = subprocess.run(
                [sys.executable, "-B", "-c", script, str(config)],
                cwd=APP,
                env=env,
                timeout=15,
                capture_output=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(
                [p.relative_to(home).as_posix() for p in home.rglob("*") if p.is_file()], []
            )
            self.assertEqual(config.read_text(), '{"schema_version":1}')


@unittest.skipUnless(importlib.util.find_spec("PySide6"), "requires PySide6")
class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6 import QtWidgets

        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication(["Synthetic acceptance"])
        cls.app.setStyle("Fusion")

    def pump(self, done, seconds=8):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.app.processEvents()
            if done():
                return
            time.sleep(0.01)
        self.fail("GUI operation timed out")

    def test_compact_chart_paints_each_name_and_value_with_a_scrollable_row_budget(self):
        from diranalyser_core import gui
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings

        with tempfile.TemporaryDirectory() as td:
            root = Path(td, "Synthetic source")
            for i in range(20):
                branch = root / f"Branch {i:02d}" / "Samples"
                branch.mkdir(parents=True)
                with (branch / "entry").open("wb") as stream:
                    stream.truncate(2_000_000 - i)
            for name in ("Tiny folder", "Empty folder"):
                (root / name).mkdir()
            (root / "Tiny folder" / "entry").write_bytes(b"x")

            config = Settings(td)
            config.values["manual_quota"] = 20_000_000
            window = gui.Window(Policy.administration(), config, str(root))
            self.addCleanup(window.close)
            window.resize(1130, 740)
            window.topn.setValue(30)
            window.showNormal()
            window.start.click()
            self.pump(lambda: window.job is None)
            window.last["capacity"].update(total=100_000_000, used=60_000_000)
            chart = window.chart
            chart.rows = [
                *chart.rows,
                dict(
                    key="unavailable",
                    label="Unavailable folder",
                    bytes=None,
                    files=None,
                    directories=None,
                    coverage="partial",
                ),
            ]
            self.assertFalse(window.isMaximized())
            self.assertTrue(window.compact_layout.isChecked())
            self.assertEqual(window.orient.currentText(), "Horizontal")
            child_rows = {row["label"] for row in chart.rows}

            texts, bars = [], []

            class RecordingPainter(gui.G.QPainter):
                def drawText(self, *args):
                    texts.append(args)
                    return super().drawText(*args)

                def fillRect(self, rect, color):
                    if isinstance(rect, gui.C.QRectF) and color.name() == "#24776c":
                        bars.append(rect)
                    return super().fillRect(rect, color)

            def paint_page():
                texts.clear()
                bars.clear()
                with (
                    patch.object(gui.G, "QPainter", RecordingPainter),
                    patch.object(chart, "draw_bars", wraps=chart.draw_bars) as drawn,
                ):
                    chart.grab()
                _, plot, _, _, divisor, axis, _, _, _ = drawn.call_args.args
                largest = max(chart.amount(row) or 0 for row in chart.rows)
                if largest and divisor:
                    self.assertEqual(axis.end, largest / divisor)
                names_and_values = {}
                for i, (_, row) in enumerate(chart.hit):
                    name, value = texts[2 * i : 2 * i + 2]
                    name_box, name_flags, name_text = name
                    value_box, value_flags, value_text = value
                    self.assertEqual(name_text, row["label"])
                    self.assertEqual(name_box.top(), value_box.top())
                    self.assertLess(name_box.right(), value_box.left())
                    self.assertTrue(name_flags & gui.Qt.AlignmentFlag.AlignLeft)
                    self.assertTrue(value_flags & gui.Qt.AlignmentFlag.AlignRight)
                    amount = chart.amount(row)
                    exact = bool(largest and amount == largest)
                    self.assertEqual(value_text, chart.value_text(amount, chart.chart_total(chart.rows)))
                    if exact and divisor:
                        self.assertAlmostEqual(bars[i].right(), plot.right())
                    names_and_values[name_text] = value_text
                return names_and_values, drawn.call_args.args[5:8]

            with patch.object(window, "run", side_effect=AssertionError("unexpected scan")):
                for scale in ("Linear", "Log"):
                    window.scale.setCurrentText(scale)
                    for index in range(window.chart_metric.count()):
                        window.chart_metric.setCurrentIndex(index)
                        chart.compact_scroll.setValue(0)
                        values, axis = paint_page()
                        self.assertTrue(chart.compact_scroll.isVisible())
                        self.assertTrue(values)
                        offset = chart.compact_scroll.pageStep()
                        while chart.compact_scroll.value() < chart.compact_scroll.maximum():
                            chart.compact_scroll.setValue(chart.compact_scroll.value() + offset)
                            next_values, next_axis = paint_page()
                            values.update(next_values)
                            self.assertEqual(next_axis, axis)
                        self.assertEqual(values.keys(), child_rows - {"Unavailable folder"})
                        self.assertIn("1 N/A omitted", axis[2])
                        if chart.chart_metric == "Logical size":
                            self.assertEqual(values["Tiny folder"], "1 B")
                            self.assertEqual(values["Empty folder"], "0 B")
                            self.assertIn("MB", axis[2])
                        elif chart.chart_metric.endswith("%"):
                            self.assertEqual(values["Empty folder"], "0.0%")

                config.values["manual_quota"] = 0
                window.chart_options()
                unavailable, _ = paint_page()
                self.assertEqual(set(unavailable.values()), {"N/A"})
                window.chart_metric.setCurrentText("Logical size")
                chart.compact_scroll.setValue(0)
                window.select_key("Tiny folder")
                visible, _ = paint_page()
                self.assertIn("Tiny folder", visible)
            window.close()

    def test_storage_axes_units_grid_and_saved_preferences(self):
        from PySide6 import QtCore, QtTest
        from diranalyser_core import gui
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings

        with tempfile.TemporaryDirectory() as td:
            root = Path(td, "Synthetic source")
            child = root / "Fieldwork"
            branch = child / "branch"
            branch.mkdir(parents=True)
            for path, length in ((branch / "large", 2_001_234), (child / "sample", 1234)):
                with path.open("wb") as sample:
                    sample.truncate(length)
            (root / "Empty").mkdir()
            policy = Policy.administration()
            cfg = Settings(td)
            cfg.values["manual_quota"] = 1_000_000
            window = gui.Window(policy, cfg, str(root))
            window.show()
            window.start.click()
            self.pump(lambda: window.job is None)
            chart = window.chart
            self.assertTrue(window.show_grid.isChecked())
            self.assertTrue(window.compact_layout.isChecked())
            baseline = window.last["result_id"]
            with patch.object(window, "run", side_effect=AssertionError("unexpected collection")):
                for orientation in ("Horizontal", "Vertical"):
                    window.orient.setCurrentText(orientation)
                    for scale in ("Linear", "Log"):
                        window.scale.setCurrentText(scale)
                        for system, unit in (("SI", "MB"), ("IEC", "MiB")):
                            window.unit.setCurrentText(system)
                            for index in range(window.chart_metric.count()):
                                window.chart_metric.setCurrentIndex(index)
                                with patch.object(chart, "draw_bars", wraps=chart.draw_bars) as drawn:
                                    on = chart.grab().toImage()
                                    _, plot, rows, labels, _, axis, ticks, title, _ = (
                                        drawn.call_args.args
                                    )
                                metric = window.chart_metric.currentText()
                                self.assertEqual(chart.vertical, orientation == "Vertical")
                                self.assertEqual(axis.log, scale == "Log")
                                self.assertEqual("Log10" in title, axis.log)
                                self.assertTrue(ticks)
                                self.assertTrue(
                                    all(
                                        plot.contains(rect.center()) or chart.vertical
                                        for rect, _ in chart.hit
                                    )
                                )
                                if metric == "Logical size":
                                    self.assertIn(f"({unit})", title)
                                    if chart.vertical:
                                        self.assertIn(gui.size(2_002_468, system), labels)
                                if metric == "Size / Quota %":
                                    self.assertGreater(axis.end, 100)
                                if "%" in metric:
                                    self.assertIn("(%)", title)
                                self.assertIn("Empty", [row["key"] for row in rows])
                                window.show_grid.click()
                                with patch.object(chart, "draw_bars", wraps=chart.draw_bars) as drawn:
                                    off = chart.grab().toImage()
                                    self.assertEqual(drawn.call_args.args[5:8], (axis, ticks, title))
                                self.assertFalse(chart.show_grid)
                                if len(ticks) > 2 or metric == "Logical size":
                                    self.assertNotEqual(on, off)
                                window.show_grid.click()
                window.chart_metric.setCurrentText("Logical size")
                chart.grab()
                target = next(rect for rect, row in chart.hit if row["key"] == "Fieldwork")
                with patch.object(gui.W.QToolTip, "showText") as tooltip:
                    QtTest.QTest.mouseMove(chart, target.center())
                    self.assertIn("2,002,468 B", tooltip.call_args.args[1])
                QtTest.QTest.mouseClick(chart, QtCore.Qt.MouseButton.LeftButton, pos=target.center())
                self.assertEqual(window.table.currentIndex().data(gui.ROLE), "Fieldwork")
                self.assertFalse(window.compact_layout.isEnabled())
                vertical = chart.grab().toImage()
                window.compact_layout.setChecked(False)
                self.assertEqual(chart.grab().toImage(), vertical)
                window.orient.setCurrentText("Horizontal")
                self.assertTrue(window.compact_layout.isEnabled())
                self.assertFalse(window.compact_layout.isChecked())
                for scale in ("Linear", "Log"):
                    window.scale.setCurrentText(scale)
                    with patch.object(chart, "draw_bars", wraps=chart.draw_bars) as drawn:
                        side_labels = chart.grab().toImage()
                        side_plot = drawn.call_args.args[1]
                    window.compact_layout.click()
                    with (
                        patch.object(chart, "draw_bars", wraps=chart.draw_bars) as drawn,
                        patch.object(chart, "draw_compact_bar", wraps=chart.draw_compact_bar) as bars,
                    ):
                        compact = chart.grab().toImage()
                        self.assertGreater(drawn.call_args.args[1].width(), side_plot.width())
                        self.assertEqual(bars.call_count, len(chart.hit))
                    self.assertNotEqual(compact, side_labels)
                    window.compact_layout.click()
                window.orient.setCurrentText("Vertical")
                self.assertFalse(window.compact_layout.isEnabled())
                self.assertFalse(window.compact_layout.isChecked())
                window.show_grid.click()
                self.assertTrue(window.settings_action("save"))
            self.assertEqual(window.last["result_id"], baseline)
            self.assertFalse(Settings(td).values["show_grid"])
            self.assertFalse(Settings(td).values["compact_layout"])
            window.navigate("Fieldwork")
            self.pump(lambda: window.job is None)
            window.go_up()
            self.assertEqual(window.current, ".")
            window.start.click()
            self.pump(lambda: window.job is None)
            self.assertFalse(chart.show_grid)
            self.assertFalse(chart.compact_layout)
            window.close()
            restarted = gui.Window(policy, Settings(td))
            self.assertFalse(restarted.show_grid.isChecked())
            self.assertFalse(restarted.chart.show_grid)
            self.assertFalse(restarted.compact_layout.isChecked())
            self.assertFalse(restarted.chart.compact_layout)
            restarted.close()

        chart = gui.DirectoryChart()
        chart.rows = [
            dict(key="zero", label="Zero", bytes=0, coverage="complete"),
            dict(key="unknown", label="Unknown", bytes=None, coverage="partial"),
        ]
        chart.scale = "Log"
        with patch.object(chart, "draw_bars", wraps=chart.draw_bars) as drawn:
            chart.grab()
            self.assertEqual(drawn.call_args.args[3], ["0 B"])
            self.assertIn("1 N/A omitted", drawn.call_args.args[7])
        chart.rows.pop(0)
        chart.grab()
        self.assertFalse(chart.hit)
        chart.rows.clear()
        chart.grab()
        self.assertFalse(chart.hit)

    def test_scan_clears_storage_and_findings_selection(self):
        from PySide6 import QtCore, QtTest

        from diranalyser_core.gui import ROLE, Window
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings

        td = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(td, "Synthetic storage")
        for name in ("Archive", "Samples"):
            branch = root / name
            branch.mkdir(parents=True)
            (branch / "item").write_bytes(name.encode())
        win = Window(Policy(), Settings(td), str(root))
        win.show()
        self.addCleanup(win.close)
        win.start_root()
        self.pump(lambda: win.job is None)
        qt = QtCore.Qt
        selection = win.table.selectionModel()

        def assert_clear():
            self.assertFalse(selection.hasSelection())
            self.assertIsNone(win.chart.key)

        for orientation in ("Horizontal", "Vertical"):
            with self.subTest(orientation=orientation):
                win.orient.setCurrentText(orientation)
                assert_clear()
                win.table.setFocus(qt.FocusReason.TabFocusReason)
                selection.setCurrentIndex(
                    win.model.index(0, 0), QtCore.QItemSelectionModel.SelectionFlag.NoUpdate
                )
                win.redraw()
                win.table.sortByColumn(0, qt.SortOrder.AscendingOrder)
                assert_clear()

                index = win.model.index(0, 0)
                QtTest.QTest.mouseClick(
                    win.table.viewport(), qt.MouseButton.LeftButton,
                    pos=win.table.visualRect(index).center(),
                )
                self.assertEqual(win.chart.key, index.data(ROLE))
                win.table.sortByColumn(0, qt.SortOrder.DescendingOrder)
                self.assertEqual(win.chart.key, selection.selectedRows()[0].data(ROLE))
                win.redraw()
                self.assertEqual(win.chart.key, selection.selectedRows()[0].data(ROLE))

                win.chart.grab()
                bar, row = next((r, v) for r, v in win.chart.hit if v["key"] != win.chart.key)
                QtTest.QTest.mouseClick(win.chart, qt.MouseButton.LeftButton, pos=bar.center())
                self.assertEqual(selection.selectedRows()[0].data(ROLE), row["key"])
                win.refresh()
                assert_clear()
                win.select_key(row["key"])
                self.assertEqual(win.chart.key, row["key"])
                self.pump(lambda: win.job is None)
                assert_clear()

        win.tabs.setCurrentIndex(1)
        win.find_view.setCurrentText("Storage distribution")
        win.find_table.selectRow(0)
        self.assertTrue(win.find_table.selectionModel().hasSelection())
        win.start_root()
        self.assertFalse(win.find_table.selectionModel().hasSelection())
        self.pump(lambda: win.job is None)
        self.assertFalse(win.find_table.selectionModel().hasSelection())
        win.find_table.setFocus(qt.FocusReason.TabFocusReason)
        self.app.processEvents()
        self.assertFalse(win.find_table.selectionModel().hasSelection())
        win.find_table.horizontalHeader().sectionClicked.emit(1)
        self.assertFalse(win.find_table.selectionModel().hasSelection())
        self.assertIsNone(win.find_chart.key)
        assert_clear()

    def test_navigation_chart_focus_and_screenshot(self):
        from PySide6 import QtCore, QtTest

        from diranalyser_core.gui import STYLE, Window
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings

        with tempfile.TemporaryDirectory() as td:
            root = Path(td, "Research storage")
            for name, n in (
                ("Simulations", 1000000),
                ("Measurements", 820000),
                ("Reference material", 270000),
                ("Documentation", 140000),
            ):
                child = root / name / "Series A"
                child.mkdir(parents=True)
                with (child / "synthetic.bin").open("wb") as f:
                    f.truncate(n)
            (root / "notes.txt").write_text("Synthetic fixture", encoding="utf-8")
            win = Window(Policy(), Settings(td), str(root))
            self.app.setStyleSheet(STYLE)
            win.show()
            win.start_root()
            self.pump(lambda: win.job is None)
            self.assertIsNotNone(win.last, win.state_text.text())
            self.assertEqual(win.last["summary"]["files"], 5)
            win.address.setText("Research storage (synthetic fixture)")
            key = win.model.rows[0]["key"]
            win.select_key(key)
            self.assertEqual(win.current, ".")
            self.assertEqual(win.chart.key, key)
            win.chart.repaint()
            bar = next(rect for rect, row in win.chart.hit if row["key"] == key)
            QtTest.QTest.mouseClick(win.chart, QtCore.Qt.MouseButton.LeftButton, pos=bar.center())
            self.assertEqual(win.current, ".")
            snap = os.environ.get("DIRANALYSER_DEMO_SCREENSHOT")
            if snap:
                self.assertTrue(win.grab().save(snap))
            QtTest.QTest.mouseDClick(win.chart, QtCore.Qt.MouseButton.LeftButton, pos=bar.center())
            self.assertEqual(win.current, key)
            QtTest.QTest.keyClick(win.table, QtCore.Qt.Key.Key_Backspace)
            self.assertEqual(win.current, ".")
            win.table.sortByColumn(0, QtCore.Qt.SortOrder.DescendingOrder)
            win.select_key(key)
            QtTest.QTest.keyClick(win.table, QtCore.Qt.Key.Key_Return)
            self.assertEqual(win.current, key)
            win.address.setText("abc")
            QtTest.QTest.keyClick(win.address, QtCore.Qt.Key.Key_Backspace)
            self.assertEqual(win.address.text(), "ab")
            self.assertEqual(win.current, key)
            win.close()

    def test_tighten_policy_while_io_blocked(self):
        import multiprocessing

        from test_core import Blocked

        from diranalyser_core import gui
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings
        from diranalyser_core.supervisor import ScanJob

        with tempfile.TemporaryDirectory() as td:
            entered = multiprocessing.get_context("spawn").Event()
            fs = Blocked(entered)
            win = gui.Window(Policy.personal(), Settings(td), td)
            with patch.object(gui, "ScanJob", lambda req: ScanJob(req, fs=fs, cancel_grace=0.15)):
                win.start_root()
                self.pump(entered.is_set)
                win.restrict_policy(Policy())
                self.assertTrue(win.policy.inventory)
                self.assertIsNotNone(win.pending_policy)
                self.assertFalse(win.start.isEnabled())
                self.pump(lambda: win.job is None)
                self.assertFalse(win.policy.inventory)
                self.assertIsNone(win.session)
                self.assertEqual(win.address.text(), "")
                self.assertEqual(win.details.toPlainText(), "")
                self.assertEqual(win.model.rowCount(), 0)
                self.assertEqual(win.chart.hit, [])
                win.close()

    def test_live_cancel_and_heartbeat(self):
        from PySide6 import QtCore

        from diranalyser_core.gui import Window
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings

        with tempfile.TemporaryDirectory() as td:
            source = Path(td, "tree")
            source.mkdir()
            for n in range(100):
                (source / str(n)).touch()
            win = Window(Policy(), Settings(td), str(source))
            win.options["rate_limit"] = 20
            timer = QtCore.QTimer(win)
            ticks = []
            timer.timeout.connect(lambda: ticks.append(time.monotonic()))
            timer.start(100)
            win.start_root()
            self.pump(lambda: len(ticks) >= 12)
            t = time.monotonic()
            win.cancel_job()
            visible = time.monotonic() - t
            self.assertIn("requested", win.state_text.text())
            self.pump(lambda: win.job is None)
            self.assertEqual(win.last_attempt["status"], "cancelled")
            delays = sorted(b - a for a, b in zip(ticks, ticks[1:]))
            p95 = delays[int(0.95 * (len(delays) - 1))]
            self.assertLess(p95, 0.25)
            self.assertLess(max(delays), 1)
            self.assertLess(visible, 0.5)
            print(
                f"Qt heartbeat interval p95={p95:.3f}s max={max(delays):.3f}s, cancel UI={visible:.4f}s, terminal={time.monotonic() - t:.3f}s"
            )
            win.close()
