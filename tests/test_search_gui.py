"""Functional tests for the Search workspace on a synthetic native filesystem."""

import importlib.util
import json
import os
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path

from diranalyser_core.policy import Policy
from diranalyser_core.settings import Settings


MATCHES = {
    "dir1/src/main.py", "dir2/main.cpp", "dir4", "dir5", "dir10/data/measurements/run1.csv",
}
NORMAL = {
    "dir1", "dir1/README.md", "dir1/LICENSE", "dir1/src", "dir1/src/main.py",
    "dir1/src/module.py", "dir1/docs", "dir1/docs/manual.pdf",
    "dir2", "dir2/main.cpp", "dir2/include", "dir2/include/header.h",
    "dir3", "dir4", "dir4/old_data.csv", "dir5", "dir6",
    "dir10", "dir10/README.md", "dir10/data", "dir10/data/measurements",
    "dir10/data/measurements/run1.csv", "dir10/data/measurements/run2.csv",
    "dir10/archive", "dir10/archive/old_data.csv", "notes.txt",
}
STRICT_CONTEXT = {".", "dir1", "dir1/src", "dir2", "dir10", "dir10/data", "dir10/data/measurements"}


def project_fixture(root):
    files = (
        "dir1/README.md", "dir1/LICENSE", "dir1/src/main.py", "dir1/src/module.py",
        "dir1/docs/manual.pdf", "dir2/main.cpp", "dir2/include/header.h", "dir3/old.txt",
        "dir4/old_data.csv", "dir6/old.py", "dir10/README.md",
        "dir10/data/measurements/run1.csv", "dir10/data/measurements/run2.csv",
        "dir10/archive/old_data.csv", "notes.txt",
    )
    (root / "dir5").mkdir(parents=True)
    for path in files:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"Synthetic file\n")
    old = datetime(2023, 5, 5, 12).timestamp()
    recent = datetime(2024, 6, 15, 12).timestamp()
    for path in sorted(root.rglob("*"), reverse=True):
        stamp = recent if path.relative_to(root).as_posix() in MATCHES else old
        os.utime(path, (stamp, stamp))
    os.utime(root, (old, old))


@unittest.skipUnless(
    importlib.util.find_spec("PySide6") or importlib.util.find_spec("PyQt5"), "Qt required"
)
class SearchDesktop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core import gui

        if gui.BINDING == "PySide6":
            from PySide6.QtTest import QTest
        else:
            from PyQt5.QtTest import QTest

        cls.gui, cls.test = gui, QTest
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])
        cls.app.setStyle("Fusion")

    def setUp(self):
        state = tempfile.TemporaryDirectory(prefix="diranalyser-qt-search-")
        self.addCleanup(state.cleanup)
        self.base = Path(state.name)
        self.root, self.output = self.base / "projects", self.base / "output"
        project_fixture(self.root)
        self.output.mkdir()
        settings = Settings(self.base)
        settings.values.update(output_directory=str(self.output), open_bundle=False)
        self.w = self.gui.Window(Policy.administration(), settings)
        self.addCleanup(self.close_window)
        self.w.show()
        self.w.tabs.setCurrentIndex(self.w.search_index)
        self.tab = self.w.search_tab
        self.w.address.setFocus()
        self.test.keyClicks(self.w.address, str(self.root))
        self.app.processEvents()

    def close_window(self):
        if self.w.job or self.w.exporter:
            self.w.cancel_job()
            self.wait_finished()
        if self.w.help_dialog:
            self.w.help_dialog.close()
        self.w.close()
        self.app.processEvents()

    def choose(self, widget, key):
        target = widget.findData(key)
        self.assertGreaterEqual(target, 0)
        widget.setFocus()
        self.test.keyClick(widget, self.gui.Qt.Key.Key_Home)
        for _ in range(target):
            self.test.keyClick(widget, self.gui.Qt.Key.Key_Down)
        self.assertEqual(widget.currentData(), key)

    def click(self, widget, *, pos=None):
        kwargs = {"pos": pos} if pos is not None else {}
        self.test.mouseClick(widget, self.gui.Qt.MouseButton.LeftButton, **kwargs)
        self.app.processEvents()

    def wait_finished(self):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.app.processEvents()
            if not (self.w.job or self.w.exporter):
                return
            time.sleep(0.02)
        self.fail("Worker did not finish: " + self.w.state_text.text())

    def type_date(self, boundary, text):
        edit = boundary.date.lineEdit()
        boundary.date.setFocus()
        edit.selectAll()
        self.test.keyClicks(edit, text)

    def path_set(self):
        return {row["path"] for row in self.tab.visible_rows}

    def calendar_day(self, boundary, year, month, day):
        edit = boundary.date
        self.click(edit, pos=self.gui.C.QPoint(edit.width() - 10, edit.height() // 2))
        calendar = edit.calendarWidget()
        self.assertTrue(calendar.isVisible())
        calendar.setCurrentPage(year, month)
        grid = calendar.findChild(self.gui.W.QTableView)
        model = grid.model()
        for row in range(2, 6):
            for col in range(model.columnCount()):
                index = model.index(row, col)
                if index.data() == day:
                    self.click(grid.viewport(), pos=grid.visualRect(index).center())
                    self.assertFalse(calendar.isVisible())
                    self.assertEqual(edit.checked_text(), f"{year:04d}-{month:02d}-{day:02d}")
                    return
        self.fail("Calendar date was unavailable")

    def test_calendar_normal_strict_summary_cancel_and_help(self):
        self.assertEqual([self.w.tabs.tabText(i) for i in range(3)], ["Storage", "Findings", "Search"])
        self.assertFalse(self.tab.from_date.isVisible())
        self.choose(self.tab.condition, "between")
        self.assertTrue(self.tab.to_date.isVisible())
        self.type_date(self.tab.from_date, "2024-02-30")
        self.click(self.tab.start_button)
        self.assertIn("valid date", self.w.state_text.text())
        self.assertIsNone(self.w.job)
        self.assertIsNone(self.tab.store)
        self.type_date(self.tab.from_date, "2024-06-15")
        self.type_date(self.tab.to_date, "2024-06-14")
        self.click(self.tab.start_button)
        self.assertIsNone(self.w.job)
        self.assertIsNone(self.tab.store)
        self.calendar_day(self.tab.to_date, 2024, 6, 15)
        self.click(self.tab.with_time)
        self.assertTrue(self.tab.from_date.time.isVisible())
        self.tab.from_date.time.setTime(self.gui.C.QTime(11, 0))
        self.tab.to_date.time.setTime(self.gui.C.QTime(13, 30))
        self.click(self.tab.start_button)
        self.assertIsNotNone(self.w.job)
        self.assertRegex(self.w.state_text.text(), r"Starting metadata search|running")
        self.wait_finished()
        self.assertEqual(self.path_set() - {"."}, NORMAL)
        self.assertIn("5 matches", self.tab.note.text())
        self.assertEqual(self.tab.view.currentData(), "tree")
        all_items = self.tab.tree.findItems("dir1", self.gui.Qt.MatchFlag.MatchExactly | self.gui.Qt.MatchFlag.MatchRecursive)
        self.assertEqual(len(all_items), 1)
        item = all_items[0]
        self.assertGreater(item.childCount(), 0)
        self.tab.tree.scrollToItem(item)
        rect = self.tab.tree.visualItemRect(item)
        branch_button = self.gui.C.QPoint(rect.left() - self.tab.tree.indentation() // 2, rect.center().y())
        self.click(self.tab.tree.viewport(), pos=branch_button)
        self.assertTrue(item.isExpanded())
        self.click(self.tab.tree.viewport(), pos=branch_button)
        self.assertFalse(item.isExpanded())

        store, observation = self.tab.store, self.tab.result
        self.click(self.tab.strict)
        self.assertEqual(self.tab.view.currentData(), "tree")
        self.assertEqual(self.path_set(), MATCHES | STRICT_CONTEXT)
        self.assertEqual(next(row["inclusion"] for row in self.tab.visible_rows if row["path"] == "dir1"), "path context")
        self.choose(self.tab.view, "flat")
        self.assertEqual(self.path_set(), MATCHES)
        self.assertEqual(self.tab.tree.topLevelItemCount(), 5)
        self.assertIs(self.tab.store, store)
        self.assertIsNone(self.w.job)
        self.choose(self.tab.view, "summary")
        self.assertEqual({row["path"] for row in self.tab.visible_rows}, {
            ".", "dir1", "dir1/docs", "dir1/src", "dir2", "dir2/include", "dir3", "dir4",
            "dir5", "dir6", "dir10", "dir10/archive", "dir10/data", "dir10/data/measurements",
        })
        self.choose(self.tab.filter, "no_match")
        self.assertEqual(self.path_set(), {"dir1/docs", "dir2/include", "dir3", "dir6", "dir10/archive"})

        self.choose(self.tab.condition, "all")
        self.w.options["rate_limit"] = 2
        self.click(self.tab.start_button)
        self.assertIsNotNone(self.w.job)
        self.click(self.w.cancel)
        self.wait_finished()
        self.assertIs(self.tab.result, observation)
        self.assertIn("Prior search observation retained", self.w.state_text.text())
        self.click(self.w.help_button)
        self.assertTrue(self.w.help_dialog.isVisible())
        self.assertIn("Search", self.w.help_dialog.findChild(self.gui.W.QTextBrowser).toPlainText())

    def test_selected_result_view_survives_search_refresh_and_mode_changes(self):
        self.assertEqual(self.tab.view.currentData(), "tree")
        self.choose(self.tab.view, "flat")
        self.choose(self.tab.condition, "between")
        self.type_date(self.tab.from_date, "2024-06-15")
        self.type_date(self.tab.to_date, "2024-06-15")
        self.assertEqual(self.tab.view.currentData(), "flat")
        self.click(self.tab.start_button)
        self.wait_finished()
        self.assertEqual(self.tab.view.currentData(), "flat")
        self.assertFalse(self.tab.tree.rootIsDecorated())
        self.assertEqual(self.path_set(), NORMAL)
        observation = self.tab.result["result_id"]

        self.click(self.tab.strict)
        self.assertEqual(self.tab.view.currentData(), "flat")
        self.assertEqual(self.path_set(), MATCHES)
        self.assertEqual(self.tab.result["result_id"], observation)
        self.assertIsNone(self.w.job)
        self.tab.name.setFocus()
        self.test.keyClicks(self.tab.name, "main")
        self.assertEqual(self.tab.view.currentData(), "flat")
        self.test.keyClick(self.tab.name, self.gui.Qt.Key.Key_F5)
        self.wait_finished()
        self.assertNotEqual(self.tab.result["result_id"], observation)
        self.assertEqual(self.tab.view.currentData(), "flat")
        self.assertEqual(self.path_set(), {"dir1/src/main.py", "dir2/main.cpp"})

        self.choose(self.tab.view, "tree")
        observation = self.tab.result["result_id"]
        self.tab.name.clear()
        self.assertEqual(self.tab.view.currentData(), "tree")
        self.click(self.tab.start_button)
        self.wait_finished()
        self.assertNotEqual(self.tab.result["result_id"], observation)
        self.assertEqual(self.tab.view.currentData(), "tree")
        self.assertTrue(self.tab.tree.rootIsDecorated())
        self.assertEqual(self.path_set(), MATCHES | STRICT_CONTEXT)
        self.assertGreater(self.tab.tree.topLevelItem(0).childCount(), 0)
        self.assertEqual({row["path"] for row in self.tab.visible_rows if row["inclusion"] == "path context"}, STRICT_CONTEXT)

        self.click(self.tab.strict)
        self.assertEqual(self.tab.view.currentData(), "tree")
        self.assertEqual(self.path_set(), NORMAL | {"."})
        observation = self.tab.result["result_id"]
        self.tab.name.setFocus()
        self.test.keyClick(self.tab.name, self.gui.Qt.Key.Key_F5)
        self.wait_finished()
        self.assertNotEqual(self.tab.result["result_id"], observation)
        self.assertEqual(self.tab.view.currentData(), "tree")
        self.assertEqual(self.path_set(), NORMAL | {"."})

    def test_saved_result_view_is_restored_on_restart(self):
        self.choose(self.tab.view, "flat")
        settings_menu = self.w.menuBar().actions()[0].menu()
        save = next(action for action in settings_menu.actions() if action.text() == "Save settings…")
        save.trigger()
        state = self.w.settings.target
        self.assertEqual(json.loads(state.read_bytes())["search_view"], "flat")
        self.close_window()

        self.w = self.gui.Window(Policy.administration(), Settings(self.base))
        self.w.show()
        self.w.tabs.setCurrentIndex(self.w.search_index)
        self.tab = self.w.search_tab
        self.app.processEvents()
        self.assertEqual(self.tab.view.currentData(), "flat")
        self.assertFalse(self.tab.tree.rootIsDecorated())
        self.assertFalse(self.tab.strict.isChecked())

    def test_paged_order_clipboard_anomalies_and_reports(self):
        root = self.base / "series"
        root.mkdir()
        regular = {f"series {index:03d}.txt" for index in range(112)}
        for index, name in enumerate(sorted(regular)):
            (root / name).write_bytes(b"x" * (index + 1))
        (root / "empty.dat").touch()
        future = datetime(2090, 7, 1, 12).timestamp()
        os.utime(root / "empty.dat", (future, future))
        self.w.address.setText(str(root))
        self.choose(self.tab.object_type, "files")
        self.click(self.tab.strict)
        self.choose(self.tab.view, "flat")
        self.click(self.tab.start_button)
        self.wait_finished()
        self.w.resize(900, 650)
        self.app.processEvents()
        self.assertTrue(self.tab.tree.isVisible() and self.tab.export_button.isVisible())
        self.assertGreater(self.tab.tree.height(), self.tab.start_button.height() * 5)
        self.assertIn("Page 1 of 2", self.tab.page_label.text())
        header = self.tab.tree.header()
        pos = self.gui.C.QPoint(header.sectionViewportPosition(0) + 60, header.height() // 2)
        self.click(header.viewport(), pos=pos)
        self.assertEqual(self.tab.tree.topLevelItem(0).text(0), "series 111.txt")
        self.click(self.tab.next)
        self.assertIn("Page 2 of 2", self.tab.page_label.text())
        self.assertEqual(self.tab.tree.topLevelItemCount(), 13)
        self.assertEqual(self.tab.tree.topLevelItem(0).text(0), "series 011.txt")
        self.click(self.tab.previous)
        self.assertIn("Page 1 of 2", self.tab.page_label.text())
        self.click(self.tab.next)
        item = self.tab.tree.topLevelItem(0)
        self.click(self.tab.tree.viewport(), pos=self.tab.tree.visualItemRect(item).center())
        self.click(self.tab.copy_button)
        self.assertIn("series 011.txt", self.app.clipboard().text())

        def direct(*option_keys):
            dialog = self.app.activeModalWidget()
            for key in ("json", *option_keys):
                choices = next(
                    box for box in dialog.findChildren(self.gui.W.QComboBox) if box.findData(key) >= 0
                )
                choices.setCurrentIndex(choices.findData(key))
            buttons = dialog.findChild(self.gui.W.QDialogButtonBox)
            buttons.button(self.gui.W.QDialogButtonBox.StandardButton.Ok).click()

        self.gui.C.QTimer.singleShot(60, direct)
        self.click(self.tab.export_button)
        self.wait_finished()
        exported = list(self.output.glob("*.json"))
        self.assertEqual(len(exported), 1, self.w.state_text.text())
        report = json.loads(exported[0].read_bytes())

        def strings(value):
            if isinstance(value, dict):
                for part in value.values():
                    yield from strings(part)
            elif isinstance(value, list):
                for part in value:
                    yield from strings(part)
            elif isinstance(value, str):
                yield value

        self.assertEqual((regular | {"empty.dat"}) & set(strings(report)), regular | {"empty.dat"})
        self.gui.C.QTimer.singleShot(60, lambda: direct("page"))
        self.click(self.tab.export_button)
        self.wait_finished()
        page_report = json.loads(self.w.last_report.read_bytes())
        page_rows = page_report["tables"]["Search results"]["rows"]
        self.assertEqual({row["path"] for row in page_rows}, {
            "empty.dat", *(f"series {index:03d}.txt" for index in range(12)),
        })
        self.click(self.tab.report_button)
        self.assertEqual(self.w.tabs.currentIndex(), self.w.reports_index)
        self.assertEqual(self.w.report_content.currentData(), "search")
        self.assertIn("113 matches", self.w.export_preview.toPlainText())
        self.choose(self.w.exp_profile, "technical")
        self.w.fmt.setCurrentText("json")
        self.click(self.w.exp_button)
        self.wait_finished()
        self.assertEqual(len(list(self.output.glob("*.json"))), 3, self.w.state_text.text())
        self.assertIn("series 111.txt", set(strings(json.loads(self.w.last_report.read_bytes()))))

        self.w.tabs.setCurrentIndex(self.w.search_index)
        self.choose(self.tab.search_type, "anomalies")

        def select_anomaly():
            dialog = self.app.activeModalWidget()
            for check in dialog.findChildren(self.gui.W.QCheckBox):
                if check.text() in {"Zero-byte files", "Future modification time"}:
                    check.click()
            buttons = dialog.findChild(self.gui.W.QDialogButtonBox)
            buttons.button(self.gui.W.QDialogButtonBox.StandardButton.Ok).click()

        self.gui.C.QTimer.singleShot(60, select_anomaly)
        self.click(self.tab.diagnostics)
        self.click(self.tab.start_button)
        self.wait_finished()
        self.assertEqual(self.path_set(), {"empty.dat"})
        self.choose(self.tab.view, "anomalies")
        self.assertEqual(self.tab.tree.topLevelItemCount(), 2)
        item = next(
            self.tab.tree.topLevelItem(index) for index in range(2)
            if self.tab.tree.topLevelItem(index).text(2) == "Zero-byte files"
        )
        self.click(self.tab.tree.viewport(), pos=self.tab.tree.visualItemRect(item).center())
        self.gui.C.QTimer.singleShot(60, lambda: direct("anomalies", "selected"))
        self.click(self.tab.export_button)
        self.wait_finished()
        anomalies = json.loads(self.w.last_report.read_bytes())["tables"]["Search anomalies"]["rows"]
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0]["path"], "empty.dat")
        self.assertIn("zero", anomalies[0]["anomaly"].lower())
