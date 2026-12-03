"""Desktop acceptance for grouped evidence, diagnostics and explicit report selection."""

import errno
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from diranalyser_core.engine import NativeFS, scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.reports import report_view
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings


@unittest.skipUnless(
    importlib.util.find_spec("PySide6") or importlib.util.find_spec("PyQt5"), "Qt required"
)
class Desktop098(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core import gui

        cls.gui = gui
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        root = base / "Synthetic scope"
        for path in ("old/nested", "recent/nested", "empty", "denied"):
            (root / path).mkdir(parents=True)
        (root / "top-level.txt").write_text("Synthetic direct file")
        for branch, stamp in (("old", 1500000000), ("recent", 1650000000)):
            file = root / branch / "nested/sample.bin"
            file.write_bytes(b"fixture")
            os.utime(file, (stamp, stamp))
            for folder in (file.parent, file.parent.parent):
                os.utime(folder, (1400000000, 1400000000))
        policy = Policy.administration()
        req = ScanRequest(str(root), policy=policy, distribution=True, largest_files=10)
        fs = NativeFS()
        native = fs.open

        def open_folder(frame, *args):
            if frame.rel == "denied":
                raise OSError(errno.EACCES, "Synthetic denied directory")
            return native(frame, *args)

        with patch.object(fs, "open", side_effect=open_folder):
            self.result = scan(req, fs=fs)
        self.w = self.gui.Window(policy, Settings(base), str(root))
        self.addCleanup(self.w.close)
        self.w.session = Session(req)
        self.w.session.integrate(self.result)
        self.w.last = self.w.last_attempt = self.result
        self.w.redraw()
        self.w.tabs.setCurrentIndex(1)

    def test_analysis_scope_chronology_columns_and_export(self):
        w = self.w
        self.assertEqual(w.analysis_scope.currentData(), "first-level")
        with patch.object(w, "run", side_effect=AssertionError("unexpected traversal")):
            w.find_view.setCurrentText("Directory modification times")
            table = w.find_table
            self.assertEqual(table.rowCount(), 4)
            self.assertEqual(table.columnCount(), 7)
            w.lifecycle_fields = (
                "path",
                "newest_mtime_ns",
                "newest_birth_ns",
                "directory_mtime_ns",
                "coverage",
            )
            w.show_findings()
            table.horizontalHeader().sectionClicked.emit(1)
            names = [table.item(i, 0).text() for i in range(table.rowCount())]
            self.assertLess(names.index("old"), names.index("recent"))
            w.current_analysis_export()
            self.assertIn("Directory modification times", w.export_preview.toPlainText())
            selection = w.report_selection_spec(self.result)
            section = selection["sections"][0]
            self.assertEqual([r[0] for r in section["rows"]], names)
            self.assertEqual(section["columns"][-1], "Coverage")
            view = report_view(
                self.result, policy=w.policy, identified=True, profile="standard", selection=selection
            )
            self.assertEqual(view["sections"][0]["rows"], section["rows"])
            self.assertEqual(view["analysis_scope"], "first-level")
            self.assertEqual(view["result_id"], self.result["result_id"])
            w.tabs.setCurrentIndex(1)
            w.analysis_scope.setCurrentIndex(1)
            self.assertGreater(w.find_table.rowCount(), 4)
            w.find_view.setCurrentText("Largest directories")
            self.assertEqual(w.analysis_scope.currentData(), "normal")
            w.persist_display()
            self.assertEqual(w.settings.values["analysis_scope"], "normal")

    def test_analysis_default_and_manual_order_apply_before_top_n(self):
        w = self.w
        table = w.find_table
        header = table.horizontalHeader()
        for scope, size_column in (("normal", 1), ("first-level", 2)):
            with self.subTest(scope=scope):
                w.analysis_scope.setCurrentIndex(w.analysis_scope.findData(scope))
                w.rank_limit.setValue(2)
                w.find_view.setCurrentText("Largest files")
                self.assertEqual(header.sortIndicatorSection(), size_column)
                self.assertEqual(header.sortIndicatorOrder(), self.gui.Qt.SortOrder.DescendingOrder)
                current = w.find_evidence.copy()
                self.assertEqual(current[0][size_column], len("Synthetic direct file"))

                header.sectionClicked.emit(size_column)
                least = w.find_evidence.copy()
                self.assertEqual([row[size_column] for row in least], [7, 7])
                w.current_analysis_export()
                self.assertEqual(w.report_selection_spec(self.result)["sections"][0]["rows"], least)

                w.report_content.setCurrentIndex(w.report_content.findData("selected"))
                w.report_sections = {"Largest files"}
                self.assertEqual(w.report_selection_spec(self.result)["sections"][0]["rows"], current)
                self.assertEqual(w.find_evidence, least)

                w.find_view.setCurrentText("Oldest modification")
                column = header.sortIndicatorSection()
                self.assertIn("Oldest modification", table.horizontalHeaderItem(column).text())
                self.assertEqual(header.sortIndicatorOrder(), self.gui.Qt.SortOrder.AscendingOrder)
                w.find_view.setCurrentText("Most recently modified")
                column = header.sortIndicatorSection()
                self.assertEqual(header.sortIndicatorOrder(), self.gui.Qt.SortOrder.DescendingOrder)
                self.assertRegex(table.item(0, column).text(), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
                self.assertIn("UTC", table.item(0, column).toolTip())

    def test_unknown_survives_storage_and_recursive_distributions(self):
        w = self.w
        table = {r["label"]: r for r in w.model.rows}
        self.assertIsNone(table["denied"]["bytes"])
        self.assertEqual(table["empty"]["bytes"], 0)
        self.assertNotIn(table["denied"], w.chart.measured_rows())
        self.assertIn(table["empty"], w.chart.measured_rows())
        self.assertIn("Partial", w.coverage_note.text())
        self.assertIn("1 error ·", w.coverage_note.text())
        self.assertEqual(table["Files in current directory"]["coverage"], "complete")
        w.find_view.setCurrentText("Storage distribution")
        direct = next(
            i
            for i in range(w.find_table.rowCount())
            if w.find_table.item(i, 0).text() == "Files in current directory"
        )
        self.assertEqual(w.find_table.item(direct, 4).text(), "complete")
        w.find_view.setCurrentText("Largest directories")
        self.assertEqual(w.find_table.item(w.find_table.rowCount() - 1, 0).text(), "denied")
        for mode in ("File age", "File size", "File type"):
            w.find_view.setCurrentText(mode)
            self.assertEqual(w.find_table.horizontalHeaderItem(0).text(), "Directory")
            values = [
                tuple(w.find_table.item(i, j).text() for j in range(3))
                for i in range(w.find_table.rowCount())
            ]
            self.assertTrue(any(r[0] == "old" and r[2] == "1" for r in values))
        w.find_view.setCurrentText("Directory creation times")
        self.assertIn("denied", [w.find_table.item(i, 0).text() for i in range(w.find_table.rowCount())])

    def test_attempt_diagnostics_and_report_privacy(self):
        w = self.w
        gui = self.gui
        snapshots = []

        def read(dialog):
            snapshots.append(dialog.findChild(gui.W.QPlainTextEdit).toPlainText())
            return 0

        with patch.object(gui.W.QDialog, "exec", read):
            w.error_details()
            self.assertIn("denied", snapshots[-1])
            self.assertIn("errno", snapshots[-1])
            self.assertIn("1 error · 0 samples omitted", snapshots[-1])
            w.pseudonym.setChecked(True)
            w.error_details()
            self.assertNotIn(self.result["root"], snapshots[-1])
            self.assertNotIn("relative_path", snapshots[-1])
        w.report_content.setCurrentIndex(w.report_content.findData("all"))
        spec = w.report_selection_spec(self.result)
        view = report_view(
            self.result, policy=w.policy, profile="technical", identified=False, selection=spec
        )
        self.assertNotIn(self.result["root"], str(view))
        self.assertNotIn("sample.bin", str(view))
        self.assertTrue(any(s["name"] == "File age" for s in view["sections"]))

    def test_large_numeric_columns_fit_and_manual_width_survives_redraw(self):
        w, gui = self.w, self.gui
        branch = next(r for r in self.result["nodes"] if r["path"] == "old")
        branch["files"] = 377425
        w.resize(1020, 800)
        w.show()
        self.app.processEvents()
        w.redraw()
        column = w.model.fields.index("files")
        self.assertGreater(
            w.table.columnWidth(column), w.table.fontMetrics().horizontalAdvance("377,425")
        )
        w.table.setColumnWidth(column, 145)
        w.redraw()
        self.assertEqual(w.table.columnWidth(column), 145)

        w.find_view.setCurrentText("Regular file count")
        table = w.find_table
        self.assertGreater(table.columnWidth(2), table.fontMetrics().horizontalAdvance("377,425"))
        table.setColumnWidth(2, 184)
        w.redraw()
        self.assertEqual(table.columnWidth(2), 184)
        self.assertEqual(
            table.horizontalHeader().sectionResizeMode(0), gui.W.QHeaderView.ResizeMode.Interactive
        )

    def test_selected_branch_reuses_immutable_parent_rows(self):
        w = self.w
        w.current = "old"
        w.find_view.setCurrentText("Directory modification times")
        with patch.object(w, "run", side_effect=AssertionError("unexpected filesystem access")):
            w.show_findings()
            result = w.selected_result()
            self.assertEqual(result["result_id"], self.result["result_id"])
            self.assertEqual(Path(result["root"]).name, "old")
            self.assertEqual(
                [w.find_table.item(i, 0).text() for i in range(w.find_table.rowCount())], ["nested"]
            )
            w.current_analysis_export()
            self.assertEqual(w.report_selection_spec(result)["sections"][0]["rows"][0][0], "nested")

    def test_native_permission_export_respects_report_policy(self):
        w = self.w
        policy = w.policy
        self.assertFalse(policy.inventory)
        req = ScanRequest(str(self.result["root"]), policy=policy, acl=True)
        result = scan(req)
        w.session, w.last = Session(req), result
        w.session.integrate(result)
        w.find_view.setCurrentText("Permissions and identity")
        w.redraw()
        self.assertGreater(w.find_table.rowCount(), 0)
        w.current_analysis_export()
        section = w.report_selection_spec(result)["sections"][0]
        self.assertEqual(section["rows"], [])
        self.assertNotIn(result["root"], str(section))
        self.assertIn("policy", section["note"])
        self.assertIn("restricted", w.export_preview.toPlainText())

    def test_directory_export_reuses_observation_and_authorizes_a_new_collection_only_for_omissions(
        self,
    ):
        import csv
        import time

        w, gui = self.w, self.gui
        destination = Path(self.result["root"]).parent
        w.output_approvals.add(destination.resolve())
        w.exp_path.setText(str(destination))
        for capped in (False, True):
            req = ScanRequest(str(self.result["root"]), policy=w.policy, max_nodes=2 if capped else 50)
            result = scan(req)
            w.session, w.last = Session(req), result
            w.session.integrate(result)
            target = destination / ("staged.csv" if capped else "retained.csv")
            with (
                patch.object(gui.W.QDialog, "exec", return_value=1),
                patch.object(w, "choose_name", return_value=target),
                patch.object(w, "destination", return_value=destination),
            ):
                w.directory_export()
            until = time.monotonic() + 15
            while w.exporter:
                self.app.processEvents()
                self.assertLess(time.monotonic(), until)
                time.sleep(0.01)
            self.assertTrue(target.is_file(), w.state_text.text())
            with target.open(newline="") as src:
                self.assertEqual(
                    {r["Directory name"] for r in csv.DictReader(src)},
                    {"old", "recent", "empty", "denied"},
                )
            self.assertIs(w.last, result)
