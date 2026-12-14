"""Synthetic operator workflows for the first acceptance corrections."""

import csv
import errno
import gzip
import importlib.util
import json
import os
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from diranalyser_core.engine import scan
from diranalyser_core.findings import compatibility_csv
from diranalyser_core.model import ScanRequest
from diranalyser_core.output import (
    component,
    filename,
    friendly_error,
    output_directory,
    publication_risk,
    validate_directory,
)
from diranalyser_core.policy import Policy, from_dict, load_policy
from diranalyser_core.reports import export_report, report_view, verify_evidence
from diranalyser_core.settings import DEFAULTS, Settings


class OperatorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.root = self.folder / "Identified projects"
        (self.root / "Documentation").mkdir(parents=True)
        (self.root / "Documentation" / "sample.txt").write_bytes(b"Hello")
        self.policy = Policy.administration()

    def test_factory_permissions_and_attached_report_policy(self):
        with patch.dict(os.environ, clear=True):
            self.assertEqual(load_policy(), self.policy)
        request = ScanRequest(str(self.root), policy=self.policy)
        self.assertFalse(
            any(
                (
                    request.sink,
                    request.identity,
                    request.acl,
                    request.directory_service,
                    request.policy.inventory,
                    request.policy.history,
                    DEFAULTS["pseudonymise"],
                )
            )
        )
        result = scan(request)
        self.assertNotIn("sink", result["extensions"])
        self.assertEqual(result["counters"]["metadata_calls"], 2)
        for profile in ("executive", "standard", "technical"):
            view = report_view(result, policy=self.policy, profile=profile)
            self.assertEqual(view["scope"], str(self.root))
            self.assertEqual(view["branches"][0]["label"], "Documentation")
            self.assertIsInstance(view["branches"][0]["newest_mtime_ns"], int)
            self.assertEqual(view["elapsed_seconds"], result["elapsed_seconds"])
        for view in (
            report_view(result, policy=self.policy, identified=False),
            report_view(result, policy=replace(self.policy, identified_reports=False)),
            report_view(result, policy=self.policy, profile="performance", identified=True),
        ):
            self.assertNotIn("Documentation", json.dumps(view))
            self.assertNotIn(self.root.name, json.dumps(view))
        with self.assertRaises(ValueError):
            export_report(
                result,
                self.folder / "Identified projects.pdf",
                policy=self.policy,
                profile="performance",
            )
        result["policy"]["identified_reports"] = False
        with self.assertRaises(PermissionError):
            report_view(result, policy=self.policy, identified=True)

    def test_policy_layers_and_destination_precedence(self):
        approved = self.folder / "Approved"
        approved.mkdir()
        required = self.folder / "required.json"
        required.write_text(
            json.dumps(
                dict(
                    schema_version=1,
                    identifiers=False,
                    inventory=False,
                    file_listing=False,
                    persistent_paths=False,
                    output_roots=[str(approved)],
                )
            )
        )
        with patch.dict(os.environ, DIRANALYSER_POLICY=str(required)):
            policy = load_policy(personal=True)
            for sink in (
                {"listing": str(approved / "new.csv")},
                {"inventory": str(approved / "db.sqlite")},
            ):
                with self.assertRaises(ValueError):
                    ScanRequest(str(self.root), policy=policy, sink=sink)
            validate_directory(approved, [self.root], policy)
            with self.assertRaises(PermissionError):
                validate_directory(self.folder, [self.root], policy)
            self.assertEqual(
                validate_directory(self.root, [self.root], self.policy), self.root.resolve()
            )
            with self.assertRaises(ValueError):
                validate_directory(self.root, [self.root], Policy())
            cfg = Settings(self.folder, policy=policy)
            self.assertEqual(output_directory(cfg), Path.cwd())
            cfg.values["output_directory"] = str(approved)
            self.assertEqual(output_directory(cfg), approved)
            self.assertEqual(output_directory(cfg, self.folder), self.folder)
            cfg.save()
            self.assertEqual(json.loads(cfg.target.read_text())["output_directory"], "")
            nested = policy.intersect(from_dict(dict(schema_version=1, output_roots=[str(self.root)])))
            self.assertEqual(nested.output_roots, ())
            required.unlink()
            with self.assertRaises(ValueError):
                load_policy(personal=True)

    def test_settings_create_once_and_explicit_path_save(self):
        cfg = Settings(self.folder, policy=self.policy)
        cfg.values["output_directory"] = str(self.folder)
        cfg.close()
        first = cfg.target.read_bytes()
        self.assertEqual(json.loads(first)["output_directory"], "")
        cfg = Settings(self.folder, policy=self.policy)
        cfg.values.update(
            output_directory=str(self.folder), custom_stem="team", datetime_format="%Y%m%d"
        )
        cfg.close()
        self.assertEqual(first, cfg.target.read_bytes())
        cfg.save(overwrite=True)
        loaded = Settings(self.folder)
        self.assertEqual(loaded.values["custom_stem"], "team")
        self.assertEqual(output_directory(loaded), self.folder)

    def test_batch_automatic_list_and_risk_approval(self):
        import subprocess
        import sys

        exe = [sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "diranalyser.py")]

        def run(*args):
            return subprocess.run(
                exe + ["scan", str(self.root), *args], cwd=self.folder, capture_output=True, text=True
            )

        (self.folder / ".git").mkdir()
        (self.folder / ".git" / "HEAD").write_text("ref: refs/heads/main")
        denied = run("--list-all-files")
        self.assertEqual(denied.returncode, 2)
        self.assertFalse(list(self.folder.glob("*.csv")))
        delimiter = ";"
        allowed = run("--list-all-files", "--approve-publication-risk", "--delimiter", delimiter)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        with next(self.folder.glob("*.csv")).open(newline="") as stream:
            (row,) = csv.DictReader(stream, delimiter=delimiter)
        self.assertEqual(row, {"File": str(self.root / "Documentation" / "sample.txt"), "Size": "5"})
        generated = run("--format", "json", "--report", "performance")
        self.assertEqual(generated.returncode, 0, generated.stderr)
        (path,) = self.folder.glob("*.json")
        self.assertNotIn(self.root.name, path.name + path.read_text())

    def test_independent_policy_switches(self):
        base = dict(
            schema_version=1,
            identifiers=True,
            identified_reports=False,
            file_listing=True,
            persistent_paths=False,
            inventory=False,
            identity=True,
            enrichment=False,
        )
        policy = from_dict(base)
        ScanRequest(str(self.root), policy=policy, identity=True, sink={"listing": "file.csv"})
        with self.assertRaises(ValueError):
            ScanRequest(str(self.root), policy=policy, directory_service=True)
        forced = from_dict({**base, "mandatory_pseudonymisation": True})
        self.assertFalse(forced.identifiers)
        with self.assertRaises(ValueError):
            ScanRequest(str(self.root), policy=forced, sink={"listing": "file.csv"})
        with self.assertRaises(ValueError):
            from_dict({**base, "mandatory_pseudonymisation": 1})

    def test_filenames_limits_privacy_and_collision(self):
        moment = datetime(2026, 11, 28, 14, 38, tzinfo=timezone.utc)
        prefs = {**DEFAULTS, "custom_stem": "Private 🗂"}

        def name(profile="executive", named=True):
            return filename(self.folder, self.root, profile, ".pdf", prefs, named, moment)

        normal = name()
        self.assertIn("Identified projects", normal.name)
        normal.touch()
        self.assertEqual(name().stem, normal.stem + "-2")
        self.assertEqual(
            name(named=False).name, f"diranalyser-executive-{moment.astimezone():%Y%m%d-%H%M%S}.pdf"
        )
        self.assertEqual(
            name("performance").name, f"diranalyser-performance-{moment.astimezone():%Y%m%d-%H%M%S}.pdf"
        )
        self.assertTrue(component("CON.txt").startswith("_"))
        self.assertNotIn("/", component("a/<b:*"))
        prefs["custom_stem"] = "🗂" * 150
        self.assertLessEqual(len(name().name.encode("utf-8")), 255)
        (self.folder / ".git").mkdir()
        (self.folder / ".git" / "HEAD").write_text("ref: refs/heads/main")
        self.assertTrue(publication_risk(self.folder))
        self.assertTrue(publication_risk(self.folder / "OneDrive - example"))

    def test_complete_sample_listing_reuse_and_policy(self):
        from diranalyser_core.inventory import complete_file_rows, list_observation

        result = scan(ScanRequest(str(self.root), largest_files=10, policy=self.policy))
        self.assertTrue(complete_file_rows(result))
        self.assertFalse(complete_file_rows({**result, "coverage": "partial"}))
        self.assertFalse(complete_file_rows({**result, "largest_files": []}))
        target = self.folder / "list.csv"
        with patch("diranalyser_core.engine.scan", side_effect=AssertionError("Unexpected scan")):
            list_observation(
                result, target, self.policy, dict(absolute_paths=True, basic=True, delimiter=";")
            )
        with target.open(newline="") as stream:
            (row,) = csv.DictReader(stream, delimiter=";")
        self.assertEqual(row["File"], str(self.root / "Documentation" / "sample.txt"))
        with self.assertRaises(ValueError):
            list_observation(
                result, self.folder / "denied.csv", replace(self.policy, file_listing=False), {}
            )

    def test_actionable_errors_hide_os_paths(self):
        for exc, phrase in (
            (FileExistsError(), "already exists"),
            (NotADirectoryError(), "not a directory"),
            (FileNotFoundError(), "not be found"),
            (PermissionError(errno.EACCES, "private"), "Access denied"),
            (OSError(errno.ENOSPC, "private"), "insufficient storage"),
            (OSError(errno.ENETUNREACH, "private"), "network"),
            (ValueError("inside an analysed scope"), "scanned tree"),
            (PermissionError("policy"), "policy"),
            (ValueError("authentication"), "Authentication"),
            (ModuleNotFoundError(), "component"),
            (RuntimeError("private"), "retry"),
        ):
            message = friendly_error(exc)
            self.assertIn(phrase, message)
            self.assertNotIn("private", message)
            self.assertNotIn("Errno", message)


@unittest.skipUnless(importlib.util.find_spec("PySide6"), "requires PySide6")
class DesktopWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")

    def setUp(self):
        from diranalyser_core.gui import Window, STYLE

        self.app.setStyleSheet(STYLE)
        scratch = tempfile.TemporaryDirectory(prefix="diranalyser-acceptance-")
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name)
        self.root = self.folder / "Projects"
        for name, amount in (
            ("Observations", 1600000),
            ("Simulation archive", 4500000),
            ("Reference", 550000),
            ("Documentation", 230000),
        ):
            (self.root / name).mkdir(parents=True)
            with (self.root / name / "synthetic series.bin").open("wb") as stream:
                stream.truncate(amount)
        cfg = Settings(self.folder)
        cfg.startup_cwd = self.folder
        cfg.values["analysis_scope"] = "normal"
        self.win = Window(Policy.administration(), cfg, str(self.root))
        # The temporary fixture is explicitly approved even inside a repository-backed sandbox.
        self.win.output_approvals.add(self.folder.resolve())
        self.addCleanup(self.win.close)
        self.win.show()

    def wait(self):
        deadline = time.monotonic() + 20
        while self.win.job or self.win.exporter:
            self.app.processEvents()
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.app.processEvents()

    def picture(self, name):
        directory = os.environ.get("DIRANALYSER_UAT_DEMOS")
        if directory:
            self.app.processEvents()
            self.assertTrue(self.win.grab().save(str(Path(directory, name + ".png"))))

    def test_one_button_all_evidence_privacy_retry_no_scan(self):
        w = self.win
        self.assertEqual(Path(w.exp_path.text()), self.folder)
        self.assertFalse(
            w.list_files.isChecked() or w.all_reports.isChecked() or w.pseudonym.isChecked()
        )
        w.start.click()
        self.wait()
        self.assertFalse(w.last.get("outputs"))
        self.assertEqual(len(list(self.folder.iterdir())), 1)
        self.assertIn("Documentation", [r["label"] for r in w.model.rows])
        observed = w.last
        self.picture("storage")
        with (
            patch.object(w, "choose_folder", side_effect=AssertionError("Unexpected directory dialog")),
            patch.object(w, "run", side_effect=AssertionError("Unexpected scan")),
        ):
            w.tabs.setCurrentIndex(w.reports_index)
            w.all_reports.setChecked(True)
            w.fmt.setCurrentText("evidence")
            w.exp_button.click()
            self.wait()
            bundles = list(self.folder.glob("diranalyser-Projects-*"))
            self.assertEqual(len(bundles), 1)
            self.assertTrue(verify_evidence(bundles[0]))
            from pypdf import PdfReader

            for profile in ("standard", "technical", "performance"):
                path = bundles[0] / (profile + ".pdf")
                reader = PdfReader(path)
                content = "\n".join(p.extract_text() for p in reader.pages)
                unwrapped = content.replace("\n", "")
                if profile == "performance":
                    self.assertNotIn(
                        self.root.name,
                        unwrapped + path.name + str(reader.metadata) + str(reader.outline),
                    )
                else:
                    self.assertIn("Simulation archive", " ".join(content.split()))
                    self.assertIn(str(self.root), unwrapped)
            self.picture("reports")
            self.assertTrue(w.all_reports.isChecked())
            w.all_reports.setChecked(False)
            w.pseudonym.setChecked(True)
            self.assertNotIn("Documentation", [r["label"] for r in w.model.rows])
            w.fmt.setCurrentText("json")
            with patch(
                "diranalyser_core.reports.export_report",
                side_effect=PermissionError(errno.EACCES, "sensitive partial name"),
            ):
                w.exp_button.click()
                self.wait()
            self.assertIn("Access denied", w.state_text.text())
            self.assertNotIn("partial name", w.state_text.text())
            self.assertIs(w.last, observed)
            w.exp_button.click()
            self.wait()
            (path,) = self.folder.glob("*.json")
            self.assertNotIn(self.root.name, path.name + path.read_text())
            self.assertEqual(json.loads(path.read_text())["result_id"], observed["result_id"])

    def test_settings_dialog_and_export_as_precedence(self):
        from PySide6 import QtWidgets
        import diranalyser_core.gui as gui

        w = self.win
        preferred, once = (self.folder / "Preferred", self.folder / "Once")
        preferred.mkdir()
        once.mkdir()

        def edit(dialog):
            form = dialog.findChild(QtWidgets.QFormLayout)
            field = next(
                edit
                for edit in dialog.findChildren(QtWidgets.QLineEdit)
                if edit.placeholderText() == "Startup working directory"
            )
            field.setText(str(preferred))
            self.assertGreater(form.rowCount(), 10)
            next(
                b for b in dialog.findChildren(QtWidgets.QPushButton) if b.text() == "Save Settings"
            ).click()
            return 1

        with patch.object(QtWidgets.QDialog, "exec", edit):
            w.output_settings()
        self.assertEqual(Settings(self.folder).values["output_directory"], str(preferred))
        w.start.click()
        self.wait()
        w.fmt.setCurrentText("json")
        with (
            patch.object(w, "choose_folder", return_value=once),
            patch.object(gui.W.QInputDialog, "getText", return_value=("selected.json", True)),
        ):
            w.do_export(as_new=True)
        self.wait()
        self.assertTrue((once / "selected.json").is_file())
        self.assertEqual(Path(w.exp_path.text()), preferred)
        w.do_export()
        self.wait()
        self.assertEqual(len(list(preferred.glob("*.json"))), 1)

    def test_single_pass_listing_findings_and_csv(self):
        w = self.win
        special = 'quoted;"row\n.txt' if os.name != "nt" else "quoted;row.txt"
        (self.root / special).write_bytes(b"123")
        w.settings.values.update(compression=True, encoding="utf-8-sig", exact_csv=True)
        w.options.update(
            compatibility="custom",
            projected_root="/Target",
            largest_files=3,
            options={"custom_profile": {"max_path": 12, "max_component": 10, "unit": "codepoints"}},
        )
        w.list_files.setChecked(True)
        w.start.click()
        self.wait()
        self.assertTrue(w.list_files.isChecked())
        (filelist,) = self.folder.glob("*.csv.gz")
        with gzip.open(filelist, "rt", encoding="utf-8-sig", newline="") as stream:
            records = csv.DictReader(stream)
            self.assertEqual(records.fieldnames, ["File", "Size"])
            rows = {row["File"]: int(row["Size"]) for row in records}
        self.assertEqual(rows[str(self.root / special)], 3)
        self.assertEqual(sum(rows.values()), w.last["summary"]["logical_bytes"])
        self.assertFalse(list(self.folder.glob("*.sqlite")))
        w.tabs.setCurrentIndex(1)
        w.analysis_selection.add("Longest paths")
        w.find_view.setCurrentText("Longest paths")
        w.list_files.setChecked(False)
        w.analyse()
        self.wait()
        kinds = {w.find_table.item(i, 1).text() for i in range(w.find_table.rowCount())}
        self.assertEqual(kinds, {"file", "component", "directory"})
        observation = w.last
        with patch.object(w, "run", side_effect=AssertionError("Unexpected scan")):
            for view, kind in (
                ("Longest file paths", "file"),
                ("Longest directory paths", "directory"),
                ("Longest components", "component"),
            ):
                w.find_view.setCurrentText(view)
                self.assertEqual(
                    {w.find_table.item(i, 1).text() for i in range(w.find_table.rowCount())},
                    {kind},
                )
            w.path_basis.setCurrentText("Absolute")
            self.assertIn(
                "Select Analyse to collect the requested path unit or basis", w.find_note.text()
            )
            w.path_basis.setCurrentText("Relative")
            w.find_view.setCurrentText("Compatibility")
            retained = w.find_table.rowCount()
            for view, kind in (("Directory compatibility", "directory"), ("File compatibility", "file")):
                w.find_view.setCurrentText(view)
                shown = w.find_table.rowCount()
                self.assertGreater(shown, 0)
                self.assertIn(f"{shown} of {retained} retained rule findings shown", w.find_note.text())
                self.assertEqual({w.find_table.item(i, 1).text() for i in range(shown)}, {kind})
            w.find_view.setCurrentText("Compatibility")
            self.assertIs(w.last, observation)
            self.assertTrue(w.find_table.horizontalHeader().sectionsClickable())
        self.assertGreater(w.find_table.rowCount(), 1)
        self.picture("findings")
        w.compat_export.click()
        self.wait()
        (path,) = self.folder.glob("*-compatibility-*.csv")
        with path.open(encoding="utf-8", newline="") as stream:
            findings = list(csv.DictReader(stream))
        self.assertTrue(
            any(row["Measurement"] == "component" and int(row["Excess"]) > 0 for row in findings)
        )
        w.pseudonym.setChecked(True)
        self.assertFalse(w.list_files.isEnabled())
        redacted = self.folder / "redacted.csv"
        compatibility_csv(w.last, redacted, w.policy, False)
        self.assertNotIn("Reference", redacted.read_text())
        w.find_view.setCurrentText("Technical JSON")
        self.assertNotIn("Documentation", w.details.toPlainText())

    def test_late_listing_never_starts_scan_and_reuses_inventory(self):
        w = self.win
        w.start.click()
        self.wait()
        with patch.object(w, "run", side_effect=AssertionError("Unexpected scan")):
            w.find_view.setCurrentText("File listing")
            self.assertIn("File detail not retained", w.find_note.text())
            w.find_view.setCurrentText("Observation")
            w.list_files.setChecked(True)
            self.assertIn("not retained", w.state_text.text())
            w.list_files.setChecked(False)
        # Use an independently authorized new session for the persistent inventory.
        w.policy = Policy.personal()
        w.options["inventory"] = str(self.folder / "observations.sqlite")
        w.start.click()
        self.wait()
        with patch.object(w, "run", side_effect=AssertionError("Unexpected scan")):
            w.find_view.setCurrentText("File listing")
            self.assertIn("File metadata available", w.find_note.text())
            w.deferred_listing()
            self.wait()
            (listing,) = self.folder.glob("*.csv")
            with listing.open(newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 4)
            self.assertTrue(all(Path(row["File"]).is_absolute() for row in rows))

    def test_direct_metadata_navigation_quota_and_analysis_reuse(self):
        from diranalyser_core.gui import FileDialog, W
        from diranalyser_core.findings import DIRECTORY_MODES, FILE_MODES

        direct = self.root / "immediate.txt"
        direct.write_bytes(b"only direct file")
        os.utime(direct, (1609459200, 1609459200))
        w = self.win
        w.start.click()
        self.wait()
        direct_row = next(r for r in w.model.rows if r["key"] == "\0files")
        self.assertEqual(direct_row["newest_mtime_ns"], 1609459200 * 10**9)
        self.assertNotIn("directory_mtime_ns", direct_row)

        def inspect(view):
            while view.worker:
                self.app.processEvents()
                time.sleep(0.002)
            self.assertEqual([Path(row[0]).name for row in view.shown], [direct.name])
            view.reject()

        with (
            patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.StandardButton.Yes),
            patch.object(FileDialog, "exec", inspect),
        ):
            w.navigate(direct_row["key"])
        with patch.object(w, "run", side_effect=AssertionError("unrequested scan")):
            w.find_view.setCurrentText("Size / Quota")
            w.quota_check.setChecked(True)
            w.quota_value.setText("1")
            w.quota_unit.setCurrentText("kB")
            w.apply_quota()
            self.assertEqual(w.settings.values["manual_quota"], 1000)
            self.assertIn("%", w.metrics[-1].text())
            w.find_view.setCurrentText("File size")
            self.assertIn("Not collected", w.find_note.text())
        w.analysis_selection = set((*DIRECTORY_MODES, *FILE_MODES))
        w.analyse()
        self.wait()
        observed = w.last
        self.assertTrue(observed["histogram"])
        for feature in ("acl", "identity", "listing", "inventory"):
            self.assertFalse(observed["features"][feature])
        with patch.object(w, "run", side_effect=AssertionError("unnecessary scan")):
            w.analyse()
            self.assertIs(w.last, observed)
            self.assertTrue(w.find_table.rowCount())

    def test_million_row_file_dialog_global_filter_and_sort(self):
        from diranalyser_core.gui import FileDialog
        from diranalyser_core.reports import _digest

        w = self.win
        w.start.click()
        self.wait()
        listing = self.folder / "million.csv"
        with listing.open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["File", "Size"])
            prefix = str(self.root / "Synthetic-")
            writer.writerows((prefix + str(n), n) for n in range(1_000_000))
        result = {**w.last, "summary": {**w.last["summary"], "files": 1_000_000}}
        result["listing_receipt"] = dict(
            path=str(listing),
            rows=1_000_000,
            sha256=_digest(listing),
            result_id=result["result_id"],
            revision=result["revision"],
        )
        dialog = FileDialog(w, result, self.root, False, False)

        def wait_page():
            deadline = time.monotonic() + 45
            while dialog.worker:
                self.app.processEvents()
                time.sleep(0.008)
                self.assertLess(time.monotonic(), deadline)

        wait_page()
        self.assertEqual(dialog.table.rowCount(), 100)
        dialog.sort.setCurrentText("Size")
        dialog.order.setCurrentText("Descending")
        dialog.minimum.setText("999980")
        dialog.first()
        wait_page()
        self.assertEqual(dialog.shown[0][1], 999999)
        self.assertEqual(dialog.table.rowCount(), 20)
        self.assertIn("20 matching", dialog.note.text())
        dialog.reject()

    def test_failed_cancelled_and_new_source_keep_session_selections(self):
        w = self.win
        w.list_files.setChecked(True)
        w.all_reports.setChecked(True)
        w.options["rate_limit"] = 1
        w.start.click()
        w.cancel_job()
        self.wait()
        self.assertEqual(w.last_attempt["status"], "cancelled")
        self.assertTrue(w.list_files.isChecked() and w.all_reports.isChecked())
        w.address.setText(str(self.root / "missing source"))
        w.profile.setCurrentText("detailed")
        w.start.click()
        self.wait()
        self.assertNotEqual(w.last_attempt["status"], "completed")
        self.assertTrue(w.list_files.isChecked() and w.all_reports.isChecked())
