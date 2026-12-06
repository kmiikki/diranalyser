"""Synthetic regressions for metadata comparison, read consent and sealed exports."""

import csv
import errno
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from diranalyser_core import comparison, comparison_hash
from diranalyser_core.comparison import Criteria, difference_rows
from diranalyser_core.comparison_export import export_comparison, report_section
from diranalyser_core.engine import NativeFS, scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.reports import export_report, load_view, report_view
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings
from diranalyser_core.supervisor import ScanJob


class CompareTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "Synthetic source"
        self.root.mkdir()
        self.policy = Policy.administration()

    def files(self, entries):
        for name, value in entries.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)

    def request(self, **criteria):
        return ScanRequest(str(self.root), policy=self.policy, options={"comparison": criteria})

    def collect(self, **criteria):
        return self.section(scan(self.request(**criteria)))

    @staticmethod
    def section(result):
        return result["extensions"]["comparison"]

    @staticmethod
    def pair(result, a, b):
        return next((row for row in result["matches"] if row["members"] == [a, b]), None)

    def test_default_file_groups_and_zero_content_reads(self):
        self.files({"b/sample": b"data", "A/sample": b"bbbb", "c/sample": b"cccc",
                    "different": b"data", "z/zero": b"", "a2/zero": b""})
        with patch("os.read", side_effect=AssertionError("unexpected source content read")), patch(
            "os.open", wraps=os.open
        ) as opened:
            quick = scan(ScanRequest(str(self.root)))
            result = self.collect()
            opened_files = [call for call in opened.call_args_list
                            if not call.args[1] & getattr(os, "O_DIRECTORY", 0)]
            self.assertEqual(opened_files, [])
        self.assertNotIn("comparison", quick["extensions"])
        self.assertEqual([row["members"] for row in result["matches"]],
                         [["a2/zero", "z/zero"], ["A/sample", "b/sample", "c/sample"]])
        self.assertTrue(all(row["verification"] == "Metadata match" for row in result["matches"]))
        self.assertEqual(Criteria.parse({}).maximum, None)
        self.assertFalse(Criteria.parse({}).empty)

    def test_cross_depth_and_overlapping_branches(self):
        self.files({"left/leaf/item": b"abc", "right/item": b"xyz", "left-else/item": b"abc"})
        result = self.collect(kind="directories", strict=True)
        self.assertTrue(any({"left/leaf", "right"} <= set(row["members"]) for row in result["matches"]))
        self.assertIsNone(self.pair(result, "left", "left/leaf"))
        first = self.collect(kind="directories", scope="first-level", strict=True)
        self.assertTrue(all("left/leaf" not in row["members"] for row in first["matches"]))
        mixed = self.collect(kind="directories", scope="selected", branches=["left/leaf", "right"])
        self.assertIsNotNone(self.pair(mixed, "left/leaf", "right"))
        unordered = self.collect(kind="directories", indicators=["size"], strict=True)
        self.assertTrue(all(not {"left", "left/leaf"} <= set(row["members"]) for row in unordered["matches"]))
        with self.assertRaises(ValueError):
            self.collect(kind="directories", scope="selected", branches=["left", "left/leaf"])

    def test_independent_thresholds_and_zero_shared_keys(self):
        self.files({"a/file": b"a", "b/file": b"bb", "c/other": b"ccc"})
        count_only = self.collect(kind="directories", minimum=None, maximum=1)
        pair = self.pair(count_only, "a", "b")
        self.assertEqual((pair["count"], pair["differences"]), ((0, 1), 1))
        self.assertIsNone(self.pair(count_only, "a", "c"))
        self.assertEqual(self.collect(kind="directories", minimum=1, maximum=1)["matches"], [])
        self.assertEqual(self.collect(kind="directories", minimum=None, maximum=1, strict=True)["matches"], [])
        both_off = self.collect(kind="directories", minimum=None)
        self.assertEqual(self.pair(both_off, "a", "c")["differences"], 2)

    def test_similarity_math_order_and_nontransitivity(self):
        samples = {}
        for branch in ("a", "b", "c"):
            for i in range(10):
                length = 100 if (branch == "a" and i == 0 or branch == "c" and i == 1) else 1
                samples[f"{branch}/{i}"] = bytes(length)
        self.files(samples)
        results = self.collect(kind="directories", minimum=90, maximum=1)
        self.assertEqual([pair["members"] for pair in results["matches"]], [["a", "b"], ["b", "c"]])
        self.assertEqual(results["matches"][0]["count"], (9, 10))
        self.assertEqual(results["matches"][0]["bytes"], (18, 119))
        self.assertEqual(list(difference_rows(results, results["matches"][0])),
                         [("Modified", "0", "0", "Logical size")])
        self.assertEqual(self.collect(kind="directories", basis="bytes")["matches"], [])
        self.assertEqual(self.collect(kind="directories", minimum=91)["matches"], [])
        self.assertEqual(self.collect(kind="directories", maximum=0)["matches"], [])

    def test_occurrences_rename_layout_and_empty_controls(self):
        self.files({"a/one": b"x", "a/two": b"x", "b/one": b"x", "b/three": b"x",
                    "c/one": b"x"})
        (self.root / "a/empty").mkdir()
        (self.root / "emptyA").mkdir()
        (self.root / "emptyB").mkdir()
        compared = self.collect(kind="directories", minimum=None, maximum=1)
        pair = self.pair(compared, "a", "b")
        self.assertEqual(pair["count"], (1, 2))
        self.assertEqual(pair["differences"], 1)
        self.assertEqual({row[0] for row in difference_rows(compared, pair)},
                         {"Possible rename/move", "Missing directory"})
        unordered = self.collect(kind="directories", indicators=["size"])
        self.assertEqual(self.pair(unordered, "a", "b")["type"], "exact")
        self.assertIsNone(self.pair(unordered, "a", "c"))
        minimum = self.collect(kind="directories", minimum_files=3, empty=True)
        group = next(row for row in minimum["matches"] if {"emptyA", "emptyB"} <= set(row["members"]))
        self.assertEqual(group["verification"], "No regular files to verify")

    def test_incomplete_and_budget_coverage(self):
        self.files({"a/file": b"x", "b/file": b"x", "denied/file": b"x"})
        fs = NativeFS()
        native = fs.open

        def open_folder(frame, *args):
            if frame.rel == "denied":
                raise OSError(errno.EACCES, "Synthetic denial")
            return native(frame, *args)

        with patch.object(fs, "open", side_effect=open_folder):
            observation = scan(self.request(kind="directories"), fs=fs)
        result = self.section(observation)
        self.assertEqual(result["coverage"]["unknown"], 1)
        self.assertFalse(result["coverage"]["complete"])
        self.assertEqual(result["matches"][0]["members"], ["a", "b"])
        self.assertFalse(any("denied" in row["members"] for row in result["matches"]))
        with self.assertRaises(ValueError):
            export_comparison(observation, self.base / "complete.csv", self.policy)
        with patch.object(comparison, "MAX_RECORDS", 4):
            self.assertTrue(self.collect()["evidence"]["limited"])
        with patch.object(comparison, "MAX_WORK", 1):
            self.assertTrue(self.collect(kind="directories")["coverage"]["comparison_limited"])

    def test_repeated_key_performance_budget(self):
        numbers = range(2500)
        files = [[f"d{i:04d}/item", 1, None, None, 1, i + 2, None] for i in numbers]
        directories = [[".", True, 1, 1], *[[f"d{i:04d}", True, 1, i + 5] for i in numbers]]
        evidence = dict(files=files, directories=directories, limited=False, coverage="complete")
        result = comparison.analyze(evidence, Criteria.parse({"kind": "directories"}))
        self.assertLess(result["coverage"]["work"], 12_500)
        self.assertEqual(result["coverage"]["comparisons"], 0)
        self.assertEqual(len(result["matches"][0]["members"]), len(files))

    def test_sha256_policy_validation_and_unsupported_source(self):
        self.files({"a/same": b"a", "b/same": b"a"})
        with self.assertRaises(PermissionError):
            ScanRequest(str(self.root), policy=Policy(identifiers=True),
                        options={"comparison": {"indicators": ["sha256"]}})
        with patch.object(comparison_hash, "supported", return_value=False), patch(
            "os.read", side_effect=AssertionError("content read on unsupported source")
        ):
            result = self.collect(indicators=["name", "sha256"])
        self.assertFalse(result["hash_supported"])
        self.assertEqual(result["coverage"]["hash_unavailable"], 2)
        self.assertEqual(result["matches"], [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Descriptor-based Linux verification required")
    def test_content_mismatch_renamed_copy_alias_and_live_change(self):
        self.files({"a/sample": b"abc", "b/sample": b"xyz", "c/different": b"abc", "unique": b"extra"})
        os.link(self.root / "a/sample", self.root / "alias")
        req = self.request(indicators=["sha256"])
        observed = scan(req)
        result = self.section(observed)
        if not result["hash_supported"]:
            self.skipTest("Test fixture is outside a supported local filesystem")
        self.assertEqual(result["matches"][0]["members"], ["a/sample", "alias", "c/different"])
        self.assertEqual(result["matches"][0]["known_aliases"], 1)
        self.assertEqual(result["coverage"]["hash_candidates"], 4)
        checks = self.collect(indicators=["name", "sha256"])
        self.assertEqual(checks["matches"][0]["verification"], "Same metadata, different content")

        cache = result["evidence"]
        progress = []
        verifier = comparison_hash.Verifier(req, cache, lambda: None, progress.append)
        with patch("os.read", side_effect=AssertionError("valid cached digest should be reused")):
            again = comparison.analyze(cache, Criteria.parse(req.options["comparison"]), hasher=verifier)
        self.assertEqual(again["matches"], result["matches"])

        changed = self.root / "a/sample"
        original_read = os.read
        changed_once = False

        def mutate(fd, length):
            nonlocal changed_once
            data = original_read(fd, length)
            if data and not changed_once:
                changed_once = True
                changed.write_bytes(b"def")
            return data

        cache = dict(cache, digests={})
        verifier = comparison_hash.Verifier(req, cache, lambda: None, progress.append)
        with patch("os.read", side_effect=mutate):
            after = comparison.analyze(cache, Criteria.parse(req.options["comparison"]), hasher=verifier)
        self.assertTrue(changed_once)
        self.assertGreaterEqual(after["coverage"]["hash_unavailable"], 1)
        self.assertFalse(after["coverage"]["complete"])

    def test_complete_csv_and_redacted_report(self):
        self.files({f"hidden-{i:03d}/sample": b"data" for i in range(185)})
        observation = scan(self.request())
        destination = self.base / "results.csv"
        export_comparison(observation, destination, self.policy)
        rows = list(csv.reader(destination.read_text(encoding="utf-8-sig").splitlines()))
        heading = next(i for i, row in enumerate(rows) if row[:4] ==
                       ["Group", "Path", "Match", "Verification"])
        self.assertEqual(len(rows[heading + 1:]), 185)
        self.assertEqual({row[0] for row in rows[heading + 1:]}, {"1"})
        self.assertNotIn("hidden-", destination.read_text(encoding="utf-8-sig"))
        with self.assertRaises(FileExistsError):
            export_comparison(observation, destination, self.policy)
        cancelled = self.base / "cancelled.csv"
        with self.assertRaises(InterruptedError):
            export_comparison(observation, cancelled, self.policy, cancelled=lambda: True)
        self.assertFalse(cancelled.exists())

        selection = {"mode": "current", "scope": "normal",
                     "sections": [report_section(observation, self.policy, True, 20)]}
        view = report_view(observation, policy=self.policy, identified=True, profile="standard",
                           selection=selection)
        self.assertEqual(view["sections"][0]["available_rows"], 185)
        saved = self.base / "report.json"
        export_report(observation, saved, policy=self.policy, identified=True, profile="standard",
                      format="json", selection=selection)
        with self.assertRaises(PermissionError):
            load_view(saved, self.policy.intersect(Policy()))
        anonymous = self.base / "anonymous.json"
        selection["sections"] = [report_section(observation, self.policy, False, 20)]
        export_report(observation, anonymous, policy=self.policy, identified=False, profile="standard",
                      format="json", selection=selection)
        redacted = load_view(anonymous, Policy())
        self.assertNotIn("hidden-", str(redacted))
        self.assertEqual(redacted["sections"][0]["rows"][0][3], "Metadata match")

    @unittest.skipUnless(importlib.util.find_spec("reportlab") and importlib.util.find_spec("pypdf"),
                         "PDF and inspection dependencies required")
    def test_complete_multipage_pdf(self):
        from pypdf import PdfReader

        self.files({f"branch-{i:03d}/item": b"1" for i in range(125)})
        observation = scan(self.request(kind="directories"))
        destination = self.base / "results.pdf"
        export_comparison(observation, destination, self.policy, identified=True, format="pdf")
        pages = PdfReader(destination).pages
        self.assertGreater(len(pages), 1)
        self.assertIn("Duplicates & Similarity", pages[0].extract_text())
        self.assertIn("branch-124", pages[-1].extract_text())
        self.assertIn("Verification", pages[-1].extract_text())

    def test_spawned_replay_keeps_storage_observation_and_never_rescans(self):
        self.files({"a/sample": b"abc", "b/sample": b"abc"})
        request = self.request()
        previous = scan(request)
        session = Session(request)
        self.assertTrue(session.integrate(previous))
        new = session.request_for(".", options={"comparison": {"kind": "directories"}})
        job = ScanJob(new, replay=(previous, None)).start()
        deadline = time.monotonic() + 10
        while job.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIsNotNone(job.poll())
        result = job.poll()
        self.assertTrue(session.integrate(result))
        self.assertEqual(result["result_id"], previous["result_id"])
        self.assertEqual(result["started"], previous["started"])
        self.assertEqual(result["summary"]["files"], previous["summary"]["files"])
        self.assertEqual(result["summary"]["logical_bytes"], previous["summary"]["logical_bytes"])
        self.assertEqual(self.section(result)["revision"], 2)
        self.assertEqual(self.section(result)["matches"][0]["members"], ["a", "b"])

    def test_batch_help_and_difference_only_export(self):
        self.files({"a/file": b"a", "b/file": b"bb"})
        launcher = Path(__file__).resolve().parents[1] / "diranalyser.py"
        target = self.base / "comparison.csv"
        command = [sys.executable, "-B", str(launcher), "scan"]
        result = subprocess.run([*command, "--help"], capture_output=True, text=True, check=True, timeout=15)
        self.assertIn("duplicates and similarity", result.stdout)
        config = self.base / "settings.json"
        config.write_text('{"schema_version": 1}', encoding="utf-8")
        result = subprocess.run(
            [*command, str(self.root), "--config", str(config), "--duplicates", "directories", "--similarity", "0",
             "--difference-limit", "1", "--comparison-output", str(target), "--pseudonymise", "--quiet", "--json"],
            capture_output=True, text=True, check=True, timeout=20,
        )
        report = json.loads(result.stdout)
        self.assertEqual(report["sections"][0]["rows"][0][2], "Similar pair")
        self.assertIn("Metadata-based similarity", target.read_text(encoding="utf-8-sig"))


@unittest.skipUnless(importlib.util.find_spec("PySide6") or importlib.util.find_spec("PyQt5"), "Qt required")
class DesktopComparison(unittest.TestCase):
    def test_tab_settings_group_details_and_report_link(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core import gui

        self.app = gui.W.QApplication.instance() or gui.W.QApplication([])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "Synthetic desktop"
            for branch, content in (("Alpha", b"a"), ("Beta", b"b"), ("Near", b"cc")):
                Path(root, branch).mkdir(parents=True)
                Path(root, branch, "item").write_bytes(content)
            policy = Policy.administration()
            req = ScanRequest(str(root), policy=policy,
                              options={"comparison": {"kind": "directories", "minimum": None, "maximum": 1}})
            observation = scan(req)
            w = gui.Window(policy, Settings(Path(work)), str(root))
            self.addCleanup(w.close)
            w.session = Session(req)
            w.session.integrate(observation)
            w.last = w.last_attempt = observation
            w.redraw()
            w.tabs.setCurrentIndex(w.comparison_index)
            tab = w.comparison_tab
            tab.kind.setCurrentText("Directories")
            self.assertEqual(w.tabs.tabText(w.comparison_index).replace("&&", "&"), comparison.TITLE)
            self.assertEqual(tab.minimum.value(), 90)
            self.assertTrue(tab.minimum_on.isChecked())
            self.assertFalse(tab.maximum_on.isChecked())
            self.assertEqual(tab.maximum.value(), 1)
            self.assertFalse(tab.empty.isChecked())
            self.assertFalse(tab.indicators["sha256"].isChecked())
            self.assertEqual(tab.model.rowCount(), 3)
            equal = tab.model.index(0, 0)
            self.assertEqual(tab.model.rowCount(equal), 2)
            self.assertIn("Alpha", tab.model.index(0, 0, equal).data())
            tab.tree.setCurrentIndex(tab.model.index(1, 0))
            tab.detail_toggle.setChecked(True)
            self.app.processEvents()
            self.assertIn("Modified", tab.details.toPlainText())
            tab.use_in_reports()
            self.assertEqual(w.report_content.currentData(), "comparison")
            self.assertEqual(w.report_selection_spec(observation)["sections"][0]["name"], comparison.TITLE)
            w.report_content.setCurrentIndex(w.report_content.findData("selected"))
            w.report_sections = {comparison.TITLE}
            self.assertEqual(w.report_selection_spec(observation)["sections"][0]["name"], comparison.TITLE)
            w.close()
