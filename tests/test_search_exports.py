"""Exercise Search publication against independent reports from a real synthetic tree."""

import csv
import gzip
import importlib.util
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from diranalyser_core.bundle import export_bundle
from diranalyser_core.cli import wait_job
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import OutputScopeConflict, Policy
from diranalyser_core.reports import export_saved, load_view, verify_evidence
from diranalyser_core.search import SearchJob
from diranalyser_core.search_export import export_search, project_search, search_report_selection
from diranalyser_core.settings import DEFAULTS


POLICY = Policy.personal()
FORMULA = "=2+2, Å.csv"
NESTED = "Trace root/Level one/Level two/report & table.csv"
FIXTURE = {FORMULA: 2, NESTED: 0, "Trace root/note.txt": 11, "Other branch/old.txt": 9}
EXPECTED = {FORMULA, NESTED}
MOMENT_NS = 1_709_218_800_013_095_789
CANARY = "Synthetic private source"


def build_fixture(base):
    source = base / CANARY
    source.mkdir()
    (source / "Empty directory").mkdir()
    for path, size in FIXTURE.items():
        file = source / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(b"x" * size)
        os.utime(file, ns=(MOMENT_NS, MOMENT_NS))
    return source


class SearchReports(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="diranalyser-search-export-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.source = build_fixture(self.work)
        self.output = self.work / "reports"
        self.output.mkdir()

    def observe(self, criteria=None, **request_options):
        request = ScanRequest(str(self.source), policy=POLICY, **request_options)
        job = SearchJob(request, criteria or {"object_type": "files", "extensions": ("csv",)})
        result, interrupted = wait_job(request, True, job=job)
        self.assertFalse(interrupted)
        self.assertIsNotNone(job.store)
        self.addCleanup(job.store.close)
        self.assertEqual(result["status"], "completed")
        return result, job.store

    def output_json(self, filename, observation, store, **options):
        path = self.output / filename
        export_search(observation, store, path, POLICY, format="json", identified=True, **options)
        return json.loads(path.read_text(encoding="utf-8"))

    def test_strict_normal_hierarchy_and_selection(self):
        result, store = self.observe()
        strict = self.output_json("strict.json", result, store, mode="strict")
        rows = strict["tables"]["Search results"]["rows"]
        self.assertEqual({row["path"] for row in rows}, EXPECTED)
        self.assertEqual(strict["metadata"]["counts"]["matching_bytes"], 2)
        self.assertEqual(strict["metadata"]["counts"]["listed_bytes"], 2)
        self.assertTrue(strict["metadata"]["reference_utc"].endswith("Z"))
        self.assertEqual({row["size"] for row in rows}, {0, 2})
        observed_ns = (self.source / FORMULA).stat().st_mtime_ns
        from diranalyser_core.search_export import _instant

        self.assertEqual(next(row["modified"] for row in rows if row["path"] == FORMULA), _instant(observed_ns))
        self.assertEqual({row["availability"]["modified"] for row in rows}, {"available"})
        normal = self.output_json("normal.json", result, store)
        listed = {row["path"]: row for row in normal["tables"]["Search results"]["rows"]}
        self.assertEqual(set(listed), EXPECTED | {"Trace root", "Trace root/Level one",
                                                "Trace root/Level one/Level two", "Trace root/note.txt",
                                                "Other branch", "Empty directory"})
        self.assertEqual(listed["Other branch"]["inclusion"], "no match")
        self.assertEqual(normal["metadata"]["counts"]["listed_bytes"], 13)
        hierarchical = self.output_json("tree.json", result, store, mode="strict", content="hierarchical")
        table = hierarchical["tables"]["Search results"]
        self.assertEqual({row["path"] for row in table["rows"] if row["inclusion"] == "path context"},
                         {".", "Trace root", "Trace root/Level one", "Trace root/Level one/Level two"})
        self.assertEqual(hierarchical["metadata"]["counts"]["match_count"], 2)
        matches = self.output_json("matches.json", result, store, content="hierarchical", scope="matches")
        self.assertEqual({row["path"] for row in matches["tables"]["Search results"]["rows"]}, EXPECTED)
        selected = self.output_json("selected.json", result, store, mode="strict", scope="selected",
                                    selected=(NESTED,), columns=("size", "path"))
        self.assertEqual(selected["tables"]["Search results"]["rows"], [{"size": 0, "path": NESTED}])
        page = self.output_json("page.json", result, store, mode="strict", scope="page", page=1, page_size=1)
        self.assertEqual([row["path"] for row in page["tables"]["Search results"]["rows"]], [NESTED])
        summary = self.output_json("directories.json", result, store, content="directory-summary")
        branches = {row["path"]: row for row in summary["tables"]["Search directory summary"]["rows"]}
        self.assertEqual(branches["Trace root"]["logical_bytes"], 11)
        self.assertEqual(branches["Trace root"]["matching_files"], 1)
        self.assertEqual(branches["Trace root"]["matching_bytes"], 0)
        self.assertIsNone(branches["Empty directory"]["file_percentage"])

    def test_delimited_formats_literal_rows_and_provenance(self):
        result, store = self.observe()
        for fmt in ("csv", "tsv", "csv.gz", "tsv.gz"):
            with self.subTest(format=fmt):
                target = self.output / ("literal." + fmt)
                export_search(result, store, target, POLICY, identified=True, mode="strict", format=fmt,
                              columns=("path", "size", "modified"), preferences={"encoding": "utf-8-sig"})
                opener = gzip.open if fmt.endswith(".gz") else open
                with opener(target, "rt", encoding="utf-8-sig", newline="") as stream:
                    rows = list(csv.DictReader(stream, delimiter="\t" if fmt.startswith("tsv") else ","))
                self.assertEqual([row["Path"] for row in rows], ["'" + FORMULA, NESTED])
                self.assertEqual(rows[1]["Logical bytes"], "0")
                self.assertEqual(rows[0]["Modified (UTC)"], rows[1]["Modified (UTC)"])
                meta = json.loads(rows[0]["Search observation (JSON)"])
                self.assertEqual(meta["result_id"], result["result_id"])
                self.assertEqual(meta["counts"]["matching_bytes"], 2)
        empty_result, empty_store = self.observe({"name": "independent no-match query"})
        empty = self.output / "empty.csv"
        export_search(empty_result, empty_store, empty, POLICY, mode="strict", columns=("path",))
        with empty.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            self.assertEqual(list(reader), [])
            self.assertEqual(json.loads(reader.fieldnames[1].split(": ", 1)[1])["counts"]["match_count"], 0)

    def test_real_workbook_and_html(self):
        result, store = self.observe()
        html = self.output / "search.html"
        export_search(result, store, html, POLICY, mode="strict", identified=True, columns=("path", "size", "modified"))
        text = html.read_text(encoding="utf-8")
        self.assertIn("report &amp; table.csv", text)
        self.assertNotIn("report & table.csv", text)
        self.assertIn("Modified (local)", text)
        self.assertIn("default-src 'none'", text)
        if importlib.util.find_spec("openpyxl") is None:
            self.skipTest("openpyxl unavailable")
        from openpyxl import load_workbook

        book = self.output / "search.xlsx"
        export_search(result, store, book, POLICY, mode="strict", identified=True, columns=("path", "size", "modified"))
        workbook = load_workbook(book, read_only=True, data_only=False)
        try:
            sheet = workbook["Search results"]
            header, first, second = list(sheet.iter_rows())
            self.assertEqual([cell.value for cell in header], ["Path", "Logical bytes", "Modified (UTC)"])
            self.assertEqual((first[0].value, first[0].data_type), (FORMULA, "s"))
            self.assertEqual((second[0].value, second[1].value), (NESTED, 0))
        finally:
            workbook.close()
        with patch("diranalyser_core.search_export.EXCEL_ROWS", 2):
            with self.assertRaisesRegex(ValueError, "XLSX table exceeds"):
                export_search(result, store, self.output / "over-limit.xlsx", POLICY, mode="strict")
        self.assertEqual({path.name for path in self.output.iterdir()}, {"search.html", "search.xlsx"})

    def test_anomalies_partial_coverage_and_policy_reprojection(self):
        result, store = self.observe({"anomalies": ("zero_byte_files", "empty_directories")})
        findings = self.output_json("findings.json", result, store, mode="strict", content="anomalies")
        self.assertEqual({(r["path"], r["anomaly"], r["severity"]) for r in findings["tables"]["Search anomalies"]["rows"]},
                         {(NESTED, "zero_byte_files", "information"), ("Empty directory", "empty_directories", "information")})
        self.assertEqual(findings["metadata"]["counts"]["anomaly_objects"], 2)
        self.assertIn("Search directory summary", findings["tables"])

        future_ns = 4_102_444_800_000_000_000
        os.utime(self.source / NESTED, ns=(future_ns, future_ns))
        multiple, multiple_store = self.observe({"anomalies": ("zero_byte_files", "future_modification_time")})
        found = [row for row in multiple_store.rows(mode="strict", view="anomalies") if row["path"] == NESTED]
        self.assertEqual({row["anomaly"] for row in found}, {"zero_byte_files", "future_modification_time"})
        future = next(row for row in found if row["anomaly"] == "future_modification_time")
        exact = self.output_json("single-finding.json", multiple, multiple_store, mode="strict", content="anomalies",
                                 scope="page", page=2, selected_findings=(future["finding_id"],))
        self.assertEqual(exact["metadata"]["page"], 3)
        self.assertEqual([row["anomaly"] for row in exact["tables"]["Search anomalies"]["rows"]],
                         ["future_modification_time"])

        restrictive = Policy(identifiers=False)
        hidden = self.output / "redacted.json"
        export_search(result, store, hidden, restrictive, identified=True, content="anomalies")
        text = hidden.read_text(encoding="utf-8")
        for value in (CANARY, "Trace root", FORMULA, "Empty directory"):
            self.assertNotIn(value, text)
        self.assertIn("Item ", text)
        self.assertIn("zero_byte_files", text)
        tables = project_search(result, store, Policy(file_findings=False), identified=True).tables
        self.assertEqual(tables, ())

        limited, limited_store = self.observe({"object_type": "directories", "min_size": 1}, traversal_depth=1)
        exceptions = self.output_json("exceptions.json", limited, limited_store, mode="strict", content="exceptions")
        paths = {r["path"]: r for r in exceptions["tables"]["Search exceptions"]["rows"]}
        self.assertIn("Trace root", paths)
        self.assertIsNone(paths["Trace root"]["size"])
        self.assertEqual(paths["Trace root"]["coverage"], "partial")

    def test_profiles_bundles_saved_regeneration_and_tamper(self):
        if importlib.util.find_spec("reportlab") is None:
            self.skipTest("ReportLab unavailable")
        result, store = self.observe()
        named = self.output / "named.json"
        export_search(result, store, named, POLICY, identified=True, profile="technical", mode="strict")
        current = load_view(named, POLICY)
        self.assertTrue(current["identified"])
        self.assertIn(CANARY, current["scope"])
        clean = self.output / "redacted-profile.json"
        export_saved(named, clean, policy=POLICY, identified=False, format="json")
        view = load_view(clean, Policy())
        self.assertNotIn(CANARY, clean.read_text(encoding="utf-8"))
        self.assertNotIn("Trace root", clean.read_text(encoding="utf-8"))
        self.assertEqual(view["result_id"], result["result_id"])
        self.assertEqual(next(row[1] for s in view["sections"] if s["name"] == "Search overview"
                              for row in s["rows"] if row[0] == "Matching objects"), 2)
        performance = self.output / "diranalyser-performance.json"
        export_search(result, store, performance, POLICY, identified=True, profile="performance")
        performance_text = performance.read_text(encoding="utf-8")
        self.assertNotIn(CANARY, performance_text)
        self.assertIn("Matching objects: 2", performance_text)

        moment = datetime(2026, 12, 15, tzinfo=timezone.utc)
        selection = search_report_selection(result, store, POLICY, mode="strict")
        values = {**DEFAULTS, "bundle_subfolder": True}
        first = export_bundle(result, self.output, policy=POLICY, preferences=values, identified=False,
                              moment=moment, fmt="tsv.gz", selection=selection)
        second = export_bundle(result, self.output, policy=POLICY, preferences=values, identified=False,
                               moment=moment, fmt="evidence", selection=selection)
        evidence = export_search(result, store, self.output, POLICY, format="evidence", mode="strict")
        for manifest in (first, second, evidence):
            self.assertTrue(verify_evidence(manifest), manifest)
        self.assertNotEqual(first.parent, second.parent)
        (first.parent / "executive.tsv.gz").write_bytes(b"tamper")
        self.assertFalse(verify_evidence(first))
        self.assertTrue(verify_evidence(second))

    def test_create_only_cancel_retry_and_observation_binding(self):
        result, store = self.observe()
        target = self.output / "retry.json"
        cancelled = iter((False, False, True))
        with self.assertRaises(InterruptedError):
            export_search(result, store, target, POLICY, cancelled=lambda: next(cancelled), mode="strict")
        self.assertFalse(target.exists())
        self.assertEqual(list(self.output.iterdir()), [])
        export_search(result, store, target, POLICY, mode="strict")
        before = target.read_bytes()
        with self.assertRaises(FileExistsError):
            export_search(result, store, target, POLICY)
        self.assertEqual(target.read_bytes(), before)
        with self.assertRaises(PermissionError):
            export_search(result, store, self.output / "denied.json", Policy(aggregates=False))
        with self.assertRaises(OutputScopeConflict):
            export_search(result, store, self.source / "outside-policy.json", Policy())
        with self.assertRaises(ValueError):
            project_search({**result, "result_id": "different"}, store, POLICY)


if __name__ == "__main__":
    unittest.main()
