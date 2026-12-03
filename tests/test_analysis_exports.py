"""Portable, synthetic branch exports and explicit analytical reports."""

import csv
import json
import os
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from diranalyser_core.branch_export import (
    DirectoryStage,
    IncompleteDirectoryListing,
    export_directories,
    missing_directory_summaries,
)
from diranalyser_core.bundle import export_bundle
from diranalyser_core.engine import NativeFS, scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.reports import (
    export_report,
    export_saved,
    load_view,
    report_view,
    selection_preview,
    verify_evidence,
)
from diranalyser_core.settings import DEFAULTS
from test_core import Generated


class AnalysisOrdering(unittest.TestCase):
    def test_renderer_failure_identifies_pdf_dependency_without_publishing(self):
        from diranalyser_core.output import friendly_error
        from diranalyser_core.report_dependencies import ReportDependencyError

        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "Synthetic scope"
            root.mkdir()
            policy = Policy.personal()
            result = scan(ScanRequest(str(root), policy=policy))
            for state, expected in (("missing", "ReportLab is not installed"), ("import", "Importing ReportLab failed")):
                target = Path(work) / f"{state}.pdf"
                with patch("diranalyser_core.reports.subprocess.Popen") as popen:
                    worker = popen.return_value
                    worker.communicate.return_value = (None, f"Renderer dependency {state}: reportlab\n".encode())
                    worker.returncode = 1
                    worker.poll.return_value = 1
                    with self.assertRaises(ReportDependencyError) as error:
                        export_report(result, target, policy=policy, format="pdf")
                message = friendly_error(error.exception)
                self.assertIn("PDF export", message)
                self.assertIn(expected, message)
                self.assertIn("doctor", message)
                self.assertIn("CSV or JSON", message)
                self.assertFalse(target.exists())

    def test_executive_overview_and_chart_select_the_same_largest_branches(self):
        from diranalyser_core.report_renderer import chart_data

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name, amount in (
                ("A", 2_000_001), ("B", 2_000_003), ("C", 2_000_002), ("D", 2_000_003),
                ("E", 2_000_001), ("Z", 2_000_004),
            ):
                branch = root / name
                branch.mkdir()
                with (branch / "file.dat").open("wb") as stream:
                    stream.truncate(amount)
            with (root / "root.txt").open("wb") as stream:
                stream.truncate(20_000_000)
            policy = Policy.personal()
            result = scan(ScanRequest(str(root), policy=policy, distribution=True))
            names = ["Z", "B", "D", "C", "A"]
            report = report_view(result, policy=policy, identified=True)
            self.assertEqual([r["label"] for r in report["branches"]], names)
            self.assertEqual([n for n, _ in chart_data(report, "size")[2]], names)
            technical = report_view(result, policy=policy, identified=True, profile="technical")
            self.assertEqual(
                [(label, value) for metric, label, value in technical["operational_labels"] if metric.startswith("File type")],
                [(".dat", 6), (".txt", 1)],
            )
            selected = report_view(
                result, policy=policy, identified=True,
                selection={"mode": "overview", "scope": "first-level", "sections": []},
            )
            sections = {s["name"]: s for s in selected["sections"]}
            self.assertEqual([r[0] for r in sections["Storage distribution"]["rows"]], names)
            self.assertEqual(sections["Root-level files"]["rows"][0][1], 20_000_000)

    def test_oldest_candidate_is_retained_before_the_collection_cap(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name, amount, mtime in (("old", 1, 978307200), ("larger", 10_000, 1262304000)):
                branch = root / name
                branch.mkdir()
                file = branch / "file"
                file.write_bytes(b"x" * amount)
                for path in (file, branch):
                    os.utime(path, (mtime, mtime))
            policy = Policy.personal()
            result = scan(ScanRequest(str(root), policy=policy, inactive="2020-01-01", candidate_limit=1))
            self.assertEqual(result["candidate_count"], 2)
            self.assertEqual([r["path"] for r in result["candidates"]], ["old"])

    def test_file_pages_use_instants_and_keep_missing_last_in_both_directions(self):
        from diranalyser_core.fileview import page

        rows = [
            ("missing", 0, "", ""),
            ("later", 0, "2024-10-27T03:30:00.000000001+02:00", ""),
            ("earlier", 0, "2024-10-27T03:30:00.000000002+03:00", ""),
            ("same", 0, "2024-10-27T00:30:00.000000002Z", ""),
        ]
        for desc, names in ((True, ["later", "earlier", "same", "missing"]),
                            (False, ["earlier", "same", "later", "missing"])):
            first, count, cursor = page(rows, 2, desc, limit=2)
            last, _, _ = page(rows, 2, desc, after=cursor, limit=2)
            self.assertEqual(count, 4)
            self.assertEqual([r[0] for r in first + last], names)


class DirectoryExports(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="diranalyser-branch-export-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "Synthetic scope"
        self.root.mkdir()
        self.policy = Policy.personal()

    def request(self, **kw):
        return ScanRequest(str(self.root), policy=self.policy, **kw)

    def test_complete_branch_counts_stream_beyond_observation_caps(self):
        for count in (10, 100, 750, 5000):
            with self.subTest(count=count):
                request = self.request(max_nodes=5)
                out = self.base / f"branches-{count}.csv"
                with DirectoryStage(request, out, policy=self.policy, identified=True) as stage:
                    result = scan(
                        request, fs=Generated(files=1, directories=count), branch_consumer=stage.add
                    )
                    self.assertLessEqual(len(result["nodes"]), 5)
                    with self.assertRaises(IncompleteDirectoryListing):
                        export_directories(result, out, policy=self.policy, identified=True)
                    with patch("diranalyser_core.engine.scan", side_effect=AssertionError("rescan")):
                        export_directories(
                            result,
                            out,
                            policy=self.policy,
                            identified=True,
                            staged=stage,
                            csv_options={"delimiter": ";", "encoding": "utf-8-sig"},
                        )
                with out.open(encoding="utf-8-sig", newline="") as stream:
                    rows = list(csv.DictReader(stream, delimiter=";"))
                self.assertEqual(len(rows), count)
                self.assertEqual({r["Directory name"] for r in rows}, {f"d{i}" for i in range(count)})
                self.assertTrue(all(r["Recursive logical bytes"] == "7" for r in rows))
                self.assertFalse(any(self.base.glob(".diranalyser-*")))

    def test_mount_names_retained_and_streamed_without_traversal(self):
        from types import SimpleNamespace
        import stat

        class MountSource(Generated):
            def open(self, frame, absolute, parent, name, st):
                if frame.depth:
                    if name != "local":
                        raise AssertionError("A mount boundary was traversed")
                    return iter(())
                return (
                    SimpleNamespace(
                        name=name,
                        info=SimpleNamespace(
                            st_mode=stat.S_IFDIR,
                            st_dev=device,
                            st_ino=i + 10,
                            st_mtime_ns=1,
                        ),
                    )
                    for i, (name, device) in enumerate((("mount-a", 2), ("local", 1), ("mount-b", 3)))
                )

            def close(self, frame):
                pass

        for use_stage in (False, True):
            with self.subTest(staged=use_stage):
                request = self.request(max_nodes=1 if use_stage else 10)
                path = self.base / f"mount-{use_stage}.json"
                opts = dict(policy=self.policy, identified=True)
                if use_stage:
                    with DirectoryStage(request, path, **opts) as stage:
                        result = scan(request, fs=MountSource(), branch_consumer=stage.add)
                        self.assertGreater(missing_directory_summaries(result), 0)
                        with self.assertRaises(IncompleteDirectoryListing):
                            export_directories(result, path, format="json", **opts)
                        export_directories(result, path, format="json", staged=stage, **opts)
                else:
                    result = scan(request, fs=MountSource())
                    self.assertEqual(missing_directory_summaries(result), 0)
                    export_directories(result, path, format="json", **opts)
                rows = {r["name"]: r for r in json.loads(path.read_bytes())["directories"]}
                self.assertEqual(set(rows), {"local", "mount-a", "mount-b"})
                self.assertEqual(rows["local"]["logical_bytes"], 0)
                for name in ("mount-a", "mount-b"):
                    self.assertEqual(rows[name]["coverage"], "excluded (filesystem boundary)")
                    self.assertEqual(rows[name]["errors"], 0)
                    for key in (
                        "logical_bytes",
                        "files",
                        "directories",
                        "newest_mtime_utc",
                        "newest_birth_utc",
                    ):
                        self.assertIsNone(rows[name][key])

    def test_retained_unknown_timestamps_partial_rank_sort_filter(self):
        class Denied(NativeFS):
            def open(self, frame, absolute, parent, name, st):
                if name == "unreadable":
                    raise PermissionError("Synthetic access failure")
                return super().open(frame, absolute, parent, name, st)

        deep = self.root / "old" / "nested"
        deep.mkdir(parents=True)
        (self.root / "empty").mkdir()
        (self.root / "unreadable").mkdir()
        file = deep / "=literal"
        file.write_bytes(b"0123456789")
        now = 1700000000123456700
        for p in (deep, deep.parent):
            os.utime(p, ns=(now - 10**13, now - 10**13))
        os.utime(file, ns=(now, now))
        result = scan(self.request(), fs=Denied())

        def write(stem, **kw):
            dest = self.base / (stem + ".json")
            export_directories(result, dest, format="json", policy=self.policy, identified=True, **kw)
            return json.loads(dest.read_bytes())

        complete = write("all", sort="logical_bytes", descending=True)
        self.assertEqual(complete["coverage"], "partial")
        rows = complete["directories"]
        self.assertEqual([r["name"] for r in rows], ["old", "empty", "unreadable"])
        self.assertEqual([r["logical_bytes"] for r in rows], [10, 0, None])
        self.assertEqual(rows[-1]["coverage"], "partial")
        self.assertEqual(rows[0]["newest_mtime_utc"], "2023-11-14T22:13:20.123456700Z")
        reference = datetime.fromisoformat(complete["age_reference"]).timestamp()
        self.assertAlmostEqual(rows[0]["mtime_age_days"], (reference - now / 10**9) / 86400, places=7)
        smallest = write("rank", mode="top", limit=4, sort="logical_bytes")
        self.assertEqual([r["name"] for r in smallest["directories"]], ["empty", "old", "unreadable"])
        filtered = write("filtered", mode="filtered", minimum_bytes=5, min_age_days=1)
        self.assertEqual([r["name"] for r in filtered["directories"]], ["old"])
        result["summary"]["direct_complete"] = False
        self.assertIn("additional first-level", write("incomplete")["root_enumeration"])
        for profile in ("executive", "technical"):
            from diranalyser_core.report_renderer import chart_data

            view = report_view(result, policy=self.policy, profile=profile)
            self.assertNotIn("unreadable", dict(chart_data(view, "size")[2]))
            export_report(result, self.base / (profile + ".pdf"), policy=self.policy, profile=profile)
        with self.assertRaises(FileExistsError):
            write("all")

    def test_paginated_pdf_and_workbook(self):
        from openpyxl import load_workbook
        from pypdf import PdfReader

        result = scan(self.request(max_nodes=251), fs=Generated(files=1, directories=250))
        pdf = export_directories(
            result, self.base / "branches.pdf", policy=self.policy, format="pdf", identified=True
        )
        pages = [p.extract_text() for p in PdfReader(pdf).pages]
        self.assertGreater(len(pages), 2)
        for i, page in enumerate(pages, 1):
            self.assertIn("Directory name", page)
            self.assertIn(f"Page {i}", page)
        self.assertIn(result["result_id"], pages[0])
        self.assertIn("Exported directories: 250", pages[0])
        dest = self.base / "branches.xlsx"
        branch = next(r for r in result["nodes"] if r["path"] != ".")
        branch["logical_bytes"] = (1 << 60) + 1
        export_directories(result, dest, policy=self.policy, format="xlsx", identified=True)
        book = load_workbook(dest, read_only=True)
        try:
            rows = list(book["Directories"].values)
            self.assertEqual(len(rows), 251)
            size_column = rows[0].index("Recursive logical bytes")
            branch_row = next(row for row in rows[1:] if row[0] == branch["path"])
            self.assertEqual(branch_row[size_column], str(branch["logical_bytes"]))
            self.assertEqual(dict(book["Observation"].values)["rows"], 250)
        finally:
            book.close()

    def test_stage_provenance_cancellation_and_privacy(self):
        restricted = replace(self.policy, identifiers=False)
        request = ScanRequest(str(self.root), max_nodes=2, policy=restricted)
        path = self.root / "explicitly-authorized-in-tree.csv"
        with DirectoryStage(request, path, policy=restricted, identified=False) as stage:
            self.assertFalse(Path(stage.temp.name).is_relative_to(self.root))
            result = scan(request, fs=Generated(files=0, directories=8), branch_consumer=stage.add)
            self.assertNotIn('"d0"', str(next(stage.rows())))
            with self.assertRaises(ValueError):
                export_directories(
                    {**result, "job_id": "unrelated"},
                    path,
                    policy=restricted,
                    identified=False,
                    staged=stage,
                )
            with self.assertRaises(InterruptedError):
                export_directories(
                    result,
                    path,
                    policy=restricted,
                    identified=False,
                    staged=stage,
                    cancelled=lambda: True,
                )
            self.assertFalse(path.exists())
        self.assertFalse(Path(stage.temp.name).exists())


class AnalysisReports(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="diranalyser-explicit-report-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "Synthetic source"
        self.root.mkdir()
        self.policy = Policy.personal()
        self.result = scan(ScanRequest(str(self.root), policy=self.policy), fs=Generated(directories=12))
        self.section = {
            "name": "Directory modification times",
            "columns": ["Directory", "Latest modification in subtree (local)"],
            "rows": [[f"Selected-{i}", f"2026-03-{15 - i:02d}"] for i in range(10)],
            "settings": "Newest first; minimum 5 bytes; now displaying top 10",
            "note": "Observed ranking",
            "identified": True,
            "result_id": self.result["result_id"],
            "revision": 1,
        }

    def selection(self, mode, scope="first-level"):
        return {"mode": mode, "scope": scope, "sections": [self.section] if mode != "overview" else []}

    def test_partial_report_exports_complete_direct_file_scope(self):
        import errno
        import io
        import re
        from contextlib import redirect_stdout

        from diranalyser_core.cli import summary
        from diranalyser_core.report_renderer import count_label
        from diranalyser_core.session import Session
        from diranalyser_core.settings import Settings
        from diranalyser_core.shell import Browser

        class Denied(NativeFS):
            def open(self, frame, *args):
                if frame.rel == "Restricted":
                    raise PermissionError(errno.EACCES, "Synthetic unreadable branch")
                return super().open(frame, *args)

        (self.root / "sample").write_bytes(b"fixture")
        (self.root / "Restricted").mkdir()
        request = ScanRequest(str(self.root), policy=self.policy)
        result = scan(request, fs=Denied())
        self.assertIn("1 observed file", summary(result))
        self.assertNotIn("1 observed files", summary(result))
        self.assertEqual(count_label(0, "error"), "0 errors")
        self.assertEqual(count_label(1, "error"), "1 error")
        self.assertEqual(count_label(2, "directory", "directories"), "2 directories")
        browser = Browser(self.policy, Settings(self.base))
        browser.session = Session(request)
        self.assertTrue(browser.session.integrate(result))
        with redirect_stdout(io.StringIO()) as shell_output:
            browser.listing()
        self.assertRegex(shell_output.getvalue(), r"Files in current directory.*complete coverage")
        self.assertRegex(shell_output.getvalue(), r"Restricted.*N/A.*partial")
        options = {"policy": self.policy, "identified": True, "profile": "standard"}
        saved = export_report(result, self.base / "legacy.json", format="json", **options)
        ordinary = load_view(saved, self.policy)
        self.assertEqual(ordinary["coverage"], "partial")
        self.assertEqual(ordinary["direct_file_coverage"], "complete")
        older = self.base / "previous-version.json"
        ordinary.pop("direct_file_coverage")
        older.write_text(json.dumps(ordinary), encoding="utf-8")
        legacy_html = export_saved(
            older, self.base / "legacy.html", format="html", policy=self.policy, identified=True
        )
        self.assertRegex(
            legacy_html.read_text(encoding="utf-8"),
            r"Files in current directory</td>[^\n]+<td>unknown</td>",
        )
        for fmt in ("json", "csv", "html", "pdf"):
            path = export_report(
                result,
                self.base / f"overview.{fmt}",
                format=fmt,
                selection=self.selection("overview"),
                **options,
            )
            if fmt == "json":
                section = next(
                    s
                    for s in load_view(path, self.policy)["sections"]
                    if s["name"] == "Root-level files"
                )
                self.assertEqual(section["rows"][0][0:3], ["Files in current directory", 7, 1])
                self.assertEqual(section["rows"][0][-1], "complete")
            elif fmt == "csv":
                with path.open(newline="", encoding="utf-8") as stream:
                    row = next(
                        r for r in csv.reader(stream) if r and r[0] == "Files in current directory"
                    )
                self.assertEqual(row[-1], "complete")
            elif fmt == "html":
                row = re.search(
                    r"<tr><td>Files in current directory</td>.*?</tr>", path.read_text(encoding="utf-8")
                )
                self.assertIsNotNone(row)
                self.assertIn("<td>complete</td>", row[0])
            else:
                from pypdf import PdfReader

                text = " ".join(page.extract_text() for page in PdfReader(path).pages)
                self.assertRegex(text, r"Files in current\s+directory[^\n]*\bcomplete\b")

    def test_four_content_modes_bounds_and_no_rescan(self):
        for mode in ("overview", "current", "selected", "all"):
            selection = self.selection(mode, "normal" if mode == "current" else "first-level")
            if mode in ("selected", "all"):
                selection["sections"].append(
                    {**self.section, "name": "Compatibility", "rows": [], "note": "Not collected"}
                )
            with patch("diranalyser_core.engine.scan", side_effect=AssertionError("rescan")):
                path = export_report(
                    self.result,
                    self.base / (mode + ".json"),
                    policy=self.policy,
                    selection=selection,
                    format="json",
                )
            data = load_view(path, self.policy)
            self.assertEqual((data["content_mode"], data["analysis_scope"]), (mode, selection["scope"]))
            self.assertEqual(data["result_id"], self.result["result_id"])
            if mode != "overview":
                first = data["sections"][0]
                self.assertEqual(first["available_rows"], 10)
                self.assertEqual(first["omitted_rows"], 5)
                self.assertEqual(first["rows"], self.section["rows"][:5])
                self.assertEqual(first["settings"], self.section["settings"])
                self.assertIn("5 of 10", selection_preview(self.result, selection, "executive"))
            if mode in ("selected", "all"):
                self.assertEqual(data["sections"][1]["note"], "Not collected")
            regenerated = export_saved(
                path, self.base / (mode + ".html"), policy=self.policy, identified=True, format="html"
            )
            self.assertIn("Observation context", regenerated.read_text())
        with self.assertRaises(ValueError):
            export_report(
                self.result,
                self.base / "invalid.png",
                policy=self.policy,
                selection=self.selection("current"),
                format="png",
            )
        with self.assertRaises(ValueError):
            report_view(
                self.result,
                policy=self.policy,
                selection={**self.selection("current"), "sections": [{**self.section, "revision": 3}]},
            )

    def test_chart_bytes_alias_and_freshness(self):
        from diranalyser_core.report_renderer import chart_fractions

        for freshness in ("stale ancestor; a newer branch observation exists", "mixed observations"):
            selection = self.selection("current")
            selection["sections"][0] = dict(
                self.section,
                chart={
                    "title": "Synthetic graph",
                    "unit": "logical bytes",
                    "scale": "Log",
                    "size_system": "bytes",
                    "points": [["Branch 1", 10], ["Branch 2", 10000]],
                },
            )
            result = dict(self.result, freshness=freshness)
            view = report_view(result, selection=selection, profile="standard", policy=self.policy)
            self.assertEqual(view["finality"], "provisional")
            chart = view["sections"][0]["chart"]
            self.assertEqual(chart["size_system"], "B")
            self.assertEqual(chart_fractions(chart)[1][-1][2], 1)
            self.assertIn("2 points shown", selection_preview(result, selection, "standard"))
        pdf = self.base / "graph.pdf"
        export_report(result, pdf, policy=self.policy, selection=selection, format="pdf")
        from pypdf import PdfReader

        self.assertIn("Log scale", " ".join(page.extract_text() for page in PdfReader(pdf).pages))

    def test_cli_timestamps_are_local_only_in_human_reports(self):
        import copy
        from pypdf import PdfReader
        from openpyxl import load_workbook
        from diranalyser_core.report_renderer import html_file, local_time, pdf_file, tabular_file

        modified = "2026-07-12T23:59:08.123456789Z"
        created = "2025-01-03T02:19:45.987654321Z"
        selection = self.selection("current")
        selection["sections"][0] = dict(
            self.section,
            columns=[
                "Directory",
                "Latest modification in subtree (UTC)",
                "Latest creation in subtree (UTC)",
            ],
            rows=[["Synthetic A", modified, created], ["Synthetic B", "invalid saved timestamp", 12]],
        )
        view = report_view(self.result, selection=selection, profile="standard", policy=self.policy)
        original = copy.deepcopy(view)
        pdf, page, sheet, table = [
            self.base / ("lifecycle." + suffix) for suffix in ("pdf", "html", "xlsx", "csv")
        ]
        pdf_file(view, pdf)
        html_file(view, page, "size")
        text = " ".join(" ".join(p.extract_text() for p in PdfReader(pdf).pages).split())
        for human in (text, page.read_text(encoding="utf-8")):
            for field in (
                "Latest modification in subtree (local)",
                "Latest creation in subtree (local)",
            ):
                self.assertIn(field, human)
            for stamp in (modified, created):
                self.assertIn(local_time(stamp, detail="compact"), human)
                self.assertNotIn(local_time(stamp), human)
                self.assertNotIn(stamp, human)
            self.assertNotIn("invalid saved timestamp", human)
            self.assertIn("N/A", human)
        for dest, fmt in ((sheet, "xlsx"), (table, "csv")):
            tabular_file(view, fmt, dest)
        with table.open(encoding="utf-8", newline="") as stream:
            cells = list(csv.reader(stream))
        self.assertIn(["Synthetic A", modified, created], cells)
        self.assertIn(selection["sections"][0]["columns"], cells)
        book = load_workbook(sheet, read_only=True)
        try:
            self.assertIn(("Synthetic A", modified, created), list(book.active.values))
        finally:
            book.close()
        self.assertEqual(view, original)
        self.assertEqual(
            json.loads(json.dumps(view))["sections"][0]["rows"][0], ["Synthetic A", modified, created]
        )

    def test_pdf_source_uses_full_width_and_preserves_long_paths(self):
        from pypdf import PdfReader

        from diranalyser_core.report_renderer import pdf_file

        view = report_view(
            self.result, selection=self.selection("overview"), profile="standard", policy=self.policy
        )
        root = r"C:\Synthetic Data\Diranalyser-Acceptance\Observation-0123456789\Archive\Projects"
        for path in (root, root + "\\Subdirectory-0123456789" * 10):
            with self.subTest(path=path):
                pdf = self.base / "source.pdf"
                pdf_file(dict(view, scope=path), pdf)
                page = PdfReader(pdf).pages[0].extract_text()
                if path == root:
                    self.assertIn(path, page)
                else:
                    self.assertIn(path, page.replace("\n", ""))

    def test_opaque_selection_sinks_and_preservation_of_anonymous_controls(self):
        section = dict(
            self.section,
            identified=False,
            name="File age",
            columns=["Directory", "File age", "Files", "private-header"],
            rows=[["sensitive-path", "< 1 months", 7, "sensitive-account"]],
            note="sensitive-note",
            settings="Sort: Files descending · Top 20 · Size units: IEC · private-filter",
            chart={"title": "sensitive-title", "unit": "Files", "points": [["sensitive-path", 7]]},
        )
        selection = {"mode": "current", "scope": "first-level", "sections": [section]}
        dest = self.base / "anonymous.json"
        export_report(
            self.result, dest, policy=Policy(), identified=False, selection=selection, format="json"
        )
        content = dest.read_text()
        self.assertNotIn("sensitive-", content)
        self.assertNotIn("private-", content)
        item = load_view(dest, Policy())["sections"][0]
        self.assertEqual(item["rows"], [["Item 1", "< 1 months", 7, None]])
        self.assertEqual(item["settings"], "Sort: Files descending · Top 20 · Size units: IEC")
        self.assertEqual(item["chart"]["points"], [["Item 1", 7]])
        for named in (True, False):
            selection["sections"] = [
                dict(section, identified=named, name="Permissions and identity", requires=[])
            ]
            limited = replace(self.policy, inventory=False)
            if named:
                with self.assertRaises(PermissionError):
                    report_view(self.result, policy=limited, identified=True, selection=selection)
            else:
                view = report_view(self.result, policy=limited, identified=False, selection=selection)
                self.assertFalse(view["sections"][0]["rows"])

    def test_selected_bundle_and_privacy_on_regeneration(self):
        selection = self.selection("current")
        manifest = export_bundle(
            self.result,
            self.base,
            policy=self.policy,
            preferences={**DEFAULTS, "bundle_listing": False},
            identified=True,
            moment=datetime.now(timezone.utc),
            selection=selection,
        )
        self.assertTrue(verify_evidence(manifest))
        self.assertEqual(len(json.loads(manifest.read_bytes())["artifacts"]), 5)
        source = manifest.parent / "summary.json"
        data = json.loads(source.read_bytes())
        self.assertEqual(data["sections"][0]["name"], self.section["name"])
        from pypdf import PdfReader

        pdf = PdfReader(manifest.parent / "executive.pdf")
        text = "\n".join(p.extract_text() for p in pdf.pages)
        self.assertIn("Selected-0", text)
        self.assertNotIn("Selected-9", text)
        with self.assertRaises(PermissionError):
            load_view(source, Policy())
        forged = {**data, "scope": "Redacted scan scope", "protected_scopes": [], "identified": False}
        forged["sections"][0].update(identified=False, requires=[], note="SecretCanary")
        forged["policy_permissions"] = {k: False for k in forged["policy_permissions"]}
        saved = self.base / "forged-redacted.json"
        saved.write_text(json.dumps(forged))
        inspected = json.dumps(load_view(saved, Policy()))
        self.assertNotIn("Selected-0", inspected)
        self.assertNotIn("SecretCanary", inspected)
        with self.assertRaises(PermissionError):
            export_report(
                self.result,
                self.base / "blocked.json",
                policy=self.policy,
                identified=False,
                selection=selection,
                format="json",
            )
