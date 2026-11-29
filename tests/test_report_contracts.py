"""End-to-end checks of real file formats from synthetic observations."""

import csv
import io
import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.reports import (
    export_report,
    export_saved,
    load_view,
    report_view,
    verify_evidence,
)

CANARY = "PrivateCanaryQ381"
PERSONAL = Policy.personal()


def observations(root):
    root.mkdir()
    for i in range(88):
        directory = root / (f"Collection-{i:02d}" if i else CANARY)
        directory.mkdir()
        path = directory / "synthetic.txt"
        path.write_bytes(b"x" * (1000 - i))
        os.utime(path, (1_500_000_000, 1_500_000_000))
        os.utime(directory, (1_500_000_000, 1_500_000_000))
    return scan(
        ScanRequest(
            str(root),
            policy=PERSONAL,
            profile="detailed",
            inactive="5y",
            largest_files=5,
            distribution=True,
            compatibility="ext4",
        )
    )


def generate_example(destination):
    with tempfile.TemporaryDirectory(prefix="diranalyser-example-") as temp:
        tree = Path(temp) / "Synthetic example"
        tree.mkdir()
        for name, count, age in (
            ("Research materials", 8, 2017),
            ("Media projects", 12, 2024),
            ("Published work", 6, 2019),
            ("Working files", 7, 2025),
        ):
            directory = tree / name
            directory.mkdir()
            from datetime import datetime, timezone

            stamp = datetime(age, 1, 1, tzinfo=timezone.utc).timestamp()
            for i in range(count):
                file = directory / f"sample-{i}.bin"
                with file.open("wb") as output:
                    output.truncate((i + 1) * 100000)
                os.utime(file, (stamp, stamp))
            os.utime(directory, (stamp, stamp))
        result = scan(
            ScanRequest(str(tree), policy=Policy.administration(), profile="inactivity", inactive="5y")
        )
        return export_report(result, destination, policy=Policy.administration(), format="pdf")


class HTMLSources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external = []
        self.inline_json = []
        self.capture = False

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag in ("script", "link", "img", "iframe") and any(fields.get(k) for k in ("href", "src")):
            self.external.append(tag)
        self.capture = tag == "script" and fields.get("type") == "application/json"

    def handle_endtag(self, tag):
        if tag == "script":
            self.capture = False

    def handle_data(self, text):
        if self.capture:
            self.inline_json.append(json.loads(text))


class ReportContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="diranalyser-report-contract-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.work = Path(cls.temp.name)
        cls.result = observations(cls.work / CANARY)
        cls.before = sorted(
            p.relative_to(cls.work / CANARY).as_posix() for p in (cls.work / CANARY).rglob("*")
        )

    def export(self, fmt, **opts):
        target = self.work / (self._testMethodName + "-" + opts.get("profile", "executive") + "." + fmt)
        if opts.get("profile") == "performance":
            target = self.work / ("diranalyser-performance." + fmt)
        return export_report(self.result, target, policy=PERSONAL, format=fmt, identified=False, **opts)

    def test_saved_redaction_and_signed_times(self):
        source = {
            **self.result,
            "summary": {**self.result["summary"], "newest_mtime_ns": -86400000000000},
            "criteria": {
                **self.result["criteria"],
                "cutoff": "1969-01-01T00:00:00+00:00",
                "cutoff_ns": -31536000000000000,
            },
        }
        view_path = export_report(
            source,
            self.work / "signed-identified.json",
            policy=PERSONAL,
            identified=True,
            profile="technical",
            format="json",
        )
        saved = export_saved(
            view_path, self.work / "signed-redacted.json", policy=PERSONAL, format="json"
        )
        report = load_view(saved, Policy())
        self.assertEqual(report["totals"]["newest_mtime_ns"], -86400000000000)
        self.assertEqual(report["criteria"]["cutoff_ns"], -31536000000000000)
        self.assertFalse(report["identified"])
        self.assertFalse(report["protected_scopes"])
        self.assertNotIn(CANARY, saved.read_text())

    def test_period_and_stacked_chart_exports(self):
        from diranalyser_core.report_renderer import chart_data

        view = report_view(self.result, policy=PERSONAL, profile="technical")
        self.assertEqual(len(view["branch_age_bytes"]), len(view["branches"]))
        self.assertEqual(sum(view["period_bytes"]["monthly"].values()), view["totals"]["logical_bytes"])
        for chart in ("branch-age", "monthly", "yearly", "cumulative-bytes"):
            _, _, points = chart_data(view, chart)
            self.assertTrue(points)
        filename = export_report(
            self.result, self.work / "stacked.svg", policy=PERSONAL, format="svg", chart="branch-age"
        )
        self.assertIn("Age distribution by branch", filename.read_text())

    def test_decision_evidence_ids_hashes_coverage_and_tamper(self):
        from pypdf import PdfReader

        first = export_report(
            self.result, self.work, policy=PERSONAL, format="evidence", identified=False
        )
        other = export_report(
            self.result, self.work, policy=PERSONAL, format="evidence", identified=False
        )
        self.assertNotEqual(first, other)
        self.assertTrue(verify_evidence(first))
        self.assertTrue(verify_evidence(other))
        sidecar = load_view(first / "summary.json", PERSONAL)
        self.assertEqual(sidecar["result_id"], self.result["result_id"])
        self.assertEqual(sidecar["coverage"], "complete")
        self.assertEqual(sidecar["revision"], self.result["revision"])
        self.assertEqual(sidecar["criteria"]["comparison"], "strictly_before")
        pdf = PdfReader(first / "executive.pdf")
        text = "\n".join(page.extract_text() or "" for page in pdf.pages)
        self.assertIn(sidecar["report_id"], text)
        self.assertIn(sidecar["result_id"], text)
        self.assertIn("COMPLETE", text)
        self.assertGreaterEqual(len(pdf.pages), 2)
        self.assertTrue(pdf.outline)
        for surface in (text, str(pdf.metadata), str(pdf.outline), (first / "summary.json").read_text()):
            self.assertNotIn(CANARY, surface)
        for page in pdf.pages:
            self.assertNotIn(CANARY.encode(), page.get_contents().get_data())
        with (first / "executive.pdf").open("ab") as f:
            f.write(b"synthetic modification")
        self.assertFalse(verify_evidence(first))
        self.assertTrue(verify_evidence(other))

    def test_real_pdf_pagination_and_literal_unicode(self):
        import copy

        from pypdf import PdfReader

        observed = copy.deepcopy(self.result)
        literal = "R&D <pilot> Åland $x$"
        for node in observed["nodes"]:
            if node["path"] == CANARY:
                node["path"] = literal
        dest = self.work / "literal-technical.pdf"
        export_report(
            observed, dest, policy=PERSONAL, profile="technical", format="pdf", identified=True
        )
        reader = PdfReader(dest)
        pages = [(page.extract_text() or "") for page in reader.pages]
        self.assertGreaterEqual(len(pages), 4)
        self.assertIn(literal, "\n".join(pages))
        self.assertIn("Collection-87", "\n".join(pages))
        self.assertTrue(any("Directory summary" in text for text in pages))
        self.assertGreaterEqual(sum("Logical size" in p for p in pages), 3)

    def test_pdf_and_html_use_measurement_semantics_for_alignment(self):
        from pypdf import PdfReader
        from reportlab.lib.enums import TA_LEFT, TA_RIGHT
        from reportlab.platypus import LongTable
        from diranalyser_core.report_renderer import html_file, pdf_file

        for profile in ("executive", "standard", "technical", "performance"):
            with self.subTest(profile=profile):
                view = report_view(self.result, policy=PERSONAL, profile=profile, identified=True)
                if profile == "performance":
                    view.update(
                        elapsed_seconds_per_object=0.000012,
                        scanner_peak_bytes=1 << 25,
                        average_regular_file_bytes=None,
                    )
                else:
                    view["branches"][0]["label"] = "123"
                    view["branches"][0]["newest_mtime_ns"] = None
                pdf = self.work / f"align-{profile}.pdf"
                with patch("reportlab.platypus.LongTable", wraps=LongTable) as tables:
                    pdf_file(view, pdf)
                generator = f"Diranalyser {view['application_version']}"
                self.assertEqual(PdfReader(pdf).metadata.creator, generator)
                paragraphs = [call.args[0] for call in tables.call_args_list]
                if profile == "performance":
                    measurement = paragraphs[0]
                    for row in measurement:
                        self.assertEqual([cell.style.alignment for cell in row], [TA_LEFT, TA_RIGHT] * 2)
                    self.assertIn(
                        "12.00 µs", [cell.getPlainText() for row in measurement for cell in row]
                    )
                    self.assertEqual(measurement[-1][-1].getPlainText(), "Unavailable")
                else:
                    table = next(t for t in paragraphs if t[1][0].getPlainText() == "123")
                    for row in table:
                        self.assertEqual(
                            [cell.style.alignment for cell in row[:4]],
                            [TA_LEFT, TA_RIGHT, TA_RIGHT, TA_RIGHT],
                        )
                    if profile != "executive":
                        self.assertEqual(table[1][4].getPlainText(), "Unavailable")
                        self.assertEqual(table[1][4].style.alignment, TA_LEFT)
                destination = self.work / f"align-{profile}.html"
                html_file(view, destination, "size")
                page = destination.read_text(encoding="utf-8")
                self.assertIn(f'<meta name="generator" content="{generator}">', page)
                self.assertIn("th.numeric,td.numeric{text-align:right}", page)
                if profile == "performance":
                    self.assertIn('<td class="numeric">12.00 µs</td>', page)
                    self.assertIn('<td class="numeric">32.00 MiB</td>', page)
                    self.assertIn(
                        '<td>Average regular-file size</td><td class="numeric">Unavailable</td>', page
                    )
                else:
                    self.assertIn('<th>Relative path</th><th class="numeric">Size</th>', page)
                    self.assertIn('<td>123</td><td class="numeric">', page)
                    self.assertIn("<th>Latest modification (local)</th>", page)
                self.assertIn("<td>Application version</td><td>", page)

    def test_html_json_and_performance_exclude_hidden_names(self):
        html = self.export("html").read_text(encoding="utf-8")
        self.assertNotIn(CANARY, html)
        parser = HTMLSources()
        parser.feed(html)
        self.assertEqual(parser.external, [])
        self.assertTrue(parser.inline_json)
        self.assertIn("Reverse chart order", html)
        summary = load_view(self.export("json"), PERSONAL)
        self.assertEqual(summary["totals"]["files"], 88)
        for fmt in ("html", "json"):
            raw = self.export(fmt, profile="performance").read_text(encoding="utf-8")
            self.assertNotIn(CANARY, raw)
            self.assertIn("metadata", raw)
        original = self.result["elapsed_seconds"]
        zero = report_view({**self.result, "elapsed_seconds": 0}, policy=PERSONAL, profile="performance")
        self.assertIsNone(zero["files_per_second"])
        self.assertEqual(zero["regular_files"], 88)
        self.assertGreater(original, 0)

    def test_png_svg_and_workbook(self):
        from openpyxl import load_workbook
        from PIL import Image

        with Image.open(self.export("png")) as png:
            self.assertEqual(png.format, "PNG")
            self.assertGreater(png.width, 400)
            self.assertGreater(png.height, 200)
            self.assertNotIn(CANARY, str(png.info))
            self.assertGreater(len(png.convert("RGB").getcolors(maxcolors=100000) or []), 10)
        svg = self.export("svg")
        root = ET.fromstring(svg.read_bytes())
        self.assertTrue(root.tag.endswith("svg"))
        self.assertNotIn(CANARY, svg.read_text())
        xlsx = self.export("xlsx")
        with ZipFile(xlsx) as archive:
            for name in archive.namelist():
                self.assertNotIn(CANARY.encode(), archive.read(name))
        book = load_workbook(xlsx, read_only=True)
        try:
            cells = list(book.active.values)
            self.assertEqual(cells[0], ("Section", "Field", "Value"))
            self.assertGreater(len(cells), 20)
        finally:
            book.close()

    def test_literal_html_and_spreadsheet_cells(self):
        import copy

        from openpyxl import load_workbook

        observed = copy.deepcopy(self.result)
        example = "=R&D <pilot> $5"
        next(n for n in observed["nodes"] if n["path"] == CANARY)["path"] = example
        for fmt in ("xlsx", "csv", "html"):
            path = export_report(
                observed,
                self.work / f"literal.{fmt}",
                policy=PERSONAL,
                profile="technical",
                format=fmt,
                identified=True,
            )
            if fmt == "xlsx":
                book = load_workbook(path, read_only=True, data_only=False)
                try:
                    matching = [c for row in book.active.rows for c in row if c.value == example]
                    self.assertTrue(matching)
                    self.assertTrue(all(c.data_type == "s" for c in matching))
                finally:
                    book.close()
            elif fmt == "csv":
                cells = [c for row in csv.reader(io.StringIO(path.read_text())) for c in row]
                self.assertIn("'" + example, cells)
                self.assertNotIn(example, cells)
            else:
                parser = HTMLSources()
                html = path.read_text(encoding="utf-8")
                parser.feed(html)
                self.assertEqual(parser.external, [])
                self.assertNotIn(example, html)
                self.assertIn("R&amp;D &lt;pilot&gt;", html)

    def test_file_finding_permissions_at_export_and_import(self):
        limited = replace(PERSONAL, file_findings=False)
        first = report_view(self.result, policy=limited, profile="technical", identified=True)
        self.assertFalse(first["largest_files"])
        attached = {**self.result, "policy": limited.as_dict(), "policy_id": limited.id}
        second = report_view(attached, policy=PERSONAL, profile="technical", identified=True)
        self.assertFalse(second["largest_files"])
        path = export_report(
            self.result,
            self.work / "permitted-original.json",
            policy=PERSONAL,
            profile="technical",
            format="json",
            identified=True,
        )
        try:
            restricted = load_view(path, limited)
        except PermissionError:
            return
        self.assertFalse(restricted["largest_files"])

    def test_policy_cancellation_partial_and_offline_saved(self):
        restricted = replace(PERSONAL, aggregates=False)
        target = self.work / "forbidden.pdf"
        with self.assertRaises(PermissionError):
            export_report(self.result, target, policy=restricted)
        with self.assertRaises(PermissionError):
            export_report(self.result, target, policy=Policy(), identified=True)
        with self.assertRaises(InterruptedError):
            export_report(self.result, target, policy=PERSONAL, cancelled=lambda: True)
        self.assertFalse(target.exists())
        with self.assertRaises(ValueError):
            export_report(
                self.result,
                self.work / CANARY / "inside.pdf",
                policy=replace(PERSONAL, in_scope_output=False),
            )
        partial = {
            **self.result,
            "status": "cancelled",
            "coverage": "partial",
            "reasons": {"CANCELLED": 1},
        }
        output = export_report(
            partial, self.work / "partial.json", policy=PERSONAL, format="json", identified=False
        )
        view = load_view(output, PERSONAL)
        self.assertEqual(view["status"], "cancelled")
        self.assertEqual(view["finality"], "provisional")
        with self.assertRaises(ValueError):
            export_saved(output, self.work / "saved.pdf", policy=PERSONAL, format="pdf")
        saved = export_saved(
            output,
            self.work / "offline.json",
            policy=PERSONAL,
            format="json",
            source_root=self.work / CANARY,
        )
        offline = load_view(saved, PERSONAL)
        self.assertEqual(view["result_id"], offline["result_id"])
        self.assertNotEqual(view["report_id"], offline["report_id"])
        self.assertEqual(
            self.before,
            sorted(
                p.relative_to(self.work / CANARY).as_posix() for p in (self.work / CANARY).rglob("*")
            ),
        )
        self.assertFalse(list(self.work.glob(".diranalyser-report-partial-*")))
