"""Integrated evidence, local time, bounded file inspection and in-tree output."""

import csv
import hashlib
import json
import os
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from diranalyser_core.bundle import export_bundle
from diranalyser_core.cli import wait_job
from diranalyser_core.engine import scan
from diranalyser_core.fileview import filtered, page, retained_rows
from diranalyser_core.findings import categories, exact_bytes, group_filter
from diranalyser_core.model import ScanRequest
from diranalyser_core.output import filename
from diranalyser_core.policy import Policy
from diranalyser_core.report_renderer import local_time
from diranalyser_core.reports import report_view, verify_evidence
from diranalyser_core.settings import DEFAULTS, listing_extension, validate

UTC = timezone.utc


class ReleaseAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="diranalyser-evidence-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "Synthetic scope"
        self.root.mkdir()
        self.policy = Policy.administration()
        (self.root / "fixture.txt").write_bytes(b"one")
        self.stamp = datetime(2024, 10, 27, 0, 30, tzinfo=UTC)
        self.cfg = validate({"output_directory": str(self.root)})
        self.listing = self.root / "existing.tsv"
        request = ScanRequest(
            str(self.root),
            policy=self.policy,
            distribution=True,
            largest_files=2,
            sink=dict(
                listing=str(self.listing), extended=True, basic=True, delimiter="\t", absolute_paths=True
            ),
        )
        self.result, _ = wait_job(request)
        self.assertEqual(self.result["status"], "completed")
        self.assertEqual(self.result["summary"]["files"], 1)
        self.assertEqual(self.result["exclusions"]["CURRENT_OUTPUT"], 1)

    def bundle(self, **opts):
        params = dict(preferences=self.cfg, identified=True, moment=self.stamp, policy=self.policy)
        return export_bundle(self.result, self.root, **{**params, **opts})

    def test_all_profiles_listing_identity_rollback_and_sibling_collisions(self):
        original = self.listing.read_bytes()
        with patch("diranalyser_core.engine.scan", side_effect=AssertionError("unexpected scan")):
            first = self.bundle()
            doc = json.loads(first.read_bytes())
            self.assertTrue(verify_evidence(first))
            self.assertEqual(
                {p.name for p in first.parent.iterdir()},
                {
                    "executive.pdf",
                    "standard.pdf",
                    "technical.pdf",
                    "performance.pdf",
                    "summary.json",
                    "manifest.json",
                    "filelist.tsv",
                },
            )
            self.assertEqual(self.result["result_id"], doc["result_id"])
            self.assertEqual(
                doc["generated_at"],
                json.loads((first.parent / "summary.json").read_bytes())["generated_at"],
            )
            self.assertEqual(
                len({r["report_id"] for r in doc["artifacts"] if r["type"] == "application/pdf"}), 4
            )
            self.assertEqual(original, (first.parent / "filelist.tsv").read_bytes())
            self.assertEqual(original, self.listing.read_bytes())
            self.assertEqual(self.cfg["output_directory"], str(self.root))
            second = self.bundle(all_reports=False)
            self.assertEqual(first.parent.parent, second.parent.parent)
            self.assertEqual(second.parent.name, first.parent.name + "-2")
            self.assertTrue(verify_evidence(second.parent))
            (first.parent / "standard.pdf").write_bytes(b"changed")
            self.assertFalse(verify_evidence(first))
            self.listing.write_bytes(b"unexpected")
            before = {p.name for p in self.root.iterdir()}
            with self.assertRaisesRegex(ValueError, "Original listing"):
                self.bundle()
            self.assertEqual(before, {p.name for p in self.root.iterdir()})
            self.assertEqual(self.result["result_id"], doc["result_id"])
            self.assertEqual(self.listing.read_bytes(), b"unexpected")

    def test_policy_neutral_name_and_no_listing(self):
        manifest = self.bundle(identified=False)
        self.assertNotIn(self.root.name, manifest.parent.name)
        self.assertFalse((manifest.parent / "filelist.tsv").exists())
        self.assertTrue(verify_evidence(manifest))
        restricted = self.bundle(policy=replace(self.policy, identified_reports=False))
        self.assertNotIn(self.root.name, restricted.parent.name)
        self.assertNotIn("file-listing", restricted.read_text())
        with self.assertRaises(ValueError):
            self.bundle(policy=replace(self.policy, in_scope_output=False))
        cfg = {**self.cfg, "bundle_source": False, "bundle_subfolder": False}
        flat = self.bundle(preferences=cfg, identified=False)
        self.assertEqual(flat.parent, self.root.resolve())
        self.assertTrue(verify_evidence(flat))

    def test_manifest_rejects_inconsistent_ids_missing_or_rehashed_pdf(self):
        path = self.bundle(all_reports=False)
        pdf = path.parent / "executive.pdf"
        summary = path.parent / "summary.json"
        doc = json.loads(path.read_bytes())
        view = json.loads(summary.read_bytes())
        view["report_id"] = self.result["result_id"]
        summary.write_text(json.dumps(view))
        doc["artifacts"][1]["sha256"] = hashlib.sha256(summary.read_bytes()).hexdigest()
        path.write_text(json.dumps(doc))
        self.assertFalse(verify_evidence(path))
        doc["report_id"] = view["report_id"]
        for row in doc["artifacts"]:
            row["report_id"] = view["report_id"]
        path.write_text(json.dumps(doc))
        self.assertFalse(verify_evidence(path))
        pdf.unlink()
        self.assertFalse(verify_evidence(path))
        path.write_text("[]")
        self.assertFalse(verify_evidence(path))

    @unittest.skipUnless(hasattr(time, "tzset"), "process timezone override unavailable")
    def test_dst_fold_display_files_pdf_html_and_machine_evidence(self):
        from pypdf import PdfReader

        self.addCleanup(time.tzset)
        with patch.dict(os.environ, TZ="Europe/Helsinki"):
            time.tzset()
            later = self.stamp.replace(hour=1)
            self.assertIn("03:30:00 EEST (UTC+03:00)", local_time(self.stamp))
            self.assertIn("03:30:00 EET (UTC+02:00)", local_time(later))
            self.assertIn("UTC+02:00", local_time("2017-01-01T00:00:00Z"))
            first = self.bundle(all_reports=False, fmt="html")
            second = self.bundle(all_reports=False, moment=later)
            self.assertTrue(first.parent.name.endswith("20241027-033000"))
            self.assertEqual(second.parent.name, first.parent.name + "-2")
            self.assertEqual(
                filename(self.base, self.root, "executive", ".pdf", DEFAULTS, True, later).stem,
                filename(self.base, self.root, "executive", ".pdf", DEFAULTS, True, self.stamp).stem,
            )
            pdf = " ".join(p.extract_text() for p in PdfReader(first.parent / "executive.pdf").pages)
            self.assertIn("2024-10-27 03:30:00", " ".join(pdf.split()))
            self.assertNotIn("EEST", pdf)
            rendered = (first.parent / "executive.html").read_text()
            self.assertIn("2024-10-27 03:30:00", rendered)
            self.assertNotIn("EEST", rendered)
            for path, moment in ((first, self.stamp), (second, later)):
                doc = json.loads((path.parent / "summary.json").read_bytes())
                self.assertEqual(doc["generated_at"], moment.isoformat())
                self.assertEqual(doc["result_id"], self.result["result_id"])
                self.assertEqual(doc["metric_id"], self.result["metric_id"])
                self.assertTrue(verify_evidence(path))
        time.tzset()

    def test_listing_file_age_quota_and_prior_artifact(self):
        rows = list(retained_rows(self.result, self.policy))
        self.assertEqual(rows[0][1], 3)
        self.assertTrue(rows[0][2].endswith("Z"))
        self.assertEqual(rows[0][3], ".txt")
        for mode in ("File age", "Modification month", "File size", "File type"):
            populated = [k for k, count, _ in categories(self.result, mode, True) if count]
            self.assertEqual(len(populated), 1)
            self.assertEqual(
                list(filtered(rows, predicate=group_filter(self.result, mode, populated[0]))), rows
            )
        with self.listing.open(newline="") as stream:
            self.assertEqual(
                next(csv.reader(stream, delimiter="\t")), ["File", "Size", "Modified", "Extension"]
            )
        self.assertEqual(listing_extension(dict(delimiter="\t", compression=True)), ".tsv.gz")
        self.assertEqual(exact_bytes("0.5", "GiB"), 2**29)
        self.assertEqual(exact_bytes("1.25", "GB"), 1250000000)
        with self.assertRaises(ValueError):
            exact_bytes("0.5", "B")
        later = scan(ScanRequest(str(self.root), policy=self.policy))
        self.assertNotEqual(later["result_id"], self.result["result_id"])
        self.assertEqual(later["summary"]["files"], 2)

    def test_nested_inventory_and_csv_exclude_only_own_stages(self):
        sub = self.root / "Output"
        sub.mkdir()
        policy = Policy.personal()
        db = sub / "new.sqlite"
        listing = sub / "new.csv"
        result, _ = wait_job(
            ScanRequest(
                str(self.root),
                policy=policy,
                sink=dict(inventory=str(db), listing=str(listing), basic=True),
            )
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["summary"]["files"], 2)
        self.assertEqual(result["exclusions"]["CURRENT_OUTPUT"], 2)
        self.assertEqual(set(sub.iterdir()), {db, listing})
        self.assertEqual(scan(ScanRequest(str(self.root)))["summary"]["files"], 4)

    def test_pdf_preserves_large_counts_and_long_literal_labels(self):
        from diranalyser_core.reports import export_report
        from pypdf import PdfReader
        from copy import deepcopy

        data = deepcopy(self.result)
        count = 1_234_567_890
        branch = {
            **data["summary"],
            "path": "An extended synthetic directory name " * 5,
            "files": count,
            "directories": 987_654_321,
        }
        data["nodes"].append(branch)
        data["summary"].update(files=count + 1, directories=987_654_322, logical_bytes=6)
        path = export_report(data, self.base / "large.pdf", profile="standard", policy=self.policy)
        text = " ".join(page.extract_text() for page in PdfReader(path).pages)
        self.assertIn("1,234,567,890", text)
        self.assertIn("987,654,321", text)
        self.assertIn("An extended synthetic", text)

    def test_delimiter_round_trips(self):
        from diranalyser_core.inventory import list_observation
        from diranalyser_core.settings import Settings

        settings = Settings(self.base)
        for i, delimiter in enumerate((",", ";", "\t", "|", "~")):
            settings.values = validate({"delimiter": delimiter})
            settings.save(overwrite=i > 0)
            self.assertEqual(Settings(self.base).values["delimiter"], delimiter)
            target = self.base / (str(i) + listing_extension(settings.values))
            list_observation(
                self.result,
                target,
                self.policy,
                dict(delimiter=delimiter, basic=True, absolute_paths=True, bom=True, extended=True),
            )
            with target.open(encoding="utf-8-sig", newline="") as src:
                records = list(csv.DictReader(src, delimiter=delimiter))
            self.assertEqual(records[0]["File"], str(self.root / "fixture.txt"))
            self.assertEqual(records[0]["Size"], "3")
        for bad in ("", ";;", '"', "\n", "a", " "):
            with self.assertRaises(ValueError):
                validate({"delimiter": bad})

    def test_performance_denominators_and_metric_policy_identity(self):
        result = {**self.result, "elapsed_seconds": 4, "paused_seconds": 1, "scanner_peak_bytes": None}
        view = report_view(result, policy=self.policy, profile="performance")
        self.assertEqual(view["active_seconds"], 3)
        self.assertEqual(view["files_per_second"], 0.25)
        self.assertEqual(view["objects_per_second"], 0.25)
        self.assertEqual(view["elapsed_seconds_per_object"], 4)
        self.assertEqual(view["average_regular_file_bytes"], 3)
        self.assertIsNone(view["scanner_peak_bytes"])
        self.assertIsNone(
            report_view({**result, "elapsed_seconds": 0}, policy=self.policy, profile="performance")[
                "files_per_second"
            ]
        )
        a = ScanRequest(str(self.root))
        b = replace(a, generation=2, job_id="independent", quota_bytes=10)
        self.assertEqual(a.metric_id(a.criteria(self.stamp)), b.metric_id(b.criteria(datetime.now(UTC))))
        self.assertNotEqual(
            a.metric_id(a.criteria(self.stamp)),
            replace(a, aggregation_depth=4).metric_id(a.criteria(self.stamp)),
        )
        self.assertEqual(
            replace(self.policy, output_roots=(str(self.base), str(self.root))).id,
            replace(self.policy, output_roots=(str(self.base),)).id,
        )


class LargeFilePages(unittest.TestCase):
    def test_global_filter_sort_and_keyset_do_not_use_visible_page_order(self):
        def records():
            for i in range(1_000_000):
                yield f"/synthetic/file-{i}", i, "", ".dat"

        start, count, cursor = page(filtered(records(), minimum=100), 1, True, limit=25)
        self.assertEqual(count, 999900)
        self.assertEqual(start[0][1], 999999)
        more, _, _ = page(filtered(records(), minimum=100), 1, True, cursor, limit=25)
        self.assertEqual(more[0][1], 999974)
