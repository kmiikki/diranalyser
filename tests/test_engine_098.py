"""Synthetic traversal, recovery and branch-stream regressions from physical acceptance."""

import errno
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from dataclasses import replace

from diranalyser_core.engine import Cancelled, NativeFS, scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.session import Session
from diranalyser_core.supervisor import ScanJob
from diranalyser_core.inventory import finish_sink, prepare_sink
from test_core import Generated, wait


def windows_error(code):
    exc = OSError(errno.EINVAL, "Synthetic SMB failure")
    exc.winerror = code
    return exc


class DirectoryFailures(Generated):
    def __init__(self, failures, **kwargs):
        super().__init__(**kwargs)
        self.failures = failures

    def open(self, frame, absolute, parent, name, st):
        sequence = self.failures.get(frame.rel)
        if sequence:
            raise sequence.pop(0)
        return super().open(frame, absolute, parent, name, st)


class EntryFailures(Generated):
    def open(self, frame, absolute, parent, name, st):
        if frame.rel == "d0":
            yield SimpleNamespace(name="observed", info=self.fstat)
            raise OSError(errno.EIO, "Synthetic mid-iteration error")
        if frame.rel == "d1":
            yield SimpleNamespace(name="removed", info=FileNotFoundError(errno.ENOENT, "Gone"))
            yield SimpleNamespace(name="denied", info=PermissionError(errno.EACCES, "Access denied"))
            yield SimpleNamespace(
                name="known-directory",
                info=PermissionError(errno.EACCES, "Access denied"),
                is_dir=lambda **kwargs: True,
            )
        else:
            yield from super().open(frame, absolute, parent, name, st)

    def metadata(self, entry):
        if isinstance(entry.info, Exception):
            raise entry.info
        return entry.info


class ExitAfterBranch(Generated):
    def open(self, frame, absolute, parent, name, st):
        if frame.rel == "d1":
            os._exit(47)
        return super().open(frame, absolute, parent, name, st)


class CancelAfterBranch(Generated):
    def open(self, frame, absolute, parent, name, st):
        if frame.rel == "d1":
            time.sleep(20)
        return super().open(frame, absolute, parent, name, st)


class CoreAcceptance(unittest.TestCase):
    def setUp(self):
        self.request = ScanRequest("synthetic-v098-source")

    def test_direct_file_coverage_is_independent_of_descendants(self):
        class Tree(EntryFailures):
            def open(self, frame, *args):
                if frame.depth:
                    raise PermissionError(errno.EACCES, "Synthetic unreadable descendant")
                yield SimpleNamespace(name="direct.bin", info=self.fstat)
                yield SimpleNamespace(name="branch", info=self.dstat)
                if self.files == 2:
                    yield SimpleNamespace(
                        name="failed.bin",
                        info=PermissionError(errno.EACCES, "Synthetic file metadata failure"),
                        is_file=lambda **kwargs: True,
                    )
                if self.files == 3:
                    raise OSError(errno.EIO, "Synthetic enumeration failure")

        for variant, coverage in ((1, "complete"), (2, "partial"), (3, "partial")):
            with self.subTest(variant=variant):
                result = scan(self.request, fs=Tree(files=variant))
                summary = result["summary"]
                self.assertEqual(result["coverage"], "partial")
                self.assertEqual(summary["direct_file_coverage"], coverage)
                self.assertEqual((summary["direct_files"], summary["direct_bytes"]), (1, 7))
                self.assertEqual(result["nodes"][1]["direct_file_coverage"], "unknown")

    def test_win59_then_denied_preserves_directory_and_sibling(self):
        result = scan(
            self.request,
            fs=DirectoryFailures({"d0": [windows_error(59), windows_error(5)]}, directories=2, files=3),
        )
        denied = next(row for row in result["nodes"] if row["path"] == "d0")
        self.assertEqual((result["status"], result["coverage"]), ("completed", "partial"))
        self.assertEqual(denied["errors"], 1)
        self.assertEqual(result["summary"]["errors"], 1)
        for key in ("logical_bytes", "files", "directories", "direct_bytes"):
            self.assertIsNone(denied[key])
        self.assertFalse(denied["confirmed_empty"])
        self.assertEqual(denied["directory_mtime_ns"], 1)
        self.assertEqual(result["summary"]["files"], 3)
        self.assertEqual(result["summary"]["logical_bytes"], 21)
        self.assertEqual(result["reasons"], {"ACCESS_DENIED": 1})
        self.assertEqual(result["retries"], 1)
        attempts = result["diagnostics"]
        self.assertEqual([row["winerror"] for row in attempts], [59, 5])
        self.assertEqual([row["outcome"] for row in attempts], ["retry failed", "failed"])
        self.assertEqual(attempts[0]["operation"], "directory open")
        self.assertEqual(attempts[0]["relative_path"], "d0")
        self.assertEqual(attempts[0]["source"], self.request.root)
        self.assertEqual(attempts[0]["errno"], errno.EINVAL)
        self.assertIsNone(json.loads(json.dumps(denied))["files"])
        self.assertTrue(Session(self.request).integrate(result))

    def test_denied_root_unknown_contents_and_real_empty_root(self):
        denied = scan(self.request, fs=DirectoryFailures({".": [windows_error(5)]}, files=0))
        empty = scan(self.request, fs=Generated(files=0))
        self.assertEqual(denied["coverage"], "partial")
        self.assertTrue(Session(self.request).integrate(denied))
        self.assertIsNone(denied["logical_bytes"])
        self.assertIsNone(denied["summary"]["direct_directories"])
        self.assertEqual(empty["summary"]["logical_bytes"], 0)
        self.assertTrue(empty["summary"]["confirmed_empty"])
        self.assertEqual(empty["coverage"], "complete")

    def test_iterator_and_lstat_isolation(self):
        result = scan(self.request, fs=EntryFailures(files=1, directories=3))
        nodes = {row["path"]: row for row in result["nodes"]}
        self.assertEqual((nodes["d0"]["files"], nodes["d0"]["logical_bytes"]), (1, 7))
        self.assertEqual(nodes["d0"]["coverage"], "partial")
        self.assertEqual(nodes["d2"]["coverage"], "complete")
        self.assertIsNone(nodes["d1/known-directory"]["files"])
        self.assertEqual(result["summary"]["files"], 2)
        self.assertEqual(result["summary"]["errors"], 4)
        self.assertEqual(result["retries"], 0)
        self.assertEqual(result["diagnostics"][0]["operation"], "directory enumeration")
        self.assertIn("d1/removed", [row["relative_path"] for row in result["diagnostics"]])

    def test_transient_success_and_scan_wide_retry_budget(self):
        one = scan(self.request, fs=DirectoryFailures({"d0": [windows_error(59)]}, directories=1))
        self.assertEqual((one["coverage"], one["errors"], one["retries"]), ("complete", 0, 1))
        self.assertEqual(one["diagnostics"][0]["outcome"], "retry succeeded")
        failures = {f"d{i}": [windows_error(59) for _ in range(3)] for i in range(100)}
        many = scan(self.request, fs=DirectoryFailures(failures, directories=100))
        self.assertEqual((many["errors"], many["retries"]), (100, 16))
        self.assertEqual(len(many["diagnostics"]), 64)
        self.assertEqual(many["diagnostics_omitted"], 52)

    def test_cancel_during_retry(self):
        fs = DirectoryFailures({"d0": [windows_error(59), windows_error(5)]}, directories=2)

        def cancel():
            if len(fs.failures["d0"]) == 1:
                raise Cancelled

        result = scan(self.request, fs=fs, checkpoint=cancel)
        self.assertEqual((result["status"], result["coverage"]), ("cancelled", "partial"))
        self.assertEqual(result["directories"], 1)
        self.assertEqual(len(result["diagnostics"]), 1)
        self.assertTrue(Session(self.request).integrate(result))

    def test_worker_crash_and_forced_cancel_after_transferred_branch(self):
        for adapter, status in ((ExitAfterBranch, "failed"), (CancelAfterBranch, "cancelled")):
            with self.subTest(status=status):
                job = ScanJob(
                    self.request, fs=adapter(files=1000, directories=2), cancel_grace=0.1
                ).start()
                if status == "cancelled":
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        checkpoint = job._recovery
                        if checkpoint and checkpoint["nodes"]:
                            break
                        time.sleep(0.01)
                    job.cancel()
                result = wait(job)
                self.assertEqual((result["status"], result["coverage"]), (status, "partial"))
                self.assertEqual(result["finality"], "provisional checkpoint")
                self.assertEqual(result["summary"]["files"], 1000)
                self.assertEqual(result["logical_bytes"], 7000)
                self.assertEqual([n["path"] for n in result["nodes"]], [".", "d0"])
                self.assertEqual(result["nodes"][1]["coverage"], "complete")
                self.assertEqual(result["started"], job.reference.isoformat())
                self.assertEqual(result["ended"], result["summary"]["observed_end"])
                self.assertTrue(Session(self.request).integrate(result))
                self.assertEqual(result["diagnostics"][-1]["operation"], "worker or result transport")

    def test_scope_and_private_diagnostic_fields(self):
        private = ScanRequest(self.request.root, policy=Policy())
        result = scan(private, fs=DirectoryFailures({"d0": [windows_error(5)]}, directories=1))
        row = result["diagnostics"][0]
        self.assertTrue(all(row[key] is None for key in ("name", "relative_path", "source", "message")))
        self.assertEqual(row["classification"], "ACCESS_DENIED")

    def test_branch_consumer_beyond_retention(self):
        req = ScanRequest(self.request.root, max_nodes=2, profile="detailed")
        rows = []
        job = ScanJob(req, fs=Generated(files=3, directories=10), branch_consumer=rows.append).start()
        result = wait(job)
        self.assertEqual(result["detail"]["first_level_omitted"], 9)
        self.assertEqual([r["path"] for r in rows], [f"d{i}" for i in range(10)])
        self.assertTrue(all(r["files"] == 3 and r["size_bins"][0] == [3, 21] for r in rows))

    def test_failed_output_keeps_closed_branch_and_later_siblings(self):
        with tempfile.TemporaryDirectory(prefix="diranalyser-output-failure-") as work:
            root = Path(work, "source")
            root.mkdir()
            for name in ("branch-a", "branch-b"):
                (root / name).mkdir()
                (root / name / "leaf").write_bytes(b"synthetic")
            for method in ("observe", "checkpoint", "finish"):
                with self.subTest(method=method):
                    target = Path(work, method + ".csv")
                    request = ScanRequest(
                        str(root), sink={"listing": str(target), "retain_partial": True}
                    )
                    staged, handle = prepare_sink(request)
                    failure = OSError(errno.ENOSPC, "Synthetic output failure")
                    with patch(
                        "diranalyser_core.inventory.InventoryWriter." + method, side_effect=failure
                    ):
                        result = scan(replace(request, sink=staged))
                    self.assertEqual((result["status"], result["coverage"]), ("failed", "partial"))
                    self.assertEqual(result["storage_coverage"], "complete")
                    self.assertEqual(result["files"], 2)
                    self.assertEqual(result["logical_bytes"], 18)
                    self.assertEqual(
                        {row["path"] for row in result["nodes"]}, {".", "branch-a", "branch-b"}
                    )
                    self.assertTrue(Session(request).integrate(result))
                    self.assertTrue(result["output_error"])
                    self.assertEqual(result["diagnostics"][0]["errno"], errno.ENOSPC)
                    self.assertEqual(finish_sink(handle, result, False), [])
                    self.assertFalse(target.exists())
            self.assertEqual(list(Path(work).glob("*.partial")), [])

    def test_recursive_birth_time_and_type_distributions(self):
        class Tree(Generated):
            def open(self, frame, absolute, parent, name, st):
                is_file = frame.depth == 3
                stamp = (1, 5, 17, 7)[frame.depth]
                template = self.fstat if is_file else self.dstat
                info = SimpleNamespace(
                    **{
                        **vars(template),
                        "st_mtime_ns": stamp,
                        "st_ctime_ns": 10**12,
                        "st_birthtime_ns": (None, 31, 9, 47)[frame.depth],
                    }
                )
                yield SimpleNamespace(name="leaf.csv" if is_file else f"d{frame.depth}", info=info)

        result = scan(ScanRequest(self.request.root, profile="detailed"), fs=Tree())
        branch = next(r for r in result["nodes"] if r["path"] == "d0")
        self.assertIsNone(branch["directory_birth_ns"])
        self.assertEqual(branch["newest_birth_ns"], 47)
        self.assertEqual(branch["objects_without_birth_time"], 1)
        self.assertEqual(branch["newest_mtime_ns"], 17)
        self.assertEqual(branch["newest_file_mtime_ns"], 7)
        self.assertEqual(branch["newest_directory_mtime_ns"], 17)
        self.assertEqual(branch["directory_mtime_ns"], 1)
        self.assertEqual(branch["type_counts"], {".csv": 1})
        self.assertEqual(branch["type_bytes"], {".csv": 7})
        from diranalyser_core.cli import analysis_selection, directory_analysis
        from diranalyser_core.findings import timestamp_status

        analysis = directory_analysis(result, "creation", "first-level", True)
        row = analysis["rows"][0]
        self.assertEqual(row["latest_creation"], "1970-01-01T00:00:00.000000047Z")
        self.assertEqual(row["creation_status"], "metadata incomplete")
        self.assertEqual(row["modification_status"], "complete")
        section = analysis_selection(analysis, True)["sections"][0]
        self.assertEqual(
            section["rows"][0][section["columns"].index("Creation time coverage")],
            row["creation_status"],
        )
        self.assertEqual(
            timestamp_status(dict(branch, coverage="partial"), "newest_birth_ns"),
            "metadata incomplete and partial traversal",
        )
        self.assertEqual(
            timestamp_status(dict(branch, coverage="partial"), "newest_mtime_ns"), "partial traversal"
        )
        self.assertEqual(timestamp_status(branch, "directory_birth_ns"), "unavailable")

    def test_selected_branch_maximum_and_direct_root_file(self):
        with tempfile.TemporaryDirectory(prefix="diranalyser-branch-") as source:
            root = Path(source)
            (root / "deep" / "inside").mkdir(parents=True)
            (root / "deep" / "inside" / "branch-item-with-long-name.bin").write_bytes(b"synthetic-data")
            (root / "root-entry.txt").write_bytes(b"root")
            rows = []
            result = scan(
                ScanRequest(
                    source,
                    largest_files=1,
                    profile="detailed",
                    compatibility="custom",
                    options={"custom_profile": {"max_component": 16, "unit": "codepoints"}},
                ),
                branch_consumer=rows.append,
            )
            branch = next(r for r in result["nodes"] if r["path"] == "deep")
            summary = result["summary"]
            self.assertEqual(branch["largest_file"]["logical_bytes"], 14)
            self.assertEqual(summary["largest_direct_file"]["path"], "root-entry.txt")
            self.assertEqual(summary["direct_type_counts"], {".txt": 1})
            self.assertEqual(summary["direct_size_bins"][0], [1, 4])
            self.assertEqual(sum(pair[0] for pair in summary["direct_age_oldest_first"]), 1)
            self.assertEqual(branch["compatibility_affected_objects"], 1)
            self.assertNotIn("largest_file", rows[0])

    @unittest.skipUnless(os.name == "posix", "POSIX owner read and sticky mode")
    def test_native_unreadable_directory(self):
        with tempfile.TemporaryDirectory(prefix="diranalyser-mode-") as source:
            branch = Path(source, "restricted")
            branch.mkdir()
            (branch / "leaf").write_text("synthetic")
            try:
                branch.chmod(0o1354)
                self.assertEqual(stat.S_IMODE(os.lstat(branch).st_mode), 0o1354)
                if os.access(branch, os.R_OK):
                    self.skipTest("Process credentials bypass the synthetic owner's missing read bit")
                result = scan(ScanRequest(source), fs=NativeFS())
                self.assertEqual(result["coverage"], "partial")
                self.assertIsNone(result["nodes"][1]["files"])
                self.assertEqual(result["diagnostics"][0]["classification"], "ACCESS_DENIED")
            finally:
                branch.chmod(0o700)
