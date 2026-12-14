"""Independent manifests and native/adapter verification of the Search observation."""

import errno
import os
import stat
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from diranalyser_core.engine import NativeFS, directory_changed
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.search import SearchCriteria, SearchJob
from diranalyser_core.search_criteria import Evaluator

_DAY = 1_704_153_600_000_000_000  # 2024-01-02T00:00:00 UTC.
_OLD = _DAY - 10_000_000_000
_MATCH = {"dir1/src/main.py", "dir2/main.cpp", "dir4", "dir5", "dir10/data/measurements/run1.csv"}
_FILES = {
    "dir1/README.md": 1, "dir1/LICENSE": 2, "dir1/src/main.py": 3, "dir1/src/module.py": 4,
    "dir1/docs/manual.pdf": 5, "dir2/main.cpp": 6, "dir2/include/header.h": 7, "dir3/old.txt": 8,
    "dir4/old_data.csv": 9, "dir6/old.py": 10, "dir10/README.md": 11,
    "dir10/data/measurements/run1.csv": 12, "dir10/data/measurements/run2.csv": 13,
    "dir10/archive/old_data.csv": 14, "notes.txt": 0,
}
_NORMAL = {
    "dir1", "dir1/README.md", "dir1/LICENSE", "dir1/src", "dir1/src/main.py", "dir1/src/module.py",
    "dir1/docs", "dir1/docs/manual.pdf", "dir2", "dir2/main.cpp", "dir2/include", "dir2/include/header.h",
    "dir3", "dir4", "dir4/old_data.csv", "dir5", "dir6", "dir10", "dir10/README.md", "dir10/data",
    "dir10/data/measurements", "dir10/data/measurements/run1.csv", "dir10/data/measurements/run2.csv",
    "dir10/archive", "dir10/archive/old_data.csv", "notes.txt",
}
_STRICT_CONTEXT = {".", "dir1", "dir1/src", "dir2", "dir10", "dir10/data", "dir10/data/measurements"}
_SUMMARY = {
    "dir1": (5, 3, 1, 0, 15, 3, "partial match"),
    "dir2": (2, 2, 1, 0, 13, 6, "partial match"),
    "dir3": (1, 1, 0, 0, 8, 0, "no match"),
    "dir4": (1, 1, 0, 1, 9, 0, "partial match"),
    "dir5": (0, 1, 0, 1, 0, 0, "full match"),
    "dir6": (1, 1, 0, 0, 10, 0, "no match"),
    "dir10": (4, 4, 1, 0, 50, 12, "partial match"),
}


def make_projects(root):
    """Return independently recorded paths, types, sizes, and observed fixture times."""
    directories = {"dir5", "."}
    for relative, size in _FILES.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * size)
        directories.update(str(parent.relative_to(root).as_posix()) for parent in path.parents if parent.is_relative_to(root))
    (root / "dir5").mkdir()
    manifest = {}
    for relative in (*_FILES, *directories):
        path = root / relative
        stamp = _DAY if relative in _MATCH else _OLD
        os.utime(path, ns=(stamp, stamp))
        metadata = path.stat()
        manifest[relative] = ("file" if relative in _FILES else "directory", _FILES.get(relative), stamp,
                              metadata.st_mtime_ns, metadata.st_atime_ns)
    return manifest


class FailureFS(NativeFS):
    def open(self, frame, absolute, parent, name, st):
        if frame.rel == "blocked":
            failure = PermissionError(errno.EACCES, "Synthetic protected directory")
            failure.winerror = 5
            raise failure
        if frame.rel == "changing":
            raise directory_changed("Synthetic replacement")
        return super().open(frame, absolute, parent, name, st)

    def metadata(self, entry):
        if entry.name.startswith("io-"):
            raise OSError(errno.EIO, "Synthetic I/O")
        if entry.name == "gone":
            raise FileNotFoundError(errno.ENOENT, "Synthetic disappearance")
        if entry.name == "stale":
            raise OSError(getattr(errno, "ESTALE", errno.ENOENT), "Synthetic stale handle")
        if entry.name == "invalid":
            return SimpleNamespace(st_mode=stat.S_IFREG, st_dev=0, st_ino=0, st_size=None,
                                   st_mtime_ns="invalid", st_atime_ns=None, st_ctime_ns=0,
                                   st_uid=2**31 - 1, st_gid=2**31 - 1)
        return super().metadata(entry)


class SearchTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="diranalyser-search-test-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name)
        self.root = self.base / "projects"
        self.root.mkdir()
        self.request = ScanRequest(str(self.root))

    def observe(self, criteria, *, fs=None, request=None):
        job = SearchJob(request or self.request, criteria, fs=fs).start()
        deadline = time.monotonic() + 25
        while job.poll() is None and time.monotonic() < deadline:
            time.sleep(.01)
        if job.poll() is None:
            job.cancel()
            self.fail("Search worker timeout")
        result = job.poll()
        self.assertEqual(result["status"], "completed", result)
        self.assertIsNotNone(job.store)
        self.addCleanup(job.store.close)
        return result, job.store

    def test_exact_contract_normal_strict_and_summaries(self):
        manifest = make_projects(self.root)
        query = dict(condition="on", date_from="2024-01-02", timezone="UTC")
        result, store = self.observe(query)
        strict = list(store.rows("strict"))
        self.assertEqual({row["path"] for row in strict}, _MATCH)
        self.assertEqual(len(strict), 5)
        self.assertEqual({row["path"] for row in store.rows()}, _NORMAL)
        tree = list(store.rows("strict", "tree"))
        self.assertEqual({row["path"] for row in tree if row["inclusion"] == "path context"}, _STRICT_CONTEXT)
        self.assertEqual({row["path"] for row in tree if row["inclusion"] == "match"}, _MATCH)
        for row in store.rows("normal", "tree"):
            kind, size, configured, measured, atime = manifest[row["path"]]
            self.assertEqual((row["kind"], row["modified"]), (kind, measured))
            self.assertEqual(configured, measured)
            if kind == "file":
                self.assertEqual((row["size"], row["accessed"]), (size, atime))
        fields = ("files", "directories", "matching_files", "matching_directories", "logical_bytes", "matching_bytes", "subtree")
        self.assertEqual({row["path"]: tuple(row[key] for key in fields) for row in store.rows(view="summary") if row["depth"] == 1}, _SUMMARY)
        self.assertEqual(store.totals()["matching_bytes"], 21)
        self.assertEqual(store.totals()["listed_bytes"], 87)
        self.assertEqual(result["counters"]["metadata_calls"], len(manifest) - 1)
        self.assertEqual(result["result_id"], store.observation_id)
        self.assertEqual(store.count("strict", filter={"paths": ["dir4", "dir6"]}), 1)
        self.assertEqual([row["path"] for row in store.rows("strict", sort="size", offset=1, limit=1)], ["dir1/src/main.py"])
        self.assertEqual([row["path"] for row in store.rows("strict", sort="size", descending=True)],
                         ["dir10/data/measurements/run1.csv", "dir4", "dir2/main.cpp", "dir1/src/main.py", "dir5"])
        self.assertEqual({row["path"] for row in store.rows(view="summary", filter="any_match") if row["depth"] == 1}, {"dir1", "dir2", "dir4", "dir5", "dir10"})

    def test_rank_before_expansion_and_root_match(self):
        make_projects(self.root)
        os.utime(self.root, ns=(_DAY + 1_000, _DAY + 1_000))
        _, top = self.observe(dict(condition="newest", top=1))
        self.assertEqual([row["path"] for row in top.rows("strict")], ["."])
        self.assertTrue(all(row["depth"] <= 1 for row in top.rows()))
        _, top = self.observe(dict(condition="newest", top=2, object_type="files"))
        self.assertEqual([row["path"] for row in top.rows("strict")], ["dir1/src/main.py", "dir10/data/measurements/run1.csv"])
        self.assertIn("dir1/docs/manual.pdf", {row["path"] for row in top.rows()})
        self.assertNotIn("dir2/main.cpp", {row["path"] for row in top.rows()})
        _, directories = self.observe(dict(object_type="directories", empty_directories=True, min_size=0, max_size=0))
        self.assertEqual([row["path"] for row in directories.rows("strict")], ["dir5"])

    def test_filters_native_unicode_long_and_mount_policy(self):
        first = self.root / "é space"
        # Windows accepts a normal portable fixture without relying on LongPathsEnabled.
        deep = first.joinpath(*(f"d{number}" + ("x" * 44 if os.name != "nt" else "") for number in range(10)))
        deep.mkdir(parents=True)
        (deep / "Report.CSV").write_bytes(b"123")
        (first / "sibling.log").touch()
        (self.root / "excluded").mkdir()
        (self.root / "excluded" / "Report.CSV").touch()
        query = dict(name=r"^(Report|Summary)\.CSV$", name_mode="regex", relative_path="é space/*",
                     extensions=[".csv", "tsv"], min_depth=10, max_depth=13, min_size=3, max_size=3)
        _, store = self.observe(query, request=replace(self.request, excludes=("excluded",)))
        paths = {row["path"] for row in store.rows("strict")}
        self.assertEqual(paths, {(deep / "Report.CSV").relative_to(self.root).as_posix()})
        self.assertEqual(store.coverage, "partial")
        self.assertIn("é space/sibling.log", {row["path"] for row in store.rows()})
        with patch.object(NativeFS, "metadata", side_effect=AssertionError("Unexpected scanner start")):
            with self.assertRaises(ValueError):
                SearchJob(self.request, dict(name="(a+)+$", name_mode="regex"))
        with self.assertRaises(PermissionError):
            SearchJob(replace(self.request, policy=Policy()), {})
        with self.assertRaises(PermissionError):
            SearchJob(replace(self.request, options={"search_disk_directory": str(self.base)}), {})

    @unittest.skipUnless(os.name == "posix", "POSIX native symlink and pathname behavior")
    def test_native_anomaly_manifest_no_target_follow(self):
        (self.root / "empty").mkdir()
        (self.root / "unicode 雪.bin").touch()
        (self.root / "future.bin").write_bytes(b"x")
        future = time.time_ns() + 600 * 10**9
        os.utime(self.root / "future.bin", ns=(future, future))
        (self.root / "broken").symlink_to("missing")
        (self.root / "loop1").symlink_to("loop2")
        (self.root / "loop2").symlink_to("loop1")
        (self.root / "policy").symlink_to(self.base)
        os.mkfifo(self.root / "fifo")
        filename = os.fsencode(self.root) + b"/byte-\xff"
        fd = os.open(filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        codes = ["empty_directories", "zero_byte_files", "broken_symbolic_links", "unavailable_link_target",
                 "link_loop", "future_modification_time", "future_access_time", "invalid_filename_encoding", "unsupported_object_type"]
        _, store = self.observe(dict(anomalies=codes))
        self.assertEqual({(row["path"], row["anomaly"]) for row in store.rows("strict", "anomalies")}, {
            ("empty", "empty_directories"), ("unicode 雪.bin", "zero_byte_files"), ("broken", "broken_symbolic_links"),
            ("loop1", "link_loop"), ("loop2", "link_loop"), ("policy", "unavailable_link_target"),
            ("future.bin", "future_modification_time"), ("future.bin", "future_access_time"),
            ("byte-\udcff", "invalid_filename_encoding"), ("byte-\udcff", "zero_byte_files"), ("fifo", "unsupported_object_type"),
        })
        _, both = self.observe(dict(anomalies=["zero_byte_files", "invalid_filename_encoding"], anomaly_logic="all"))
        self.assertEqual([row["path"] for row in both.rows("strict")], ["byte-\udcff"])
        _, dates = self.observe(dict(anomalies=["zero_byte_files"], condition="before", date_from="2024-01-02", timezone="UTC"))
        self.assertEqual(dates.count("strict"), 0)
        self.assertEqual((self.root / "future.bin").stat().st_mtime_ns, future)

    def test_native_error_stream_exceeds_sample_and_preserves_partial(self):
        for path in ("blocked", "changing"):
            (self.root / path).mkdir()
        for name in ("gone", "stale", "invalid", *(f"io-{i:02}" for i in range(70))):
            (self.root / name).touch()
        query = dict(anomalies=["metadata_read_failure", "directory_enumeration_failure", "access_denied",
                               "changed_during_scan", "disappeared_during_scan", "io_error", "stale_file_handle",
                               "invalid_timestamp", "unavailable_file_size", "empty_directories"])
        result, store = self.observe(query, fs=FailureFS())
        rows = list(store.rows("strict", "anomalies"))
        self.assertEqual({row["path"] for row in rows if row["anomaly"] == "io_error" and row["path"].startswith("io-")}, {f"io-{i:02}" for i in range(70)})
        self.assertGreater(result["diagnostics_omitted"], 0)
        self.assertTrue(any(row["path"] == "blocked" and row["anomaly"] == "access_denied" and row["winerror"] == 5 for row in rows))
        self.assertTrue(any(row["path"] == "changing" and row["anomaly"] == "changed_during_scan" for row in rows))
        self.assertTrue(any(row["path"] == "gone" and row["anomaly"] == "disappeared_during_scan" for row in rows))
        self.assertTrue(any(row["path"] == "invalid" and row["anomaly"] == "invalid_timestamp" for row in rows))
        self.assertFalse(any(row["path"] == "blocked" and row["anomaly"] == "empty_directories" for row in rows))
        self.assertEqual(store.coverage, "partial")
        _, temporal = self.observe(dict(name="blocked", condition="on", date_from="2024-01-02", timezone="UTC"), fs=FailureFS())
        self.assertEqual([row["inclusion"] for row in temporal.rows() if row["path"] == "blocked"], ["incomplete"])

    def test_bounded_workspace_and_authorized_cleanup(self):
        (self.root / "folder").mkdir()
        for index in range(2700):
            (self.root / "folder" / (f"entry-{index}-" + "x" * 120)).touch()
        result, limited = self.observe({}, request=replace(self.request, options={"search_max_bytes": 1 << 20}))
        self.assertTrue(limited.limited, limited.workspace_bytes)
        self.assertIn("SEARCH_WORKSPACE_LIMIT", result["reasons"])
        self.assertGreater(limited.omitted_rows, 0)
        self.assertLessEqual(limited.workspace_bytes, 1 << 20)
        if os.name == "posix":
            _, disk = self.observe({}, request=replace(self.request, policy=Policy.personal(),
                                                       options={"search_disk_directory": str(self.base)}))
            path = disk.path
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(disk.count("strict"), 2702)
            disk.close()
            self.assertFalse(path.parent.exists())


class SearchTimeTests(unittest.TestCase):
    def test_nanosecond_and_calendar_operations(self):
        reference = datetime(2024, 3, 31, 12, tzinfo=timezone.utc)
        cases = (
            ({"condition": "before", "date_from": "2024-01-02"}, (None, _DAY)),
            ({"condition": "after", "date_from": "2024-01-02"}, (_DAY + 86400 * 10**9, None)),
            ({"condition": "on", "date_from": "2024-01-02"}, (_DAY, _DAY + 86400 * 10**9)),
            ({"condition": "between", "date_from": "2024-01-02", "time_from": "00:00:00.000000001", "date_to": "2024-01-02", "time_to": "00:00:00.000000003"}, (_DAY + 1, _DAY + 4)),
            ({"condition": "within", "age": 1, "age_unit": "months"}, (1709208000 * 10**9, 1711886400 * 10**9 + 1)),
            ({"condition": "older", "age": 1, "age_unit": "weeks"}, (None, 1711281600 * 10**9)),
        )
        for criteria, expected in cases:
            with self.subTest(criteria=criteria):
                evaluator = Evaluator(SearchCriteria.parse(dict(timezone="UTC", **criteria)), reference)
                self.assertEqual((evaluator.lower, evaluator.upper), expected)
        with self.assertRaises(ValueError):
            SearchCriteria.parse(dict(condition="between", date_from="2024-12-31", date_to="2024-01-01"))

    def test_daylight_transitions_and_invalid_calendar_inputs(self):
        try:
            ZoneInfo("Europe/Helsinki")
        except ZoneInfoNotFoundError:
            self.skipTest("IANA zone data unavailable in this Python environment")
        reference = datetime(2024, 3, 31, 12, tzinfo=timezone.utc)
        for day, expected in (("2024-03-31", 23), ("2024-10-27", 25)):
            evaluator = Evaluator(SearchCriteria.parse(dict(condition="on", date_from=day, timezone="Europe/Helsinki")), reference)
            self.assertEqual(evaluator.upper - evaluator.lower, expected * 3600 * 10**9)
        for pattern in (("2024-03-31", "03:15"), ("2024-10-27", "03:15"), ("2024-02-30", "04:15")):
            with self.assertRaises(ValueError):
                SearchCriteria.parse(dict(condition="on", date_from=pattern[0], time_from=pattern[1], timezone="Europe/Helsinki"))
