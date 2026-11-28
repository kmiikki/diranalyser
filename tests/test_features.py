"""Synthetic P1 boundary, policy, retention and observation tests."""

import csv
import errno
import gzip
import json
import os
import struct
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from diranalyser_core.compatibility import Compatibility, lengths
from diranalyser_core.engine import NativeFS, scan
from diranalyser_core.features import (
    authentication_status,
    compare_inventories,
    compare_summaries,
    finish_sink,
    import_quota,
    inventory_info,
    list_inventory,
    prepare_sink,
    remove_inventory,
    resume_inventory,
)
from diranalyser_core.identity import account_observation, group_walk
from diranalyser_core.model import ScanRequest
from diranalyser_core.permissions import Permissions, native_descriptor
from diranalyser_core.policy import Policy
from diranalyser_core.supervisor import ScanJob

PERSONAL = Policy.personal()


def run(req):
    job = ScanJob(req).start()
    limit = time.monotonic() + 20
    while job.poll() is None:
        if time.monotonic() > limit:
            job.cancel()
            raise AssertionError("Synthetic worker did not finish")
        time.sleep(0.01)
    return job.poll()


class DelayedNative(NativeFS):
    """Model a blocked storage adapter inside the killable worker."""

    def metadata(self, entry):
        time.sleep(4)
        return super().metadata(entry)


class Rules(unittest.TestCase):
    def check(self, profile, name, size=0, prefix=None, kind="file", options=None):
        prefix = prefix or (
            "D:\\" if profile in ("windows-legacy", "windows-long", "ntfs", "fat32", "exfat") else "/"
        )
        checker = Compatibility(profile, prefix, options, True)
        st = SimpleNamespace(st_size=size, st_nlink=1)
        checker.observe(name, "/test/" + name, st, kind)
        return checker.result("complete")

    def test_lengths(self):
        self.assertEqual(
            lengths("ä😀"), dict(codepoints=2, utf8_bytes=6, utf16_units=3, filesystem_bytes=6)
        )
        self.assertIsNone(lengths("\udcff")["utf16_units"])
        self.assertIn("unencodable_name", self.check("apfs", "\udcff")["rules"])
        self.assertNotIn("component_filesystem_bytes", self.check("ext4", "x" * 255)["rules"])
        self.assertIn("component_filesystem_bytes", self.check("ext4", "x" * 256)["rules"])
        self.assertNotIn("fat32_file_size", self.check("fat32", "f", 2**32 - 1)["rules"])
        self.assertIn("fat32_file_size", self.check("fat32", "f", 2**32)["rules"])
        self.assertNotIn("legacy_path_including_nul", self.check("windows-legacy", "x" * 256)["rules"])
        self.assertIn("legacy_path_including_nul", self.check("windows-legacy", "x" * 257)["rules"])

    def test_formats(self):
        self.assertIn("win32_device_name", self.check("windows-legacy", "lPt².txt")["rules"])
        self.assertIn("joliet_ucs2_identifier", self.check("joliet", "😀")["rules"])
        self.assertIn("iso_level1_identifier", self.check("iso9660-1", "ABCDEFGHI.TXT")["rules"])
        self.assertNotIn("iso_level1_identifier", self.check("iso9660-2", "ABCDEFGHI.TXT")["rules"])
        self.assertIn(
            "iso_primary_depth", self.check("iso9660-3", "A/B/C/D/E/F/G/H", kind="directory")["rules"]
        )
        self.assertNotIn("iso_single_section_size", self.check("iso9660-3", "F", 2**32)["rules"])
        args = {"custom_profile": {"max_path": 4, "unit": "codepoints"}}
        self.assertIn("max_path", self.check("custom", "XX", prefix="/xx", options=args)["rules"])

    def test_capped_collision_and_literal_paths(self):
        checker = Compatibility("apfs", options={"collision_limit": 1})
        st = SimpleNamespace(st_nlink=1, st_size=2)
        for rel in ("A/Ö", "A/o\u0308", "A/B"):
            checker.observe(rel, "/test/" + rel, st, "file")
        self.assertEqual(checker.key_count, 1)
        self.assertEqual(checker.result("partial")["rules"]["simulated_sibling_collision"]["objects"], 1)
        self.assertEqual(checker.result("partial")["collision_coverage"], "capped")
        checker.leave("A")
        self.assertEqual(checker.key_count, 0)
        self.assertNotIn("test/", json.dumps(checker.result("partial")))

    def test_native_acl_bytes_mock_and_disabled_resolver(self):
        if os.name != "posix" or not hasattr(os, "getxattr"):
            self.skipTest("Linux ACL byte fixture")
        data = struct.pack("<IHHIHHI", 2, 2, 7, 12345, 16, 4, 0xFFFFFFFF)
        with (
            patch("os.getxattr", return_value=data),
            patch(
                "diranalyser_core.permissions.resolve_identifier",
                side_effect=AssertionError("Unexpected name service"),
            ),
        ):
            st = SimpleNamespace(st_uid=111, st_gid=222, st_mode=0o750)
            d = native_descriptor("synthetic", st, "directory")
            self.assertEqual(d["default_acl"][1], {"tag": "mask", "rwx": 4, "id": None})
            perms = Permissions(ScanRequest(".", policy=PERSONAL, acl=True, identity=False))
            perms.observe("x", "/fictional", st, "directory")
            perms.leave("x", 0, True)
            self.assertEqual(perms.result()["additional_principal_lookups"], 0)
            self.assertEqual(perms.result()["details"][0]["descriptor"]["owner"], 111)
            self.assertEqual(perms.result()["effective_access"], "UNKNOWN")

    def test_directory_graph_and_network(self):
        graph = {"a": ["b"], "b": ["A", "hidden"]}
        result = group_walk(["a"], graph.get, 16)
        self.assertEqual(result, {"observed_group_count": 3, "partial": True})
        when = datetime.now(timezone.utc)
        record = account_observation(
            {"objectClass": ["person", "user"], "userAccountControl": 514, "accountExpires": 10000000},
            when,
        )
        self.assertEqual((record["disabled"], record["expired"]), (True, True))
        self.assertEqual(authentication_status(1219, windows=True), "SESSION_CONFLICT")
        self.assertEqual(authentication_status(5, windows=True), "ACCESS_DENIED")
        self.assertEqual(authentication_status(1326, windows=True), "AUTHENTICATION_FAILED")


class Storage(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="diranalyser-p1-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.src = self.work / "source"
        self.src.mkdir()
        self.name = "=SUM(1)"
        (self.src / self.name).write_bytes(b"x")
        (self.src / "dir").mkdir()
        (self.src / "dir" / "f").write_bytes(b"abc")

    def request(self, **opts):
        return ScanRequest(str(self.src), policy=PERSONAL, **opts)

    def test_auth_and_escaping(self):
        req = self.request(
            sink={
                "listing": self.work / "x.csv.gz",
                "inventory": self.work / "db.sqlite",
                "delimiter": ";",
                "columns": ["path", "size_bytes"],
            }
        )
        result = run(req)
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(result["extensions"]["sink"]["rows"], 2)
        with gzip.open(self.work / "x.csv.gz", "rt") as stream:
            self.assertEqual(
                sorted(csv.reader(stream, delimiter=";")),
                sorted([["path", "size_bytes"], ["'=SUM(1)", "1"], ["dir/f", "3"]]),
            )
        dbpath = self.work / "db.sqlite"
        list_inventory(dbpath, self.work / "later.jsonl", PERSONAL)
        rows = [json.loads(row) for row in (self.work / "later.jsonl").read_text().splitlines()]
        self.assertEqual({r["size_bytes"] for r in rows}, {1, 3})
        with self.assertRaises(ValueError):
            list_inventory(dbpath, self.work / "denied.csv", Policy())
        list_inventory(dbpath, self.src / "authorized.csv", PERSONAL)
        self.assertTrue((self.src / "authorized.csv").is_file())
        with self.assertRaises(ValueError):
            remove_inventory(dbpath, str(self.src), "not-a-confirmation", PERSONAL)
        remove_inventory(dbpath, str(self.src), result["result_id"], PERSONAL)
        self.assertFalse(dbpath.exists())
        self.assertTrue((self.src / self.name).exists())

    def test_forced_cancel_does_not_publish_or_retain_unsealed_output(self):
        req = self.request(sink={"listing": self.work / "never.csv", "retain_partial": True})
        job = ScanJob(req, fs=DelayedNative(), cancel_grace=0.1).start()
        deadline = time.monotonic() + 8
        while not job.progress and job.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        job.cancel()
        while job.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(job.poll()["status"], "cancelled")
        self.assertFalse((self.work / "never.csv").exists())
        self.assertEqual(list(self.work.glob("*.partial")), [])

    def test_publish_race_and_disk_error(self):
        req = self.request(
            sink={"listing": self.work / "new.csv", "inventory": self.work / "new.sqlite"}
        )
        options, handle = prepare_sink(req)
        result = scan(replace(req, sink=options))
        (self.work / "new.sqlite").write_text("unrelated")
        with self.assertRaises(FileExistsError):
            finish_sink(handle, result, True)
        self.assertEqual((self.work / "new.sqlite").read_text(), "unrelated")
        self.assertFalse((self.work / "new.csv").exists())
        req = self.request(sink={"listing": self.work / "full.csv"})
        options, handle = prepare_sink(req)
        with patch(
            "diranalyser_core.inventory.Listing.write", side_effect=OSError(errno.ENOSPC, "No space")
        ):
            failed = scan(replace(req, sink=options))
        self.assertEqual(failed["status"], "failed")
        finish_sink(handle, failed, False)
        self.assertFalse((self.work / "full.csv").exists())
        self.assertEqual(list(self.work.glob("*.partial")), [])

    def test_batch_findings_redaction_and_partial_status(self):
        from diranalyser_core.presentation import batch_findings, feature_gaps

        req = self.request(largest_files=3, directory_service=True, quota_bytes=3, compatibility="fat32")
        result = scan(req)
        output = batch_findings(result, req, "SI")
        self.assertIn("Compatibility (fat32", output)
        self.assertIn("PROVIDER_UNAVAILABLE", output)
        self.assertTrue(feature_gaps(result))
        self.assertIn("Manual scan-root target", output)
        limited = replace(req, policy=replace(PERSONAL, inventory=False))
        self.assertIn(self.name, batch_findings(result, limited, "SI"))
        self.assertNotIn(self.name, batch_findings(result, limited, "SI", identified=False))
        restricted = replace(req, policy=replace(PERSONAL, aggregates=False))
        self.assertEqual(
            batch_findings(result, restricted, "SI"), "Aggregate output restricted by policy."
        )

    def test_native_quota_optional(self):
        from diranalyser_core.quota import Dqblk, filesystem_quota, quota_record

        raw = Dqblk()
        raw.valid, raw.bhard, raw.bsoft, raw.curspace = 3, 20, 15, 12 * 1024
        rec = quota_record(raw)
        self.assertEqual(rec["hard_percent"], 60)
        self.assertEqual(rec["soft_bytes"], 15360)
        self.assertIn("status", filesystem_quota(str(self.src)))

    def test_forbidden_paths_and_budget(self):
        with self.assertRaises(ValueError):
            prepare_sink(
                ScanRequest(
                    str(self.src),
                    policy=replace(PERSONAL, in_scope_output=False),
                    sink={"listing": self.src / "bad.csv"},
                )
            )
        with self.assertRaises(ValueError):
            prepare_sink(self.request(sink={"listing": self.work / "list.xlsx"}))
        with self.assertRaises(ValueError):
            ScanRequest(str(self.src), policy=Policy(), sink={"listing": self.work / "bad.csv"})
        with self.assertRaises(ValueError):
            prepare_sink(
                self.request(
                    sink={"listing": self.work / "list.csv", "inventory": self.work / "list.csv"}
                )
            )
        self.assertEqual(list(self.work.glob("*.partial")), [])
        result = run(self.request(sink={"listing": self.work / "small.csv", "budget_bytes": 1}))
        self.assertEqual(result["status"], "failed")
        self.assertFalse((self.work / "small.csv").exists())
        self.assertEqual(list(self.work.glob("*.partial")), [])

    def test_comparisons_resume_and_integrity(self):
        first = self.work / "first.sqlite"
        result = run(self.request(sink={"inventory": first}))
        self.assertEqual(result["status"], "completed")
        (self.src / self.name).unlink()
        (self.src / "new").write_bytes(b"")
        (self.src / "dir" / "f").write_bytes(b"changed")
        second = self.work / "second.sqlite"
        run(self.request(sink={"inventory": second}))
        diff = compare_inventories(first, second, PERSONAL)
        self.assertEqual(
            [diff[k] for k in ("added_observations", "removed_observations", "changed_metadata")],
            [1, 1, 1],
        )
        # Cooperative partial, explicitly finalized by the supervisor protocol.
        req = self.request(sink={"inventory": self.work / "never.db", "retain_partial": True})
        staged, handle = prepare_sink(req)
        result = scan(replace(req, sink=staged))
        partial = finish_sink(handle, result, False)[0]
        self.assertEqual(compare_inventories(first, partial, PERSONAL)["missing_unknown"], 1)
        self.assertFalse((self.work / "never.db").exists())
        self.assertEqual(inventory_info(partial, PERSONAL)["coverage"], "partial")
        (self.src / "dir" / "f").unlink()  # Prior sealed branch is intentionally reused.
        resumed = self.work / "resumed.sqlite"
        out = resume_inventory(partial, resumed, PERSONAL, self.src)
        self.assertEqual(out["status"], "completed", out)
        self.assertEqual(out["sink"]["inventory_rows"], 2)
        self.assertEqual(out["sink"]["reused_rows"], 1)
        self.assertTrue(inventory_info(resumed, PERSONAL)["mixed_intervals"])
        compare_inventories(second, resumed, PERSONAL)

    def test_quota_and_summary(self):
        q = self.work / "quota.json"
        q.write_text(json.dumps(dict(scope=str(self.src), limit_bytes=3)))
        self.assertEqual(import_quota(q, self.src), 3)
        with self.assertRaises(ValueError):
            import_quota(q, self.work)
        result = scan(
            self.request(
                quota_bytes=3,
                compatibility="windows-legacy",
                acl=True,
                identity=False,
                options={"acl_scope": "all"},
            )
        )
        self.assertGreater(result["extensions"]["quota"]["percent"], 100)
        self.assertEqual(result["extensions"]["permissions"]["objects_checked"], 4)
        from diranalyser_core.reports import report_view

        view = report_view(result, policy=PERSONAL, identified=True)
        self.assertEqual(compare_summaries(view, view)["observed_deltas"]["files"], 0)
        with self.assertRaises(ValueError):
            compare_summaries(view, {**view, "identified": False})
