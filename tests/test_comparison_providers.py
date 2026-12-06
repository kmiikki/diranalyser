"""Native Linux/Windows verification and isolated simulations of network failures."""

from dataclasses import replace
import errno
from hashlib import sha256
import os
from pathlib import Path
from struct import pack_into
import sys
import tempfile
import unittest
from unittest.mock import patch

from diranalyser_core import comparison_hash as hashing
from diranalyser_core.comparison import analyze_request
from diranalyser_core.comparison_export import summary
from diranalyser_core.engine import Cancelled, scan
from diranalyser_core.model import ScanRequest


class Fixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def request(self, **criteria):
        return ScanRequest(str(self.root), options={"comparison": criteria or {"indicators": ["sha256"]}})

    def compare(self, **criteria):
        return scan(self.request(**criteria))["extensions"]["comparison"]


class SimulatedCandidate:
    def __init__(self, version, values, recheck=None):
        self.before = version
        self.values = iter(values)
        self.last = recheck

    def reader(self, stack):
        def read(size):
            value = next(self.values)
            if isinstance(value, Exception):
                raise value
            if len(value) > size:
                raise AssertionError("Reader overran the requested chunk")
            return value
        return read

    def recheck(self):
        if self.last:
            raise self.last


class SimulatedSource:
    network = True
    provider = "Linux NFS"

    def __init__(self, files):
        self.files = {name: iter(items) for name, items in files.items()}

    def open(self, stack, row):
        item = next(self.files[row[0]])
        if isinstance(item, Exception):
            raise item
        return item


class NetworkSimulation(Fixture):
    def test_windows_remote_protocol_requires_smb2_or_3_and_no_dfs(self):
        from diranalyser_core.comparison_hash_windows import require_smb_protocol

        info = bytearray(256)
        pack_into("<HHIH", info, 0, 2, 116, 0x20000, 3)
        require_smb_protocol(info)
        pack_into("<I", info, 60, 2)
        with self.assertRaises(hashing.Unavailable):
            require_smb_protocol(info)
        pack_into("<I", info, 60, 0)
        pack_into("<H", info, 8, 1)
        with self.assertRaises(hashing.Unavailable):
            require_smb_protocol(info)

    def test_partial_verification_and_single_fresh_retry(self):
        for name in ("ok1", "ok2", "denied", "interrupted", "changed", "unsupported"):
            self.put(name, b"data")
        version = hashing.Version((1, 1), 4, 1, 2)
        good = lambda: SimulatedCandidate(version, [b"data", b""])
        source = SimulatedSource({
            "ok1": [SimulatedCandidate(version, [b"d", OSError(errno.ECONNRESET, "synthetic")]), good()],
            "ok2": [good()],
            "denied": [PermissionError(errno.EACCES, "synthetic")],
            "interrupted": [SimulatedCandidate(replace(version, identity=(1, 2)), [b"da", b""])],
            "changed": [SimulatedCandidate(version, [b"data", b""], hashing.Changed())],
            "unsupported": [hashing.Unavailable("Synthetic capability absent")],
        })
        evidence = scan(self.request(indicators=["size"]))["extensions"]["comparison"]["evidence"]
        progress = []
        with patch.object(hashing, "backend_for", return_value=source):
            result = analyze_request(self.request(), evidence, lambda: None, progress.append)
        # Shared fake identity reuses valid bytes. Recheck still controls acceptance.
        self.assertEqual(result["matches"][0]["members"], ["ok1", "ok2"])
        self.assertEqual(result["coverage"]["verification_outcomes"], {"changed": 1, "failed": 2, "unavailable": 1})
        self.assertFalse(result["coverage"]["complete"])
        self.assertIn("1 file changed", summary(result))
        self.assertEqual(progress[-1]["comparison_files"], 6)
        self.assertEqual(progress[-1]["comparison_candidates"], 6)
        self.assertEqual(progress[-1]["comparison_expected_bytes"], 24)
        self.assertEqual(progress[-1]["comparison_errors"], 4)
        self.assertGreater(progress[-1]["comparison_rate"], 0)

    def test_interrupted_retry_with_new_file_version_is_changed(self):
        self.put("a", b"data")
        self.put("b", b"data")
        version = hashing.Version((1, 1), 4, 1, 2)
        source = SimulatedSource({
            "a": [SimulatedCandidate(version, [OSError(errno.ETIMEDOUT, "synthetic")]),
                  SimulatedCandidate(replace(version, changed=3), [])],
            "b": [SimulatedCandidate(version, [b"data", b""])],
        })
        with patch.object(hashing, "backend_for", return_value=source):
            result = self.compare()
        self.assertEqual(result["coverage"]["verification_outcomes"], {"changed": 1})
        self.assertEqual(result["coverage"]["verified"], 1)
        self.assertEqual(result["matches"], [])

    def test_cancellation_keeps_completed_digests_and_marks_pending(self):
        for name in ("a", "b", "c"):
            self.put(name, b"data")
        evidence = self.compare(indicators=["size"])["evidence"]
        version = hashing.Version((1, 1), 4, 1, 2)
        source = SimulatedSource({
            "a": [SimulatedCandidate(version, [b"data", b""])],
            "b": [SimulatedCandidate(replace(version, identity=(1, 2)), [Cancelled()])],
            "c": [],
        })
        with patch.object(hashing, "backend_for", return_value=source):
            result = analyze_request(self.request(), evidence, lambda: None, lambda _: None)
        self.assertTrue(result["coverage"]["cancelled"])
        self.assertEqual(result["coverage"]["verification_outcomes"], {"cancelled": 1})
        self.assertEqual(result["coverage"]["verification_pending"], 1)
        self.assertEqual(result["evidence"]["digests"]["0"]["digest"], sha256(b"data").hexdigest())

    def test_strict_fast_and_quick_do_not_instantiate_verifier(self):
        self.put("a", b"x")
        self.put("b", b"y")
        with patch.object(hashing, "backend_for", side_effect=AssertionError("unexpected verification")):
            self.assertEqual(self.compare(indicators=["size"], strict=True)["matches"][0]["type"], "exact")
            self.assertNotIn("comparison", scan(ScanRequest(str(self.root)))["extensions"])

    def test_hash_screening_skips_overlapping_only_and_keeps_disjoint_candidates(self):
        self.put("a/item", b"x")
        self.put("a/deep/item", b"x")
        source = SimulatedSource({})
        with patch.object(hashing, "backend_for", return_value=source):
            result = self.compare(kind="directories", indicators=["sha256", "path"])
        self.assertEqual(result["coverage"]["hash_candidates"], 0)
        self.put("b/item", b"x")
        version = hashing.Version((1, 1), 1, 1, 2)
        source = SimulatedSource({name: [SimulatedCandidate(version, [b"x", b""])]
                                  for name in ("a/item", "a/deep/item", "b/item")})
        with patch.object(hashing, "backend_for", return_value=source):
            result = self.compare(kind="directories", indicators=["sha256", "path"])
        self.assertEqual(result["coverage"]["hash_candidates"], 3)
        self.assertIn(["a/deep", "b"], [row["members"] for row in result["matches"]])


@unittest.skipUnless(sys.platform.startswith("linux"), "Native Linux descriptor/statx checks")
class LinuxVerification(Fixture):
    def test_statx_and_mount_gates(self):
        from diranalyser_core.comparison_hash_linux import fresh_version, provider_kind

        path = self.put("payload", b"data")
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        try:
            actual = fresh_version(fd)
            info = path.stat()
            self.assertEqual((actual.size, actual.identity, actual.modified, actual.changed),
                             (4, (info.st_dev, info.st_ino), info.st_mtime_ns, info.st_ctime_ns))
        finally:
            os.close(fd)
        self.assertEqual(provider_kind("cifs", {"serverino", "cache=strict", "actimeo=0"}),
                         ("Linux SMB/CIFS", True))
        self.assertEqual(provider_kind("nfs4", {"vers=4.2", "lookupcache=none"}), ("Linux NFS", True))
        for kind, options in (("cifs", {"noserverino", "cache=strict"}), ("cifs", {"serverino", "cache=loose"}),
                              ("cifs", {"serverino", "cache=strict"}), ("nfs", {"nocto", "lookupcache=none"}),
                              ("nfs", {"vers=4.1"})):
            with self.assertRaises(hashing.Unavailable):
                provider_kind(kind, options)

    def test_replace_during_native_read(self):
        from diranalyser_core.comparison_hash_linux import LinuxCandidate

        first = self.put("alpha", b"data")
        self.put("beta", b"data")
        outside = self.root.parent / (self.root.name + "-replacement")
        self.addCleanup(outside.unlink, missing_ok=True)
        outside.write_bytes(b"same")
        original = LinuxCandidate.reader

        def replace_path(candidate, stack):
            reader = original(candidate, stack)
            if candidate.filename == "alpha":
                os.replace(outside, first)
            return reader

        with patch.object(LinuxCandidate, "reader", replace_path):
            result = self.compare()
        self.assertEqual(result["coverage"]["verification_outcomes"], {"changed": 1})
        self.assertEqual(result["coverage"]["verified"], 1)
        self.assertEqual(result["matches"], [])


@unittest.skipUnless(sys.platform == "win32", "Native Windows file handles required")
class WindowsVerification(Fixture):
    def test_native_identical_metadata_and_content_based_similarity(self):
        for index in range(10):
            name = f"sample-{index}.bin"
            first = self.put(f"left/{name}", b"x")
            second = self.put(f"right/{name}", b"y" if index == 0 else b"x")
            timestamp = 1_700_000_000_000_000_000
            for path in (first, second):
                os.utime(path, ns=(timestamp, timestamp))
        files = self.compare(indicators=["name", "modified", "size", "sha256"])
        self.assertEqual(files["matches"][-1]["verification"], "Same metadata, different content")
        directories = self.compare(kind="directories", indicators=["size", "path", "sha256"])
        pair, = directories["matches"]
        self.assertEqual(pair["count"], (9, 10))
        self.assertEqual(pair["verification"], "Content-based directory similarity")

    def test_native_ntfs_hardlinks_long_paths_and_content_variants(self):
        # Extended paths exercise the extracted application without a registry setting.
        self.root = Path("\\\\?\\" + str(self.root))
        first = self.put("a-測試.bin", b"z" * (hashing.CHUNK * 2 + 17))
        same = self.put("b-" + ("deep/" * 53) + "長さ.bin", first.read_bytes())
        os.utime(same, ns=(same.stat().st_atime_ns, same.stat().st_mtime_ns - 1_000_000_000))
        os.link(first, self.root / "hardlink")
        self.put("different", b"y" * first.stat().st_size)
        self.put("empty1", b"")
        self.put("empty2", b"")
        self.put("size-is-unique", b"small")
        result = self.compare()
        self.assertTrue(result["hash_supported"], result.get("hash_limitation"))
        self.assertEqual(result["hash_provider"], "Local Windows")
        self.assertEqual(result["coverage"]["verified"], 6, summary(result))
        self.assertEqual(result["matches"][0]["members"], ["empty1", "empty2"])
        self.assertEqual(result["matches"][1]["known_aliases"], 1)
        self.assertIn("modified", result["matches"][1]["variants"])
        self.assertIn("name", result["matches"][1]["variants"])

    def test_native_selected_directory_content_similarity_and_cache(self):
        for branch, content in (("first", b"x"), ("deep/second", b"x"), ("third", b"y")):
            self.put(branch + "/sample", content)
        fast = self.compare(kind="directories")
        request = self.request(kind="directories", indicators=["sha256", "size", "path"])
        selected = ["deep/second", "first"]
        result = analyze_request(request, fast["evidence"], lambda: None, lambda _: None, selected)
        self.assertTrue(result["hash_supported"], result.get("hash_limitation"))
        self.assertEqual(result["coverage"]["verified"], 2, summary(result))
        self.assertEqual(result["matches"][0]["verification"], "Checksum-verified match")
        from diranalyser_core.comparison_hash_windows import WindowsCandidate

        with patch.object(WindowsCandidate, "reader", side_effect=AssertionError("valid cache should be reused")):
            again = analyze_request(request, result["evidence"], lambda: None, lambda _: None, selected)
        self.assertEqual(again["matches"], result["matches"])
        checked = analyze_request(request, result["evidence"], lambda: None, lambda _: None)
        self.assertEqual(checked["matches"], result["matches"])

    def test_native_sharing_and_replacement_checks(self):
        from diranalyser_core.comparison_hash_windows import WindowsCandidate

        first = self.put("a", b"data")
        second = self.put("b", b"data")
        pending = self.put("replacement", b"other-size")
        original = WindowsCandidate.reader

        def attempt_change(candidate, stack):
            if candidate.filename == "a":
                with self.assertRaises(OSError):
                    first.write_bytes(b"edit")
                with self.assertRaises(OSError):
                    os.replace(pending, first)
            return original(candidate, stack)

        with patch.object(WindowsCandidate, "reader", attempt_change):
            result = self.compare()
        self.assertEqual(result["coverage"]["verified"], 2, summary(result))
        evidence = result["evidence"]
        previous = first.stat()
        first.write_bytes(b"edit")
        os.utime(first, ns=(previous.st_atime_ns, previous.st_mtime_ns))
        updated = analyze_request(self.request(), evidence, lambda: None, lambda _: None)
        self.assertEqual(updated["coverage"]["verified"], 2, summary(updated))
        self.assertEqual(updated["matches"], [])
        second.unlink()
        second.write_bytes(b"new")
        refreshed = analyze_request(self.request(), evidence, lambda: None, lambda _: None)
        self.assertEqual(refreshed["coverage"]["verification_outcomes"], {"changed": 1})
        self.assertEqual(refreshed["matches"], [])
