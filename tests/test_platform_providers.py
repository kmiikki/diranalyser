"""Native provider fixtures and explicit Win32 contract simulations."""

import ctypes
import errno
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from diranalyser_core import windows_security as win
from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy


class WindowsContracts(unittest.TestCase):
    def test_ordered_object_callback_and_rejected_truncation(self):
        # SID S-1-5-32-544. Authorities use big-endian, subauthorities little-endian.
        sid = bytes.fromhex("01020000000000052000000020020000")

        def ace(tag, flags, mask, payload):
            return struct.pack("<BBHI", tag, flags, 8 + len(payload), mask) + payload

        deny = ace(1, 0, 0x10000, sid)
        inherited = ace(0, 0x13, 0x120089, sid)
        conditional = ace(11, 0, 2, struct.pack("<I", 3) + bytes(32) + sid + b"cond")
        blob = deny + inherited + conditional
        header = struct.pack("<BBHHH", 4, 0, 8 + len(blob), 3, 0)
        revision, rows = win.decode_dacl(header + blob)
        self.assertEqual(revision, 4)
        self.assertEqual([r["effect"] for r in rows], ["deny", "allow", "allow"])
        self.assertEqual([r["inherited"] for r in rows], [False, True, False])
        self.assertEqual(rows[1]["mask"], 0x120089)
        self.assertEqual(rows[2]["sid"], "S-1-5-32-544")
        self.assertEqual(rows[2]["native_hex"], conditional.hex())
        with self.assertRaises(ValueError):
            win.decode_dacl(header + blob[:-1])
        with self.assertRaises(ValueError):
            win.decode_dacl(struct.pack("<BBHHH", 4, 0, 12, 1, 0) + bytes(4))

    def test_windows_namespace_comparison_is_conservative(self):
        from diranalyser_core.policy import _windows_output_namespace as view

        self.assertTrue(view(r"c:\source\out.csv").is_relative_to(view(r"\\?\C:\source")))
        self.assertTrue(
            view(r"\\?\UNC\files\share\base\out.csv").is_relative_to(view(r"\\files\share\BASE"))
        )
        self.assertFalse(view(r"D:\output\out.csv").is_relative_to(view(r"\\?\C:\source")))
        for unsupported in (r"\\.\PhysicalDrive0", r"\\?\Volume{fictional}\x", "C:relative"):
            with self.subTest(unsupported=unsupported), self.assertRaises(ValueError):
                view(unsupported)

    def test_pointer_ownership_null_absent_empty_and_failure(self):
        # Exercise the ctypes orchestration without invoking win32 or resolving a name.
        acl = ctypes.create_string_buffer(struct.pack("<BBHHH", 2, 0, 8, 0, 0))
        acl_pointer = ctypes.addressof(acl)
        for state in ("NULL", "ABSENT", "EMPTY", "FAIL_VALIDATION"):
            with self.subTest(state=state):

                def get(handle, obj, flags, owner, group, dacl, sacl, descriptor):
                    self.assertEqual((handle, obj, flags, sacl), (123, 1, 7, None))
                    descriptor._obj.value = 456
                    return 0

                def dacl(handle, present, target, defaulted):
                    present._obj.value = state != "ABSENT"
                    # For ABSENT Windows documents the output pointer as undefined.
                    target._obj.value = None if state == "NULL" else acl_pointer
                    return 1

                def control(handle, flags, revision):
                    flags._obj.value = 0x1004
                    revision._obj.value = 1
                    return 1

                api = {
                    "open": Mock(return_value=123),
                    "get": get,
                    "dacl": dacl,
                    "control": control,
                    "valid_acl": Mock(return_value=state != "FAIL_VALIDATION"),
                    "close": Mock(),
                    "free": Mock(),
                }
                with patch.object(win, "_bindings", return_value=api):
                    if state == "FAIL_VALIDATION":
                        with (
                            patch.object(win, "_sid", side_effect=["S-1-0-77", "S-1-0-78"]),
                            self.assertRaises(ValueError) as failure,
                        ):
                            win.security_descriptor("synthetic")
                        evidence = failure.exception.partial_descriptor
                        self.assertEqual(
                            (evidence["owner"], evidence["group"]), ("S-1-0-77", "S-1-0-78")
                        )
                        self.assertNotIn("dacl", evidence)
                    else:
                        result = win.security_descriptor("synthetic")
                        self.assertEqual(result["dacl"], state)
                        self.assertEqual(result["aces"], [])
                        self.assertEqual(result["descriptor_control"], 0x1004)
                        self.assertEqual(result["defaulted"], None if state == "ABSENT" else False)
                    self.assertEqual(
                        api["valid_acl"].call_count, int(state in ("EMPTY", "FAIL_VALIDATION"))
                    )
                    api["open"].assert_called_once_with(
                        "synthetic", 0x20000, 7, None, 3, 0x02200000, None
                    )
                    self.assertEqual(api["free"].call_args.args[0].value, 456)
                    api["free"].assert_called_once()
                    api["close"].assert_called_once_with(123)


class NativePermissionFixtures(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux POSIX ACL xattr fixture")
    def test_linux_named_acl_mask_and_default_inheritance(self):
        with tempfile.TemporaryDirectory(prefix="diranalyser-posix-acl-") as out:
            root = Path(out) / "synthetic"
            root.mkdir()
            # The fixture owns all objects. No username lookup is necessary for this numeric ID.
            # A user-namespace sandbox may map only the test process UID.
            named = os.geteuid()
            entries = [
                (1, 7, 0xFFFFFFFF),
                (2, 7, named),
                (4, 0, 0xFFFFFFFF),
                (16, 4, 0xFFFFFFFF),
                (32, 0, 0xFFFFFFFF),
            ]
            value = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
            names = ("system.posix_acl_access", "system.posix_acl_default")
            try:
                for name in names:
                    os.setxattr(root, name, value)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EPERM, errno.ENOTSUP):
                    self.skipTest("Synthetic temporary filesystem cannot store POSIX ACLs")
                raise
            leaf = root / "synthetic.txt"
            leaf.write_bytes(b"fixture")
            before = [(os.getxattr(root, n), root.stat().st_mtime_ns) for n in names]
            with patch(
                "diranalyser_core.permissions.resolve_identifier",
                side_effect=AssertionError("resolver invoked"),
            ):
                result = scan(
                    ScanRequest(
                        str(root),
                        policy=Policy.personal(),
                        acl=True,
                        identity=False,
                        options={"acl_scope": "all"},
                    )
                )
            self.assertEqual(result["status"], "completed")
            details = {
                item["path"]: item["descriptor"]
                for item in result["extensions"]["permissions"]["details"]
            }
            self.assertEqual(details["."]["status"], "AVAILABLE")
            self.assertEqual(details["."]["default_status"], "AVAILABLE")
            for field in ("default_acl", "access_acl"):
                self.assertIn({"tag": "user", "id": named, "rwx": 7}, details["."][field])
                self.assertIn({"tag": "mask", "id": None, "rwx": 4}, details["."][field])
            self.assertIn({"tag": "user", "id": named, "rwx": 7}, details["synthetic.txt"]["access_acl"])
            self.assertEqual(result["extensions"]["permissions"]["effective_access"], "UNKNOWN")
            self.assertEqual(before, [(os.getxattr(root, n), root.stat().st_mtime_ns) for n in names])

    @unittest.skipUnless(os.name == "nt", "Native Windows extended path and DACL acceptance fixture")
    def test_windows_extended_unicode_source_and_descriptor(self):
        import shutil
        from uuid import uuid4

        temp = os.path.abspath(tempfile.gettempdir())
        if not temp[:2].endswith(":"):
            self.skipTest("Authorized local drive scratch required")
        root = Path("\\\\?\\" + temp) / ("diranalyser-test-" + uuid4().hex)
        root.mkdir()
        try:
            nested = root
            for _ in range(6):
                nested /= "Ångström-" + "a" * 45
                nested.mkdir()
            target = nested / "synthetic-😀.txt"
            target.write_bytes(b"abc")
            self.assertGreater(len(str(target)), 260)
            result = scan(
                ScanRequest(
                    str(root),
                    policy=Policy.personal(),
                    acl=True,
                    identity=False,
                    options={"acl_scope": "all"},
                )
            )
            self.assertEqual(result["coverage"], "complete")
            self.assertEqual(result["summary"]["files"], 1)
            self.assertEqual(result["summary"]["logical_bytes"], 3)
            acl = result["extensions"]["permissions"]
            self.assertEqual(acl["acl_status_counts"], {"AVAILABLE": 8})
            leaf = next(r for r in acl["details"] if r["path"].endswith(".txt"))
            self.assertTrue(leaf["descriptor"]["owner"].startswith("S-"))
            self.assertEqual(acl["additional_principal_lookups"], 0)
        finally:
            shutil.rmtree(root)
