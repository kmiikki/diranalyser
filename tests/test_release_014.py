"""Synthetic acceptance of identity defaults, native presentation and report projection."""

import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from diranalyser_core.cli import make_request, parser
from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.permission_display import layout, mode_text, native_tables
from diranalyser_core.policy import Policy
from diranalyser_core.report_renderer import html_file, local_time, permission_sections
from diranalyser_core.reports import load_view, report_view
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings
from diranalyser_core.shell import Browser


class IdentityAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from diranalyser_core import gui

        cls.gui = gui
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "Fixture"
        self.root.mkdir()
        for filename, n in (("small", 900), ("middle", 9900), ("large", 9000000)):
            with (self.root / filename).open("wb") as f:
                f.truncate(n)
        self.policy = Policy.personal()
        self.cfg = Settings(self.base)
        self.cfg.values["analysis_scope"] = "normal"
        self.w = self.gui.Window(self.policy, self.cfg, str(self.root))
        self.addCleanup(self.w.close)

    def observe(self, windows=False, **options):
        source_options = {"acl_scope": "all", **options.pop("options", {})}
        request = ScanRequest(
            str(self.root), policy=self.policy, acl=True, options=source_options, **options
        )
        native_ids = {"Fixture": 0, "small": 111, "middle": 112, "large": 113}

        def identifier(n):
            return f"S-1-5-21-777-888-999-{n}" if windows else n

        def descriptor(path, st, kind):
            n = native_ids[Path(path).name]
            gid = 199 if n == 113 else 111
            data = dict(owner=identifier(n), group=identifier(gid), status="AVAILABLE")
            if windows:
                return dict(
                    data,
                    provider="windows",
                    dacl="NONEMPTY",
                    descriptor_control=0x1004,
                    aces=[
                        dict(
                            sid=identifier(111),
                            type=1,
                            effect="deny",
                            flags=0,
                            inherited=False,
                            mask=0x40000001,
                        ),
                        dict(
                            sid=identifier(199),
                            type=0,
                            effect="allow",
                            flags=19,
                            inherited=True,
                            mask=0x80000000,
                        ),
                    ],
                )
            access = [
                dict(tag=tag, id=uid, rwx=bits)
                for tag, uid, bits in (
                    ("owner", None, 7),
                    ("user", 112, 7),
                    ("group_owner", None, 7),
                    ("group", 111, 7),
                    ("mask", None, 4),
                    ("other", None, 1),
                )
            ]
            default = [dict(row, rwx=2) if row["tag"] == "mask" else row for row in access]
            return dict(
                data,
                provider="posix",
                mode=0o4750,
                access_acl=access,
                default_acl=default if kind == "directory" else [],
                default_status="AVAILABLE" if kind == "directory" else "NOT_APPLICABLE",
            )

        def resolve(kind, uid):
            n = int(str(uid).split("-")[-1])
            if n == 113:
                raise OSError("Synthetic provider offline")
            if n == 199:
                raise KeyError
            if windows:
                return r"EXAMPLE\reviewer"
            return "Synthetic group" if kind == "group" else "Root fixture" if n == 0 else "Shared label"

        with (
            patch("diranalyser_core.permissions.native_descriptor", side_effect=descriptor),
            patch("diranalyser_core.permissions.resolve_identifier", side_effect=resolve) as resolver,
        ):
            result = scan(request)
        self.w.session = Session(request)
        self.assertTrue(self.w.session.integrate(result))
        self.w.last = result
        self.w.find_view.setCurrentText("Permissions and identity")
        self.w.permission_kind.setCurrentText("Files")
        return result, resolver

    def cli_request(self, *flags, policy=None):
        args = parser().parse_args(["scan", str(self.root), *flags])
        return make_request(args, policy or self.policy, self.cfg)

    def test_quick_explicit_permission_policy_and_saved_overrides(self):
        w = self.w
        self.assertTrue(w.os_identity.isChecked())
        with (
            patch("diranalyser_core.permissions.resolve_identifier") as resolver,
            patch("diranalyser_core.identity.ActiveDirectory") as ldap,
        ):
            for req in (ScanRequest(str(self.root)), self.cli_request()):
                self.assertFalse(req.identity or req.acl or req.directory_service)
                self.assertNotIn("permissions", scan(req)["extensions"])
            with patch.object(w, "run") as launch:
                w.start_root()
                self.assertFalse(launch.call_args.args[0].identity)
                w.tabs.setCurrentIndex(1)
                w.find_view.setCurrentText("Permissions and identity")
                w.start_root()
                req = launch.call_args.args[0]
                self.assertTrue(req.acl and req.identity)
                self.assertFalse(req.directory_service or req.options.get("nested_groups"))
            resolver.assert_not_called()
            ldap.assert_not_called()
        self.assertTrue(self.cli_request("--acl").identity)
        self.assertFalse(self.cli_request("--acl", "--no-identity").identity)
        locked = replace(self.policy, identity=False)
        self.assertFalse(self.cli_request("--acl", policy=locked).identity)
        with self.assertRaises(ValueError):
            self.cli_request("--identity", policy=locked)
        w.os_identity.setChecked(False)
        w.settings_action("save")
        self.assertFalse(Settings(self.base).values["resolve_os_names"])
        self.assertFalse(self.cli_request("--acl").identity)
        self.assertTrue(self.cli_request("--acl", "--identity").identity)
        self.assertFalse(w.collection_options("Permissions and identity", advanced=True)["identity"])
        shell = Browser(self.policy, self.cfg)
        shell.session = object()
        with patch.object(shell, "scan") as start, patch.object(shell, "_details"):
            shell.execute(["permissions"])
            self.assertFalse(start.call_args.kwargs["identity"])
            shell.execute(["permissions", "--identity"])
            self.assertTrue(start.call_args.kwargs["identity"])
        self.cfg.restore()
        self.assertTrue(self.cfg.values["resolve_os_names"])
        self.cfg.target.write_text('{"schema_version":1,"size_unit":"B"}')
        self.cfg.reload()
        self.assertTrue(self.cfg.values["resolve_os_names"])
        w.policy = locked
        w.apply_preferences()
        self.assertFalse(w.os_identity.isEnabled() or w.os_identity.isChecked())
        w.persist_display()
        self.assertTrue(self.cfg.values["resolve_os_names"])

    def test_budget_and_fallback(self):
        result, resolve = self.observe(options={"identity_budget": 1})
        p = result["extensions"]["permissions"]
        self.assertEqual(resolve.call_count, 1)
        self.assertTrue(p["lookup_cache_hits"])
        self.assertEqual(p["additional_principal_lookups"], 1)
        self.assertTrue(
            any(
                row["resolution"] == "BUDGET_LIMIT" and row["enrichment"] == "NOT_CHECKED"
                for row in p["accounts"]
            )
        )
        result, resolve = self.observe(identity=False)
        self.w.show_findings()
        self.assertFalse(resolve.called)
        self.assertIn("UID 111", self.column(2))
        self.assertIn("GID 111", self.column(3))
        self.assertTrue(
            all(
                a["resolution"] == "NOT_CHECKED" for a in result["extensions"]["permissions"]["accounts"]
            )
        )

    def column(self, col):
        t = self.w.find_table
        return [t.item(i, col).text() for i in range(t.rowCount())]

    def test_linux_name_first_filters_sort_columns_and_no_queries(self):
        result, _ = self.observe()
        w, t = self.w, self.w.find_table
        with (
            patch.object(w, "run", side_effect=AssertionError),
            patch("diranalyser_core.permissions.resolve_identifier", side_effect=AssertionError),
        ):
            self.assertEqual(self.column(2).count("Shared label"), 2)
            self.assertIn("UID 113", self.column(2))
            self.assertIn("GID 199", self.column(3))
            self.assertIn("Synthetic group", self.column(3))
            self.assertTrue(t.isColumnHidden(5) and t.isColumnHidden(6))
            self.assertEqual(set(self.column(4)), {"rwsr-x---"})
            self.assertEqual(mode_text(0o7000), "--S--S--T")

            def choose(d):
                for box in d.findChildren(self.gui.W.QCheckBox):
                    if box.text() in ("UID", "GID"):
                        box.setChecked(True)
                return 1

            with patch.object(self.gui.W.QDialog, "exec", choose):
                w.select_permission_columns()
            self.assertFalse(t.isColumnHidden(5) or t.isColumnHidden(6))
            self.assertIn("111", self.column(5))
            w.settings_action("save")
            self.assertIn("GID", Settings(self.base).values["permission_columns"]["posix/Permissions"])
            w.permission_view.setCurrentText("Owners")
            w.permission_filter.setText("shared")
            self.assertEqual(self.column(0), ["Shared label"] * 2)
            self.assertEqual(set(self.column(4)), {"111", "112"})
            w.permission_filter.setText("112")
            self.assertEqual(self.column(4), ["112"])
            w.permission_filter.clear()
            t.sortItems(3, self.gui.Qt.SortOrder.AscendingOrder)
            self.assertEqual(self.column(4), ["0", "111", "112", "113"])
            w.permission_view.setCurrentText("Groups")
            self.assertIn("Synthetic group", self.column(0))
            w.permission_view.setCurrentText("Unresolved identities")
            self.assertCountEqual(self.column(0), ["UID 113", "GID 199"])
            self.assertIn("Provider unavailable", self.column(2))
            w.permission_view.setCurrentText("Permissions")
            self.assertEqual(w.session.report_result(".")["result_id"], result["result_id"])
            w.pseudonym.setChecked(True)
            self.assertFalse(t.rowCount())
            self.assertIsNone(w.column_scope)

    def test_native_detail_and_local_lookup_time(self):
        result, _ = self.observe()
        w = self.w
        stamp = "2023-07-01T12:00:00+00:00"
        row = next(r for r in result["extensions"]["permissions"]["details"] if r["path"] == ".")
        for entry in row["identities"]:
            entry.update(time=stamp, account={"disabled": True, "expired": True, "queried_at": stamp})

        def inspect(dialog):
            text = "\n".join(x.text() for x in dialog.findChildren(self.gui.W.QLabel))
            self.assertIn("Owner: Root fixture", text)
            self.assertIn("Native ID: 0", text)
            self.assertIn("rwsr-x--- (4750)", text)
            tabs = dialog.findChild(self.gui.W.QTabWidget)
            self.assertIn("Default directory ACL", tabs.tabText(1))
            for i, limited in ((0, "r--"), (1, "-w-")):
                table = tabs.widget(i).findChild(self.gui.W.QTableWidget)
                self.assertEqual(table.item(1, 1).text(), "Shared label")
                self.assertEqual(table.item(1, 3).text(), limited)
                self.assertEqual(table.item(0, 3).text(), "Not applicable")
            facts = tabs.widget(2).toPlainText()
            self.assertIn(local_time(stamp), facts)
            self.assertIn("Disabled: Yes", facts)
            self.assertIn("Expired: Yes", facts)
            self.assertNotIn(stamp, facts)
            next(
                b
                for b in dialog.findChildren(self.gui.W.QPushButton)
                if b.text() == "Copy technical JSON"
            ).click()
            raw = json.loads(self.app.clipboard().text())
            self.assertEqual(raw["identities"][0]["time"], stamp)
            return 0

        with patch.object(self.gui.W.QDialog, "exec", inspect):
            w.finding_detail(".")

    def test_windows_synthetic_order_and_report_profiles(self):
        result, _ = self.observe(windows=True)
        w = self.w
        self.assertIn(r"EXAMPLE\reviewer", self.column(2))
        sid = "S-1-5-21-777-888-999-113"
        self.assertIn(sid, self.column(2))
        self.assertTrue(w.find_table.isColumnHidden(5) and w.find_table.isColumnHidden(6))

        def inspect(dialog):
            tabs = dialog.findChild(self.gui.W.QTabWidget)
            native = tabs.widget(0).findChild(self.gui.W.QTableWidget)
            self.assertTrue(native.isColumnHidden(7))
            self.assertIn("S-1-5", native.item(1, 7).text())
            self.assertEqual(native.item(0, 1).text(), r"EXAMPLE\reviewer")
            self.assertEqual(native.item(0, 2).text(), "Deny (1)")
            self.assertEqual(native.item(1, 2).text(), "Allow (0)")
            summary = " ".join(label.text() for label in dialog.findChildren(self.gui.W.QLabel))
            self.assertIn("DACL protected: Yes", summary)
            self.assertIn("Effective access: Unknown", summary)
            return 0

        with patch.object(self.gui.W.QDialog, "exec", inspect):
            w.finding_detail(".")
        self.assertEqual(w.find_table.horizontalHeaderItem(5).text(), "Owner SID")
        self.cfg.values["permission_columns"] = {
            "windows/Permissions": list(layout("windows", "Permissions")[0])
        }
        w.show_findings()
        self.assertFalse(w.find_table.isColumnHidden(5))
        self.assertIn(sid, self.column(5))
        policy = self.policy
        views = {
            p: report_view(result, profile=p, policy=policy)
            for p in ("standard", "technical", "executive", "performance")
        }
        self.assertNotIn("EXAMPLE", str(views["executive"]))
        self.assertNotIn("S-1-5", str(views["performance"]))
        self.assertIn("identity_unique_unresolved", views["executive"]["additional_findings"])
        ordinary = list(permission_sections(views["standard"]))
        self.assertFalse(any("Native ID" in cols for _, cols, _ in ordinary))
        self.assertIn(sid, str(ordinary))
        sections = list(permission_sections(views["technical"]))
        aces = next(rows for title, cols, rows in sections if "Ordered DACL" in title)
        self.assertEqual([r[2] for r in aces], ["Deny (1)", "Allow (0)"])
        self.assertEqual(aces[0][1], r"EXAMPLE\reviewer")
        self.assertEqual(aces[0][6], "0x40000001")
        self.assertIn("Generic write", aces[0][3])
        self.assertEqual(aces[1][4], "Inherited")
        self.assertIn("Container inherit", aces[1][5])
        saved = self.base / "evidence.json"
        saved.write_text(json.dumps(views["technical"]))
        reloaded = load_view(saved, replace(policy, enrichment=False))
        self.assertIn(
            r"EXAMPLE\reviewer", [row[0] for _, _, rows in permission_sections(reloaded) for row in rows]
        )
        restricted = load_view(saved, replace(policy, identity=False))
        self.assertNotIn("EXAMPLE", str(list(permission_sections(restricted))))
        with patch("diranalyser_core.permissions.resolve_identifier", side_effect=AssertionError):
            artifact = self.base / "test.html"
            html_file(views["technical"], artifact, "size")
            content = artifact.read_text(encoding="utf-8")
            self.assertIn("Ordered DACL entries", content)
            self.assertIn(r"EXAMPLE\reviewer", content)
            self.assertIn("0x40000001", content)
            self.assertNotIn('"aces":', content)
        self.assertEqual(list(native_tables({"aces": []}, {}))[0][2], [])
