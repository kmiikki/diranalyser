"""Linux-native and synthetic acceptance cases for the release candidate."""

import json
import os
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from diranalyser_core.engine import scan
from diranalyser_core.fileview import filtered
from diranalyser_core.findings import categories, group_filter
from diranalyser_core.model import ScanRequest
from diranalyser_core.permissions import Permissions
from diranalyser_core.policy import Policy, from_dict
from diranalyser_core.reports import load_view, report_view
from diranalyser_core.settings import Settings


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="diranalyser-rc-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "Synthetic Å"
        self.root.mkdir()
        self.policy = Policy.personal()

    def request(self, **opts):
        return ScanRequest(str(self.root), policy=self.policy, **opts)


class RankAndMetadata(Fixture):
    def test_independent_ranking_units_top_n_ties_and_caps(self):
        branch = self.root / "測定"
        branch.mkdir()
        names = [f"測定/é{i:03}.txt" for i in range(115)]
        for name in names:
            (self.root / name).touch()
        for n in (10, 25, 100):
            for basis, unit in (
                ("absolute", "utf8_bytes"),
                ("relative", "codepoints"),
                ("relative", "utf16_units"),
                ("relative", "filesystem_bytes"),
            ):
                spec = dict(limit=n, unit=unit, basis=basis)
                result = scan(self.request(options={"path_statistics": spec}))
                stats = result["extensions"]["path_statistics"]
                self.assertNotIn("compatibility", result["extensions"])
                self.assertEqual([v["path"] for v in stats["groups"]["file"]], names[:n])
                text = str(self.root / names[0]) if basis == "absolute" else os.path.normpath(names[0])
                expected = {
                    "codepoints": len(text),
                    "utf8_bytes": len(text.encode()),
                    "utf16_units": len(text.encode("utf-16-le")) // 2,
                    "filesystem_bytes": len(os.fsencode(text)),
                }[unit]
                self.assertEqual(stats["groups"]["file"][0]["length"], expected)
                self.assertEqual(len(stats["groups"]["directory"]), 1)
                self.assertEqual(stats["counts"]["component"], 116)
        reduced = scan(self.request(max_path_bytes=128, options={"path_statistics": spec}))[
            "extensions"
        ]["path_statistics"]
        self.assertTrue(reduced["byte_capped"]["file"])
        self.assertLess(len(reduced["groups"]["file"]), n)

    def test_targeted_collection_selects_late_matches_without_output(self):
        for name in ("one.bin", "two.bin", "three.txt"):
            path = self.root / name
            path.write_bytes(name.encode())
            when = datetime(
                2024 if name.endswith("bin") else 2018, 6, 15, 12, tzinfo=timezone.utc
            ).timestamp()
            os.utime(path, (when, when))
        result = scan(self.request(distribution=True))
        for mode, group in (
            ("Modification month", "2018-06"),
            ("Modification year", "2018"),
            ("File type", ".txt"),
        ):
            target = dict(
                mode=mode, group=group, criteria=result["criteria"], histogram=result["histogram"]
            )
            data = scan(self.request(options={"inspect_files": target}))
            evidence = data["extensions"]["inspection"]
            self.assertEqual(evidence["matches"], 1)
            self.assertEqual(Path(evidence["rows"][0][0]).name, "three.txt")
            self.assertTrue(evidence["rows"][0][2].endswith("Z"))
            self.assertTrue(group_filter(result, mode, group)(evidence["rows"][0]))
            self.assertNotEqual(result["result_id"], data["result_id"])
        self.assertEqual(categories(result, "File type", True), [(".bin", 2, 14), (".txt", 1, 9)])
        self.assertEqual(sum(n for _, n, _ in categories(result, "Modification year", True)), 3)
        self.assertEqual(set(self.base.iterdir()), {self.root})
        with self.assertRaises(PermissionError):
            scan(
                replace(
                    self.request(options={"inspect_files": {}}),
                    policy=replace(self.policy, identifiers=False),
                )
            )

    def test_inventory_reuse_with_basic_export(self):
        from diranalyser_core.cli import wait_job
        from diranalyser_core.fileview import retained_rows

        path = self.root / "fixture.bin"
        path.write_bytes(b"fixture")
        database = self.base / "session.sqlite"
        result, _ = wait_job(
            self.request(
                sink={
                    "inventory": str(database),
                    "listing": str(self.base / "basic.csv"),
                    "basic": True,
                    "absolute_paths": True,
                }
            ),
            quiet=True,
        )
        rows = list(retained_rows(result, self.policy))
        self.assertEqual(rows[0][:2], (str(path), 7))
        self.assertTrue(rows[0][2].endswith("Z"))
        self.assertEqual((self.base / "basic.csv").read_text().splitlines()[0], "File,Size")
        self.assertEqual(list(retained_rows(result, replace(self.policy, inventory=False)))[0][2], "")
        result["inventory_receipt"]["revision"] += 1
        with self.assertRaisesRegex(ValueError, "provenance"):
            list(retained_rows(result, self.policy))

    def test_focus_limit_counts_and_inclusive_local_date_filter(self):
        for i in range(1003):
            (self.root / str(i)).touch()
        result = scan(self.request(options={"inspect_files": {}}))
        found = result["extensions"]["inspection"]
        self.assertEqual((len(found["rows"]), found["matches"]), (1000, 1003))
        local_date = datetime.now().astimezone().date()
        self.assertEqual(
            len(list(filtered(found["rows"], modified_since=local_date, modified_until=local_date))),
            1000,
        )
        self.assertEqual(list(filtered(found["rows"], modified_until=date(2000, 1, 1))), [])


class Ownership(Fixture):
    @staticmethod
    def descriptor(path, st, kind):
        return dict(
            provider="fixture",
            status="AVAILABLE",
            owner=st.st_uid,
            group=401,
            mode=0o640,
            access_acl=[dict(tag="user", id=399, rwx=4)],
            default_acl=[],
            default_status="NOT_APPLICABLE",
        )

    def observed(self):
        class Provider:
            def lookup(self, kind, identifier):
                if kind == "group":
                    return {"status": "UNKNOWN", "account_type": "group"}
                if identifier == 310:
                    return {
                        "status": "DISABLED",
                        "account_type": "user",
                        "disabled": True,
                        "expired": True,
                    }
                return {"status": "NOT_FOUND_IN_SCOPE"}

        req = self.request(acl=True, identity=True, directory_service=True, options={"acl_scope": "all"})
        p = Permissions(req, Provider())
        with (
            patch("diranalyser_core.permissions.native_descriptor", side_effect=self.descriptor),
            patch("diranalyser_core.permissions.resolve_identifier", side_effect=KeyError),
        ):
            for name, owner, kind, n in (
                (".", 310, "directory", 0),
                ("a", 310, "file", 123),
                ("b", 320, "file", 17),
            ):
                p.observe(name, name, SimpleNamespace(st_uid=owner, st_size=n), kind)
        p.leave(".", 140, True)
        return p.result()

    def test_roles_scopes_cache_and_independent_flags(self):
        data = self.observed()
        owners = {r["id"]: r for r in data["ownership"]["owner"]}
        self.assertEqual(set(owners), {310, 320})
        self.assertEqual(
            (owners[310]["directories"], owners[310]["files"], owners[310]["logical_bytes"]), (1, 1, 123)
        )
        self.assertEqual(data["ownership"]["group"][0]["logical_bytes"], 140)
        for state in ("disabled", "expired"):
            self.assertEqual(data["owner_impacts"][state], dict(objects=2, logical_bytes=123))
        self.assertIn(["user", 399, 3], data["principal_observation_counts"])
        self.assertEqual(data["additional_principal_lookups"], 4)
        self.assertEqual(data["effective_access"], "UNKNOWN")
        self.assertEqual(data["details"][1]["descriptor"]["mode"], 0o640)
        self.assertEqual(owners[320]["identity"]["enrichment"], "NOT_FOUND_IN_SCOPE")

    def test_projections_and_saved_evidence_restrictions(self):
        result = scan(self.request(acl=True, identity=False))
        result["extensions"]["permissions"] = self.observed()
        result["features"]["identity"] = True
        views = {
            name: report_view(result, profile=name, policy=self.policy)
            for name in ("technical", "standard", "executive", "performance")
        }
        tech = views["technical"]
        self.assertTrue(tech["identity_evidence"] and tech["native_permissions"])
        self.assertEqual(tech["principal_summaries"][0]["identifier"], "310")
        self.assertTrue(views["standard"]["principal_summaries"])
        self.assertFalse(views["executive"]["principal_summaries"])
        self.assertEqual(
            views["executive"]["additional_findings"]["identity_owned_expired_logical_bytes"], 123
        )
        self.assertNotIn("399", str(views["performance"]["permission_work"]))
        self.assertEqual(views["performance"]["permission_work"]["additional_principal_lookups"], 4)
        path = self.base / "technical.json"
        path.write_text(json.dumps(tech))
        self.assertTrue(load_view(path, self.policy)["identity_evidence"])
        limited = replace(self.policy, inventory=False, identity=False)
        for view in (load_view(path, limited), report_view(result, profile="technical", policy=limited)):
            self.assertFalse(
                view["native_permissions"] or view["identity_evidence"] or view["principal_summaries"]
            )
            self.assertIn("restricted", view["permission_detail_status"])
            self.assertNotIn("identity_owned_expired_objects", view["additional_findings"])

    def test_principal_and_descriptor_caps_disclose_omissions(self):
        p = Permissions(
            self.request(acl=True, identity=False, options={"acl_scope": "all", "permission_limit": 256})
        )
        with patch("diranalyser_core.permissions.native_descriptor", side_effect=self.descriptor):
            for i in range(300):
                p.observe(str(i), str(i), SimpleNamespace(st_uid=10000 + i, st_size=7), "file")
        data = p.result()
        self.assertEqual(data["objects_checked"], 300)
        self.assertEqual(data["owner_count_retained"], 256)
        self.assertEqual(data["unattributed_objects"]["owner"], 44)
        self.assertEqual(data["ownership"]["group"][0]["logical_bytes"], 2100)
        self.assertEqual(len(data["details"]), 128)

    def test_resolver_policy_failure_and_raw_identifiers(self):
        self.assertTrue(Policy.administration().identity)
        self.assertFalse(from_dict({"schema_version": 1, "identity": False}).identity)
        with (
            patch("diranalyser_core.permissions.native_descriptor", side_effect=self.descriptor),
            patch("diranalyser_core.permissions.resolve_identifier") as resolve,
        ):
            p = Permissions(self.request(acl=True, identity=False))
            p.observe(".", ".", SimpleNamespace(st_uid=310, st_size=0), "directory")
            resolve.assert_not_called()
            self.assertEqual(p.result()["ownership"]["owner"][0]["id"], 310)
            resolve.side_effect = OSError
            p = Permissions(self.request(identity=True, acl=True, directory_service=True))
            p.observe(".", ".", SimpleNamespace(st_uid=310, st_size=0), "directory")
            for obs in p.result()["accounts"]:
                self.assertEqual(obs["resolution"], "PROVIDER_UNAVAILABLE")
                self.assertEqual(obs["enrichment"], "PROVIDER_UNAVAILABLE")


class Desktop(Fixture):
    @classmethod
    def setUpClass(cls):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from diranalyser_core import gui

        cls.gui = gui
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])

    def setUp(self):
        super().setUp()
        (self.root / "sub").mkdir()
        for i in range(32):
            (self.root / "sub" / f"item-{i:02}.bin").write_bytes(b"abc")
        (self.root / "direct.txt").write_bytes(b"one")
        (self.root / "sub" / "nested").mkdir()
        (self.root / "sub" / "nested" / "leaf.dat").write_bytes(b"nested")
        cfg = Settings(self.base)
        cfg.values["output_directory"] = str(self.base)
        cfg.values["analysis_scope"] = "normal"
        self.w = self.gui.Window(self.policy, cfg, str(self.root))
        self.addCleanup(self.w.close)

    def wait(self, done=None):
        until = time.monotonic() + 15
        while not (done() if done else self.w.job is None):
            self.app.processEvents()
            self.assertLess(time.monotonic(), until)
            time.sleep(0.005)
        self.app.processEvents()

    def test_combined_scan_reuse_and_retained_observation(self):
        w = self.w
        w.tabs.setCurrentIndex(1)
        w.find_view.setCurrentText("Longest file paths")
        w.start_root()
        self.wait()
        first = w.last
        self.assertEqual(w.find_table.rowCount(), 25)
        self.assertIn("Longest file paths", w.analysis_selection)
        w.find_view.setCurrentText("Modification month")
        self.assertIs(w.last, first)
        w.analyse()
        self.wait()
        combined = w.last
        self.assertTrue(combined["histogram"])
        self.assertIn("path_statistics", combined["extensions"])
        self.assertNotIn("permissions", combined["extensions"])
        w.find_view.setCurrentText("Longest file paths")
        w.rank_limit.setValue(10)
        with patch.object(w, "run", side_effect=AssertionError("unexpected collection")):
            w.analyse()
            self.assertEqual(w.find_table.rowCount(), 10)
        w.rank_limit.setValue(100)
        self.assertIn("larger ranking", w.find_note.text())
        w.find_view.setCurrentText("Compatibility")
        w.compat_profile.setCurrentText("custom")
        with patch.object(w, "run", side_effect=AssertionError("invalid request launched")):
            w.analyse()
        self.assertIs(w.last, combined)
        self.assertIn("prior observation", w.state_text.text())
        w.compat_profile.setCurrentText("ext4")
        w.address.setText(str(self.root / "missing"))
        w.start_root()
        self.wait()
        self.assertIs(w.last, combined)
        self.assertEqual(w.session.report_result(".")["result_id"], combined["result_id"])
        self.assertIn(str(self.root), w.state_text.text())
        self.assertIn(combined["result_id"], w.preflight.text())
        w.analysis_selection.clear()
        w.find_view.setCurrentText("Observation")
        w.address.setText(str(self.root))
        w.start_root()
        self.wait()
        self.assertFalse(w.last["histogram"])
        self.assertNotIn("path_statistics", w.last["extensions"])

    def test_extended_listing_scopes_copy_and_no_rescan(self):
        w = self.w
        w.list_files.setChecked(True)
        w.timestamps.setChecked(True)
        w.output_approvals.add(self.base.resolve())
        w.start_root()
        self.wait()
        self.assertTrue(w.last["listing_extended"])
        with patch.object(w, "run", side_effect=AssertionError("unexpected scan")):
            dialog = self.gui.FileDialog(w, w.last, self.root / "sub", True, False)
            self.addCleanup(dialog.close)
            self.wait(lambda: dialog.worker is None)
            self.assertEqual(len(dialog.shown), 32)
            cell = dialog.table.item(0, 4)
            self.assertRegex(cell.text(), r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
            self.assertIn("UTC", cell.toolTip())
            self.assertTrue(dialog.shown[0][2].endswith("Z"))
            dialog.scope.setCurrentIndex(1)
            self.wait(lambda: dialog.worker is None)
            self.assertEqual(len(dialog.shown), 33)
            dialog.scope.setCurrentIndex(2)
            self.wait(lambda: dialog.worker is None)
            self.assertEqual(len(dialog.shown), 34)
            self.assertEqual(dialog.heading.text(), str(self.root))
            with patch.object(w, "open_directory") as open_source:
                next(
                    b
                    for b in dialog.findChildren(self.gui.W.QPushButton)
                    if b.text() == "Open Source Directory"
                ).click()
                open_source.assert_called_once_with(self.root)
            menu = self.gui.W.QMenu()
            target = self.root / "sub" / "item-01.bin"
            w.path_actions(menu, target, False)
            actions = {a.text(): a for a in menu.actions()}
            actions["Copy File Path"].trigger()
            self.assertEqual(self.app.clipboard().text(), str(target))
            with patch.object(w, "open_directory") as launch:
                actions["Open Containing Directory"].trigger()
                launch.assert_called_once_with(target.parent)
            self.assertEqual(len(list(self.base.glob("*.csv"))), 1)

    def test_custom_editor_and_unavailable_attempts(self):
        w = self.w
        w.start_root()
        self.wait()
        original = w.last
        self.gui.C.QTimer.singleShot(0, lambda: self.fill_custom())
        w.edit_custom()
        spec = w.options["options"]["custom_profile"]
        self.assertEqual(spec, {"unit": "utf8_bytes", "max_component": 19})
        for message in ("Worker failed", "Provider unavailable"):
            w.attempt_failed(message)
            self.assertIs(w.last, original)
            self.assertIn(message, w.state_text.text())
        w.options["rate_limit"] = 1
        w.start_root()
        w.cancel_job()
        self.wait()
        self.assertIs(w.last, original)
        self.assertEqual(w.last_attempt["status"], "cancelled")

    def test_distribution_chart_and_targeted_drilldown(self):
        w = self.w
        when = datetime(2017, 6, 10, 12, tzinfo=timezone.utc).timestamp()
        os.utime(self.root / "direct.txt", (when, when))
        w.tabs.setCurrentIndex(1)
        w.find_view.setCurrentText("Modification month")
        w.start_root()
        self.wait()
        old = w.last
        w.dist_metric.setCurrentIndex(1)
        w.dist_period.setCurrentText("Year")
        self.assertEqual(w.find_chart.chart_metric, "Logical size")
        years = [r["key"] for r in w.find_chart.rows]
        self.assertEqual(years, sorted(years))
        self.assertEqual(sum(r["bytes"] for r in w.find_chart.rows), 105)
        self.assertEqual(w.find_table.rowCount(), len(years))
        with (
            patch.object(
                self.gui.W.QMessageBox,
                "question",
                return_value=self.gui.W.QMessageBox.StandardButton.Yes,
            ),
            patch.object(self.gui, "FileDialog") as display,
        ):
            w.finding_detail("2017")
            self.wait()
            self.assertTrue(display.called)
        self.assertIs(w.last, old)
        focused = w.inspection_cache[2]
        self.assertNotEqual(focused["result_id"], old["result_id"])
        detail = focused["extensions"]["inspection"]
        self.assertEqual(detail["matches"], 1)
        self.assertEqual(Path(detail["rows"][0][0]), self.root / "direct.txt")
        self.assertFalse(w.last.get("outputs"))
        with (
            patch.object(self.gui, "FileDialog") as display,
            patch.object(w, "refresh", side_effect=AssertionError("duplicate traversal")),
        ):
            # Reopen a requested category using the same original interval and criteria.
            w.finding_detail("2017")
            self.assertTrue(display.called)

    def test_inactive_regular_files_from_main_scan(self):
        w = self.w
        before = datetime(2010, 5, 10, tzinfo=timezone.utc).timestamp()
        os.utime(self.root / "direct.txt", (before, before))
        w.tabs.setCurrentIndex(1)
        w.find_view.setCurrentText("Inactivity")
        w.age_object.setCurrentText("Regular files")
        w.start_root()
        self.wait()
        self.assertEqual(w.find_table.rowCount(), 1)
        self.assertEqual(w.find_table.item(0, 0).text(), str(self.root / "direct.txt"))
        self.assertEqual(w.last["extensions"]["inspection"]["matches"], 1)
        with patch.object(w, "run", side_effect=AssertionError("unnecessary scan")):
            w.analyse()
        self.assertFalse(w.last.get("outputs"))

    def fill_custom(self):
        dialog = self.app.activeModalWidget()
        dialog.findChildren(self.gui.W.QLineEdit)[0].setText("19")
        next(b for b in dialog.findChildren(self.gui.W.QPushButton) if b.text() == "Apply rules").click()
