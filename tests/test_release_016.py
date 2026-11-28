"""Permission ranking, collection scope, policy and portable presentation regressions."""

import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from diranalyser_core.bundle import export_bundle
from diranalyser_core.cli import make_request, parser
from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest
from diranalyser_core.permissions import Permissions
from diranalyser_core.policy import Policy
from diranalyser_core.report_renderer import permission_sections
from diranalyser_core.reports import load_view, report_view, verify_evidence
from diranalyser_core.session import Session
from diranalyser_core.settings import Settings, validate


class Survey:
    """Stable traversal order with the large branches and target principals last."""

    def __init__(self):
        self.opened = []
        self.reads = 0

    @staticmethod
    def entry(name, mode, uid, gid, size=0):
        item = SimpleNamespace(
            st_mode=mode, st_uid=uid, st_gid=gid, st_size=size, st_dev=1, st_mtime_ns=1
        )
        return SimpleNamespace(name=name, item=item)

    def root_stat(self, root):
        return self.entry(".", stat.S_IFDIR, 99, 20).item

    def volume(self, root):
        return None

    def open(self, frame, absolute, parent, name, st):
        self.opened.append(frame.rel)
        if frame.rel == ".":
            return (self.entry(f"d{i:03}", stat.S_IFDIR, 20000 + i, 30000 + i) for i in range(300))
        if frame.rel == "d299":
            return iter(
                (
                    self.entry("nested", stat.S_IFDIR, 99, 20),
                    self.entry("part", stat.S_IFREG, 20299, 30299, 2000),
                )
            )
        size = 3000 if frame.rel.endswith("nested") else 2000 if frame.rel == "d298" else 1
        return iter((self.entry("data", stat.S_IFREG, 15, 20, size),))

    def metadata(self, entry):
        self.reads += 1
        return entry.item

    def close(self, frame):
        if frame.iterator is not None:
            close = getattr(frame.iterator, "close", None)
            if close:
                close()

    @staticmethod
    def descriptor(path, st, kind):
        named = [{"tag": "user", "id": 20299, "rwx": 4}] if st.st_uid == 20298 else []
        return dict(
            provider="posix",
            status="AVAILABLE",
            owner=st.st_uid,
            group=st.st_gid,
            mode=0o750,
            access_acl=named,
            default_acl=[],
            default_status="NOT_APPLICABLE",
        )


class PermissionRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "Synthetic"
        self.root.mkdir()
        self.policy = Policy.personal()

    def collect(self, scope="directories", filters=None, **options):
        fs = Survey()
        req = ScanRequest(
            str(self.root),
            policy=self.policy,
            acl=True,
            identity=False,
            options={
                "acl_scope": scope,
                "permission_filters": filters or {},
                "permission_limit": 4,
                **options,
            },
        )
        with patch(
            "diranalyser_core.permissions.native_descriptor", side_effect=fs.descriptor
        ) as native:
            result = scan(req, fs=fs)
        checks = {"directories": 302, "files": 301, "all": 603}
        self.assertEqual(native.call_count, checks[scope])
        self.assertEqual(fs.reads, 602)
        self.assertEqual(len(fs.opened), len(set(fs.opened)))
        self.assertEqual(result["coverage"], "complete")
        return req, result, result["extensions"]["permissions"]

    def test_largest_recursive_and_individual_with_stable_ties(self):
        _, result, perms = self.collect()
        rows = [(row["path"], row["logical_bytes"]) for row in perms["details"]]
        self.assertEqual(
            rows,
            [
                (".", result["summary"]["logical_bytes"]),
                ("d299", 5000),
                ("d299/nested", 3000),
                ("d298", 2000),
                ("d000", 1),
            ],
        )
        counts = perms["selection"]["objects"]["directory"]
        self.assertEqual((counts["checked"], counts["matching"], counts["retained"]), (301, 301, 4))
        self.assertEqual((counts["omitted_limit"], counts["omitted_bytes"]), (297, 0))
        _, _, full = self.collect(permission_limit=1000)
        self.assertEqual(len(full["details"]), 302)
        self.assertEqual(full["selection"]["objects"]["directory"]["omitted_limit"], 0)
        for scope, expected in (("files", 4), ("all", 2)):
            _, _, perms = self.collect(scope)
            files = [row for row in perms["details"] if row["kind"] == "file"]
            self.assertEqual(len(files), expected)
            self.assertEqual(
                [(r["path"], r["logical_bytes"]) for r in files[:2]],
                [("d299/nested/data", 3000), ("d298/data", 2000)],
            )

    def test_filters_across_scope_after_owner_and_group_caps(self):
        for filters, path in (
            ({"owner": "UID 20299"}, "d299"),
            ({"group": "GID 30299"}, "d299"),
            ({"principal": "UID 20299", "native": "0750"}, "d299"),
            ({"acl_principal": "UID 20299", "native": "acl-present"}, "d298"),
        ):
            with self.subTest(filters=filters):
                _, _, p = self.collect(filters=filters, permission_limit=2)
                directory = p["selection"]["objects"]["directory"]
                self.assertEqual(directory["matching"], 2 if "principal" in filters else 1)
                self.assertEqual(p["details"][0]["path"], path)
                self.assertGreater(p["unattributed_objects"]["owner"], 0)
        _, _, p = self.collect(filters={"minimum_bytes": 2500})
        self.assertEqual([r["path"] for r in p["details"]], [".", "d299", "d299/nested"])

    def test_late_status_and_unknown_with_synthetic_provider(self):
        class Provider:
            def lookup(self, role, identifier):
                return (
                    {"status": "DISABLED", "disabled": True, "expired": True}
                    if identifier == 23
                    else {"status": "ENABLED", "disabled": False, "expired": False}
                )

        def resolve(role, identifier):
            if identifier == 23:
                raise KeyError
            return "fictional"

        for state in ("unresolved", "disabled", "expired"):
            for budget in (2, 128):
                request = ScanRequest(
                    str(self.root),
                    policy=self.policy,
                    acl=True,
                    identity=True,
                    directory_service=True,
                    options={"permission_filters": {"account_status": state}, "identity_budget": budget},
                )
                collector = Permissions(request, Provider())
                with (
                    patch("diranalyser_core.permissions.native_descriptor", Survey.descriptor),
                    patch("diranalyser_core.permissions.resolve_identifier", side_effect=resolve),
                ):
                    for i in range(130):
                        path = f"d{i}"
                        item = Survey.entry(path, stat.S_IFDIR, 23 if i == 129 else 11, 20).item
                        collector.observe(path, path, item, "directory")
                        collector.leave(path, i, True)
                selection = collector.result()["selection"]["objects"]["directory"]
                self.assertEqual(selection["matching"], int(budget == 128))
                self.assertEqual(selection["unknown"], int(budget == 2))

    def test_byte_omissions_policy_and_quick_scan(self):
        _, _, p = self.collect("all", permission_detail_bytes=1024)
        selection = p["selection"]["objects"]["directory"]
        self.assertGreater(selection["omitted_bytes"], 0)
        self.assertEqual(
            selection["matching"],
            sum(selection[k] for k in ("retained", "omitted_limit", "omitted_bytes")),
        )
        paths = [r["path"] for r in p["details"] if r["kind"] == "directory" and r["path"] != "."]
        self.assertEqual(paths, ["d299", "d299/nested", "d298", "d000"][: len(paths)])
        with self.assertRaises(PermissionError):
            ScanRequest(
                str(self.root),
                acl=True,
                policy=replace(self.policy, identifiers=False),
                options={"permission_filters": {"owner": "UID 20299"}},
            )
        with self.assertRaises(PermissionError):
            ScanRequest(
                str(self.root),
                acl=True,
                policy=replace(self.policy, enrichment=False),
                options={"permission_filters": {"account_status": "disabled"}},
            )
        with patch("diranalyser_core.permissions.Permissions", side_effect=AssertionError):
            result = scan(ScanRequest(str(self.root)), fs=Survey())
        self.assertNotIn("permissions", result["extensions"])

    def test_settings_cli_report_integrity_and_policy_redaction(self):
        cfg = Settings(self.base)
        cfg.values.update(
            permission_limit=12,
            permission_page_size=3,
            permission_detail_bytes=4096,
            permission_minimum="1.5",
            permission_size_unit="KiB",
        )
        cfg.save()
        cfg.reload()
        args = parser().parse_args(
            ["scan", str(self.root), "--acl", "--no-identity", "--permission-owner", "UID 20299"]
        )
        req = make_request(args, self.policy, cfg)
        self.assertEqual(req.options["permission_limit"], 12)
        self.assertEqual(req.options["permission_filters"]["minimum_bytes"], 1536)
        with self.assertRaises(ValueError):
            validate({"permission_page_size": 1001})
        _, result, p = self.collect(filters={"owner": "UID 20299"})
        tech = report_view(result, policy=self.policy, profile="technical")
        exe = report_view(result, policy=self.policy, profile="executive")
        self.assertEqual(exe["permission_selection"]["filters"]["owner"], "restricted")
        self.assertNotIn("permission_matches", exe)
        self.assertEqual(tech["permission_selection"]["objects"], p["selection"]["objects"])
        self.assertEqual(tech["permission_matches"][0]["logical_bytes"], 5000)
        self.assertIn("d299", str(list(permission_sections(tech))))
        saved = self.base / "tech.json"
        saved.write_text(json.dumps(tech), encoding="utf-8")
        restricted = load_view(saved, replace(self.policy, inventory=False))
        self.assertNotIn("permission_matches", restricted)
        self.assertEqual(restricted["permission_selection"]["filters"]["owner"], "restricted")
        self.assertNotIn(
            "permission_selection", report_view(result, policy=self.policy, profile="performance")
        )
        with patch("diranalyser_core.engine.scan", side_effect=AssertionError):
            manifest = export_bundle(
                result,
                self.base,
                policy=self.policy,
                preferences=cfg.values,
                identified=True,
                all_reports=True,
                moment=datetime.now(timezone.utc),
            )
        self.assertTrue(verify_evidence(manifest))

    def test_qt_filter_dialog_paging_and_settings_without_rescan(self):
        from diranalyser_core import gui

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = gui.W.QApplication.instance() or gui.W.QApplication([])
        req, result, _ = self.collect()
        cfg = Settings(self.base)
        win = gui.Window(self.policy, cfg, str(self.root))
        self.addCleanup(win.close)
        win.session = Session(req)
        self.assertTrue(win.session.integrate(result))
        win.last = result
        win.tabs.setCurrentIndex(1)
        win.find_view.setCurrentText("Permissions and identity")
        self.assertEqual(win.find_table.item(0, 0).text(), "d299")
        self.assertNotIn(
            ".", [win.find_table.item(i, 0).text() for i in range(win.find_table.rowCount())]
        )

        def edit(dialog):
            form = dialog.findChild(gui.W.QFormLayout)
            for i in range(form.rowCount()):
                caption = form.itemAt(i, gui.W.QFormLayout.ItemRole.LabelRole)
                field = form.itemAt(i, gui.W.QFormLayout.ItemRole.FieldRole)
                if caption and field and isinstance(caption.widget(), gui.W.QLabel):
                    text = caption.widget().text()
                    if text.startswith("Owning user"):
                        field.widget().setText("UID 20299")
                    elif text == "Results per page":
                        field.widget().setValue(2)
                    elif text.startswith("Maximum retained results"):
                        field.widget().setValue(4)
            next(b for b in dialog.findChildren(gui.W.QPushButton) if b.text() == "Apply").click()
            return 1

        with (
            patch.object(win, "run", side_effect=AssertionError),
            patch.object(gui.W.QDialog, "exec", edit),
        ):
            win.permission_options_button.click()
            self.assertIn("Selection changed", win.find_note.text())
            self.assertEqual(win.find_table.rowCount(), 2)
            win.permission_next.click()
            self.assertEqual(win.find_table.item(0, 0).text(), "d298")
            win.sort_permission_page(0)
            self.assertEqual(win.find_table.item(0, 0).text(), "d000")
            win.settings_action("save")
            app.processEvents()
        self.assertEqual(Settings(self.base).values["permission_page_size"], 2)
        with patch.object(win, "run") as start:
            win.analyse()
        request = start.call_args.args[0]
        self.assertEqual(request.options["permission_filters"]["owner"], "UID 20299")
        self.assertNotIn("permission_page_size", request.options)
