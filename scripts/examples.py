"""Regenerate the public examples from a disposable Linux fixture with simulated identities."""

import argparse
import errno
import os
import shutil
import struct
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diranalyser_core.engine import NativeFS
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.settings import Settings
from diranalyser_core.supervisor import ScanJob


class SyntheticProvider:
    label = "Synthetic demonstration provider"

    def __init__(self, options):
        pass

    def lookup(self, kind, identifier):
        info = dict(
            authority="Synthetic demonstration provider",
            queried_at=datetime.now(timezone.utc).isoformat(),
        )
        if kind == "group":
            return dict(info, status="UNKNOWN", account_type="group", disabled=None, expired=None)
        if identifier == 72003:
            return dict(info, status="NOT_FOUND_IN_SCOPE")
        inactive = identifier == 72002
        return dict(
            info,
            status="DISABLED" if inactive else "ENABLED",
            account_type="user",
            disabled=inactive,
            expired=inactive,
        )

    def close(self):
        pass


class FixtureFS(NativeFS):
    def root_stat(self, root):
        from diranalyser_core import permissions, identity

        native = permissions.native_descriptor

        def descriptor(path, st, kind):
            value = native(path, st, kind)
            # Preserve the kernel's mode, ACL tags, masks and permissions.
            # Substitute public fixture identities before any aggregation or serialization.
            if "owner" in value:
                marker = Path(path).name
                value["owner"] = (
                    72002 if "archive" in marker else 72003 if "unknown" in marker else 72001
                )
                value["group"] = 73002 if "archive" in marker else 73001
                for row in value["access_acl"] + value["default_acl"]:
                    if row["id"] is not None:
                        row["id"] = 72002 if row["tag"] == "user" else 73002
            return value

        def resolve(kind, identifier):
            if identifier == 72003:
                raise KeyError
            return {
                72001: "Fixture curator",
                72002: "Fixture former curator",
                73001: "Fixture researchers",
                73002: "Fixture archive team",
            }[identifier]

        permissions.native_descriptor = descriptor
        permissions.resolve_identifier = resolve
        identity.ActiveDirectory = SyntheticProvider
        return super().root_stat(root)

    def volume(self, root):
        return {"total": 1_000_000_000, "free": 400_000_000, "used": 600_000_000}


class PartialFixtureFS(NativeFS):
    def open(self, frame, *args):
        if frame.rel == "Restricted":
            raise OSError(errno.EACCES, "Synthetic directory access denied")
        return super().open(frame, *args)


def generate(dest, *, screenshots_only=False):
    from diranalyser_core.bundle import export_bundle
    from diranalyser_core.reports import verify_evidence
    from diranalyser_core.session import Session
    from diranalyser_core import gui
    from diranalyser_core.findings import group_filter

    # Capture the widgets at native high-DPI resolution. Qt rasterizes the text
    # and controls directly at this density before saving the lossless PNGs.
    os.environ.setdefault("QT_SCALE_FACTOR", "2")
    app = gui.W.QApplication.instance() or gui.W.QApplication([])
    app.setStyle("Fusion")
    app.setStyleSheet(gui.STYLE)
    with tempfile.TemporaryDirectory(prefix="synthetic-survey-") as td:
        base = Path(td)
        root = base / "Synthetic provider survey"
        root.mkdir()
        entries = [
            (1, 7, 0xFFFFFFFF),
            (2, 7, os.geteuid()),
            (4, 5, 0xFFFFFFFF),
            (16, 5, 0xFFFFFFFF),
            (32, 0, 0xFFFFFFFF),
        ]
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
        for key in ("access", "default"):
            os.setxattr(root, "system.posix_acl_" + key, acl)
        for idx in range(42):
            name = ("archive", "active", "unknown")[idx % 3]
            branch = root / {"archive": "Archive", "active": "Fieldwork", "unknown": "Reference"}[name]
            branch.mkdir(exist_ok=True)
            file = branch / f"{name}-measurement-{idx:02d}.dat"
            with file.open("wb") as stream:
                stream.truncate(2000 * (idx + 1))
            when = datetime(
                2017 if name == "archive" else 2024, idx % 12 + 1, 1, 12, tzinfo=timezone.utc
            ).timestamp()
            os.utime(file, (when, when))
        (root / "notes.txt").write_text("Synthetic field notes\n")
        os.utime(root / "Archive", (1483228800, 1483228800))
        policy = Policy.personal()
        settings = Settings(base)
        settings.values.update(output_directory=str(base), bundle_listing=False, permission_page_size=10)
        listing = base / "inspection.csv"
        request = ScanRequest(
            str(root),
            policy=policy,
            largest_files=25,
            distribution=True,
            inactive="5y",
            compatibility="custom",
            projected_root="/Survey",
            acl=True,
            identity=True,
            directory_service=True,
            options={
                "custom_profile": {"max_component": 22, "unit": "utf8_bytes"},
                "acl_scope": "all",
                "ldap_host": "fixture.invalid",
                "ldap_base": "dc=fixture,dc=invalid",
                "path_statistics": {"limit": 25, "unit": "codepoints", "basis": "relative"},
            },
            sink={"listing": str(listing), "absolute_paths": True, "basic": True, "extended": True},
        )
        job = ScanJob(request, fs=FixtureFS()).start()
        while (result := job.poll()) is None:
            time.sleep(0.02)
        assert result["coverage"] == "complete" and result["summary"]["files"] == 43
        if not screenshots_only:
            manifest = export_bundle(
                result,
                base,
                policy=policy,
                preferences=settings.values,
                identified=True,
                moment=datetime.now(timezone.utc),
            )
            if not verify_evidence(manifest):
                raise ValueError("Synthetic example bundle failed verification")
            for path in manifest.parent.iterdir():
                shutil.copyfile(path, dest / path.name)
        win = gui.Window(policy, settings, str(root))
        win.session = Session(request)
        assert win.session.integrate(result)
        win.last = result
        win.analysis_selection.update(
            ("Largest files", "Inactivity", "Longest file paths", "Modification month", "Compatibility")
        )
        win.options["options"] = {"custom_profile": request.options["custom_profile"]}
        win.keep_acl.setChecked(True)
        win.acl_scope.setCurrentText("all")
        win.os_identity.setChecked(True)
        win.compat_profile.setCurrentText("custom")
        win.project_root.setText("/Survey")
        win.resize(1330, 850)
        win.show()
        win.redraw()

        def grab(widget, name):
            app.processEvents()
            screenshot = widget.grab()
            assert screenshot.save(str(dest / (name + ".png")), "PNG")

        def modal(action, name, size=None):
            def capture():
                dialog = app.activeModalWidget()
                if size:
                    dialog.resize(*size)
                grab(dialog, name)
                dialog.reject()

            gui.C.QTimer.singleShot(100, capture)
            action()

        win.tabs.setCurrentIndex(1)
        win.analysis_scope.setCurrentIndex(win.analysis_scope.findData("normal"))
        win.find_view.setCurrentText("Longest file paths")
        grab(win, "paths")
        modal(win.select_analyses, "findings")
        win.find_view.setCurrentText("Compatibility")
        modal(win.edit_custom, "custom")

        def files(name, pred=None, title="Complete extended file listing"):
            dialog = gui.FileDialog(win, result, root, False, False, pred, title)
            dialog.resize(1260, 570)
            dialog.show()
            while dialog.worker:
                app.processEvents()
                time.sleep(0.005)
            grab(dialog, name)
            dialog.reject()

        files("listing")
        files(
            "distribution",
            group_filter(result, "Modification month", "2024-02"),
            "Modification month · February 2024",
        )
        win.find_view.setCurrentText("Permissions and identity")
        for name in ("Owners", "Groups", "Account status"):
            win.permission_view.setCurrentText(name)
            grab(win, name.lower().replace(" ", "-"))
        win.permission_view.setCurrentText("Permissions")
        grab(win, "permission-table")
        from diranalyser_core.permission_display import layout

        defaults = layout("posix", "Permissions")[1]
        settings.values["permission_columns"] = {"posix/Permissions": [*defaults, "UID", "GID"]}
        win.show_findings()
        grab(win, "permission-identifiers")
        settings.values["permission_columns"] = {}
        win.show_findings()
        modal(lambda: win.finding_detail("."), "permissions")
        win.close()

        lifecycle = base / "Synthetic lifecycle"
        for folder in ("Active/Nested", "Archive/Nested", "Empty", "Restricted"):
            (lifecycle / folder).mkdir(parents=True)
        for branch, changed, length in (
            ("Active", 1717243200, 3_790_000),
            ("Archive", 1559390400, 180_000),
        ):
            file = lifecycle / branch / "Nested" / "sample.bin"
            with file.open("wb") as stream:
                stream.truncate(length)
            os.utime(file, (changed, changed))
        for folder in lifecycle.glob("**/*"):
            if folder.is_dir():
                os.utime(folder, (1451649600, 1451649600))
        (lifecycle / "overview.txt").write_text("Synthetic direct file\n")
        lifecycle_request = ScanRequest(str(lifecycle), policy=policy)
        job = ScanJob(lifecycle_request, fs=PartialFixtureFS()).start()
        while (result := job.poll()) is None:
            time.sleep(0.02)
        assert result["coverage"] == "partial" and result["summary"]["files"] == 3
        assert result["summary"]["direct_file_coverage"] == "complete"
        win = gui.Window(policy, settings, str(lifecycle))
        win.session = Session(lifecycle_request)
        assert win.session.integrate(result)
        win.last = win.last_attempt = result
        win.resize(1330, 850)
        win.show()
        win.redraw()
        grab(win, "storage")
        win.tabs.setCurrentIndex(1)
        win.analysis_scope.setCurrentIndex(win.analysis_scope.findData("first-level"))
        win.find_view.setCurrentText("Directory modification times")
        win.lifecycle_fields = (
            "path",
            "logical_bytes",
            "newest_mtime_ns",
            "newest_birth_ns",
            "coverage",
            "directory_mtime_ns",
        )
        win.show_findings()
        assert win.find_table.rowCount() == 4
        grab(win, "lifecycle")
        modal(win.error_details, "error-details", (780, 575))
        win.current_analysis_export()
        win.exp_profile.setCurrentText("Standard Report")
        win.fmt.setCurrentText("pdf")
        win.resize(1330, 1050)
        grab(win, "reports")
        win.close()

        comparison_root = base / "Synthetic comparison"
        for branch in ("Survey A", "Archive/Survey B", "Survey C"):
            path = comparison_root / branch
            path.mkdir(parents=True)
            for index in range(10):
                content = f"Synthetic measurement {index:02d}\n"
                if branch == "Survey C" and index == 9:
                    content += "Revised measurement\n"
                (path / f"sample-{index:02d}.dat").write_text(content, encoding="ascii")
        win = gui.Window(policy, settings, str(comparison_root))
        win.resize(1330, 850)
        win.show()
        win.tabs.setCurrentIndex(win.comparison_index)
        tab = win.comparison_tab

        def compare():
            tab.start()
            deadline = time.monotonic() + 30
            while win.job:
                app.processEvents()
                if time.monotonic() >= deadline:
                    raise TimeoutError("Synthetic comparison capture timed out")
                time.sleep(0.01)
            assert tab.comparison and tab.comparison["coverage"]["complete"]

        compare()
        for row in (0, 1):
            tab.tree.expand(tab.model.index(row, 0))
        grab(win, "comparison-files")
        tab.kind.setCurrentText("Directories")
        compare()
        win.resize(1330, 1000)
        for row in range(tab.model.rowCount()):
            tab.tree.expand(tab.model.index(row, 0))
        tab.tree.setCurrentIndex(tab.model.index(1, 0))
        tab.detail_toggle.setChecked(True)
        assert "Modified" in tab.details.toPlainText()
        grab(win, "comparison-directories")
        tab.use_in_reports()
        win.exp_profile.setCurrentText("Standard Report")
        win.fmt.setCurrentText("pdf")
        win.resize(1330, 1050)
        grab(win, "comparison-report")
        win.resize(1330, 850)
        win.tabs.setCurrentIndex(win.comparison_index)
        tab.detail_toggle.setChecked(False)
        tab.strict.setChecked(True)
        tab.indicators["sha256"].setChecked(True)
        compare()
        assert tab.comparison["matches"][0]["verification"] == "Checksum-verified match"
        tab.tree.expand(tab.model.index(0, 0))
        grab(win, "comparison-strict")
        win.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="Existing empty staging directory")
    parser.add_argument("--screenshots-only", action="store_true", help="Skip the sample report bundle")
    args = parser.parse_args()
    destination = args.destination
    if not destination.is_dir() or any(destination.iterdir()):
        parser.error("Use an empty staging directory")
    generate(destination, screenshots_only=args.screenshots_only)
