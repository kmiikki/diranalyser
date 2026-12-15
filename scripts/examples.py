"""Regenerate the public examples from a disposable Linux fixture with simulated identities."""

import argparse
import errno
import hashlib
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


def generate(dest, *, screenshots_only=False, reports_only=False):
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
            public_scope = "/Synthetic examples/Provider survey"
            public_result = dict(result, root=public_scope, source_scopes=[public_scope])
            manifest = export_bundle(
                public_result,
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
        if reports_only:
            return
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


def build_search_example(root):
    fixture = {
        "Field survey/README.md": (1_024, False),
        "Field survey/analysis/temperature.py": (6_144, True),
        "Field survey/analysis/plotting.py": (3_072, False),
        "Field survey/data/2024/measurements.csv": (318_455, True),
        "Field survey/data/2023/measurements.csv": (271_350, False),
        "Image analysis/README.md": (1_200, False),
        "Image analysis/src/detect.py": (9_120, True),
        "Image analysis/src/utils.py": (4_131, False),
        "Image analysis/expected/future capture.tif": (12_000, False),
        "Image analysis/expected/untouched.csv": (0, False),
        "Archive/legacy-notes.txt": (666, False),
        "Protocol revision/previous draft.md": (4_092, False),
        "Study notes.txt": (911, False),
    }
    recent = datetime(2024, 6, 15, 12, tzinfo=timezone.utc).timestamp()
    old = datetime(2023, 10, 4, 12, tzinfo=timezone.utc).timestamp()
    matches = {"Calibration staging", "Protocol revision"}
    (root / "Calibration staging").mkdir(parents=True)
    for path, (count, matches_query) in fixture.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("wb") as stream:
            stream.truncate(count)
        if matches_query:
            matches.add(path)
    (root / "Image analysis/expected/old shortcut").symlink_to("missing target")
    for entry in sorted(root.rglob("*"), reverse=True):
        if not entry.is_symlink():
            when = recent if entry.relative_to(root).as_posix() in matches else old
            os.utime(entry, (when, when))
    future = datetime(2090, 7, 1, 12, tzinfo=timezone.utc).timestamp()
    os.utime(root / "Image analysis/expected/future capture.tif", (future, future))
    os.utime(root, (old, old))
    return matches


def generate_search_reports(dest):
    from diranalyser_core.cli import wait_job
    from diranalyser_core.reports import export_report
    from diranalyser_core.search import SearchJob
    from diranalyser_core.search_export import search_report_selection

    with tempfile.TemporaryDirectory(prefix="diranalyser-search-reports-") as temp:
        root = Path(temp, "Synthetic research projects")
        expected = build_search_example(root)
        policy = Policy.personal()

        def observe(criteria):
            request = ScanRequest(str(root), policy=policy)
            job = SearchJob(request, criteria)
            result, interrupted = wait_job(request, True, job=job)
            if interrupted or job.store is None or result["coverage"] != "complete":
                raise ValueError("The synthetic Search observation is incomplete")
            return result, job.store

        def report(name, observation, store, **options):
            public_scope = "/Synthetic examples/Research projects"
            public_result = dict(observation, root=public_scope, source_scopes=[public_scope])
            selection = search_report_selection(public_result, store, policy, identified=True, **options)
            export_report(public_result, dest / f"search-{name}.pdf", policy=policy, identified=True,
                          profile="technical", selection=selection)

        observation, store = observe(dict(condition="between", date_from="2024-06-01",
                                          date_to="2024-06-30", timezone="UTC"))
        try:
            assert {row["path"] for row in store.rows(mode="strict")} == expected
            columns = ("path", "size", "modified", "inclusion", "coverage")
            report("normal", observation, store, mode="normal", content="hierarchical", columns=columns)
            report("strict", observation, store, mode="strict", columns=columns)
        finally:
            store.close()

        observation, store = observe(dict(anomalies=(
            "zero_byte_files", "empty_directories", "future_modification_time", "broken_symbolic_links",
        )))
        try:
            assert {row["anomaly"] for row in store.rows(mode="strict", view="anomalies")} == {
                "zero_byte_files", "empty_directories", "future_modification_time", "broken_symbolic_links",
            }
            report("anomalies", observation, store, mode="strict", content="anomalies",
                   columns=("path", "anomaly", "severity", "details", "coverage"))
        finally:
            store.close()

    names = ("executive.pdf", "standard.pdf", "technical.pdf", "performance.pdf", "search-normal.pdf",
             "search-strict.pdf", "search-anomalies.pdf", "summary.json", "manifest.json")
    with (dest / "reports.sha256").open("x", encoding="ascii", newline="\n") as checksums:
        for name in names:
            with (dest / name).open("rb") as artifact:
                checksums.write(f"{hashlib.file_digest(artifact, 'sha256').hexdigest()}  {name}\n")


def generate_search(dest):
    """Capture real Search widgets and results using a disposable project fixture."""
    from diranalyser_core import gui

    os.environ.setdefault("QT_SCALE_FACTOR", "2")
    app = gui.W.QApplication.instance() or gui.W.QApplication([])
    app.setStyle("Fusion")
    app.setStyleSheet(gui.STYLE)

    def grab(widget, name):
        app.processEvents()
        assert widget.grab().save(str(dest / f"search-{name}.png"), "PNG")

    with tempfile.TemporaryDirectory(prefix="diranalyser-search-example-") as directory:
        base = Path(directory)
        root = base / "Synthetic research projects"
        build_search_example(root)
        settings = Settings(base)
        original_dir = Path.cwd()
        os.chdir(base)
        try:
            win = gui.Window(Policy.personal(), settings, root.name)
            win.resize(1240, 950)
            win.show()
            win.tabs.setCurrentIndex(win.search_index)
            tab = win.search_tab

            def search():
                tab.start_button.click()
                deadline = time.monotonic() + 30
                while win.job:
                    app.processEvents()
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Synthetic Search capture timed out")
                    time.sleep(0.01)
                assert tab.store and not tab.store.limited, win.state_text.text()

            tab.condition.setCurrentIndex(tab.condition.findData("between"))
            tab.from_date.date.setDate(gui.C.QDate(2024, 6, 1))
            tab.to_date.date.setDate(gui.C.QDate(2024, 6, 30))
            search()
            assert tab.store.totals(mode="normal")["match_count"] == 5
            tab.tree.expandAll()
            grab(win, "normal")

            if gui.BINDING == "PySide6":
                from PySide6.QtTest import QTest
            else:
                from PyQt5.QtTest import QTest

            edit = tab.from_date.date
            QTest.mouseClick(
                edit, gui.Qt.MouseButton.LeftButton,
                pos=gui.C.QPoint(edit.width() - 10, edit.height() // 2),
            )
            calendar = edit.calendarWidget()
            assert calendar.isVisible()
            grab(calendar, "calendar")
            QTest.keyClick(calendar, gui.Qt.Key.Key_Escape)
            win.resize(1240, 790)
            tab.strict.click()
            tab.view.setCurrentIndex(tab.view.findData("flat"))
            grab(win, "strict")
            tab.view.setCurrentIndex(tab.view.findData("summary"))
            grab(win, "summary")

            tab.search_type.setCurrentIndex(tab.search_type.findData("anomalies"))
            tab.condition.setCurrentIndex(tab.condition.findData("all"))

            def capture_criteria():
                dialog = app.activeModalWidget()
                for checkbox in dialog.findChildren(gui.W.QCheckBox):
                    if checkbox.text() in {
                        "Zero-byte files", "Empty directories", "Future modification time",
                        "Broken symbolic links",
                    }:
                        checkbox.setChecked(True)
                grab(dialog, "diagnostics")
                dialog.accept()

            gui.C.QTimer.singleShot(60, capture_criteria)
            tab.diagnostics.click()
            search()
            tab.view.setCurrentIndex(tab.view.findData("anomalies"))
            assert tab.store.totals(mode="strict")["anomaly_count"] >= 3
            grab(win, "anomalies")

            def capture_report():
                dialog = app.activeModalWidget()
                for choice in dialog.findChildren(gui.W.QComboBox):
                    index = choice.findData("anomalies")
                    if index >= 0:
                        choice.setCurrentIndex(index)
                grab(dialog, "report")
                dialog.reject()

            gui.C.QTimer.singleShot(60, capture_report)
            tab.export_button.click()
            win.close()
        finally:
            os.chdir(original_dir)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="Existing empty staging directory")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--screenshots-only", action="store_true", help="Skip the sample report bundle")
    scope.add_argument("--search-only", action="store_true", help="Capture Search screenshots only")
    scope.add_argument("--reports-only", action="store_true", help="Generate all seven sample reports and their checksums")
    args = parser.parse_args()
    destination = args.destination
    if not destination.is_dir() or any(destination.iterdir()):
        parser.error("Use an empty staging directory")
    if args.search_only:
        generate_search(destination.resolve())
    else:
        generate(destination, screenshots_only=args.screenshots_only, reports_only=args.reports_only)
        if not args.screenshots_only:
            generate_search_reports(destination.resolve())
