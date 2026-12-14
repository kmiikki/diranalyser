"""Run from any working directory using the intended Python interpreter."""

import csv
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "diranalyser.py"


def run(*args):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, "-B", str(APP), *map(str, args)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
        env=env,
    ).stdout


if __name__ == "__main__":
    print(run("--version").strip())
    assert json.loads(run("doctor", "--json"))["retention_default"] == "session only"
    run("verify", APP.parent / "docs" / "examples" / "manifest.json")
    with tempfile.TemporaryDirectory(prefix="diranalyser-smoke-") as temp:
        config = Path(temp, "Existing preferences.json")
        original = b'{"schema_version": 1, "size_system": "IEC", "show_grid": false}\n'
        config.write_bytes(original)
        root = Path(temp, "Synthetic Å tree")
        (root / "Branch").mkdir(parents=True)
        (root / "Branch" / "example").write_bytes(b"test")
        data = json.loads(run("scan", root, "--config", config, "--quiet", "--json"))
        assert (
            data["coverage"] == "complete"
            and data["totals"]["files"] == 1
            and data["totals"]["logical_bytes"] == 4
        )
        assert "example" not in json.dumps(data) and not (root / "diranalyser.json").exists()
        assert data["identified"] and data["scope"] == str(root)
        hidden = run("scan", root, "--config", config, "--quiet", "--json", "--pseudonymise")
        assert "Synthetic Å tree" not in hidden and json.loads(hidden)["identified"] is False
        run("scan", root, "--config", config, "--list-all-files", "--output-directory", temp, "--approve-publication-risk")
        (listing,) = Path(temp).glob("*.csv")
        with listing.open(newline="", encoding="utf-8") as stream:
            (row,) = csv.DictReader(stream)
        assert row == {"File": str(root / "Branch" / "example"), "Size": "4"}
        (root / "Deep" / "Branch").mkdir(parents=True)
        (root / "Deep" / "Branch" / "example").write_bytes(b"test")
        output = Path(temp, "comparison.csv")
        run("scan", root, "--config", config, "--duplicates", "directories", "--quiet", "--pseudonymise",
            "--comparison-output", output)
        rows = list(csv.reader(output.read_text(encoding="utf-8-sig").splitlines()))
        assert [row[:4] for row in rows[-2:]] == [["1", "Directory 1", "Exact", "Metadata match"],
                                                ["1", "Directory 2", "Exact", "Metadata match"]]
        search_report = Path(temp, "Search evidence.json")
        search = json.loads(run(
            "search", root, "--strict", "--object-type", "files", "--name", "example",
            "--identified", "--config", config, "--quiet", "--json", "--page-size", 1,
            "--format", "json", "--output", search_report,
        ))
        assert search["metadata"]["counts"]["match_count"] == 2
        assert len(search["tables"]["Search results"]["rows"]) == 1
        full = json.loads(search_report.read_text(encoding="utf-8"))
        assert {row["path"] for row in full["tables"]["Search results"]["rows"]} == {
            "Branch/example", "Deep/Branch/example",
        }
        assert config.read_bytes() == original
    sys.path.insert(0, str(APP.parent))
    from diranalyser_core.cli import qt_binding

    if qt_binding():
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from diranalyser_core.gui import C, W, Window
        from diranalyser_core.policy import Policy
        from diranalyser_core.settings import Settings

        app = W.QApplication.instance() or W.QApplication([])
        with tempfile.TemporaryDirectory(prefix="diranalyser-smoke-desktop-") as temp:
            fixture = Path(temp)
            (fixture / "Search QA").mkdir()
            (fixture / "Search QA" / "sample").touch()
            preferences = fixture / "legacy.json"
            preferences.write_bytes(original)
            window = Window(Policy.administration(), Settings(fixture, preferences), str(fixture / "Search QA"))
            window.show()
            window.tabs.setCurrentIndex(window.search_index)
            window.search_tab.strict.setChecked(True)
            window.search_tab.name.setText("sample")
            window.search_tab.start_button.click()
            deadline = time.monotonic() + 15
            while window.job is not None and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(.01)
            assert window.search_tab.store.totals("strict")["match_count"] == 1
            window.show_help()
            dialog = window.help_dialog
            expected = {"comparison-files.png", "comparison-directories.png", "comparison-strict.png",
                        "search-normal.png", "search-calendar.png", "search-summary.png", "search-report.png"}
            assert expected <= {Path(url.path()).name for url in dialog.browser.images}
            dialog.follow_link(C.QUrl("advanced-search-design.md#calendar-and-ranking"))
            assert "Metadata Diagnostics" in dialog.browser.toPlainText()
            dialog.follow_link(C.QUrl("reports.md#comparison-results"))
            assert "comparison-report.png" in {Path(url.path()).name for url in dialog.browser.images}
            dialog.close()
            window.close()
            app.processEvents()
            assert preferences.read_bytes() == original
        app.quit()
    print("Startup, quick scans, Search, comparison, exports, preferences and available offline Help passed.")
