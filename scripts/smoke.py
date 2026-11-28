"""Run from any working directory using the intended Python interpreter."""

import csv
import json
import os
import subprocess
import sys
import tempfile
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
        root = Path(temp, "Synthetic Å tree")
        (root / "Branch").mkdir(parents=True)
        (root / "Branch" / "example").write_bytes(b"test")
        data = json.loads(run("scan", root, "--quiet", "--json"))
        assert (
            data["coverage"] == "complete"
            and data["totals"]["files"] == 1
            and data["totals"]["logical_bytes"] == 4
        )
        assert "example" not in json.dumps(data) and not (root / "diranalyser.json").exists()
        assert data["identified"] and data["scope"] == str(root)
        hidden = run("scan", root, "--quiet", "--json", "--pseudonymise")
        assert "Synthetic Å tree" not in hidden and json.loads(hidden)["identified"] is False
        run("scan", root, "--list-all-files", "--output-directory", temp, "--approve-publication-risk")
        (listing,) = Path(temp).glob("*.csv")
        with listing.open(newline="", encoding="utf-8") as stream:
            (row,) = csv.DictReader(stream)
        assert row == {"File": str(root / "Branch" / "example"), "Size": "4"}
    print("Startup, doctor, identified and pseudonymous quick scans and streaming CSV passed.")
