"""Compare feature costs on a bounded, real synthetic directory tree."""

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diranalyser_core.model import ScanRequest
from diranalyser_core.policy import Policy
from diranalyser_core.supervisor import ScanJob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", type=int, default=10000)
    count = parser.parse_args().files
    if not 10 <= count <= 100000:
        raise ValueError("Benchmark requires 10 to 100,000 synthetic files")
    try:
        import psutil
    except ImportError:
        psutil = None
    with tempfile.TemporaryDirectory(prefix="diranalyser-benchmark-") as td:
        root = Path(td, "synthetic")
        root.mkdir()
        for i in range(count):
            directory = root / f"branch-{i % 100:02d}"
            if i < 100:
                directory.mkdir()
            (directory / f"item-{i}.dat").write_bytes(b"synthetic")
        started = time.monotonic()
        files = logical = 0
        for directory, _, entries in os.walk(root):
            for name in entries:
                files += 1
                logical += os.stat(Path(directory, name), follow_symlinks=False).st_size
        assert files == count and logical == 9 * count
        print(
            json.dumps({"mode": "reference walk/stat", "seconds": round(time.monotonic() - started, 4)})
        )
        for name, flags in (
            ("quick", {}),
            ("age", {"inactive": "5y"}),
            ("largest", {"largest_files": 100}),
            ("compatibility", {"compatibility": "windows-legacy"}),
            ("csv", {"sink": {"listing": str(Path(td, "list.csv"))}}),
            (
                "extended_csv",
                {
                    "sink": {
                        "listing": str(Path(td, "extended.csv")),
                        "absolute_paths": True,
                        "basic": True,
                        "extended": True,
                    }
                },
            ),
            ("inventory", {"sink": {"inventory": str(Path(td, "inventory.sqlite"))}}),
            ("acl", {"acl": True, "identity": False}),
            ("lifecycle", {"profile": "lifecycle"}),
        ):
            start = time.monotonic()
            job = ScanJob(ScanRequest(str(root), policy=Policy.personal(), **flags)).start()
            peak = 0
            while job.poll() is None:
                if psutil:
                    for child in psutil.Process().children(recursive=True):
                        try:
                            peak = max(peak, child.memory_info().rss)
                        except psutil.NoSuchProcess:
                            pass
                time.sleep(0.008)
            elapsed = time.monotonic() - start
            data = job.poll()
            assert data["coverage"] == "complete" and data["status"] == "completed", (
                name,
                data["reasons"],
            )
            assert data["summary"]["files"] == count and data["summary"]["logical_bytes"] == 9 * count
            print(
                json.dumps(
                    {
                        "mode": name,
                        "seconds": round(elapsed, 4),
                        "files_per_s": round(count / elapsed),
                        "worker_peak_sample_bytes": peak or None,
                        "worker_high_water_bytes": data.get("scanner_peak_bytes"),
                        "metadata_calls": data["counters"]["metadata_calls"],
                        "errors": data["errors"],
                        "nodes": len(data["nodes"]),
                        "output_bytes": sum(Path(p).stat().st_size for p in data.get("outputs", [])),
                    }
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
