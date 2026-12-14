"""Benchmark original Quick Scan and Search on the same real synthetic tree."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]


def probe(args):
    sys.path.insert(0, args.code)
    from diranalyser_core.model import ScanRequest
    from diranalyser_core.policy import Policy
    from diranalyser_core.supervisor import ScanJob

    started = time.monotonic()
    request = ScanRequest(
        str(args.root),
        policy=Policy.personal() if args.workspace_disk else Policy.administration(),
        options={"search_disk_directory": str(args.root.parent), "search_max_bytes": 1 << 30}
        if args.workspace_disk else {},
    )
    if args.probe in ("sparse", "half", "all", "none", "ranked", "diagnostics"):
        from diranalyser_core.search import SearchJob

        criteria = {
            "sparse": {"name": "hit"}, "half": {"name": "half"}, "all": {}, "none": {"name": "absent"},
            "ranked": {"condition": "newest", "object_type": "files", "top": 25},
            "diagnostics": {"anomalies": ["zero_byte_files", "empty_directories"]},
        }[args.probe]
        job = SearchJob(request, criteria).start()
    else:
        job = ScanJob(request).start()
    try:
        while job.poll() is None:
            time.sleep(.005)
        result = job.poll()
        total = time.monotonic() - started
        stats = dict(mode=args.probe, files=args.files, status=result["status"], coverage=result["coverage"],
                     total_seconds=round(total, 4), scan_seconds=round(result["elapsed_seconds"], 4),
                     worker_rss=result.get("scanner_peak_bytes"), metadata_calls=result["counters"].get("metadata_calls"),
                     extra_native_calls=result["counters"].get("search_native_calls", 0))
        if getattr(job, "store", None):
            store = job.store
            start = time.monotonic()
            normal = store.totals("normal")
            stats["normal_projection_seconds"] = round(time.monotonic() - start, 4)
            start = time.monotonic()
            strict = store.totals("strict")
            stats["strict_projection_seconds"] = round(time.monotonic() - start, 4)
            start = time.monotonic()
            page = list(store.rows("strict", view="flat", sort="modified", descending=True, limit=100))
            stats["sort_first_page_seconds"] = round(time.monotonic() - start, 4)
            start = time.monotonic()
            list(store.rows("strict", view="flat", sort="modified", descending=True, offset=100, limit=100))
            stats["next_page_seconds"] = round(time.monotonic() - start, 4)
            stats.update(workspace_bytes=store.workspace_bytes, matches=strict["match_count"],
                         listed=normal["listed_count"], omitted=strict["omitted"], **store.timings)
            assert len(page) == min(strict["listed_count"], 100)
            if args.probe == "all" and not store.limited:
                from diranalyser_core.search_export import export_search

                target = args.root.parent / "full.csv"
                start = time.monotonic()
                export_search(result, store, target, request.policy, format="csv", mode="strict", content="results", columns=("path", "kind", "size", "modified"))
                stats.update(csv_seconds=round(time.monotonic() - start, 4), csv_bytes=target.stat().st_size)
                target.unlink()
        if sys.platform.startswith("linux"):
            with Path("/proc/self/status").open(encoding="ascii") as status:
                stats["coordinator_rss"] = next(int(line.split()[1]) * 1024 for line in status if line.startswith("VmHWM:"))
        print(json.dumps(stats), flush=True)
        if result["status"] != "completed" or result["summary"]["files"] != args.files:
            raise SystemExit(1)
    finally:
        if getattr(job, "store", None):
            job.store.close()


def run(args):
    with tempfile.TemporaryDirectory(prefix="diranalyser-search-bench-") as temp:
        base = Path(temp)
        for count in args.counts:
            if not 1 <= count <= 1000000:
                raise ValueError("Benchmark supports one to one million real files")
            available = os.statvfs(base) if hasattr(os, "statvfs") else None
            if shutil.disk_usage(base).free < max(count * 2048, 64 << 20) or available and available.f_favail < count + 1000:
                raise ValueError("Insufficient space or inodes for benchmark")
            root = base / "synthetic"
            root.mkdir()
            branches = [root / f"branch-{index:03}" for index in range(min(count, 100))]
            for branch in branches:
                branch.mkdir()
            for i in range(count):
                label = "hit" if i % 997 == 0 else "half" if i % 2 else "other"
                (branches[i % len(branches)] / f"{i:08}-{label}.dat").touch()
            for mode in args.modes:
                code = args.baseline if mode == "baseline" else str(REPO)
                command = [sys.executable, "-B", str(Path(__file__).resolve()), "--probe", mode,
                           "--code", code, "--root", str(root), "--files", str(count)]
                if args.workspace_disk and mode not in ("quick", "baseline"):
                    command.append("--workspace-disk")
                subprocess.run(command, check=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            shutil.rmtree(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--counts", type=int, nargs="+", default=[1000, 10000, 100000])
    parser.add_argument("--modes", nargs="+", default=["baseline", "quick", "sparse", "half", "all", "none", "ranked", "diagnostics"])
    parser.add_argument("--baseline")
    parser.add_argument("--probe")
    parser.add_argument("--code")
    parser.add_argument("--root", type=Path)
    parser.add_argument("--files", type=int)
    parser.add_argument("--workspace-disk", action="store_true")
    options = parser.parse_args()
    if options.probe:
        probe(options)
    else:
        if "baseline" in options.modes and not options.baseline:
            parser.error("--baseline is required for baseline mode")
        run(options)
