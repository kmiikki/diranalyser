"""Compare bounded recovery, directory streaming and fault paths on synthetic metadata."""

import errno
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_core import Generated

from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest


class Denied(Generated):
    def open(self, frame, absolute, parent, name, st):
        if frame.depth:
            raise PermissionError(errno.EACCES, "Synthetic permanent failure")
        return super().open(frame, absolute, parent, name, st)


class Transient(Denied):
    def open(self, frame, absolute, parent, name, st):
        if frame.depth:
            raise OSError(errno.EIO, "Synthetic transient failure")
        return super().open(frame, absolute, parent, name, st)


def measure(mode):
    files, directories = (
        (1000, 100)
        if mode in ("quick", "checkpoints", "directory stream", "distributions")
        else (0, 1000)
    )
    adapter = {"permanent errors": Denied, "budgeted retries": Transient}.get(mode, Generated)
    packets = branch_count = 0

    def recovery(value):
        nonlocal packets
        # Match worker JSON encoding; this direct timing excludes OS IPC scheduling.
        json.dumps(value, ensure_ascii=True, allow_nan=False)
        packets += 1

    def branch(value):
        nonlocal branch_count
        json.dumps(value, ensure_ascii=True, allow_nan=False)
        branch_count += 1

    started = time.monotonic()
    result = scan(
        ScanRequest("synthetic-recovery-benchmark", max_nodes=16, distribution=mode == "distributions"),
        fs=adapter(files=files, directories=directories),
        recover=recovery if mode in ("checkpoints", "directory stream") else None,
        branch_consumer=branch if mode == "directory stream" else None,
    )
    elapsed = time.monotonic() - started
    assert result["files"] == files * directories and len(result["nodes"]) == 16
    return elapsed, dict(
        mode=mode,
        files=result["files"],
        directories=result["directories"],
        errors=result["errors"],
        diagnostic_samples=len(result["diagnostics"]),
        diagnostics_omitted=result["diagnostics_omitted"],
        retries=result["retries"],
        checkpoint_packets=packets,
        streamed_branches=branch_count,
        retained_nodes=len(result["nodes"]),
    )


if __name__ == "__main__":
    modes = (
        "quick",
        "checkpoints",
        "directory stream",
        "distributions",
        "empty branches",
        "permanent errors",
        "budgeted retries",
    )
    runs = {mode: [] for mode in modes}
    for iteration in range(3):
        for mode in modes if iteration % 2 == 0 else reversed(modes):
            elapsed, evidence = measure(mode)
            runs[mode].append(elapsed)
            if iteration == 2:
                print(
                    json.dumps({**evidence, "median_seconds": round(statistics.median(runs[mode]), 5)})
                )
