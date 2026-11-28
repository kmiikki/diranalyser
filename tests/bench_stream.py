"""Generated fixed-shape stress stream. Run from project root with Python -B."""

import argparse
import gc
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_core import Generated

from diranalyser_core.engine import scan
from diranalyser_core.model import ScanRequest


def peak_rss():
    try:
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except ImportError:
        return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("counts", type=int, nargs="*", default=[1000000, 10000000])
    args = parser.parse_args()
    for n in [10000] + args.counts:
        start = time.monotonic()
        result = scan(ScanRequest("synthetic"), fs=Generated(files=n))
        assert result["summary"]["logical_bytes"] == n * 7 and result["summary"]["files"] == n
        assert (
            not result["largest_files"]
            and len(result["nodes"]) == 1
            and result["counters"]["metadata_calls"] == n
        )
        print(
            json.dumps(
                dict(
                    records=n,
                    seconds=round(time.monotonic() - start, 3),
                    peak_rss_platform_units=peak_rss(),
                    retained_nodes=len(result["nodes"]),
                )
            ),
            flush=True,
        )
        del result
        gc.collect()
