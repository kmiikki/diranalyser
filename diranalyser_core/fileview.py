"""Bounded global pages over explicit observations. No persistent search index."""

import csv
import gzip
import hashlib
import heapq
import io
import os
import re
import stat
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from .engine import NativeFS
from .inventory import complete_file_rows
from .ordering import analysis_order, sort_key
from .policy import from_dict


def stamp(ns):
    if ns is None:
        return ""
    return (
        datetime.fromtimestamp(ns // 10**9, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        + f".{ns % 10**9:09d}Z"
    )


def instant_ns(value):
    """Keep the original nanoseconds when reading the listing's ISO timestamp."""
    from .model import timestamp_ns

    if value is None or value == "":
        return None
    if isinstance(value, int):
        return value
    fraction = re.search(r"[.,](\d{7,9})", value)
    remainder = int(fraction[1].ljust(9, "0")[6:]) if fraction else 0
    return timestamp_ns(datetime.fromisoformat(value)) + remainder


def retained_rows(result, policy):
    effective = policy.intersect(from_dict(result["policy"]))
    if not effective.identifiers or not effective.file_findings:
        raise PermissionError("Restricted file observations")
    receipt = result.get("listing_receipt")
    if (
        effective.inventory
        and result.get("inventory_receipt")
        and (not receipt or not effective.file_listing or not result.get("listing_extended"))
    ):
        from .inventory import inspection_rows

        yield from inspection_rows(result, effective)
    elif effective.file_listing and receipt:
        if (receipt["result_id"], receipt["revision"]) != (result["result_id"], result["revision"]):
            raise ValueError("Listing provenance mismatch")
        path = Path(receipt["path"])
        if path.is_symlink() or not path.is_file():
            raise ValueError("Listing unavailable")
        with ExitStack() as stack:
            raw = stack.enter_context(path.open("rb"))
            if hashlib.file_digest(raw, "sha256").hexdigest() != receipt["sha256"]:
                raise ValueError("Listing integrity check failed")
            raw.seek(0)
            stream = stack.enter_context(gzip.GzipFile(fileobj=raw)) if path.suffix == ".gz" else raw
            text = stack.enter_context(io.TextIOWrapper(stream, encoding="utf-8-sig", newline=""))
            reader = csv.DictReader(text, delimiter=result.get("listing_delimiter", ","))
            if reader.fieldnames not in (["File", "Size"], ["File", "Size", "Modified", "Extension"]):
                raise ValueError("A complete simple or extended file listing is required")
            for row in reader:
                name = row["File"]
                if name.startswith("fsbytes:"):
                    name = os.fsdecode(bytes.fromhex(name[8:]))
                yield name, int(row["Size"]), row.get("Modified", ""), os.path.splitext(name)[1].lower()
    elif complete_file_rows(result):
        for row in result["largest_files"]:
            path = os.path.join(result["root"], row["path"])
            yield (
                path,
                row["logical_bytes"],
                stamp(row.get("mtime_ns")),
                os.path.splitext(path)[1].lower(),
            )
    else:
        raise ValueError("File rows not collected")


def immediate_rows(directory, expected_key):
    fs = NativeFS()
    st = fs.root_stat(directory)
    if (
        (st.st_dev, st.st_ino) != tuple(expected_key or ())
        or not stat.S_ISDIR(st.st_mode)
        or getattr(st, "st_file_attributes", 0) & 0x400
    ):
        raise ValueError("Directory identity changed")
    frame = SimpleNamespace(iterator=None, fd=None)
    try:
        frame.iterator = fs.open(frame, directory, None, None, st)
        for entry in frame.iterator:
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & (
                0x1400 | 0x40000 | 0x400000
            ):
                yield (
                    str(Path(directory, entry.name)),
                    info.st_size,
                    stamp(info.st_mtime_ns),
                    os.path.splitext(entry.name)[1].lower(),
                )
    finally:
        fs.close(frame)


def filtered(
    rows,
    directory=None,
    query="",
    minimum=0,
    predicate=None,
    cancelled=None,
    recursive=False,
    modified_since=None,
    modified_until=None,
):
    directory = os.path.normcase(os.path.normpath(directory)) if directory else None
    query = query.casefold()
    for row in rows:
        if cancelled and cancelled():
            raise InterruptedError
        parent = os.path.normcase(os.path.dirname(row[0]))
        if (
            directory
            and parent != directory
            and not (recursive and Path(parent).is_relative_to(directory))
        ):
            continue
        if modified_since or modified_until:
            if not row[2]:
                continue
            local_day = datetime.fromisoformat(row[2]).astimezone().date()
            if (modified_since and local_day < modified_since) or (
                modified_until and local_day > modified_until
            ):
                continue
        if row[1] >= minimum and query in row[0].casefold() and (predicate is None or predicate(row)):
            yield row


def page(rows, column=0, descending=analysis_order("File listing")[1], after=None, limit=100):
    """Scan matching rows once, retaining at most limit + 1 sortable keys."""
    count = 0

    def keyed():
        nonlocal count
        for row in rows:
            value = os.path.basename(row[0]) if column == 4 else (
                instant_ns(row[2]) if column == 2 else row[column]
            )
            key = sort_key(value, descending, row[0])
            count += 1
            if after is None or key > after:
                yield key, row

    chosen = heapq.nsmallest(limit + 1, keyed())
    more = len(chosen) > limit
    chosen = chosen[:limit]
    return [r for _, r in chosen], count, chosen[-1][0] if more else None


def export_rows(rows, path, preferences, policy, result, cancelled):
    import tempfile
    from .inventory import safe_csv_path
    from .policy import check_output
    from .reports import _publish_file

    effective = policy.intersect(from_dict(result["policy"]))
    effective.authorize_sink(dict(listing=str(path)))
    if not effective.identified_reports:
        raise PermissionError("Restricted file export")
    effective.destination(path)
    path = check_output(path, result.get("source_scopes", [result["root"]]), artifact_policy=effective)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".diranalyser-findings-") as tmp:
        stage = Path(tmp, "file-findings")
        with stage.open("x", encoding=preferences["encoding"], newline="") as stream:
            writer = csv.writer(stream, delimiter=preferences["delimiter"])
            writer.writerow(["File", "Size", "Modified", "Extension"])
            for name, n, modified, ext in rows:
                if cancelled():
                    raise InterruptedError
                if any(0xDC80 <= ord(c) <= 0xDCFF for c in name):
                    name = "fsbytes:" + os.fsencode(name).hex()
                    from .policy import literal

                    ext = literal(ext)
                writer.writerow([safe_csv_path(name), n, modified, safe_csv_path(ext.lstrip("."))])
        stage.chmod(0o600)
        _publish_file(stage, path)
    return path
