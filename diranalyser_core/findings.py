"""Bounded table projections of sealed findings, shared by the GUI and CSV export."""

import csv
import os
import tempfile
from pathlib import Path

from .inventory import spreadsheet_string
from .policy import check_output, from_dict
from .reports import _publish_file

COMPAT_HEADINGS = (
    "Path",
    "Object type",
    "Measurement",
    "Measured length",
    "Unit",
    "Limit",
    "Excess",
    "Rule / profile",
    "Status",
)


def compatibility_rows(data, named):
    for index, row in enumerate(data.get("details", ()), 1):
        yield (
            row.get("path") if named else f"Finding {index}",
            row["kind"],
            row.get("measurement"),
            row.get("value"),
            row.get("unit"),
            row.get("limit"),
            row.get("excess"),
            row["rule"] + " / " + row["profile"],
            row["severity"],
        )


def compatibility_csv(result, destination, policy, identified, delimiter=","):
    effective = policy.intersect(from_dict(result["policy"]))
    if not effective.aggregates:
        raise PermissionError("Aggregate output restricted by policy")
    data = result["extensions"]["compatibility"]
    path = check_output(
        destination, [result["root"], *result.get("source_scopes", [])], artifact_policy=effective
    )
    effective.destination(path)
    named = (
        identified and effective.identifiers and effective.identified_reports and effective.file_findings
    )
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".diranalyser-csv-") as stage:
        staged = Path(stage, "findings.csv")
        with staged.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream, delimiter=delimiter)
            writer.writerow(COMPAT_HEADINGS)
            for row in compatibility_rows(data, named):
                writer.writerow([spreadsheet_string(v) if isinstance(v, str) else v for v in row])
        os.chmod(staged, 0o600)
        _publish_file(staged, path)
    return path


def metric_rows(data, prefix=""):
    """Walk bounded aggregate structures without encoding JSON into table cells."""
    for key, value in data.items():
        label = (prefix + " / " if prefix else "") + str(key).replace("_", " ")
        if isinstance(value, dict):
            yield from metric_rows(value, label)
        elif isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                yield from metric_rows({str(index + 1): item}, label)
        else:
            yield label, value


DIRECTORY_MODES = (
    "Largest directories",
    "Directory modification times",
    "Directory creation times",
    "Regular file count",
    "Descendant directory count",
    "Inactivity",
    "Directory age",
    "Directory depth",
    "Longest directory paths",
    "Directory compatibility",
)
FILE_MODES = (
    "Largest files",
    "File age",
    "Modification month",
    "File size",
    "File type",
    "Longest file paths",
    "Longest components",
    "File compatibility",
)
DISTRIBUTIONS = (
    "Modification month",
    "File age",
    "File size",
    "File type",
    "Directory age",
    "Directory depth",
    "Storage distribution",
)
PATH_MODES = (
    "Compatibility",
    "Directory compatibility",
    "File compatibility",
    "Longest paths",
    "Longest directory paths",
    "Longest file paths",
    "Longest components",
)


def exact_bytes(text, unit):
    from decimal import Decimal, InvalidOperation
    from .cli import UNITS

    if unit not in UNITS[3:] or len(text) > 30:
        raise ValueError("Invalid size")
    try:
        exponent = 0 if unit == "B" else "kmgtp".index(unit[0].lower()) + 1
        value = Decimal(text or "0") * (1024 if "i" in unit else 1000) ** exponent
        if not value.is_finite() or value < 0 or value > 2**63 - 1 or value != value.to_integral_value():
            raise ValueError("Use a whole number of bytes")
        return int(value)
    except InvalidOperation as exc:
        raise ValueError("Invalid size") from exc


def categories(result, mode, named):
    from .reports import _histograms

    hist = result.get("histogram") or {}
    sizes, ages, amounts = _histograms(result)
    if mode in ("Modification month", "Modification year"):
        return [
            (k, v[0], v[1])
            for k, v in sorted(
                hist.get("local_periods", hist)
                .get("monthly" if mode.endswith("month") else "yearly", {})
                .items()
            )
        ]
    if mode == "File size":
        return [(k, n, pair[1]) for (k, n), pair in zip(sizes.items(), hist.get("size", []))]
    if mode == "File age":
        return [(k, n, amounts[k]) for k, n in ages.items()]
    if mode == "Directory age":
        raw = hist.get("directory_age_counts", [])
        return [(k, n, None) for k, n in zip(ages, list(reversed(raw[:-1])) + raw[-1:])]
    if mode == "File type" and named:
        return [
            (k or "(no extension)", n, hist.get("type_bytes", {}).get(k))
            for k, n in sorted(hist.get("types", {}).items())
        ]
    if mode == "Directory depth":
        return [
            (str(k), n, None)
            for k, n in sorted(hist.get("directory_depths", {}).items(), key=lambda pair: int(pair[0]))
        ]
    return []


def group_filter(result, mode, group):
    import bisect
    from .model import date_value, month_shift, timestamp_ns

    hist = result["histogram"]
    labels = [r[0] for r in categories(result, mode, True)]
    ref = date_value(result["criteria"]["reference"])
    bounds = [timestamp_ns(month_shift(ref, -n)) for n in reversed(hist["age_months"])]

    def predicate(row):
        name, n, modified, ext = row
        if mode == "File type":
            return (ext if ext in hist["types"] else "(other)") == (
                group if group != "(no extension)" else ""
            )
        if mode == "File size":
            return bisect.bisect_right(hist["size_upper_bounds"], n) == labels.index(group)
        ns = None
        if isinstance(modified, int):
            ns = modified
        elif modified:
            ns = timestamp_ns(date_value(modified)) + (
                int(modified[26:29]) if len(modified) == 30 else 0
            )
        unknown = ns is None or ns > timestamp_ns(ref)
        if mode in ("Modification month", "Modification year"):
            return (
                "unknown_or_future"
                if unknown
                else date_value(modified)
                .astimezone()
                .strftime("%Y-%m" if mode.endswith("month") else "%Y")
                if "local_periods" in hist
                else modified[: 7 if mode.endswith("month") else 4]
            ) == group
        return (
            "unknown or future" if unknown else labels[len(bounds) - bisect.bisect_left(bounds, ns)]
        ) == group

    return predicate


LIFECYCLE_FIELDS = {
    "path": "Directory",
    "logical_bytes": "Logical size",
    "files": "Regular files",
    "directories": "Descendant directories",
    "newest_mtime_ns": "Latest modification in subtree (local)",
    "newest_birth_ns": "Latest creation in subtree (local)",
    "coverage": "Coverage",
    "directory_mtime_ns": "Own directory modification (local)",
    "directory_birth_ns": "Own directory creation (local)",
    "newest_file_mtime_ns": "Latest file modification in subtree (local)",
    "newest_directory_mtime_ns": "Latest directory modification in subtree (local)",
}
LIFECYCLE_DEFAULT = tuple(LIFECYCLE_FIELDS)[:7]
LIFECYCLE_MODES = (
    "Largest directories",
    "Directory modification times",
    "Directory creation times",
    "Regular file count",
    "Descendant directory count",
    "Show all directories",
    "Storage distribution",
)


def lifecycle_nodes(
    result, mode="Directory modification times", *, first_level=True, minimum=0, limit=None
):
    """Select retained branch rows; an unknown measurement never ranks as zero."""
    field = {
        "Largest directories": "logical_bytes",
        "Regular file count": "files",
        "Descendant directory count": "directories",
        "Directory modification times": "newest_mtime_ns",
        "Directory creation times": "newest_birth_ns",
    }.get(mode)
    nodes = [
        row
        for row in result["nodes"]
        if row["path"] != "."
        and (not first_level or "/" not in row["path"])
        and (not minimum or row["logical_bytes"] is not None and row["logical_bytes"] >= minimum)
        and (mode != "Largest directories" or row["logical_bytes"] is not None)
    ]
    if field:
        nodes.sort(key=lambda r: (r.get(field) is None, -(r.get(field) or 0), r["path"]))
    else:
        nodes.sort(key=lambda r: r["path"])
    return nodes[:limit] if limit is not None else nodes


def branch_inactivity(row, criteria):
    """Apply the recorded cutoff to one branch without inferring activity from absent data."""
    if criteria.get("cutoff_ns") is None:
        return "Cutoff not collected"
    if criteria.get("eligible") is False:
        return "Waiting period"
    file_only = criteria.get("rule") == "file_only"
    latest = row.get("newest_file_mtime_ns" if file_only else "newest_mtime_ns")
    if (
        row["coverage"] != "complete"
        or row.get("excluded")
        or row.get("missing_file_mtimes")
        or (not file_only and row.get("missing_directory_mtimes"))
        or row.get("future_mtimes")
    ):
        return "Insufficient evidence"
    if not row.get("files"):
        return "No regular files"
    if latest is None:
        return "Insufficient evidence"
    return "Review candidate" if latest < criteria["cutoff_ns"] else "Modification since cutoff"


def timestamp_status(row, field):
    if row.get(field) is None:
        return "unavailable"
    if field.startswith("directory_"):
        return "complete"
    missing = (
        row.get("objects_without_birth_time")
        if "birth" in field
        else (row.get("missing_file_mtimes") if "directory" not in field else 0)
        or (row.get("missing_directory_mtimes") if "file" not in field else 0)
    )
    partial = row.get("coverage") != "complete"
    if missing and partial:
        return "metadata incomplete and partial traversal"
    if missing:
        return "metadata incomplete"
    return "partial traversal" if partial else "complete"


def timestamp_label(row, field, local_time):
    status = timestamp_status(row, field)
    if status == "unavailable":
        return "N/A"
    text = local_time(row[field])
    return text if status == "complete" else f"{text} (observed; {status})"


def branch_categories(result, mode, row):
    """Yield counts and bytes from the same branch and observation as the displayed directory."""
    if row["files"] is None:
        return []
    hist = result.get("histogram") or {}
    if mode == "File age":
        raw = row.get("age_oldest_first") or []
        hist = {**hist, "age_oldest_first": raw}
    elif mode == "File size":
        hist = {"size": row.get("size_bins") or []}
    elif mode == "File type":
        hist = {"types": row.get("type_counts") or {}, "type_bytes": row.get("type_bytes") or {}}
    else:
        return []
    return [
        (label, count, amount)
        for label, count, amount in categories({"histogram": hist}, mode, True)
        if count
    ]


def scoped_storage(session, relative):
    """Project one immutable observation's storage rows for an already cached child."""
    observation, _, _ = session.view(relative)
    if not observation:
        return None
    from pathlib import PurePosixPath

    source = Path(session.base.root, relative)
    local = source.relative_to(observation["root"]).as_posix()
    retained = [
        row
        for row in observation["nodes"]
        if local == "." or row["path"] == local or row["path"].startswith(local + "/")
    ]
    parent = next((row for row in retained if row["path"] == local), None)
    if not parent:
        return None
    rows = [{**row, "path": str(PurePosixPath(row["path"]).relative_to(local))} for row in retained]
    count = sum(row["path"] != "." and "/" not in row["path"] for row in rows)
    # This projection can serve storage and lifecycle views only. Other features require
    # their own scope-level evidence; retaining ancestor-wide histograms would misattribute it.
    return {
        **observation,
        "root": str(source),
        "observation_root": observation["root"],
        "source_scopes": list(
            dict.fromkeys((*observation.get("source_scopes", ()), observation["root"]))
        ),
        "scope_projection": True,
        "nodes": rows,
        "summary": {**parent, "path": "."},
        "coverage": parent["coverage"],
        "errors": parent.get("errors", 0),
        "diagnostics": [],
        "detail": {
            **observation["detail"],
            "first_level_omitted": max(0, (parent["direct_directories"] or 0) - count),
        },
        "extensions": {},
        "features": {},
        "collection": {},
        "largest_files": [],
        "candidates": [],
        "histogram": None,
        "mounts": [
            {**marker, "path": PurePosixPath(marker["path"]).relative_to(local).as_posix()}
            for marker in observation.get("mounts", [])
            if PurePosixPath(marker["path"]).is_relative_to(local) and marker["path"] != local
        ],
        "listing_receipt": None,
        "inventory_receipt": None,
    }
