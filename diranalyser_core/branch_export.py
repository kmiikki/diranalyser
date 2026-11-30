"""Explicit, create-only export of recursive summaries of immediate directories."""

import csv
import json
import math
import os
import sqlite3
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from .inventory import safe_csv_path
from .model import date_value, timestamp_ns
from .output import publish_file
from .policy import check_output, from_dict, literal
from .reports import _cancel
from .settings import valid_delimiter

COLUMNS = {
    "name": "Directory name",
    "logical_bytes": "Recursive logical bytes",
    "files": "Recursive regular files",
    "directories": "Recursive descendant directories",
    "newest_mtime_ns": "Latest modification in subtree",
    "mtime_age_days": "Age since latest modification (days)",
    "newest_birth_ns": "Latest creation in subtree",
    "birth_age_days": "Age since latest creation (days)",
    "coverage": "Coverage",
    "errors": "Error count",
    "path": "Relative path",
    "owner": "Branch root owner (native ID)",
    "group": "Branch root group (native ID)",
    "directory_mtime_ns": "Own directory modification",
    "directory_birth_ns": "Own directory creation",
    "newest_file_mtime_ns": "Latest file modification in subtree",
    "newest_directory_mtime_ns": "Latest directory modification in subtree",
    "oldest_mtime_ns": "Oldest modification in subtree",
    "percent_observed": "Percent of observed logical bytes",
    "timestamp_completeness": "Timestamp completeness",
    "status": "Analysis status",
}
DEFAULT_COLUMNS = tuple(COLUMNS)[:10]
FORMATS = ("csv", "pdf", "json", "xlsx")
DAY_NS = 86400 * 10**9


class IncompleteDirectoryListing(ValueError):
    """The selected observation did not retain every observed branch."""


def _immediate(records):
    return (row for row in records if row["path"] not in (".", "") and "/" not in row["path"])


def missing_directory_summaries(result):
    """Count enumerated first-level directories and boundaries absent from retention."""
    summary = result["summary"]
    directories = sum(1 for _ in _immediate(result["nodes"]))
    boundaries = sum(1 for _ in _immediate(result.get("mounts", ())))
    missing_directories = max(
        result.get("detail", {}).get("first_level_omitted") or 0,
        (summary.get("direct_directories") or 0) - directories,
    )
    return missing_directories + max(0, (summary.get("direct_mounts") or 0) - boundaries)


def _columns(columns, sort):
    keys = DEFAULT_COLUMNS if columns is None else tuple(columns)
    if not keys or len(set(keys)) != len(keys) or set(keys) - COLUMNS.keys() or sort not in COLUMNS:
        raise ValueError("Select valid directory summary columns and sort criteria")
    return keys


def _permissions(policy, identified, columns, sort):
    if not policy.aggregates or (identified and not (policy.identifiers and policy.identified_reports)):
        raise PermissionError("Directory summary export restricted by policy")
    return (
        identified
        and policy.acl
        and policy.inventory
        and policy.file_findings
        and bool({"owner", "group"} & {*columns, sort})
    )


def _project(node, number, identified, ownership, columns, sort):
    name = node["path"] if identified else f"Branch {number}"
    row = {
        key: node.get(key)
        for key in {*columns, sort, "logical_bytes", "newest_mtime_ns", "newest_birth_ns"}
    }
    for key in ("name", "path"):
        if key in row:
            row[key] = name
    for key in ("owner", "group"):
        if key in row:
            value = node.get(key) if ownership else None
            row[key] = literal(value) if value is not None else None
    if "timestamp_completeness" in row:
        traversal = node.get("coverage", "unknown")
        components = []
        for label, stamp, missing in (
            ("modification", "newest_mtime_ns", ("missing_file_mtimes", "missing_directory_mtimes")),
            ("creation", "newest_birth_ns", ("objects_without_birth_time",)),
        ):
            state = (
                "unavailable"
                if node.get(stamp) is None
                else (
                    "partial"
                    if traversal != "complete" or any(node.get(k) for k in missing)
                    else "complete"
                )
            )
            components.append(f"{label} {state}")
        row["timestamp_completeness"] = ", ".join(components)
    return row


def _sort_value(row, sort):
    if sort in ("mtime_age_days", "birth_age_days"):
        stamp = row["newest_mtime_ns" if sort == "mtime_age_days" else "newest_birth_ns"]
        return None if stamp is None else -stamp
    if sort == "percent_observed":
        return row["logical_bytes"]
    value = row.get(sort)
    return value.casefold().encode("utf-8", "surrogatepass") if isinstance(value, str) else value


class DirectoryStage:
    """Optional one-job branch-only spool. The caller authorizes this before the scan."""

    def __init__(
        self, request, destination, *, policy, identified, columns=None, sort="name", descending=False
    ):
        self.request = request
        self.policy = policy.intersect(request.policy)
        self.destination = Path(destination).absolute()
        self.columns = _columns(columns, sort)
        self.sort = sort
        self.descending = bool(descending)
        self.identified = identified
        self.ownership = _permissions(self.policy, identified, self.columns, sort)
        self.count = 0

    def __enter__(self):
        roots = [self.request.root, *self.request.source_scopes]
        check_output(self.destination, roots, artifact_policy=self.policy)
        stage_policy = replace(self.policy, in_scope_output=False, network_output=False)
        # Keep every temporary byte outside traversal, even when the final output is in-tree.
        for parent in (self.destination.parent, Path(tempfile.gettempdir())):
            try:
                check_output(parent / ".diranalyser-stage", roots, artifact_policy=stage_policy)
                break
            except OSError, ValueError:
                continue
        else:
            raise ValueError("Choose a policy-authorized local staging destination outside the source.")
        self.temp = tempfile.TemporaryDirectory(dir=parent, prefix=".diranalyser-branches-")
        try:
            self.db = sqlite3.connect(Path(self.temp.name) / "branches.sqlite", check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=OFF")
            self.db.execute("PRAGMA cache_size=-2048")
            self.db.execute("PRAGMA page_size=4096")
            self.db.execute("PRAGMA max_page_count=65536")
            direction = "DESC" if self.descending else "ASC"
            # Physical key order permits streaming sorted output without a temporary sorting table.
            self.db.execute(f"""CREATE TABLE branches (
                missing INTEGER, sort_value, ordinal INTEGER, data TEXT,
                PRIMARY KEY (missing, sort_value {direction}, ordinal)) WITHOUT ROWID""")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *exc):
        try:
            if hasattr(self, "db"):
                self.db.close()
        finally:
            self.temp.cleanup()

    def add(self, node):
        row = _project(node, self.count + 1, self.identified, self.ownership, self.columns, self.sort)
        key = _sort_value(row, self.sort)
        try:
            self.db.execute(
                "INSERT INTO branches VALUES (?,?,?,?)",
                (
                    int(key is None),
                    "" if key is None else key,
                    self.count,
                    json.dumps(row, ensure_ascii=True),
                ),
            )
        except sqlite3.DatabaseError as exc:
            raise ValueError("Local branch staging failed or reached its 256 MiB budget.") from exc
        self.count += 1

    def rows(self):
        self.db.commit()
        direction = "DESC" if self.descending else "ASC"
        for (data,) in self.db.execute(
            f"SELECT data FROM branches ORDER BY missing, sort_value {direction}, ordinal"
        ):
            yield json.loads(data)


def _iso(ns):
    if ns is None:
        return None
    seconds, nanos = divmod(ns, 10**9)
    from datetime import timedelta

    instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return instant.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def _write_rows(path, fmt, keys, rows, info, preferences):
    def machine(row):
        return {
            key.removesuffix("_ns") + "_utc" if key.endswith("_ns") else key: _iso(row[key])
            if key.endswith("_ns")
            else row[key]
            for key in keys
        }

    if fmt == "csv":
        delimiter, encoding = preferences.get("delimiter", ","), preferences.get("encoding", "utf-8")
        if not valid_delimiter(delimiter) or encoding not in ("utf-8", "utf-8-sig"):
            raise ValueError("Invalid CSV settings")
        with path.open("x", encoding=encoding, newline="") as stream:
            writer = csv.writer(stream, delimiter=delimiter)
            # Scope coverage is repeated so CSV retains a rectangular, one-directory-per-row schema.
            coverage_header = "Root enumeration"
            if not info["rows"] and info["root_enumeration"] != "Complete":
                coverage_header += " (" + info["root_enumeration"] + ")"
            writer.writerow([*(COLUMNS[k] for k in keys), coverage_header])

            def csv_value(value):
                if not isinstance(value, str):
                    return value
                if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
                    value = "fsbytes:" + os.fsencode(value).hex()
                return value if preferences.get("exact_csv") else safe_csv_path(value)

            for row in rows():
                writer.writerow(
                    [
                        *(csv_value(v) for v in machine(row).values()),
                        info["root_enumeration"],
                    ]
                )
    elif fmt == "json":
        with path.open("x", encoding="utf-8") as stream:
            header = json.dumps(info, ensure_ascii=True, allow_nan=False)
            stream.write(header[:-1] + ', "directories": [')
            for index, row in enumerate(rows()):
                if index:
                    stream.write(",")
                json.dump(machine(row), stream, ensure_ascii=True, allow_nan=False)
            stream.write("]}\n")
    elif fmt == "xlsx":
        from openpyxl import Workbook
        from openpyxl.cell import WriteOnlyCell
        from openpyxl.worksheet._writer import WorksheetWriter

        class LocalSheetWriter(WorksheetWriter):
            def cleanup(self):
                Path(self.out).unlink(missing_ok=True)

        workbook = Workbook(write_only=True)
        try:
            for name, items in (
                ("Directories", ([COLUMNS[k] for k in keys],)),
                ("Observation", info.items()),
            ):
                sheet = workbook.create_sheet(name)
                sheet._writer = LocalSheetWriter(sheet, out=str(path.parent / (name + ".xml")))
                sheet._writer.write_top()
                for record in items:
                    sheet.append([_xlsx_cell(sheet, value, WriteOnlyCell) for value in record])
            sheet = workbook["Directories"]
            for row in rows():
                sheet.append([_xlsx_cell(sheet, v, WriteOnlyCell) for v in machine(row).values()])
            workbook.save(path)
        finally:
            # Release openpyxl's sheet spools on cancellation or writer failure.
            for sheet in workbook:
                if not sheet.closed:
                    sheet.close()
                writer = sheet._writer
                if writer and Path(writer.out).exists():
                    writer.cleanup()
            workbook.close()
    else:
        from .directory_pdf import directory_pdf

        directory_pdf(path, keys, COLUMNS, rows, info)


def _xlsx_cell(sheet, value, cell_type):
    if isinstance(value, str):
        value = literal(value)
    cell = cell_type(sheet, value=value)
    if isinstance(value, str):
        cell.data_type = "s"
    return cell


def export_directories(
    result,
    destination,
    *,
    policy,
    identified,
    format="csv",
    columns=None,
    mode="all",
    sort="name",
    descending=False,
    minimum_bytes=None,
    maximum_bytes=None,
    min_age_days=None,
    max_age_days=None,
    limit=50,
    csv_options=None,
    cancelled=None,
    staged=None,
):
    """Export one row per selected observed immediate directory; never enumerate the source."""
    keys = _columns(columns, sort)
    effective = policy.intersect(from_dict(result["policy"]))
    ownership = _permissions(effective, identified, keys, sort)
    if format == "csv" and (csv_options or {}).get("exact_csv") and not effective.exact_csv:
        raise PermissionError("Lossless CSV is restricted by the active policy.")
    path = check_output(
        destination, [result["root"], *result.get("source_scopes", ())], artifact_policy=effective
    )
    if path.exists():
        raise FileExistsError(path)
    if format not in FORMATS or mode not in ("all", "filtered", "top"):
        raise ValueError("Unsupported directory summary format or selection")
    if type(limit) is not int or limit <= 0:
        raise ValueError("Top N must be positive")
    filters = (minimum_bytes, maximum_bytes, min_age_days, max_age_days)
    if any(
        v is not None and (type(v) not in (int, float) or not math.isfinite(v) or v < 0) for v in filters
    ):
        raise ValueError("Size and age filters must be nonnegative and finite")
    if any(
        a is not None and b is not None and a > b
        for a, b in ((minimum_bytes, maximum_bytes), (min_age_days, max_age_days))
    ):
        raise ValueError("A minimum filter exceeds its maximum")
    if mode == "all" and any(v is not None for v in filters):
        raise ValueError("Use Filtered directories or Top N to apply filters")
    summary = result["summary"]
    if staged is None:
        if missing_directory_summaries(result):
            raise IncompleteDirectoryListing(
                "Some observed branch summaries were not retained. Authorize a separate collection for a complete listing."
            )
        from itertools import chain

        source = chain(_immediate(result["nodes"]), _immediate(result.get("mounts", ())))
        projected = [
            _project(node, index, identified, ownership, keys, sort)
            for index, node in enumerate(source, 1)
        ]
        known = [r for r in projected if _sort_value(r, sort) is not None]
        known.sort(key=lambda row: _sort_value(row, sort), reverse=descending)
        ordered = known + [r for r in projected if _sort_value(r, sort) is None]
        ordered_rows = ordered.__iter__
    else:
        if (
            result.get("job_id") != staged.request.job_id
            or result["root"] != staged.request.root
            or path != staged.destination.resolve()
            or staged.columns != keys
            or staged.sort != sort
            or staged.descending != bool(descending)
            or staged.identified != identified
            or staged.policy != effective
            or staged.ownership != ownership
        ):
            raise ValueError("Branch stage does not match the authorized observation and export")
        if staged.count != (summary.get("direct_directories") or 0) + (
            summary.get("direct_mounts") or 0
        ):
            raise IncompleteDirectoryListing(
                "The worker did not transfer every observed branch summary."
            )
        ordered_rows = staged.rows
    reference = result.get("criteria", {}).get("reference") or result["started"]
    reference_ns = timestamp_ns(date_value(reference))
    total = summary.get("logical_bytes")

    def rows():
        count = 0
        for row in ordered_rows():
            _cancel(cancelled)
            if mode == "top" and sort != "status" and _sort_value(row, sort) is None:
                continue
            row = dict(row)
            for column, stamp in (
                ("mtime_age_days", "newest_mtime_ns"),
                ("birth_age_days", "newest_birth_ns"),
            ):
                ns = row[stamp]
                row[column] = (reference_ns - ns) / DAY_NS if ns is not None else None
            size, age = row["logical_bytes"], row["mtime_age_days"]
            if any(
                bound is not None and (val is None or (val < bound if lower else val > bound))
                for bound, val, lower in (
                    (minimum_bytes, size, True),
                    (maximum_bytes, size, False),
                    (min_age_days, age, True),
                    (max_age_days, age, False),
                )
            ):
                continue
            row["percent_observed"] = size * 100 / total if size is not None and total else None
            row["status"] = result["status"]
            yield row
            count += 1
            if mode == "top" and count >= limit:
                return

    complete = summary.get("root_enumeration_complete", summary.get("direct_complete")) is True
    info = {
        "schema_version": "diranalyser.directories/1",
        "result_id": result["result_id"],
        "revision": result["revision"],
        "scope": literal(result["root"]) if identified else "Redacted scan scope",
        "started": result["started"],
        "ended": result["ended"],
        "age_reference": reference,
        "coverage": result["coverage"],
        "status": result["status"],
        "selection": (f"Top {limit} observed directories" if mode == "top" else mode),
        "sorting": COLUMNS[sort] + (" descending" if descending else " ascending") + ", unknown last",
        "filters": ", ".join(
            f"{key} {value}"
            for key, value in zip(
                (
                    "minimum bytes",
                    "maximum bytes",
                    "minimum modification age (days)",
                    "maximum modification age (days)",
                ),
                filters,
            )
            if value is not None
        )
        or "None",
        "root_enumeration": "Complete"
        if complete
        else "Partial; additional first-level directories may exist",
        "rows": sum(1 for _ in rows()),
    }
    _cancel(cancelled)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".diranalyser-summary-") as stage:
        temporary = Path(stage, "directories." + format)
        _write_rows(temporary, format, keys, rows, info, csv_options or {})
        temporary.chmod(0o600)
        _cancel(cancelled)
        publish_file(temporary, path)
    return path
