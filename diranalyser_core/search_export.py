"""Policy-filtered Search projections for report profiles and complete exports."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import tempfile
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape
from itertools import islice
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import __version__
from .inventory import safe_csv_path
from .policy import check_output, from_dict, literal
from .search_criteria import ANOMALIES, CONDITIONS, SearchCriteria
from .settings import valid_delimiter

SCHEMA = "diranalyser.search-export/1"
RESULT_COLUMNS = {
    "path": "Path", "name": "Name", "kind": "Object type", "depth": "Depth",
    "size": "Logical bytes", "modified": "Modified (UTC)", "created": "Created (UTC)",
    "accessed": "Accessed (UTC)", "changed": "Metadata changed (UTC)", "age": "Age (ns)",
    "match": "Object match", "inclusion": "Inclusion reason", "coverage": "Coverage",
    "subtree": "Directory match", "metadata": "Metadata availability",
    "availability": "Timestamp availability", "observed_size": "Observed logical bytes",
}
DIRECTORY_COLUMNS = {
    "path": "Path", "subtree": "Directory match", "coverage": "Coverage", "files": "Observed files",
    "directories": "Observed directories", "matching_files": "Matching files",
    "matching_directories": "Matching directories", "non_matching": "Non-matching objects",
    "unknown": "Unknown objects", "logical_bytes": "Observed file bytes",
    "matching_bytes": "Matching file bytes", "file_percentage": "Observed file match (%)",
    "byte_percentage": "Observed byte match (%)", "errors": "Errors", "excluded": "Exclusions",
}
ANOMALY_COLUMNS = {
    "path": "Path", "kind": "Object type", "anomaly": "Anomaly type", "severity": "Severity",
    "details": "Details", "errno": "POSIX errno", "winerror": "Windows error",
    "operation": "Native operation", "outcome": "Retry outcome", "observed": "Observed (UTC)",
    "attempt": "Attempt",
    "match": "Object match", "inclusion": "Inclusion reason", "coverage": "Coverage",
}
TABLE_COLUMNS = {
    "Search results": RESULT_COLUMNS,
    "Search directory summary": DIRECTORY_COLUMNS,
    "Search anomalies": ANOMALY_COLUMNS,
    "Search exceptions": {**RESULT_COLUMNS, "errors": "Errors", "excluded": "Exclusions"},
}
SUMMARY = "Search overview"
CRITERIA = "Search criteria"
DIAGNOSTICS = "Search diagnostics summary"
SECTION_NAMES = {*TABLE_COLUMNS, SUMMARY, CRITERIA, DIAGNOSTICS}
CONTENTS = ("summary", "results", "summary-and-results", "directory-summary", "hierarchical",
            "anomalies", "exceptions")
SCOPES = ("mode", "matches", "included", "top", "selected", "page")
FORMATS = ("csv", "tsv", "csv.gz", "tsv.gz", "json", "xlsx", "html", "pdf", "evidence")
TIMESTAMPS = {"modified", "created", "accessed", "changed", "observed"}
EXCEL_ROWS = 1_048_576
METRIC_LABELS = {
    "match_count": "Matching objects", "matching_files": "Matching files",
    "matching_directories": "Matching directories", "listed_count": "Listed objects",
    "matching_bytes": "Matching file bytes", "listed_bytes": "Listed file bytes",
    "matching_unknown_sizes": "Matching files with unknown size",
    "listed_unknown_sizes": "Listed files with unknown size",
    "oldest": "Oldest matching timestamp (UTC)", "newest": "Newest matching timestamp (UTC)",
    "unknown_count": "Unknown objects", "anomaly_count": "Anomaly findings",
    "anomaly_objects": "Objects with findings", "errors": "Error events",
    "coverage": "Search coverage", "limited": "Resource limit reached",
    "workspace_bytes": "Observation storage bytes", "elapsed_seconds": "Elapsed seconds",
    "scanner_peak_bytes": "Worker peak bytes", "observed_files": "Observed files",
    "observed_directories": "Observed directories",
}


@dataclass(frozen=True)
class SearchTable:
    name: str
    columns: tuple[tuple[str, str], ...]
    count: int
    rows: Callable[[], Iterator[dict]]


@dataclass(frozen=True)
class SearchProjection:
    metadata: dict
    tables: tuple[SearchTable, ...]


def _instant(value):
    if isinstance(value, datetime) and value.utcoffset() is not None:
        value = value.astimezone(timezone.utc).isoformat()
    if type(value) is int:
        try:
            # strftime() need not zero-pad years below 1000 on POSIX.
            date = datetime.fromtimestamp(value // 10**9, timezone.utc)
            return f"{date.isoformat(timespec='seconds')[:-6]}.{value % 10**9:09d}Z"
        except (ValueError, OverflowError, OSError):
            return None
    return value if isinstance(value, str) and _is_instant(value) else None


def _is_instant(value):
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|\+00:00)", value):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _json_text(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


def _tabular_value(value):
    return _json_text(value) if isinstance(value, (dict, list, tuple)) else value


def _effective(observation, store, policy, identified):
    if (
        observation["result_id"] != store.observation_id or observation["policy_id"] != store.policy_id
        or "search" not in observation.get("extensions", {})
    ):
        raise ValueError("Search results do not belong to this observation")
    policy = policy.intersect(from_dict(observation["policy"]))
    if not policy.aggregates:
        raise PermissionError("Search reports are restricted by policy")
    return policy, bool(identified and policy.identifiers and policy.identified_reports)


def _alias(path, key):
    if path == ".":
        return "Scope"
    prefix = ""
    labels = []
    for component in path.split("/"):
        prefix += ("/" if prefix else "") + component
        digest = hashlib.blake2b(prefix.encode("utf-8", "surrogatepass"), key=key, digest_size=8).hexdigest()
        labels.append("Item " + digest)
    return "/".join(labels)


def _project_row(raw, columns, named, key):
    row = {}
    for field, _ in columns:
        value = raw.get(field)
        if field in ("path", "name"):
            if not named and isinstance(raw.get("path"), str):
                value = _alias(raw["path"], key)
                if field == "name":
                    value = value.rsplit("/", 1)[-1]
        elif field in TIMESTAMPS:
            value = _instant(value)
        elif field == "details" and not named:
            # Native diagnostic messages may contain paths or principal names.
            value = None
        if isinstance(value, str):
            value = literal(value)
        row[field] = value
    return row


def _criteria(data, named):
    if not isinstance(data, dict):
        raise ValueError("Invalid retained search criteria")
    # Text patterns and source-specific labels can contain identifying input.
    sensitive = {"name", "name_pattern", "relative_path", "path", "path_pattern", "pattern",
                 "extensions", "extension", "excludes", "root", "expected_path"}
    safe = {}
    for key, value in data.items():
        if not named and (key in sensitive or key.endswith(("_pattern", "_path"))):
            safe[key] = "Redacted" if value else None
        elif isinstance(value, dict):
            safe[key] = _criteria(value, named)
        elif isinstance(value, str):
            safe[key] = literal(value)
        elif isinstance(value, (tuple, list)):
            safe[key] = [literal(v) if isinstance(v, str) else v for v in value]
        else:
            safe[key] = value
    return safe


def _selection_rows(store, mode, view, scope, sort, descending, limit, page, page_size, selected, findings, filter):
    criteria = {"mode": mode, "view": view, "filter": filter}
    selected_scope = scope == "selected" or scope == "page" and (selected or findings)
    offset = page * page_size if scope == "page" and not selected_scope else 0
    maximum = page_size if scope == "page" and not selected_scope else limit if scope == "top" else None
    if selected_scope:
        restriction = {"finding_ids": findings} if findings else {"paths": selected}
        criteria["filter"] = {**(filter or {}), **restriction}
        if not (selected or findings):
            return 0, lambda: iter(())
    available = store.count(**criteria)
    count = max(0, available - offset)
    if maximum is not None:
        count = min(count, maximum)

    def rows():
        return store.rows(**criteria, sort=sort, descending=descending, offset=offset, limit=maximum)

    return count, rows


def project_search(observation, store, policy, *, identified=False, mode="normal",
                   content="summary-and-results", scope="mode", columns=None, sort="path",
                   descending=False, limit=None, page=0, page_size=100, selected=(), profile=None,
                   filter=None, selected_findings=()):
    """Project structured, policy-filtered metadata and replayable, lazy row iterators."""
    from .reports import ROW_LIMIT

    if (mode not in ("normal", "strict") or content not in CONTENTS or scope not in SCOPES
            or profile not in (*ROW_LIMIT, "performance", None)):
        raise ValueError("Unknown search export mode, content, scope or profile")
    if (type(page) is not int or page < 0 or type(page_size) is not int or not 1 <= page_size <= 1000
            or limit is not None and (type(limit) is not int or not 1 <= limit <= 1_000_000_000)):
        raise ValueError("Invalid search export page or Top N limit")
    selected = tuple(dict.fromkeys(selected))
    if len(selected) > 1000 or any(not isinstance(path, str) for path in selected):
        raise ValueError("Select up to 1,000 objects for one export")
    selected_findings = tuple(dict.fromkeys(selected_findings))
    if selected_findings and (
        content != "anomalies" or scope not in ("page", "selected") or len(selected_findings) > 1000
        or any(type(finding) is not int or finding < 1 for finding in selected_findings)
    ):
        raise ValueError("Select up to 1,000 retained findings for one diagnostics export")

    effective, named = _effective(observation, store, policy, identified)
    performance = profile == "performance"
    named = named and not performance
    projection_mode = {"matches": "strict", "included": "normal"}.get(scope, mode)
    summary = observation.get("summary", {})
    extension = observation["extensions"]["search"]
    coverage = "partial" if store.limited else store.coverage
    totals = dict(store.totals(mode=projection_mode))
    for field in ("oldest", "newest"):
        if field in totals:
            totals[field] = _instant(totals[field])
    totals.update(
        observed_files=summary.get("files"), observed_directories=summary.get("directories"),
        coverage=coverage, errors=observation.get("errors"), limited=store.limited,
        workspace_bytes=store.workspace_bytes, elapsed_seconds=observation.get("elapsed_seconds"),
        scanner_peak_bytes=observation.get("scanner_peak_bytes"),
    )
    metadata = dict(
        schema_version=SCHEMA, application_version=__version__, report_id=str(uuid.uuid4()),
        result_id=observation["result_id"], revision=observation["revision"],
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        started=observation["started"], ended=observation["ended"], status=observation["status"],
        coverage=coverage, identified=named, profile=profile, mode=mode, projection_mode=projection_mode,
        policy_id=observation["policy_id"],
        content="summary" if performance else content, scope=scope,
        counts=totals, reasons=observation.get("reasons", {}), exclusions=observation.get("exclusions", {}),
        limits={**observation.get("limits", {}), "max_search_workspace_bytes": store.max_bytes},
        timings=extension.get("timings", {}),
    )
    if not performance:
        metadata.update(
            source=literal(observation["root"]) if named else "Redacted scan scope",
            criteria=_criteria(extension["criteria"], named),
            reference_utc=_instant(store.evaluator.reference),
            timezone=store.evaluator.zone_label,
            lower_utc=_instant(store.evaluator.lower), upper_exclusive_utc=_instant(store.evaluator.upper),
            expected_lower_utc=_instant(store.evaluator.expected_lower),
            expected_upper_exclusive_utc=_instant(store.evaluator.expected_upper),
            order={"column": sort, "descending": bool(descending)},
            retention={**{key: totals[key] for key in (
                "unavailable", "unsupported", "unknown_metadata", "retained", "omitted"
            ) if key in totals}, "storage": extension.get("storage", "unknown")},
        )
    if scope == "page":
        metadata.update(page=page + 1, page_size=page_size)
    if scope == "top":
        metadata.update(top_n=limit or 25)
    if filter is not None:
        if scope == "selected" or content == "exceptions" or selected or selected_findings:
            raise ValueError("An additional result filter does not apply to the selected export scope")
        metadata["result_filter"] = filter

    if performance or content == "summary":
        return SearchProjection(metadata, ())
    redaction_key = secrets.token_bytes(32)
    if content == "directory-summary":
        name, view, row_filter = "Search directory summary", "summary", filter
    elif content == "anomalies":
        name, view, row_filter = "Search anomalies", "anomalies", filter
    elif content == "exceptions":
        name, view, row_filter = "Search exceptions", "flat", {"exceptions": True}
    else:
        name, row_filter = "Search results", filter
        view = "tree" if content == "hierarchical" and scope != "matches" else "flat"
    allowed = TABLE_COLUMNS[name]
    keys = tuple(columns) if columns is not None else tuple(allowed)
    if not keys or len(set(keys)) != len(keys) or not set(keys) <= set(allowed):
        raise ValueError("Invalid search export columns for the selected content")
    cols = tuple((key, allowed[key]) for key in keys)
    metadata["columns"] = list(keys)
    if view == "tree" and sort == "path" and not descending:
        metadata["order"] = {"column": "hierarchy", "descending": False}
    if not effective.file_findings:
        metadata["detail"] = "Object and directory tables are restricted by policy."
        return SearchProjection(metadata, ())
    total, query = _selection_rows(store, projection_mode, view, scope, sort, descending,
                                   limit or 25, page, page_size, selected, selected_findings, row_filter)

    def projected_rows(query, columns):
        for raw in query():
            yield _project_row(raw, columns, named, redaction_key)

    tables = [SearchTable(name, cols, total, lambda: projected_rows(query, cols))]
    if content == "anomalies" and scope not in ("page", "selected", "top"):
        summary_cols = tuple(DIRECTORY_COLUMNS.items())
        count, directory_query = _selection_rows(store, projection_mode, "summary", scope, "path", False,
                                                 limit or 25, page, page_size, selected, (), None)
        tables.append(SearchTable("Search directory summary", summary_cols, count,
                                  lambda: projected_rows(directory_query, summary_cols)))
    return SearchProjection(metadata, tuple(tables))


def _summary_records(metadata):
    counts = metadata["counts"]
    for key, label in METRIC_LABELS.items():
        if key in counts:
            yield (label, counts[key])
    for key, value in counts.get("directory_states", {}).items():
        yield ("Directory: " + key, value)
    for field in ("reasons", "exclusions", "limits"):
        if metadata[field]:
            yield (field.capitalize(), _json_text(metadata[field]))
    for key, value in metadata.get("retention", {}).items():
        yield ("Retention: " + key.replace("_", " "), _tabular_value(value))


def _criteria_records(metadata):
    order = metadata["order"]
    criteria = metadata["criteria"]
    yield ("Search mode", metadata["mode"])
    yield ("Object type", criteria["object_type"])
    yield ("Timestamp", criteria["timestamp"])
    yield ("Condition", criteria["condition"])
    for key in ("name", "relative_path", "extensions", "date_from", "date_to", "time_from", "time_to",
                "age", "min_size", "max_size", "min_depth", "max_depth", "empty_directories", "anomalies"):
        value = criteria.get(key)
        if value is not None and value is not False and value not in ("", []):
            yield (key.replace("_", " ").capitalize(), _tabular_value(value))
    if metadata["projection_mode"] != metadata["mode"]:
        yield ("Result mode", metadata["projection_mode"])
    yield ("Result scope", metadata["scope"])
    yield ("Report content", metadata["content"])
    yield ("Fixed reference (UTC)", metadata["reference_utc"])
    yield ("Search time zone", metadata["timezone"])
    for key, label in {
        "lower_utc": "Lower bound inclusive (UTC)", "upper_exclusive_utc": "Upper bound exclusive (UTC)",
        "expected_lower_utc": "Expected lower bound inclusive (UTC)",
        "expected_upper_exclusive_utc": "Expected upper bound exclusive (UTC)",
    }.items():
        if metadata[key] is not None:
            yield (label, metadata[key])
    yield ("Result order", order["column"] + (" descending" if order["descending"] else " ascending"))
    for key in ("page", "page_size", "top_n", "result_filter"):
        if key in metadata:
            yield (key.replace("_", " ").capitalize(), metadata[key])
    modifiers = []
    if criteria.get("name"):
        modifiers.append("name_mode")
    if any(criteria.get(key) for key in ("name", "relative_path", "extensions")):
        modifiers.append("case_sensitive")
    if criteria["condition"] in ("within", "older"):
        modifiers.append("age_unit")
    if criteria["condition"] in ("newest", "oldest"):
        modifiers.append("top")
    if criteria.get("anomalies"):
        modifiers.append("anomaly_logic")
        if any(key.startswith("future_") for key in criteria["anomalies"]):
            modifiers.append("future_tolerance")
        if "timestamp_outside_expected_range" in criteria["anomalies"]:
            modifiers.extend(("expected_from", "expected_to"))
    for key in modifiers:
        yield (key.replace("_", " ").capitalize(), criteria[key])


def _diagnostic_records(metadata):
    counts = metadata["counts"]
    yield ("Anomaly findings", counts.get("anomaly_count"))
    yield ("Objects with findings", counts.get("anomaly_objects"))
    yield from ((ANOMALIES.get(key, key), count) for key, count in counts.get("anomaly_types", {}).items())
    yield from ((key.capitalize(), count) for key, count in counts.get("anomaly_severities", {}).items())


def _profile_value(key, value):
    if key == "anomaly" and value is not None:
        return ANOMALIES.get(value, value)
    if key in ("coverage", "inclusion", "kind", "match", "severity", "subtree") and isinstance(value, str):
        return value.capitalize()
    return _tabular_value(value)


def search_report_selection(observation, store, policy, *, profile=None, cancelled=None, **options):
    """Produce ordinary, bounded report sections from the selected Search observation."""
    from .reports import ROW_LIMIT, _cancel

    projection = project_search(observation, store, policy, profile=profile, **options)
    metadata = projection.metadata
    keys = {key: metadata[key] for key in ("result_id", "revision")}
    named = metadata["identified"]
    maximum = ROW_LIMIT.get(profile, max(ROW_LIMIT.values()))

    def section(name, columns, rows, available=None, *, requires=(), note=""):
        _cancel(cancelled)
        bounded = []
        for row in islice(rows, maximum):
            _cancel(cancelled)
            bounded.append(list(row))
        return dict(
            **keys, name=name, columns=list(columns), rows=bounded,
            available_rows=available if available is not None else len(bounded),
            identified=named, requires=list(requires), note=note,
        )

    counts = list(_summary_records(metadata))
    sections = [section(SUMMARY, ("Measurement", "Observed value"), counts, len(counts), note=(
        "Counts describe the retained observation. Listed file bytes count each file once. "
        "Anomalies are metadata findings."
    ))]
    if profile != "performance":
        records = list(_criteria_records(metadata))
        sections.append(section(CRITERIA, ("Criterion", "Value"), records, len(records),
                                note=metadata.get("detail", "")))
    if metadata["counts"].get("anomaly_count") or metadata["content"] == "anomalies":
        diagnostic = list(_diagnostic_records(metadata))
        sections.append(section(DIAGNOSTICS, ("Anomaly type or severity", "Findings"), diagnostic,
                                len(diagnostic), note="Several findings may describe the same object."))
    for table in projection.tables:
        sections.append(section(
            table.name, (label for _, label in table.columns),
            ([_profile_value(key, row[key]) for key, _ in table.columns] for row in table.rows()),
            table.count, requires=("file_findings",),
            note="For all retained rows, use Export results with a complete data format.",
        ))
    return dict(mode="selected", scope="normal", sections=sections, search_coverage=metadata["coverage"])


_SAFE_STATES = frozenset({
    "file", "directory", "link", "symlink", "other", "unknown", "special", "root", "mount", "unavailable",
    "true", "false", "match", "included", "path context", "no match", "incomplete", "full match",
    "partial match", "indeterminate", "empty", "complete", "partial", "unsupported", "excluded",
    "information", "warning", "error", "normal", "strict", *CONTENTS, *SCOPES, *CONDITIONS,
    "entry", "available", "invalid", "files", "directories", "text", "regex", "wildcard", "any",
    "days", "weeks", "months", "years", "system local", *TIMESTAMPS,
})
_SAFE_NOTES = frozenset({
    "Counts describe the retained observation. Listed file bytes count each file once. Anomalies are metadata findings.",
    "Several findings may describe the same object.",
    "For all retained rows, use Export results with a complete data format.",
    "Object and directory tables are restricted by policy.",
})
_ALIAS = re.compile(r"Item [a-f0-9]{16}(?:/Item [a-f0-9]{16})*")
_SAFE_ROW_LABELS = frozenset({
    *METRIC_LABELS.values(), "Search mode", "Result mode", "Result scope", "Report content",
    "Fixed reference (UTC)", "Result order", "Page", "Page size", "Top n", "Reasons", "Exclusions", "Limits",
    "Search time zone", "Lower bound inclusive (UTC)", "Upper bound exclusive (UTC)", "Result filter",
    "Expected lower bound inclusive (UTC)", "Expected upper bound exclusive (UTC)",
    *(key.replace("_", " ").capitalize() for key in SearchCriteria().document()),
    "Directory: full match", "Directory: partial match", "Directory: no match", "Directory: indeterminate",
    "Directory: empty", "Retention: retained", "Retention: omitted", "Retention: unsupported",
    "Retention: unknown metadata", "Retention: unavailable", *ANOMALIES, *ANOMALIES.values(),
})
_SAFE_OPERATIONS = frozenset({
    "entry stat/lstat", "root lstat", "output identity validation", "directory enumeration", "directory open",
    "statx birth time", "statx identity validation", "native security descriptor", "readlink",
    "optional observation unavailable", "failed", "retrying", "recovered", "cancelled", "retry exhausted",
})


def _safe_value(column, value, label):
    if column in ("Measurement", "Criterion", "Anomaly type or severity"):
        return value if value in _SAFE_ROW_LABELS or value.casefold() in _SAFE_STATES else "Restricted field"
    if column == "Anomaly type":
        return value if value in ANOMALIES or value in ANOMALIES.values() else None
    if column in ("Native operation", "Retry outcome"):
        return value if value in _SAFE_OPERATIONS else None
    if column == "Value" and label == "Result order":
        sort, _, direction = value.partition(" ")
        sortable = {"hierarchy", *(key for columns in TABLE_COLUMNS.values() for key in columns)}
        return value if sort in sortable and direction in ("ascending", "descending") else None
    if column == "Value" and label in ("Timezone", "Search time zone") and value != "System local":
        try:
            return ZoneInfo(value).key
        except (ValueError, ZoneInfoNotFoundError):
            return None
    if _is_instant(value) or value.casefold() in _SAFE_STATES or value == "Redacted":
        return value
    if column == "Value" and label in ("Date from", "Date to", "Expected from", "Expected to", "Time from", "Time to"):
        return value if re.fullmatch(r"\d{4}-\d\d-\d\d|\d\d:\d\d(?::\d\d(?:\.\d{1,9})?)?", value) else None
    if column in ("Timestamp availability", "Value", "Observed value"):
        try:
            decoded = json.loads(value)
        except (ValueError, RecursionError):
            return None
        if label == "Anomalies" and isinstance(decoded, list) and all(
            isinstance(key, str) and key in ANOMALIES for key in decoded
        ):
            return _json_text(decoded)
        if isinstance(decoded, dict) and set(decoded) <= TIMESTAMPS and all(
            type(state) is int or isinstance(state, str) and state in _SAFE_STATES for state in decoded.values()
        ):
            return _json_text(decoded)
    return None


def anonymous_section(section, *, from_saved=True):
    """Reproject positively recognized Search evidence from saved report data."""
    name = section["name"]
    columns = section["columns"]
    tables = {
        **{key: set(value.values()) for key, value in TABLE_COLUMNS.items()},
        SUMMARY: {"Measurement", "Observed value"}, CRITERIA: {"Criterion", "Value"},
        DIAGNOSTICS: {"Anomaly type or severity", "Findings"},
    }
    accepted = tables[name]
    valid_columns = [column if column in accepted else f"Column {number}"
                     for number, column in enumerate(columns, 1)]

    def safe(column, value, number, label):
        if column not in accepted:
            return None
        if not isinstance(value, str):
            return value
        if column in ("Path", "Name"):
            return value if value == "Scope" or _ALIAS.fullmatch(value) else f"Item {number}"
        if not from_saved:
            return value
        return _safe_value(column, value, label)

    rows = [[safe(column, value, number, row[0] if row else None) for column, value in zip(columns, row)]
            for number, row in enumerate(section["rows"], 1)]
    note = section["note"] if section["note"] in _SAFE_NOTES else ""
    redacted = dict(section, columns=valid_columns, rows=rows, note=note, settings="", identified=False,
                    requires=["file_findings"] if name in TABLE_COLUMNS else [])
    redacted.pop("chart", None)
    return redacted


def _checked_rows(table, check):
    from .reports import _cancel

    count = 0
    for row in table.rows():
        _cancel(check)
        count += 1
        yield row
    if count != table.count:
        raise ValueError("The retained search row count changed. Retry from a sealed observation.")


def _text_rows(table, check):
    for row in _checked_rows(table, check):
        yield [_tabular_value(row[key]) for key, _ in table.columns]


def _tables(projection, check):
    meta = projection.metadata
    yield "Search observation", ("Field", "Value"), (
        (key, _tabular_value(value)) for key, value in meta.items()
        if key not in ("criteria", "counts", "reasons", "exclusions", "limits", "retention")
    )
    yield SUMMARY, ("Measurement", "Observed value"), _summary_records(meta)
    yield CRITERIA, ("Criterion", "Value"), _criteria_records(meta)
    if meta["counts"].get("anomaly_count") or meta["content"] == "anomalies":
        yield DIAGNOSTICS, ("Anomaly type or severity", "Findings"), _diagnostic_records(meta)
    for table in projection.tables:
        yield table.name, tuple(label for _, label in table.columns), _text_rows(table, check)


def _stream_json(path, projection, check):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write('{"metadata":')
        stream.write(_json_text(projection.metadata))
        stream.write(',"tables":{')
        for index, table in enumerate(projection.tables):
            if index:
                stream.write(",")
            header = dict(columns=dict(table.columns), count=table.count)
            stream.write(_json_text(table.name) + ":" + _json_text(header)[:-1] + ',"rows":[')
            for number, row in enumerate(_checked_rows(table, check)):
                if number:
                    stream.write(",")
                stream.write(_json_text(row))
            stream.write("]}")
        stream.write("}}\n")


def _stream_delimited(path, projection, check, fmt, preferences):
    from .report_renderer import delimited_stream

    delimiter = "\t" if fmt.startswith("tsv") else preferences.get("delimiter", ",")
    encoding = preferences.get("encoding", "utf-8")
    if not valid_delimiter(delimiter) or encoding not in ("utf-8", "utf-8-sig"):
        raise ValueError("Invalid delimiter or encoding")
    with delimited_stream(path, fmt, delimiter, encoding) as writer:
        if not projection.tables:
            writer.writerow(("Field", "Value"))
            for key, value in projection.metadata.items():
                value = _tabular_value(value)
                writer.writerow((key, safe_csv_path(value) if isinstance(value, str) else value))
            return
        observation = _json_text(projection.metadata)
        columns = dict(column for table in projection.tables for column in table.columns)
        single = len(projection.tables) == 1
        header = ("Search observation (JSON)" if any(table.count for table in projection.tables)
                  else "Search observation (JSON): " + observation)
        writer.writerow((*([] if single else ["Table"]), *columns.values(), header))
        for table in projection.tables:
            for row in _checked_rows(table, check):
                values = (_tabular_value(row.get(key)) for key in columns)
                values = [safe_csv_path(value) if isinstance(value, str) else value for value in values]
                writer.writerow((*([] if single else [table.name]), *values, observation))
                observation = ""


def _stream_html(path, projection, check):
    from .report_renderer import LOCAL_TIME_NOTE, TABLE_REPORT_STYLE, formatted, html_table, search_report_time

    with path.open("x", encoding="utf-8") as stream:
        stream.write('<!doctype html><html lang="en"><meta charset="utf-8">'
                     '<meta name="viewport" content="width=device-width, initial-scale=1">'
                     '<meta http-equiv="Content-Security-Policy" '
                     'content="default-src \'none\'; style-src \'unsafe-inline\'">'
                     '<title>Search results | Diranalyser</title>' + TABLE_REPORT_STYLE +
                     "<h1>Search results</h1><p>" + escape(LOCAL_TIME_NOTE) + "</p>")
        for name, columns, rows in _tables(projection, check):
            times = {index for index, column in enumerate(columns) if column.endswith(" (UTC)")}
            if name == "Search observation":
                include = {
                    "application_version": "Application version", "report_id": "Report ID",
                    "result_id": "Observation ID", "revision": "Revision", "source": "Source",
                    "generated_at": "Generated (local)", "started": "Started (local)", "ended": "Ended (local)",
                    "status": "Status", "coverage": "Coverage", "identified": "Identified",
                }
                rows = ((include[key], search_report_time(value, "technical") if include[key].endswith("(local)")
                         else formatted(value)) for key, value in rows if key in include)
            elif times:
                columns = tuple(column.replace("(UTC)", "(local)") for column in columns)
                rows = (tuple(search_report_time(value, "technical") if i in times and value else value
                              for i, value in enumerate(row)) for row in rows)
            elif name in (SUMMARY, CRITERIA):
                rows = ((label.replace("(UTC)", "(local)"), search_report_time(value, "technical") if value else value)
                        if label.endswith(" (UTC)") else (label, value) for label, value in rows)
            stream.write('<div class="section"><h2>' + escape(name) + "</h2>")
            html_table(stream, columns, rows)
            stream.write("</div>")
        stream.write("</html>")


def _stream_xlsx(stage, projection, check):
    from .reports import _run_renderer

    if any(table.count >= EXCEL_ROWS for table in projection.tables):
        raise ValueError("An XLSX table exceeds 1,048,575 data rows. Export CSV, TSV or JSON instead.")
    # The same isolated renderer and staging directory hold all openpyxl temporary XML.
    with (stage / "search-tables.jsonl").open("x", encoding="utf-8") as stream:
        for name, columns, rows in _tables(projection, check):
            stream.write(_json_text({"sheet": name, "columns": columns}) + "\n")
            for row in rows:
                if any(isinstance(value, str) and len(value) > 32767 for value in row):
                    raise ValueError("An XLSX cell exceeds 32,767 characters. Export CSV, TSV or JSON instead.")
                stream.write(_json_text(row) + "\n")
    return _run_renderer({"stream_search_tables": True}, "xlsx", "size", stage, check)


def _format(destination, format):
    if format is None:
        source = Path(destination)
        suffix = "".join(source.suffixes[-2:]) if source.suffix.lower() == ".gz" else source.suffix
        format = suffix[1:].lower()
    if format not in FORMATS:
        raise ValueError("Select CSV, CSV.GZ, TSV, TSV.GZ, JSON, XLSX, HTML, PDF or evidence")
    return format


def export_search(observation, store, destination, policy, *, identified=False, format=None,
                  preferences=None, cancelled=None, profile=None, **options):
    """Publish an explicit profile or full selected Search data without rescanning."""
    from .reports import _cancel, _publish_file, _write_view, report_view

    fmt = _format(destination, format)
    effective, named = _effective(observation, store, policy, identified)
    preferences = preferences or {}
    roots = [observation["root"], *observation.get("source_scopes", [])]
    _cancel(cancelled)
    if profile is not None or fmt in ("pdf", "evidence"):
        profile = profile or ("executive" if fmt == "evidence" else "technical")
        selection = search_report_selection(observation, store, policy, identified=named, profile=profile,
                                            cancelled=cancelled, **options)
        if fmt == "evidence":
            from .bundle import export_bundle
            from .settings import DEFAULTS

            if profile != "executive":
                raise ValueError("Decision evidence requires the Executive profile")
            return export_bundle(
                observation, destination, policy=policy, identified=named, all_reports=False,
                preferences={**DEFAULTS, **preferences}, moment=datetime.now(timezone.utc),
                selection=selection, cancelled=cancelled,
            )
        view = report_view(observation, policy=policy, identified=named, profile=profile, selection=selection)
        return _write_view(view, destination, roots, fmt, "size", cancelled, artifact_policy=effective,
                           csv_options=preferences)

    path = check_output(destination, roots, artifact_policy=effective)
    if path.exists():
        raise FileExistsError("The output already exists.")
    projection = project_search(observation, store, policy, identified=named, **options)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".diranalyser-report-partial-") as temp:
        stage = Path(temp)
        output = stage / "search-output"
        if fmt == "json":
            _stream_json(output, projection, cancelled)
        elif fmt == "html":
            _stream_html(output, projection, cancelled)
        elif fmt == "xlsx":
            output = _stream_xlsx(stage, projection, cancelled)
        else:
            _stream_delimited(output, projection, cancelled, fmt, preferences)
        output.chmod(0o600)
        _cancel(cancelled)
        _publish_file(output, path)
    return path
