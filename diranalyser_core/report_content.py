"""Explicit analytical content, observation provenance and bounded saved-table validation."""

from __future__ import annotations

import json
import math
import uuid

from . import __version__
from .ordering import ranked_records
from .policy import literal
from . import search_export

SCHEMA = "diranalyser.analysis/1"
MODES = {
    "overview": "General overview",
    "current": "Current analysis",
    "selected": "Selected analyses",
    "all": "All collected analyses",
}
SCOPES = {"first-level": "First-level directories", "normal": "Normal analysis"}
GATES = (
    "identifiers",
    "identified_reports",
    "acl",
    "identity",
    "enrichment",
    "inventory",
    "file_findings",
)
SECTION_NAMES = {
    *search_export.SECTION_NAMES,
    "Observation",
    "Largest files",
    "Inactivity",
    "Compatibility",
    "Permissions and identity",
    "Size / Quota",
    "Show all directories",
    "Storage distribution",
    "Root-level files",
    "Collection parameters",
    "Coverage and exclusions",
    "Largest directories",
    "Duplicates & Similarity",
    "Directory modification times",
    "Most recently modified",
    "Oldest modification",
    "Directory creation times",
    "Directory age",
    "Directory depth",
    "Longest directory paths",
    "Directory compatibility",
    "File age",
    "Modification month",
    "File size",
    "File type",
    "Longest file paths",
    "Longest components",
    "File compatibility",
    "Distributions",
    "Longest paths",
    "Directory count",
    "File count",
    "Regular file count",
    "Descendant directory count",
}
BUDGET = 1024 * 1024
MAX_COLUMNS = 64


def _text(value, maximum):
    if not isinstance(value, str):
        raise ValueError("Invalid analysis text")
    return literal(value[:maximum])[:maximum] + (" [shortened]" if len(value) > maximum else "")


def _require(test):
    if not test:
        raise ValueError("Invalid or incompatible analysis report")


def _basic(selection):
    _require(isinstance(selection, dict) and selection["mode"] in MODES and selection["scope"] in SCOPES)
    sections = selection.get("sections", [])
    _require(isinstance(sections, list) and len(sections) <= len(SECTION_NAMES))
    names = [s["name"] for s in sections]
    _require(len(set(names)) == len(names) and set(names) <= SECTION_NAMES)
    _require(selection["mode"] != "current" or len(names) == 1)
    _require(selection["mode"] != "selected" or names)
    return sections


def _overview(result, identified, limit, profile):
    from .fileview import stamp
    from .report_renderer import direct_file_coverage

    summary = result["summary"]
    nodes = ranked_records(
        (n for n in result["nodes"] if n["path"] not in (".", "") and "/" not in n["path"]),
        "Storage distribution",
    )
    rows = [
        [
            literal(n["path"]) if identified else f"Branch {i}",
            n.get("logical_bytes"),
            n.get("files"),
            n.get("directories"),
            stamp(n.get("newest_mtime_ns")) or None,
            stamp(n.get("newest_birth_ns")) or None,
            n["coverage"],
        ]
        for i, n in enumerate(nodes[:limit], 1)
    ]
    common = {"result_id": result["result_id"], "revision": result["revision"]}
    omitted = result.get("detail", {}).get("first_level_omitted")
    sections = [
        {
            **common,
            "name": "Observation",
            "columns": ["Measurement", "Observed value"],
            "rows": [
                ["Logical bytes", summary.get("logical_bytes")],
                ["Regular files", summary.get("files")],
                ["Descendant directories", summary.get("directories")],
                ["Error events", result.get("errors")],
            ],
            "note": "Logical sizes count regular-file entries. Incomplete branches contribute observed amounts.",
        },
        {
            **common,
            "name": "Storage distribution",
            "columns": [
                "Directory",
                "Logical bytes",
                "Regular files",
                "Descendant directories",
                "Latest modification in subtree (UTC)",
                "Latest creation in subtree (UTC)",
                "Coverage",
            ],
            "rows": rows,
            "available_rows": len(nodes),
            "identified": identified,
            "settings": "Sort: Logical bytes descending",
            "note": f"Observed first-level branches. Additional observed names omitted from retention: {omitted if omitted is not None else 'unknown'}. Files directly under the root contribute to the observation totals.",
        },
    ]
    if summary.get("direct_files"):
        sections.append({
            **common,
            "name": "Root-level files",
            "columns": ["Directory", "Logical bytes", "Regular files", "Modified (UTC)", "Coverage"],
            "rows": [["Files in current directory", summary["direct_bytes"], summary["direct_files"],
                      stamp(summary.get("direct_mtime_ns")) or None, direct_file_coverage(summary)]],
            "note": "Files directly under the selected directory contribute to the observation totals.",
        })
    if profile == "technical":
        scope, criteria = result.get("scope", {}), result.get("criteria", {})
        sections.append({
            **common,
            "name": "Collection parameters",
            "columns": ["Measurement", "Observed value"],
            "rows": [
                ["Collection preset", result["profile"]],
                ["Traversal depth", scope.get("traversal_depth")],
                ["Retention depth", scope.get("aggregation_depth")],
                ["Exclusion patterns applied", len(scope.get("excludes", ()))],
                ["Error events", result["errors"]],
                ["Activity rule", criteria.get("rule")],
                ["Candidate limit", result.get("limits", {}).get("candidate_limit")],
                ["Directory summaries omitted", result["detail"].get("nodes_omitted")],
            ],
            "note": "The scanner traversed metadata iteratively. Link targets and unapproved filesystem boundaries were excluded.",
        })
    return sections


def _section(section, result, identified, gates, limit, budget, *, built_in_overview=False):
    _require(
        (section.get("result_id"), section.get("revision")) == (result["result_id"], result["revision"])
    )
    columns = section["columns"]
    _require(isinstance(columns, (tuple, list)) and 0 <= len(columns) <= MAX_COLUMNS)
    records = section["rows"]
    _require(isinstance(records, (tuple, list)) and (columns or not records))
    required = set(section.get("requires", []))
    _require(required <= set(GATES))
    if section["name"] in search_export.TABLE_COLUMNS:
        required.add("file_findings")
    named = section.get("identified", False)
    _require(type(named) is bool)
    if named and (records or section.get("chart")):
        if section["name"] == "Permissions and identity":
            required.update(("acl", "inventory", "file_findings"))
            if result.get("features", {}).get("identity"):
                required.add("identity")
            if result.get("features", {}).get("directory_service"):
                required.add("enrichment")
        if section["name"] in (
            "Largest files",
            "Duplicates & Similarity",
            "Longest file paths",
            "Longest components",
            "File compatibility",
        ):
            required.add("file_findings")
    if named and not identified or not all(gates.get(k) for k in required):
        raise PermissionError("The requested analysis contains values restricted by report policy.")
    headers = [_text(c, 160) for c in columns]
    rows = []
    remaining = budget
    for row in records[:limit]:
        _require(isinstance(row, (tuple, list)) and len(row) == len(headers))
        values = []
        for v in row:
            if isinstance(v, str):
                v = _text(v, 2048)
            else:
                _require(v is None or type(v) in (bool, int, float) and math.isfinite(v))
            values.append(v)
        cost = len(json.dumps(values, ensure_ascii=True)) + len(values) * 32 + 32
        if remaining < cost:
            break
        remaining -= cost
        rows.append(values)
    available = section.get("available_rows", len(records))
    _require(type(available) is int and available >= len(records))
    saved = {
        "name": section["name"],
        "identified": named,
        "requires": sorted(required),
        "columns": headers,
        "rows": rows,
        "available_rows": available,
        "omitted_rows": available - len(rows),
        "note": _text(section.get("note", ""), 2048),
        "settings": _text(section.get("settings", ""), 2048),
    }
    chart = section.get("chart")
    if chart:
        points = chart["points"]
        _require(isinstance(points, (tuple, list)))
        pairs = []
        for label, amount in points[:limit]:
            if amount is not None:
                _require(type(amount) in (int, float) and math.isfinite(amount))
                pairs.append([_text(label, 256), amount])
        # Copy only the chart labels that fit the same byte budget as the table.
        while pairs and len(json.dumps(pairs, ensure_ascii=True)) * 2 > remaining:
            pairs.pop()
        size = len(json.dumps(pairs, ensure_ascii=True)) * 2
        remaining = max(0, remaining - size)
        available_points = chart.get("available_points", len(points))
        scale = chart.get("scale", "Linear")
        size_system = chart.get("size_system", "SI")
        if size_system == "bytes":
            size_system = "B"
        _require(
            type(available_points) is int
            and available_points >= len(points)
            and scale in ("Linear", "Log")
        )
        _require(
            size_system
            in (
                "auto",
                "SI",
                "IEC",
                "B",
                "kB",
                "MB",
                "GB",
                "TB",
                "PB",
                "KiB",
                "MiB",
                "GiB",
                "TiB",
                "PiB",
            )
        )
        saved["chart"] = {
            "title": _text(chart["title"], 160),
            "unit": _text(chart["unit"], 160),
            "points": pairs,
            "omitted": available_points - len(pairs),
            "scale": scale,
            "size_system": size_system,
        }
    if not named and not built_in_overview:
        saved = (search_export.anonymous_section(saved, from_saved=False)
                 if saved["name"] in search_export.SECTION_NAMES else _anonymous_table(saved))
    return saved, remaining


def explicit_view(result, selection, profile, policy, source, identified, generated):
    from .reports import MAX_SAVED, ROW_LIMIT, _identifier, _json, _time

    sections = _basic(selection)
    gates = {
        k: bool(policy.get(k) and source.get(k)) for k in (*GATES, "in_scope_output", "network_output")
    }
    allowed = gates["identifiers"] and gates["identified_reports"]
    identified = allowed if identified is None else bool(identified)
    if identified and not allowed:
        raise PermissionError("Identifying output restricted by policy")
    if selection["mode"] == "overview":
        sections = _overview(result, identified, ROW_LIMIT[profile], profile)
    raw_freshness = str(result.get("freshness", ""))
    freshness = (
        "last transferred checkpoint"
        if result.get("recovered_checkpoint")
        else (
            "stale"
            if "stale" in raw_freshness
            else "mixed"
            if "mixed" in raw_freshness
            else "sealed"
            if raw_freshness in ("sealed", "sealed observation interval")
            else "unknown"
        )
    )
    coverage = selection.get("search_coverage", result["coverage"])
    _require(coverage in ("complete", "partial", "unknown"))
    finality = (
        "provisional checkpoint"
        if result.get("recovered_checkpoint")
        else "provisional"
        if freshness != "sealed" or result["status"] != "completed"
        else "completed subtrees only"
        if coverage != "complete"
        else "final for observed scope"
    )
    view = {
        "schema_version": SCHEMA,
        "application_version": __version__,
        "profile": profile,
        "report_id": str(uuid.uuid4()),
        "result_id": _identifier(result["result_id"]),
        "revision": result["revision"],
        "generated_at": generated.isoformat(timespec="seconds"),
        "started": _time(result["started"]),
        "ended": _time(result["ended"]),
        "status": result["status"],
        "coverage": coverage,
        "finality": finality,
        "freshness": freshness,
        "scope": literal(result["root"]) if identified else "Redacted scan scope",
        "protected_scopes": [literal(s) for s in result.get("source_scopes", [])] if identified else [],
        "identified": identified,
        "policy_permissions": gates,
        "display_cap": ROW_LIMIT[profile],
        "content_mode": selection["mode"],
        "analysis_scope": selection["scope"],
        "sections": [],
    }
    remaining = BUDGET
    for section in sections:
        saved, remaining = _section(
            section,
            result,
            identified,
            gates,
            ROW_LIMIT[profile],
            remaining,
            built_in_overview=selection["mode"] == "overview",
        )
        view["sections"].append(saved)
    if len(_json(view)) > MAX_SAVED:
        raise ValueError(
            "Selected analysis text exceeds the saved report budget. Choose fewer sections or columns."
        )
    return view


def selection_preview(result, selection, profile):
    from .report_renderer import count_label

    from .reports import ROW_LIMIT

    sections = _basic(selection)
    if profile == "performance":
        if sections and sections[0]["name"] == search_export.SUMMARY:
            keys = {search_export.METRIC_LABELS[key] for key in (
                "match_count", "matching_files", "matching_directories", "listed_count", "unknown_count"
            )}
            counts = [f"{name}: {count:,}" for name, count in sections[0]["rows"]
                      if name in keys and type(count) is int]
            return "Search execution · " + " · ".join(counts)
        return "Performance Summary includes only aggregate scan execution and resource measurements. Analytical sections are inapplicable."
    if selection["mode"] == "overview":
        return f"General overview · storage totals, coverage, and up to {ROW_LIMIT[profile]} recursive first-level branch rows."
    lines = [
        f"{MODES[selection['mode']]} · {SCOPES[selection['scope']]} · up to {ROW_LIMIT[profile]} rows per section / 1 MiB table budget."
    ]
    remaining = BUDGET
    for s in sections:
        projected, remaining = _section(s, result, True, result["policy"], ROW_LIMIT[profile], remaining)
        lines.append(
            f"{s['name']}: {len(projected['rows'])} of {count_label(projected['available_rows'], 'row')}. {projected['settings']} {projected['note']}".strip()
        )
        if chart := projected.get("chart"):
            lines.append(
                f"Chart: {count_label(len(chart['points']), 'point')} shown; {chart['omitted']} omitted."
            )
    return "\n".join(lines)


def _restricted(section):
    return {
        "name": section["name"],
        "identified": False,
        "requires": [],
        "columns": [],
        "rows": [],
        "available_rows": section["available_rows"],
        "omitted_rows": section["available_rows"],
        "settings": "",
        "note": "Table omitted under the current privacy settings.",
    }


def _anonymous_table(section):
    """Regenerate only positively recognized anonymous cells from untrusted saved text."""
    import re
    from .branch_export import COLUMNS
    from .findings import LIFECYCLE_FIELDS, COMPAT_HEADINGS, DISTRIBUTIONS

    if section["name"] in search_export.SECTION_NAMES:
        return search_export.anonymous_section(section)

    columns = (
        set(COLUMNS.values())
        | set(LIFECYCLE_FIELDS.values())
        | set(COMPAT_HEADINGS)
        | set(DISTRIBUTIONS)
        | {
            "Branch coverage",
            "First-level branch",
            "Own modification time (local)",
            "Size",
            "Modified (local)",
            "Latest modification in subtree (UTC)",
            "Latest creation in subtree (UTC)",
            "Modification time coverage",
            "Creation time coverage",
            "Largest observed regular file",
            "Observed file",
            "Path or component",
            "Modification month (local calendar)",
            "Modification year (local calendar)",
            "Modification month (UTC calendar)",
            "Modification year (UTC calendar)",
            "Observed affected objects",
            "Affected logical size",
            "Directory",
            "Logical bytes",
            "Regular files",
            "Descendant directories",
            "Coverage",
            "Latest modification in subtree (local)",
            "Latest creation in subtree (local)",
            "Measurement",
            "Observed value",
            "Metric",
            "Value",
            "Logical size",
            "Files",
            "Directories",
            "Band",
            "Category",
            "Count",
            "Status",
            "Percent",
        }
    )
    columns |= {c.replace(" (local)", " (UTC)") for c in columns if c.endswith(" (local)")}
    safe = {
        "Complete",
        "Partial",
        "Unknown",
        "complete",
        "partial",
        "unknown",
        "Unavailable",
        "unavailable",
        "metadata incomplete",
        "partial traversal",
        "metadata incomplete and partial traversal",
        "N/A",
        "Logical bytes",
        "Regular files",
        "Descendant directories",
        "Error events",
        "Files in current directory",
        "Not collected",
        "Root-level files",
        "Unknown or future",
        "unknown or future",
        "unknown_or_future",
        "No regular files",
        "Insufficient evidence",
        "Review candidate",
        "Modification since cutoff",
        "< 1 KiB",
        "1 KiB to < 1 MiB",
        "1 to < 10 MiB",
        "10 to < 100 MiB",
        "100 MiB to < 1 GiB",
        ">= 1 GiB",
    }
    # A structural token is accepted in full. Arbitrary label suffixes remain private.
    token = re.compile(
        r"(?:Branch|Directory|Item|File|Object) [1-9][0-9]{0,8}|[+-]?[0-9][0-9,.]*(?: ?(?:B|kB|MB|GB|TB|PB|KiB|MiB|GiB|TiB|PiB|%|days))?|[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} [A-Z]{1,6} \(UTC[+-][0-9]{2}:[0-9]{2}\)"
    )

    def allowed(value):
        if not isinstance(value, str) or value in safe or token.fullmatch(value):
            return True
        return bool(
            re.fullmatch(
                r"(?:< |>= )?[0-9]{1,6}(?: to < [0-9]{1,6})? months|[0-9]{4}-(?:0[1-9]|1[0-2])|"
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(?:\.[0-9]{1,9})?(?:Z|[+-]00:00)",
                value,
            )
        ) or any(
            value.endswith(suffix) and token.fullmatch(value[: -len(suffix)])
            for suffix in (
                " (observed; metadata incomplete)",
                " (observed; partial traversal)",
                " (observed; metadata incomplete and partial traversal)",
                " observed",
            )
        )

    if section["name"] == "Permissions and identity":
        return _restricted(section)
    if section["name"] == "Duplicates & Similarity":
        from .comparison_export import anonymous_section

        return anonymous_section(section)
    original_columns = section["columns"]
    identifiers = {
        "Directory",
        "Relative path",
        "Directory name",
        "First-level branch",
        "Observed file",
        "Largest observed regular file",
        "Path",
        "Path or component",
    }

    def cell(column, value, number):
        if column in identifiers:
            if value is None:
                return None
            if isinstance(value, str) and (
                value in ("Root-level files", "Files in current directory")
                or re.fullmatch(r"(?:Directory|Branch|File|Item|Object) [1-9][0-9]{0,8}", value)
            ):
                return value
            return f"Item {number}"
        return (
            value
            if column in columns
            and column not in ("Branch root owner (native ID)", "Branch root group (native ID)")
            and allowed(value)
            else None
        )

    safe_settings = []
    for setting in section["settings"].split(" · "):
        if re.fullmatch(
            r"Size units: (?:auto|SI|IEC|bytes|B|[kKMGTPE]i?B)|Top [0-9]{1,8}|Minimum: [0-9.,]+ (?:B|[kKMGTPE]i?B)|Chart: (?:Logical size|Files|Directories|Tree %|Capacity %|Used %|Size / Quota %), (?:Log|Linear)",
            setting,
        ):
            safe_settings.append(setting)
        elif setting in {
            f"Sort: {c} {d}"
            for c in original_columns
            if c in columns
            for d in ("ascending", "descending")
        }:
            safe_settings.append(setting)
    chart = section.get("chart")
    section = {k: v for k, v in section.items() if k != "chart"}
    if chart and chart["unit"] in (
        "logical bytes",
        "Logical size",
        "Files",
        "Directories",
        "Tree %",
        "Capacity %",
        "Used %",
        "Size / Quota %",
    ):
        section["chart"] = dict(
            chart,
            title=section["name"],
            points=[
                [label if allowed(label) else f"Item {i}", value]
                for i, (label, value) in enumerate(chart["points"], 1)
            ],
        )
    section.update(
        columns=[v if v in columns else f"Column {i}" for i, v in enumerate(section["columns"], 1)],
        rows=[
            [cell(column, v, i) for column, v in zip(original_columns, row)]
            for i, row in enumerate(section["rows"], 1)
        ],
        note="Anonymous projection: unavailable or restricted cells are omitted.",
        settings=" · ".join(safe_settings),
        identified=False,
        requires=[],
    )
    return section


def redact_view(view):
    for i, section in enumerate(view["sections"]):
        view["sections"][i] = _anonymous_table(section)
    view.update(scope="Redacted scan scope", identified=False, protected_scopes=[])


def load_explicit(data, policy):
    from .reports import COVERAGE, ROW_LIMIT, STATUS, _identifier, _time
    import re

    try:
        _require(
            set(data)
            == {
                "schema_version",
                "application_version",
                "profile",
                "report_id",
                "result_id",
                "revision",
                "generated_at",
                "started",
                "ended",
                "status",
                "coverage",
                "finality",
                "freshness",
                "scope",
                "protected_scopes",
                "identified",
                "policy_permissions",
                "display_cap",
                "content_mode",
                "analysis_scope",
                "sections",
            }
        )
        _require(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", data["application_version"]))
        _require(data["profile"] in ROW_LIMIT and data["display_cap"] == ROW_LIMIT[data["profile"]])
        _require(all(_identifier(data[k]) == data[k] for k in ("report_id", "result_id")))
        _require(type(data["revision"]) is int and data["revision"] > 0)
        _require(all(_time(data[k]) is not None for k in ("generated_at", "started", "ended")))
        _require(
            data["status"] in STATUS
            and data["coverage"] in COVERAGE
            and data["finality"]
            in (
                "provisional",
                "provisional checkpoint",
                "completed subtrees only",
                "final for observed scope",
            )
            and data["freshness"]
            in ("sealed", "mixed", "stale", "unknown", "last transferred checkpoint")
        )
        _require(
            data["finality"] != "final for observed scope"
            or (
                data["status"] == "completed"
                and data["coverage"] == "complete"
                and data["freshness"] == "sealed"
            )
        )
        _require(data["content_mode"] in MODES and data["analysis_scope"] in SCOPES)
        named = data["identified"]
        gates = data["policy_permissions"]
        _require(
            type(named) is bool
            and isinstance(gates, dict)
            and set(gates) == {*GATES, "in_scope_output", "network_output"}
            and all(type(v) is bool for v in gates.values())
        )
        if named and not all(policy.get(k) and gates[k] for k in ("identifiers", "identified_reports")):
            raise PermissionError("Identifying output restricted by policy")
        _require(
            isinstance(data["scope"], str)
            and len(data["scope"]) <= 32768
            and literal(data["scope"]) == data["scope"]
        )
        _require(
            isinstance(data["protected_scopes"], list)
            and len(data["protected_scopes"]) <= 4
            and all(
                isinstance(s, str) and len(s) <= 32768 and literal(s) == s
                for s in data["protected_scopes"]
            )
        )
        _require(named or data["scope"] == "Redacted scan scope" and not data["protected_scopes"])
        _basic(
            {"mode": data["content_mode"], "scope": data["analysis_scope"], "sections": data["sections"]}
        )
        for i, s in enumerate(data["sections"]):
            _require(
                s.keys()
                <= {
                    "name",
                    "identified",
                    "requires",
                    "columns",
                    "rows",
                    "available_rows",
                    "omitted_rows",
                    "settings",
                    "note",
                    "chart",
                }
            )
            _require(type(s["identified"]) is bool and (not s["identified"] or named))
            _require(isinstance(s["requires"], list) and set(s["requires"]) <= set(GATES))
            _require(
                isinstance(s["columns"], list)
                and len(s["columns"]) <= MAX_COLUMNS
                and all(isinstance(c, str) and len(c) <= 180 for c in s["columns"])
            )
            _require(isinstance(s["rows"], list) and len(s["rows"]) <= data["display_cap"])
            _require(
                type(s["available_rows"]) is int
                and type(s["omitted_rows"]) is int
                and s["omitted_rows"] >= 0
                and len(s["rows"]) + s["omitted_rows"] == s["available_rows"]
            )
            _require(all(isinstance(s[k], str) and len(s[k]) <= 2100 for k in ("settings", "note")))
            for row in s["rows"]:
                _require(
                    isinstance(row, list)
                    and len(row) == len(s["columns"])
                    and all(
                        v is None
                        or isinstance(v, str)
                        and len(v) <= 2100
                        and literal(v) == v
                        or type(v) in (int, float, bool)
                        and math.isfinite(v)
                        for v in row
                    )
                )
            if "chart" in s:
                chart = s["chart"]
                _require(
                    set(chart) == {"title", "unit", "points", "omitted", "scale", "size_system"}
                    and chart["scale"] in ("Linear", "Log")
                    and chart["size_system"]
                    in (
                        "auto",
                        "SI",
                        "IEC",
                        "B",
                        "kB",
                        "MB",
                        "GB",
                        "TB",
                        "PB",
                        "KiB",
                        "MiB",
                        "GiB",
                        "TiB",
                        "PiB",
                    )
                    and all(
                        isinstance(chart[k], str) and len(chart[k]) <= 180 for k in ("title", "unit")
                    )
                    and type(chart["omitted"]) is int
                    and chart["omitted"] >= 0
                )
                _require(
                    len(chart["points"]) <= data["display_cap"]
                    and all(
                        isinstance(p, list)
                        and len(p) == 2
                        and isinstance(p[0], str)
                        and len(p[0]) <= 275
                        and type(p[1]) in (int, float)
                        and math.isfinite(p[1])
                        for p in chart["points"]
                    )
                )
            # Saved strings have no structural type information for their sensitivity.
            # Derive the minimum gates from the analytical section independently of
            # any declarations in the input, and keep only recognized anonymous
            # measurements across a redaction or policy reduction.
            effective = {k: bool(policy.get(k) and gates[k]) for k in GATES}
            required = set(s["requires"])
            if s["name"] == "Permissions and identity":
                required.update(("acl", "identity", "enrichment", "inventory", "file_findings"))
            if s["name"] in (
                "Largest files",
                "Longest paths",
                "Longest file paths",
                "Longest components",
                "Compatibility",
                "File compatibility",
                "Directory compatibility",
                "Inactivity",
                "File type",
            ) or s["name"] in search_export.TABLE_COLUMNS:
                required.add("file_findings")
            if not all(effective[k] for k in required):
                data["sections"][i] = _restricted(s)
            elif not named or not s["identified"] or any(not policy.get(k) and gates[k] for k in GATES):
                data["sections"][i] = _anonymous_table(s)
        return data
    except TypeError, KeyError, AttributeError, OverflowError, RecursionError:
        raise ValueError("Invalid or incompatible analysis report") from None
