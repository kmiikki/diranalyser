"""Headless rendering worker. Input consists exclusively of an authorized report view."""

from __future__ import annotations

import csv
import gzip
import html
import io
import json
import re
import sys
from contextlib import contextmanager
from pathlib import Path


if __package__:
    from . import permission_display as pd
    from .ordering import analysis_order, category_order, ordered
    from .report_dependencies import import_issue
else:  # Executed directly by the isolated report worker.
    import permission_display as pd
    from ordering import analysis_order, category_order, ordered
    from report_dependencies import import_issue


def formatted(value):
    if value is None:
        return "Unavailable"
    if type(value) is bool:
        return "Yes" if value else "No"
    if type(value) is int:
        return f"{value:,}"
    if type(value) is float:
        return f"{value:.7g}" if 0 < abs(value) < 0.01 else f"{value:,.2f}"
    return str(value)


def count_label(count, singular, plural=None):
    noun = singular if count == 1 else plural or singular + "s"
    return f"{count:,} {noun}" if count is not None else f"{noun.capitalize()}: N/A"


def direct_file_coverage(record):
    """Old observations establish direct coverage only when the whole scope was covered."""
    return record.get(
        "direct_file_coverage", "complete" if record["coverage"] == "complete" else "unknown"
    )


UNITS = ("SI", "IEC", "bytes", "B", "kB", "MB", "GB", "TB", "PB", "KiB", "MiB", "GiB", "TiB", "PiB")


def size(value, system="SI"):
    if value is None:
        return "N/A"
    if system in {"bytes", "B"}:
        return f"{value:,} B"
    if system in UNITS[4:]:
        exponent = "kmgtp".index(system[0].lower()) + 1
        divisor = 1024 if "i" in system else 1000
        return f"{value / divisor**exponent:,.2f} {system}"
    step = 1024 if system == "IEC" else 1000
    for unit in (
        ("B", "KiB", "MiB", "GiB", "TiB", "PiB") if step == 1024 else ("B", "kB", "MB", "GB", "TB", "PB")
    ):
        if abs(value) < step or unit.endswith("PB") or unit.endswith("PiB"):
            return f"{value:,.0f} {unit}" if unit == "B" else f"{value:,.2f} {unit}"
        value /= step


def human_size(value, system="SI"):
    return "Unavailable" if value is None else size(value, system)


LOCAL_TIME_NOTE = "All timestamps are displayed in local time, including applicable daylight saving time."


def report_time(value, profile):
    return local_time(value, detail="offset" if profile == "technical" else "compact")


def report_sizes(view):
    return view.get("chart_unit", "SI")


def report_categories(mode, mapping):
    keys = category_order(mode, ((label, count, None) for label, count in mapping.items()))
    return ordered(mapping.items(), lambda row: keys[row[0]], analysis_order(mode)[1], lambda row: row[0])


def local_time(value, *, detail="full"):
    """Convert each aware instant using the operating system's rules for that date."""
    from datetime import datetime, timezone

    if value is None or value == "":
        return "Unavailable"
    if isinstance(value, int):
        from datetime import timedelta

        value = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=value // 10**9)
    elif isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.tzinfo is None:
        raise ValueError("A timestamp must have a timezone")
    local = value.astimezone()
    if detail == "compact":
        return f"{local:%Y-%m-%d %H:%M:%S}"
    offset = local.strftime("%z")
    value = offset[:3] + ":" + offset[3:5] + (":" + offset[5:] if len(offset) > 5 else "")
    if detail == "offset":
        return f"{local:%Y-%m-%d %H:%M:%S} {value}"
    return f"{local:%Y-%m-%d %H:%M:%S %Z} (UTC{value})"


def lookup_description(raw, *, profile=None):
    if not raw:
        return "Not requested"
    try:
        facts = json.loads(raw)
    except ValueError, TypeError:
        return "Lookup detail exceeded the retained text limit"

    def entries(record):
        for key, val in record.items():
            if isinstance(val, dict):
                yield from entries(val)
            elif val is not None:
                when = key in ("time", "queried_at") or key.endswith("_utc")
                display = (
                    (report_time(val, profile) if profile else local_time(val))
                    if when
                    else pd.status_text(val)
                    if key in ("resolution", "enrichment", "status")
                    else formatted(val)
                )
                yield f"{heading(key)}: {display}"

    return " · ".join(entries(facts)) or "No lookup detail"


def display_value(key, value, *, profile=None, system="SI"):
    if isinstance(value, str) and value.startswith("{") and '"resolution"' in value:
        return lookup_description(value, profile=profile)
    if value is not None:
        if key in ("scanner_peak_bytes", "application_peak_bytes"):
            return f"{value / (1 << 20):,.2f} MiB"
        if key == "elapsed_seconds_per_object":
            return (
                f"{value * 1e6:,.2f} µs"
                if value < 0.001
                else f"{value * 1000:,.3f} ms"
                if value < 1
                else f"{value:,.3f} s"
            )
        if key in ("elapsed_seconds", "active_seconds", "paused_seconds"):
            return f"{value:,.6f} s"
        if key in ("average_regular_file_bytes", "logical_bytes"):
            return human_size(value, system)
    if is_timestamp(key):
        return report_time(value, profile) if profile else local_time(value)
    return formatted(value)


def is_timestamp(key):
    return (
        key
        in {
            "started",
            "ended",
            "generated_at",
            "reference",
            "cutoff",
            "earliest_review",
            "departure",
            "cutoff_ns",
            "reference_ns",
            "departure_ns",
        }
        or key.endswith("_mtime_ns")
        or key == "mtime_ns"
    )


def observation_measurement(section, key, value):
    # The observation record mixes measurements and text. Keep its field types
    # through formatting, including fields whose measurement was unavailable.
    if is_timestamp(key):
        return False
    return (
        type(value) in (int, float)
        or key
        in {
            "access_denied",
            "age_seconds_at_export",
            "allocated_bytes",
            "application_peak_bytes",
            "average_regular_file_bytes",
            "candidate_count",
            "candidate_logical_bytes",
            "descendant_directories",
            "directories",
            "directories_per_second",
            "direct_bytes",
            "direct_files",
            "elapsed_seconds",
            "elapsed_seconds_per_object",
            "active_seconds",
            "paused_seconds",
            "physical_reclaimable_bytes",
            "error_events",
            "files",
            "files_per_second",
            "free",
            "logical_bytes",
            "objects",
            "objects_per_second",
            "quota_bytes",
            "regular_files",
            "retention_depth",
            "scanner_peak_bytes",
            "total",
            "traversal_depth",
            "used",
        }
        or (section.startswith("Operational labels / ") and key == "3")
    )


def criteria_text(criteria, profile=None):
    lines = [
        f"{criteria['preset'].title()} scan. Retained directory levels: {criteria['retention_depth']}.",
        "Traversal depth: "
        + str(
            criteria["traversal_depth"]
            if criteria.get("traversal_depth") is not None
            else "all available levels"
        )
        + ".",
        f"Excluded patterns: {criteria['excluded_count']}. Links and filesystem boundaries are skipped.",
    ]
    if criteria.get("cutoff"):
        objects = "files" if criteria["rule"] == "file_only" else "files and directories"
        lines.append(f"Review {objects} modified strictly before {report_time(criteria['cutoff'], profile)}.")
    if criteria.get("earliest_review"):
        lines.append("Earliest review: " + report_time(criteria["earliest_review"], profile) + ".")
    return " ".join(lines)


def heading(key):
    return {
        "time": "Lookup time (local)",
        "queried_at": "Provider query (local)",
        "expires_utc": "Account expiry (local)",
        "approximate_account_logon_utc": "Approximate account logon (local)",
        "scanner_peak_bytes": "Scanner peak memory",
        "application_peak_bytes": "Application peak memory",
        "elapsed_seconds_per_object": "Average elapsed time per object",
        "average_regular_file_bytes": "Average regular-file size",
        "objects": "Files and descendant directories",
        "elapsed_seconds": "Elapsed time",
    }.get(key, key.replace("_", " ").capitalize())


def shorten(text, limit=100):
    return text if len(text) <= limit else text[: limit - 3] + "..."


def items(view):
    """Flatten only controlled dictionaries and bounded authorized rows for tabular export."""

    def flatten(section, key, value):
        if isinstance(value, (list, dict)):
            parent = heading(key) if section == "Observation" else section + " / " + str(key)
            children = value.items() if isinstance(value, dict) else enumerate(value, 1)
            for name, metric in children:
                yield from flatten(parent, str(name), metric)
        else:
            yield section, key, value

    for key, value in view.items():
        yield from flatten("Observation", key, value)


def permission_sections(view):
    """Render bounded, policy-projected records identically for PDF and HTML."""

    def unpack(raw):
        try:
            value = json.loads(raw)
            return value if isinstance(value, dict) else {}
        except TypeError, ValueError, RecursionError:
            return {}

    selection = view.get("permission_selection")
    if selection:
        if __package__:
            from .permission_selection import selection_lines
        else:
            from permission_selection import selection_lines
        yield (
            "Permission selection and coverage",
            ("Observation",),
            [(line,) for line in selection_lines(selection)]
            + [
                (
                    "Directory sizes include observed descendants. Overlapping branches must not be summed.",
                )
            ],
        )
    for kind, caption in (
        ("root", "Scan root"),
        ("directory", "Retained matching directory examples"),
        ("file", "Retained matching file examples"),
    ):
        rows = [
            (r["label"], human_size(r["logical_bytes"], report_sizes(view)), "Complete" if r["size_complete"] else "Partial")
            for r in view.get("permission_matches", [])
            if ("root" if r["label"] == "." else r["kind"]) == kind
        ]
        if rows:
            yield caption, ("Path", "Logical size", "Size coverage"), rows

    index = {}
    technical = view["profile"] == "technical"
    for role in ("owner", "group"):
        records = [r for r in view.get("principal_summaries", []) if r["role"] == role]
        if not records:
            continue
        rows = []
        for row in records:
            kind = "user" if role == "owner" else "group"
            facts = unpack(row["lookup"])
            identifier = row["identifier"]
            index[kind, identifier] = facts
            name = pd.principal(kind, identifier, facts)
            cells = [
                name,
                row["directories"],
                row["files"],
                human_size(row["logical_bytes"], report_sizes(view)),
                ", ".join(row["objects"]),
            ]
            if technical:
                cells.insert(1, identifier)
            else:
                account = facts.get("account", {})
                states = [facts.get("resolution", "NOT_CHECKED"), facts.get("enrichment", "NOT_CHECKED")]
                if account.get("expired") is True and "EXPIRED" not in states:
                    states.append("EXPIRED")
                cells.append(" / ".join(pd.status_text(s) for s in states))
            rows.append(cells)
        columns = [role.title(), "Directories", "Files", "Logical size", "Observed objects"]
        if technical:
            columns.insert(1, "Native ID")
        else:
            columns.append("Resolution / account status")
        yield role.title() + " observations", columns, rows
    identities = []
    for kind, identifier, raw in view.get("identity_evidence", []):
        facts = unpack(raw)
        index[kind, identifier] = facts
        if len(identities) < 24:
            identities.append(
                (
                    pd.principal(kind, identifier, facts),
                    kind,
                    identifier,
                    shorten(lookup_description(raw, profile=view["profile"]), 950),
                )
            )
    if identities:
        yield (
            "Identity lookups · bounded technical evidence",
            ("Principal", "Kind", "Native ID", "Observed lookup facts"),
            identities,
        )
    seen = set()
    for record in view.get("native_permissions", []):
        raw = record["descriptor"]
        if raw in seen or len(seen) >= 8:
            continue
        seen.add(raw)
        desc = unpack(raw)
        caption = "Native permissions · " + shorten(record["label"], 160)
        if not desc:
            yield caption, ("Evidence",), [("Native descriptor unavailable or truncated",)]
            continue
        fields = []
        for role, kind in (("owner", "user"), ("group", "group")):
            identifier = desc.get(role)
            if identifier is not None:
                fields.append((role.title(), pd.observed_name(kind, identifier, index), identifier))
        fields.extend(
            [
                ("Native status", desc.get("status", "Unknown"), desc.get("provider", "Unknown")),
                ("Effective access", "Unknown", "Configured observations only"),
            ]
        )
        if "mode" in desc:
            fields.append(("POSIX permissions", pd.mode_text(desc["mode"]), pd.mode_octal(desc["mode"])))
        if "dacl" in desc:
            fields.append(("DACL", pd.dacl_text(desc), desc["dacl"]))
        if "descriptor_control" in desc:
            control = desc["descriptor_control"]
            fields.append(
                ("DACL protected", formatted(bool(control & 0x1000)), f"Control 0x{control:04X}")
            )
        if record["capped"]:
            fields.append(("Coverage", "Descriptor shortened", "Ordered prefix only"))
        yield caption, ("Field", "Observation", "Native value / context"), fields
        for title, columns, rows in pd.native_tables(desc, index):
            if rows:
                yield title, columns, rows


def permission_numeric_columns(columns):
    measurements = {"Directories", "Files", "Logical size", "Order", "Access mask"}
    return tuple(i for i, column in enumerate(columns) if column in measurements)


def explicit_context(view, *, visual=True):
    is_search = any(section["name"] == "Search overview" for section in view["sections"])
    if is_search:
        mode, scope = "Search", "Retained search observation"
    else:
        mode = {
            "overview": "General overview",
            "current": "Current analysis",
            "selected": "Selected analyses",
            "all": "All collected analyses",
        }[view["content_mode"]]
        scope = "First-level directories" if view["analysis_scope"] == "first-level" else "Normal analysis"
    zone = "local" if visual else "UTC"

    def instant(key):
        return report_time(view[key], view["profile"]) if visual else view[key]

    rows = [
        ("Report content", mode),
        ("Analysis scope", scope),
        ("Source", view["scope"]),
        ("Observation", view["result_id"]),
        ("Revision", view["revision"]),
        (f"Started ({zone})", instant("started")),
        (f"Ended ({zone})", instant("ended")),
        ("Report ID", view["report_id"]),
        ("Profile row limit per section", view["display_cap"]),
        ("Status / coverage", view["status"] + " / " + view["coverage"]),
        ("Finality", view["finality"]),
    ]
    if view["profile"] == "technical" or is_search:
        rows.extend([
            ("Application version", view["application_version"]),
            (f"Report generated ({zone})", instant("generated_at")),
        ])
    if view["profile"] == "technical":
        rows += [
            ("Report schema", view["schema_version"]),
            ("Freshness", view["freshness"]),
            ("Effective output policy", ", ".join(
                heading(k) + (" permitted" if on else " restricted")
                for k, on in view["policy_permissions"].items()
            )),
        ]
    return rows


def lifecycle_local_time(value, profile="standard"):
    """Treat malformed saved presentation cells as unavailable."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return report_time(value, profile)
    except ValueError, OverflowError, OSError:
        return None


def search_report_time(value, profile):
    shown = lifecycle_local_time(value, profile)
    if shown and profile == "technical":
        fraction = re.search(r"\.\d{1,9}(?=Z|\+00:00$)", value)
        if fraction:
            return shown[:19] + fraction[0] + shown[19:]
    return shown


def explicit_sections(view, *, local_timestamps=False):
    for section in view["sections"]:
        explanation = " ".join(
            filter(
                None,
                (
                    section["settings"],
                    section["note"],
                    f"{len(section['rows'])} of {count_label(section['available_rows'], 'row')} shown; {section['omitted_rows']} omitted.",
                ),
            )
        )
        columns, rows = section["columns"], section["rows"]
        if local_timestamps:
            search = section["name"].startswith("Search ")
            convert_time = search_report_time if search else lifecycle_local_time
            timestamps = {i for i, column in enumerate(columns) if column.endswith(" (UTC)")}
            sizes = {i for i, column in enumerate(columns) if column in (
                "Logical size", "Affected logical size", "Size", "Observed file bytes"
            ) or column == "Logical bytes" and view["profile"] != "technical"}
            columns = [
                column.replace("(UTC)", "(local)") if i in timestamps
                else "Logical size" if i in sizes and column == "Logical bytes"
                else column
                for i, column in enumerate(columns)
            ]
            explanation = explanation.replace(" (UTC) ascending", " (local) ascending").replace(
                " (UTC) descending", " (local) descending"
            )
            rows = [
                [
                    convert_time(value, view["profile"]) if i in timestamps
                    else human_size(value, report_sizes(view)) if i in sizes and type(value) is int
                    else formatted(value) if type(value) in (int, float, bool) else value
                    for i, value in enumerate(row)
                ]
                for row in rows
            ]
            if search and section["name"] in ("Search overview", "Search criteria"):
                rows = [
                    [label.replace("(UTC)", "(local)"), convert_time(value, view["profile"])]
                    if label.endswith(" (UTC)") else [label, value]
                    for label, value in rows
                ]
        yield section["name"], explanation, columns, rows
        if chart := section.get("chart"):
            yield (
                chart["title"] + " chart",
                f"{chart['scale']} scale. {count_label(chart['omitted'], 'point')} omitted.",
                ("Category", chart["unit"]),
                chart["points"],
            )


def chart_fractions(chart):
    """Use one scale and byte unit for every plotted value, including the endpoint."""
    if __package__:
        from .chart_axis import logarithmic_axis, size_axis
    else:
        from chart_axis import logarithmic_axis, size_axis

    values = [value for _, value in chart["points"]]
    peak = max(values, default=0)
    divisor, unit = 1, chart["unit"]
    if unit.lower() in ("logical bytes", "bytes"):
        unit, divisor = size_axis(peak, chart["size_system"])
    positive = [value for value in values if value > 0]
    axis = (
        logarithmic_axis(min(positive), peak, 240, 40, exact_end=True)
        if positive and chart["scale"] == "Log"
        else None
    )
    return unit, [
        (label, value / divisor, axis.fraction(value) if axis else (value / peak if peak else 0))
        for label, value in chart["points"]
    ]


def chart_data(view, kind):
    if "content_mode" in view:
        if view["content_mode"] != "overview" or kind not in ("size", "files", "directories", "tree"):
            raise ValueError("No matching standalone chart for this report selection")
        nodes = next((s["rows"] for s in view["sections"] if s["name"] == "Storage distribution"), [])
        column = {"files": 2, "directories": 3}.get(kind, 1)
        unit = {1: "Observed logical bytes", 2: "Regular files", 3: "Descendant directories"}[column]
        pairs = [(r[0], r[column]) for r in nodes if r[column] is not None]
        if kind == "tree":
            totals = next((dict(s["rows"]) for s in view["sections"] if s["name"] == "Observation"), {})
            total = totals.get("Logical bytes")
            pairs = [(label, value * 100 / total) for label, value in pairs] if total else []
            unit = "Percent of observed tree"
        return "Observed first-level branches", unit, pairs
    if view["profile"] == "performance":
        return "File size distribution", "Observed files", report_categories("File size", view["file_size_counts"])
    bins = {
        "age-count": ("age_count_bins", "Age distribution", "Observed files"),
        "age-bytes": ("age_byte_bins", "Age distribution", "Observed logical bytes"),
        "file-size": ("size_bins", "File size distribution", "Observed files"),
    }
    if kind in bins:
        field, title, unit = bins[kind]
        return title, unit, report_categories("File size" if kind == "file-size" else "File age", view[field])
    if kind in ("monthly", "yearly"):
        return (
            f"{kind.title()} file mtime distribution ("
            + ("local calendar" if view.get("local_period_bytes") else "UTC calendar")
            + ")",
            "Observed logical bytes",
            report_categories("Modification month", (view.get("local_period_bytes") or view["period_bytes"])[kind]),
        )
    if kind == "branch-age":
        return (
            "Age distribution by branch",
            "Observed logical bytes",
            [
                (row["label"], sum(values))
                for row, values in zip(view["branches"], view["branch_age_bytes"])
            ],
        )
    if kind in ("cumulative-age", "cumulative-bytes"):
        key = "age_byte_bins" if kind == "cumulative-bytes" else "age_count_bins"
        total = 0
        pairs = []
        for label, count in reversed(list(view[key].items())):
            if label in ("future", "unknown", "unknown or future"):
                continue
            total += count
            pairs.append((label, total))
        return (
            "Cumulative older file data",
            ("Logical bytes" if kind == "cumulative-bytes" else "Observed files")
            + " at or above bin start",
            list(reversed(pairs)),
        )
    field = {"candidates": "candidates", "largest-files": "largest_files"}.get(kind, "branches")
    measure = kind if kind in ("files", "directories") else "logical_bytes"
    rows = [(row["label"], row[measure]) for row in view[field] if row[measure] is not None]
    if field == "branches":
        direct_key = {"logical_bytes": "direct_bytes", "files": "direct_files"}.get(measure)
        direct = view["totals"].get(direct_key)
        if direct is not None and view["totals"].get("direct_files") and view["profile"] != "executive":
            rows.append(("Files in current directory", direct))
    if kind in ("files", "directories"):
        rows = ordered(rows, lambda row: row[1], True, lambda row: row[0])
    elif field == "branches" and view["profile"] != "executive":
        rows = ordered(rows, lambda row: row[1], analysis_order("Storage distribution")[1], lambda row: row[0])
    title = {
        "size": "Observed storage by branch",
        "files": "Regular files by branch",
        "directories": "Descendant directories by branch",
        "tree": "Share of observed tree",
        "capacity": "Logical size relative to reported capacity",
        "used": "Logical size relative to reported used space",
        "quota": "Logical size relative to configured limit",
        "candidates": "Inactive branches for review",
        "largest-files": "Largest observed files",
        "pareto": "Cumulative share by branch",
    }[kind]
    denominator = {
        "tree": view["totals"]["logical_bytes"],
        "capacity": view["capacity"]["total"],
        "used": view["capacity"]["used"],
        "quota": view["quota_bytes"],
        "pareto": view["totals"]["logical_bytes"],
    }.get(kind)
    if kind in ("tree", "capacity", "used", "quota", "pareto"):
        if not denominator:
            return title, "Percent (denominator unavailable)", []
        if kind == "pareto":
            running = 0
            cumulative = []
            for label, value in rows:
                running += value
                cumulative.append((label, running * 100 / denominator))
            rows = cumulative
        else:
            rows = [(label, value * 100 / denominator) for label, value in rows]
        return title, "Percent", rows
    unit = {
        "logical_bytes": "Observed logical bytes",
        "files": "Regular files",
        "directories": "Descendant directories",
    }[measure]
    return title, unit, rows


def chart_series(view, kind):
    if __package__:
        from .chart_axis import size_axis
    else:
        from chart_axis import size_axis

    title, unit, data = chart_data(view, kind)
    divisor = 1
    if "bytes" in unit.lower() and data:
        name, divisor = size_axis(max(v for _, v in data), view.get("chart_unit", "SI"))
        data = [(label, value / divisor) for label, value in data]
        unit = unit.replace("bytes", f"size ({name})")
    if kind in ("size", "files", "directories", "tree", "capacity", "used", "quota", "pareto"):
        measure = kind if kind in ("files", "directories") else "logical_bytes"
        unknown = sum(row[measure] is None for row in view.get("branches", ()))
        if unknown:
            title += f" ({unknown} unavailable omitted)"
    return title, unit, data, divisor


def chart_file(view, kind, fmt, path):
    import matplotlib as mpl
    from matplotlib import font_manager, ft2font
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure
    from matplotlib.ticker import MaxNLocator, ScalarFormatter

    # Keep the standard installed DejaVu font. Replace unsupported glyphs visibly.
    mpl.rcParams.update(
        {
            "text.usetex": False,
            "text.parse_math": False,
            "svg.fonttype": "none",
            "font.family": "DejaVu Sans",
            "axes.formatter.use_mathtext": False,
        }
    )
    chars = ft2font.FT2Font(font_manager.findfont("DejaVu Sans")).get_charmap()

    def glyphs(s):
        return "".join(c if ord(c) in chars else ascii(c)[1:-1] for c in s)

    title, unit, data, divisor = chart_series(view, kind)
    if len(data) > 12:
        title += f" (12 of {len(data)} rows)"
    data = data[:12]
    fig = Figure(figsize=(8.0, max(3.0, len(data) * 0.38 + 1.6)), layout="constrained")
    FigureCanvasAgg(fig)
    ax = fig.subplots()
    if data:
        labels, values = zip(*data)
        if kind == "branch-age" and view["profile"] != "performance":
            left = [0] * len(data)
            for i, label in enumerate(view["age_byte_bins"]):
                values = [row[i] / divisor for row in view["branch_age_bytes"][: len(data)]]
                ax.barh(range(len(data)), values, left=left, label=label, height=0.65)
                left = [a + b for a, b in zip(left, values)]
            ax.legend(fontsize=7, loc="upper left", bbox_to_anchor=(1.01, 1))
        elif kind.startswith("cumulative") or kind in ("monthly", "yearly"):
            ax.plot(values, range(len(data)), marker="o", color="#17665e")
        else:
            ax.barh(range(len(data)), values, color="#17665e", height=0.60)
        ax.set_yticks(range(len(data)), [shorten(glyphs(s), 48) for s in labels], fontsize=9)
        ax.invert_yaxis()
        ax.xaxis.set_major_locator(MaxNLocator(nbins=6, integer=divisor == 1 and unit != "Percent"))
        ax.xaxis.set_major_formatter(ScalarFormatter(useOffset=False))
        ax.grid(axis="x", alpha=0.18)
        ax.set_axisbelow(True)
    else:
        ax.text(0.5, 0.5, "No applicable observations", ha="center", va="center", transform=ax.transAxes)
        ax.set_yticks([])
    ax.set_title(title, loc="left", color="#163145", fontweight="bold", pad=12)
    ax.set_xlabel(unit)
    ax.spines[["top", "right"]].set_visible(False)
    fig.text(
        0.99,
        0.002,
        f"{view['status'].upper()}  /  {view['coverage'].upper()} COVERAGE",
        ha="right",
        fontsize=7,
    )
    fig.savefig(path, format="pdf" if fmt == "chart-pdf" else fmt, dpi=160)


def mount_exclusion_note(view):
    count = view.get("exclusions", {}).get("FILESYSTEM_BOUNDARY", 0)
    if not count:
        return ""
    return (
        f"Filesystem boundary entries skipped: {count:,}. Their contents are excluded from the totals."
    )


def pdf_file(v, path):
    from reportlab import __file__ as reportlab_path
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        BaseDocTemplate,
        CondPageBreak,
        Flowable,
        Frame,
        LongTable,
        PageTemplate,
        Paragraph,
        TableStyle,
    )

    profile = v["profile"]
    system = report_sizes(v)

    def shown_time(value):
        return report_time(value, profile)

    def shown_size(value):
        return human_size(value, system)

    fontdir = Path(reportlab_path).parent / "fonts"
    for name, file in (("Evidence", "Vera.ttf"), ("Evidence-Bold", "VeraBd.ttf")):
        pdfmetrics.registerFont(TTFont(name, str(fontdir / file)))
    glyphs = pdfmetrics.getFont("Evidence").face.charWidths

    def safe(s):
        normalized = "".join(c if ord(c) in glyphs else ascii(c)[1:-1] for c in str(s))
        return html.escape(normalized, quote=True)

    styles = {
        k: ParagraphStyle(
            k,
            fontName=("Evidence-Bold" if bold else "Evidence"),
            fontSize=size,
            leading=lead,
            textColor=colors.HexColor(color),
            splitLongWords=1,
            spaceBefore=above,
            spaceAfter=below,
            keepWithNext=k in {"h", "title"},
        )
        for k, bold, size, lead, color, above, below in [
            ("title", True, 25, 31, "#153646", 0, 8),
            ("h", True, 13, 18, "#185a58", 10, 4),
            ("body", False, 9, 14, "#1c3440", 0, 4),
            ("small", False, 8, 12, "#294854", 0, 2),
            ("num", True, 12, 16, "#104740", 0, 2),
            ("cell", False, 8, 11, "#213c49", 0, 0),
            ("th", True, 8, 11, "#ffffff", 0, 0),
        ]
    }
    for style in ("cell", "th"):
        styles[style + "_numeric"] = ParagraphStyle(
            style + "_numeric", parent=styles[style], alignment=TA_RIGHT
        )
    styles["table_title"] = ParagraphStyle("table_title", parent=styles["h"], keepWithNext=False)

    def p(text, style="body"):
        return Paragraph(safe(text), styles[style])

    title = (
        "Performance Summary"
        if v["profile"] == "performance"
        else "Executive Summary"
        if v["profile"] == "executive"
        else v["profile"].title() + " Report"
    )

    class Doc(BaseDocTemplate):
        def afterFlowable(self, f):
            if isinstance(f, Paragraph) and f.style.name in ("title", "h", "table_title"):
                label = f.getPlainText()
                anchor = f"section-{self.seq.nextf('bookmarks')}"
                self.canv.bookmarkPage(anchor)
                self.canv.addOutlineEntry(label, anchor, level=0 if f.style.name == "title" else 1)

    w, h = A4
    doc = Doc(
        str(path),
        pagesize=A4,
        title="Diranalyser | " + title,
        author="Diranalyser",
        creator="Diranalyser " + v["application_version"],
        subject="Storage analysis",
        leftMargin=42,
        rightMargin=42,
        topMargin=54,
        bottomMargin=49,
    )
    width = w - 84

    def header(c, doc):
        c.setFont("Evidence-Bold", 9)
        c.setFillColor(colors.HexColor("#17665e"))
        c.drawString(42, h - 29, "DIRANALYSER")
        c.setFont("Evidence", 8)
        c.drawRightString(w - 42, h - 29, title)
        c.line(42, h - 36, w - 42, h - 36)
        c.setFont("Evidence", 7)
        c.drawString(42, 27, v.get("report_id", "Aggregate performance"))
        c.drawRightString(w - 42, 27, f"Page {doc.page}")

    doc.addPageTemplates(
        PageTemplate(
            "summary",
            [Frame(42, 45, width, h - 95, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)],
            onPage=header,
        )
    )

    def table(rows, widths, numeric=(), *, numeric_fields=(), timestamps=()):
        widths = list(widths)
        if timestamps:
            measured = {
                col: max(
                    (pdfmetrics.stringWidth(str(row[col]), "Evidence", 8) + 14 for row in rows[1:]),
                    default=widths[col],
                )
                for col in timestamps
            }
            available = width - sum(measured.values())
            flexible = sum(w for col, w in enumerate(widths) if col not in measured)
            if flexible and available >= 45 * (len(widths) - len(measured)):
                widths = [
                    measured[col] if col in measured else w * available / flexible
                    for col, w in enumerate(widths)
                ]
        # Make room for a measurement when another column has room to spare.
        for col in numeric:
            need = max(
                (pdfmetrics.stringWidth(str(row[col]), "Evidence", 8) + 13 for row in rows[1:]),
                default=0,
            )
            if need > widths[col]:
                donors = [i for i in range(len(widths)) if i not in numeric and i not in timestamps]
                if donors:
                    donor = max(donors, key=widths.__getitem__)
                    extra = min(need - widths[col], max(0, widths[donor] - 65))
                    widths[col] += extra
                    widths[donor] -= extra

        def cell(row, col, header):
            style = "th" if header else "cell"
            if col in numeric or (col == 1 and row[0] in numeric_fields):
                style += "_numeric"
            return p(row[col], style)

        t = LongTable(
            [[cell(row, col, ix == 0) for col in range(len(row))] for ix, row in enumerate(rows)],
            colWidths=widths,
            repeatRows=1,
            splitByRow=1,
            splitInRow=1,
        )
        commands = [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [colors.white, colors.HexColor("#eff5f4")],
            ),
        ]
        commands.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#215955")))
        t.setStyle(TableStyle(commands))
        return t

    story = [
        p(title, "title"),
        p(f"{v['status'].upper()}   /   {v['coverage'].upper()} COVERAGE", "num"),
    ]
    section_names = {section["name"] for section in v.get("sections", ())}
    if "Search criteria" in section_names:
        criteria = next(section["rows"] for section in v["sections"] if section["name"] == "Search criteria")
        mode = next((value for label, value in criteria if label == "Search mode"), None)
        if "Search anomalies" in section_names:
            story.insert(1, p("Metadata Anomalies & Diagnostics", "h"))
        elif mode in ("strict", "normal"):
            story.insert(1, p(mode.capitalize() + " Search", "h"))
    if profile in ("executive", "standard"):
        story.append(p(LOCAL_TIME_NOTE, "small"))
    if note := mount_exclusion_note(v):
        story.append(p(note))
    if v.get("content_note"):
        story.append(p(v["content_note"]))
    if "content_mode" in v:
        story.append(p("Source: " + v["scope"]))
        context = [row for row in explicit_context(v) if row[0] != "Source"]
        story.append(table([("Observation context", "Value"), *context], [width * 0.34, width * 0.66]))
        charts = {s["chart"]["title"] + " chart": s["chart"] for s in v["sections"] if s.get("chart")}
        for name, note, columns, rows in explicit_sections(v, local_timestamps=True):
            story.extend([p(name, "h"), p(note)])
            if name in charts and rows:
                unit, points = chart_fractions(charts[name])

                class Mark(Flowable):
                    def __init__(self, fraction):
                        super().__init__()
                        self.fraction = fraction

                    def wrap(self, availWidth, availHeight):
                        self.width = availWidth
                        return availWidth, 10

                    def draw(self):
                        self.canv.setFillColor(colors.HexColor("#e4efed"))
                        self.canv.rect(0, 1, self.width, 6, stroke=0, fill=1)
                        self.canv.setFillColor(colors.HexColor("#217266"))
                        self.canv.rect(0, 1, self.width * self.fraction, 6, stroke=0, fill=1)

                chart_table = LongTable(
                    [
                        [
                            p("Category", "th"),
                            p(unit, "th_numeric"),
                            p(charts[name]["scale"] + " scale", "th"),
                        ]
                    ]
                    + [
                        [p(label, "cell"), p(formatted(value), "cell_numeric"), Mark(ratio)]
                        for label, value, ratio in points
                    ],
                    colWidths=[width * 0.40, width * 0.20, width * 0.40],
                    repeatRows=1,
                    splitInRow=1,
                )
                chart_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#215955")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ]
                    )
                )
                story.append(chart_table)
                continue
            if not columns or not rows:
                continue
            if name in ("Search overview", "Search criteria", "Search diagnostics summary") and len(columns) == 2:
                raw = next((section["rows"] for section in v["sections"] if section["name"] == name), ())
                numeric_fields = {row[0] for row in raw if type(row[1]) in (int, float)}
                data = [columns, *[["N/A" if value is None else value for value in row] for row in rows]]
                story.append(table(data, [width * .42, width * .58], numeric_fields=numeric_fields))
                continue
            keep = [
                i for i in range(len(columns))
                if i == 0 or profile == "technical" or any(row[i] not in (None, "N/A", "Unavailable") for row in rows)
            ]
            if len(keep) < len(columns):
                story.append(p("Unavailable columns: " + ", ".join(
                    column for i, column in enumerate(columns) if i not in keep
                ), "small"))
            search_table = name.startswith("Search ")
            extras = 4 if search_table else 6
            bands = [[keep[0], *keep[i:i + extras]] for i in range(1, len(keep), extras)] or [[keep[0]]]
            for band in bands:
                selected_rows = [[{"Descendant directories": "Subdirs"}.get(columns[i], columns[i]) for i in band]] + [
                    ["N/A" if row[i] is None else row[i] for i in band] for row in rows
                ]
                weights = [
                    (2.3 if search_table and columns[i] in ("Path", "Name") else 1.65) if i == 0
                    else 1.45 if columns[i].endswith(" (local)") else 1
                    for i in band
                ]
                raw = next((s["rows"] for s in v["sections"] if s["name"] == name), ())
                numeric = tuple(
                    j for j, i in enumerate(band)
                    if any(type(row[i]) in (int, float) for row in raw)
                )
                timestamps = tuple(j for j, i in enumerate(band) if columns[i].endswith(" (local)"))
                story.append(table(
                    selected_rows, [width * n / sum(weights) for n in weights], numeric,
                    timestamps=timestamps,
                ))
    elif v["profile"] == "performance":
        primary = (
            ("elapsed_seconds", "objects"),
            ("objects_per_second", "elapsed_seconds_per_object"),
            ("files_per_second", "directories_per_second"),
            ("scanner_peak_bytes", "average_regular_file_bytes"),
        )
        rows = [("Measurement", "Value", "Measurement", "Value")]
        rows += [
            (heading(a), display_value(a, v[a]), heading(b), display_value(b, v[b])) for a, b in primary
        ]
        story += [
            table(rows, [width * 0.29, width * 0.21, width * 0.3, width * 0.2], (1, 3)),
            p(v["interpretation"]),
        ]
        story += [
            p("Measurement context", "h"),
            table(
                [
                    ("Context", "Observation"),
                    ("Interval", shown_time(v["started"]) + " – " + shown_time(v["ended"])),
                    (
                        "Execution",
                        f"{v['platform']} / {v['architecture']} · {v['scan_mode']} · {v['storage_access']} / {v['storage_protocol']} · cache {v['cache_condition']}",
                    ),
                    (
                        "Population",
                        f"{count_label(v['regular_files'], 'regular file')} · {count_label(v['descendant_directories'], 'descendant directory', 'descendant directories')} · {shown_size(v['logical_bytes'])}"
                        if v["regular_files"] is not None and v["descendant_directories"] is not None
                        else "Unavailable",
                    ),
                    (
                        "Timing",
                        f"Active {display_value('active_seconds', v['active_seconds'])} · paused {display_value('paused_seconds', v['paused_seconds'])}. Rates use {v['rate_denominator']}.",
                    ),
                    (
                        "Memory",
                        v["memory_method"]
                        + " · Whole application: "
                        + display_value("application_peak_bytes", v["application_peak_bytes"]),
                    ),
                    (
                        "Coverage",
                        f"Errors {v['error_events']} · access denied {v['access_denied']} · resource limits {v['resource_limit_events']}",
                    ),
                    ("Observation", v["result_id"] + f" · revision {v['revision']}"),
                    ("Report", v["report_id"] + " · " + shown_time(v["generated_at"])),
                ],
                [width * 0.23, width * 0.77],
            ),
        ]
        story += [
            p("Capability selection", "h"),
            p(", ".join(heading(k) for k, val in v["features"].items() if val) or "Core metadata only"),
        ]
        story += [
            p("Scope and limits", "h"),
            p(
                "Exclusions: "
                + (", ".join(f"{heading(k)} {n:,}" for k, n in v["exclusions"].items()) or "none")
                + ". Collection limits: "
                + (", ".join(f"{heading(k)} {n:,}" for k, n in v["limits"].items()) or "unknown")
            ),
        ]
        if v.get("permission_work"):
            story += [
                p("Permission collection", "h"),
                p(
                    " · ".join(
                        f"{heading(k)}: {formatted(val)}" for k, val in v["permission_work"].items()
                    )
                ),
            ]
        if v["file_size_counts"]:
            story += [
                p("File size distribution", "h"),
                table(
                    [("Bin", "Files")] + report_categories("File size", v["file_size_counts"]),
                    [width * 0.6, width * 0.4],
                    (1,),
                ),
            ]
    else:
        story += [
            p(f"{v['finality'].capitalize()}. Scope: {shorten(v['scope'], 480)}"),
            p(f"Observed {shown_time(v['started'])} to {shown_time(v['ended'])}.", "small"),
        ]
        totals = v["totals"]
        story += [
            p("Observed storage", "h"),
            table(
                [
                    ("Logical size", "Regular files", "Descendant directories"),
                    (
                        shown_size(totals["logical_bytes"]),
                        formatted(totals["files"]),
                        formatted(totals["directories"]),
                    ),
                ],
                [width * 0.36, width * 0.30, width * 0.34],
                (0, 1, 2),
            ),
            p(
                "Volume capacity: "
                + shown_size(v["capacity"]["total"])
                + ". Reported used: "
                + shown_size(v["capacity"]["used"])
                + ". Reported free: "
                + shown_size(v["capacity"]["free"])
                + ".",
                "small",
            ),
        ]
        quota = v["quota_bytes"]
        if quota and totals["logical_bytes"] is not None:
            story.append(
                p(
                    f"Size / Quota: {shown_size(totals['logical_bytes'])} / {shown_size(quota)} ({totals['logical_bytes'] / quota:.2%}). Manual analytical target."
                )
            )
        story.append(p("Analysis duration: " + formatted(v["elapsed_seconds"]) + " seconds."))
        if v.get("compatibility_rules"):
            story.append(
                p(
                    "Compatibility findings: "
                    + ", ".join(f"{heading(k)} ({n:,})" for k, n in v["compatibility_rules"].items()),
                    "small",
                )
            )
        chart_title, unit, data = chart_data(v, "size")
        data = data[:5]
        story += [p(chart_title, "h")]
        if data:

            class Bars(Flowable):
                def wrap(self, availWidth, availHeight):
                    self.width = availWidth
                    self.height = 24 * len(data)
                    return self.width, self.height

                def draw(self):
                    c = self.canv
                    max_v = max(value for _, value in data) or 1
                    for idx, (label, value) in enumerate(data):
                        base = self.height - idx * 24 - 11
                        label = safe(label)
                        label = html.unescape(label)
                        while (
                            len(label) > 2
                            and pdfmetrics.stringWidth(label, "Evidence", 8) > width * 0.66
                        ):
                            label = label[: max(1, len(label) * 9 // 10 - 3)] + "..."
                        c.setFont("Evidence", 8)
                        c.setFillColor(colors.HexColor("#284652"))
                        c.drawString(0, base, label)
                        c.drawRightString(self.width, base, shown_size(value))
                        c.setFillColor(colors.HexColor("#e7efed"))
                        c.rect(0, base - 7, self.width, 3, stroke=0, fill=1)
                        c.setFillColor(colors.HexColor("#247065"))
                        c.rect(0, base - 7, self.width * value / max_v, 3, stroke=0, fill=1)

            story.append(Bars())
        else:
            story.append(p("No applicable branch observations."))
        summary_metrics = v["additional_findings"]
        if v["profile"] == "executive" and "permissions_objects_checked" in summary_metrics:
            ownership = f"Native permissions examined on {count_label(summary_metrics['permissions_objects_checked'], 'object')}."
            if "permissions_owner_count_retained" in summary_metrics:
                ownership += f" Retained owners: {summary_metrics['permissions_owner_count_retained']:,}. Retained groups: {summary_metrics['permissions_group_count_retained']:,}."
            for state in ("disabled", "expired", "unresolved"):
                key = "identity_owned_" + state
                distinct = summary_metrics.get("identity_unique_" + state)
                if distinct is not None:
                    ownership += f" {state.title()} distinct {'principals' if state == 'unresolved' else 'accounts'} observed: {distinct:,}."
                if key + "_objects" in summary_metrics:
                    ownership += f" {state.title()} owner findings: {count_label(summary_metrics[key + '_objects'], 'object')} ({shown_size(summary_metrics[key + '_logical_bytes'])})."
            story.append(p(ownership))
            summary_metrics = {
                k: val
                for k, val in summary_metrics.items()
                if k
                in (
                    "permissions_access_denied",
                    "permissions_failures",
                    "compatibility_affected_objects",
                    "compatibility_affected_bytes",
                )
            }
        decision_table_index = len(story)
        story += [
            p("Inactivity and findings", "h"),
            p(
                "Inactivity analysis was not requested."
                if not v["features"]["age"]
                else "Candidate branches: "
                + formatted(v["candidate_count"])
                + " · Cutoff "
                + shown_time(v["criteria"].get("cutoff"))
                + ". Observed candidate logical bytes: "
                + shown_size(v["candidate_logical_bytes"])
                + (
                    ". Review: " + ", ".join(shorten(r["label"], 50) for r in v["candidates"][:3])
                    if v["profile"] == "executive" and v["candidates"]
                    else ""
                )
                + "."
            ),
            p(
                "Additional findings: "
                + (
                    ", ".join(heading(k) + " " + formatted(n) for k, n in summary_metrics.items())
                    or "No additional metrics available."
                ),
                "small",
            ),
            p("Decision context", "h"),
            p(v["limitations"]),
            p(v["next_steps"]),
            p("Observation record", "h"),
        ]
        audit = [
            ("Report ID", v["report_id"]),
            ("Result ID", v["result_id"]),
            ("Result revision", v["revision"]),
            ("Report schema", v["schema_version"]),
            ("Application version", v["application_version"]),
            ("Observation started (local)", shown_time(v["started"])),
            ("Observation completed (local)", shown_time(v["ended"])),
            ("Report generated (local)", shown_time(v["generated_at"])),
            ("Policy identifier (SHA-256)", v["policy_id"]),
            ("Metric definition identifier (SHA-256)", v["metric_id"]),
            ("Observation policy profile", v.get("policy_profile", "Unknown")),
            ("Policy source", v.get("policy_source", "Unknown")),
            (
                "Effective policy permissions",
                ", ".join(
                    heading(k) + " " + ("permitted" if on else "restricted")
                    for k, on in v.get("policy_permissions", {}).items()
                )
                or "Unknown",
            ),
            (
                "Observation status",
                v["status"],
            ),
            ("Coverage", v["coverage"] + " · " + v["freshness"] + " · " + v["finality"]),
            ("Analysis duration (seconds)", formatted(v.get("elapsed_seconds"))),
            ("Age at export (seconds)", formatted(v["age_seconds_at_export"])),
            (
                "Criteria",
                criteria_text(v["criteria"])
                + (
                    " Patterns: "
                    + ", ".join(shorten(pattern, 60) for pattern in v.get("excluded_patterns", [])[:8])
                    if v.get("excluded_patterns")
                    else ""
                ),
            ),
            (
                "Requested capabilities",
                ", ".join(heading(k) for k, on in v["features"].items() if on) or "Core metadata",
            ),
            (
                "Not requested",
                ", ".join(heading(k) for k, on in v["features"].items() if not on) or "None",
            ),
            (
                "Coverage events",
                ", ".join(f"{k}={n}" for k, n in v["reasons"].items()) or "No recorded events",
            ),
            (
                "Excluded scope events",
                ", ".join(f"{k}={n}" for k, n in v["exclusions"].items()) or "No recorded exclusions",
            ),
            (
                "Detail",
                f"{len(v['branches'])} of {count_label(v['branch_rows_available'], 'retained first-level row')} shown. Profile cap {v['display_cap']}. "
                + ", ".join(k + "=" + str(n) for k, n in v["retained_detail"].items()),
            ),
            (
                "Capacity context",
                "OS-reported for access context. Server quotas can affect reported values.",
            ),
            ("Configured limit (bytes)", formatted(v["quota_bytes"])),
        ]
        audit.append(
            (
                "Metric definition",
                "Regular-file logical bytes per path. Directory counts exclude the scope root. Reference: "
                + shown_time(v["criteria"].get("reference"))
                + ".",
            )
        )
        if profile == "executive":
            audit = [row for row in audit if row[0] in (
                "Report ID", "Result ID", "Result revision", "Report generated (local)", "Coverage", "Detail"
            )]
        elif profile == "standard":
            audit = [
                row for row in audit
                if row[0] not in ("Policy identifier (SHA-256)", "Metric definition identifier (SHA-256)",
                                  "Effective policy permissions", "Policy source", "Report schema")
            ]
        if v["profile"] == "technical":
            story += [
                p("Collection methods and reproducibility", "h"),
                p(
                    "Iterative metadata traversal counts regular files per path and descendant directories. Symbolic links and mount boundaries are excluded. Times are displayed in the system time zone with the offset at each instant. File contents were not read."
                ),
                p(
                    f"Exact logical bytes: {formatted(totals['logical_bytes'])}. Compatibility profile: {v.get('compatibility_profile') or 'not selected'}; rule set version 1. Measurements distinguish Unicode code points, native bytes and UTF-16 units."
                ),
                p(
                    "Collection limits: "
                    + ", ".join(f"{heading(k)} {n:,}" for k, n in v.get("effective_limits", {}).items()),
                    "small",
                ),
            ]
        if v["profile"] != "executive":
            metrics = v.get("performance_metrics", {})
            keys = (
                list(metrics)
                if v["profile"] == "technical"
                else ["files_per_second", "directories_per_second", "objects_per_second"]
            )
            story += [
                p("Metadata processing rates", "h"),
                p("Rates use elapsed wall seconds including recorded pauses."),
                p(" · ".join(f"{heading(k)}: {display_value(k, metrics.get(k))}" for k in keys)),
            ]
        story.append(
            table(
                [("Field", "Observed value")] + audit,
                [width * 0.31, width * 0.69],
                numeric_fields={
                    "Result revision",
                    "Analysis duration (seconds)",
                    "Age at export (seconds)",
                    "Configured limit (bytes)",
                },
            )
        )
        for field, title_ in (
            ("branches", "Directory summary"),
            ("candidates", "Candidate branches"),
            ("largest_files", "Largest files"),
        ):
            if v["profile"] == "executive" and field != "branches":
                continue
            if not v[field] and field != "branches":
                continue
            rows = [
                (
                    shorten(r["label"], 450),
                    shown_size(r["logical_bytes"]) if r["logical_bytes"] is not None else "N/A",
                    formatted(r["files"]) if r["files"] is not None else "N/A",
                    formatted(r["directories"]) if r["directories"] is not None else "N/A",
                    shown_time(r.get("newest_mtime_ns")),
                    r["coverage"],
                )
                for r in v[field]
            ]
            if field == "branches":
                direct = totals["direct_files"]
                logical = totals["direct_bytes"]
                root_row = bool(direct and profile != "executive")
                if root_row:
                    rows.append(
                        (
                            "Files in current directory",
                            shown_size(logical),
                            formatted(direct),
                            "—",
                            shown_time(v.get("direct_mtime_ns")),
                            direct_file_coverage(v),
                        )
                    )
                other = (
                    (totals["logical_bytes"] or 0)
                    - (logical or 0)
                    - sum(r["logical_bytes"] for r in v[field] if r["logical_bytes"] is not None)
                )
                missing = (
                    (totals["files"] or 0)
                    - (direct or 0)
                    - sum(r["files"] for r in v[field] if r["files"] is not None)
                )
                remaining = max(
                    0, (totals["directories"] or 0) - sum((r["directories"] or 0) + 1 for r in v[field])
                )
                amounts = [r["logical_bytes"] for r in v[field]] + ([logical] if root_row else [])
                if other or missing or remaining:
                    rows.append(
                        (
                            "Other observed branches",
                            shown_size(other),
                            formatted(missing),
                            formatted(remaining),
                            "—",
                            "omitted",
                        )
                    )
                    amounts.append(other)
                rows = [
                    (
                        r[0],
                        r[1]
                        + " ("
                        + (
                            f"{n / totals['logical_bytes']:.1%}"
                            if n is not None and totals["logical_bytes"]
                            else "—"
                        )
                        + ")",
                        *r[2:],
                    )
                    for r, n in zip(rows, amounts)
                ]
            if field == "largest_files":
                listing = [("Relative path", "Logical size", "Modified (local)")] + [
                    (r[0], r[1], r[4]) for r in rows
                ]
                story.extend(
                    [p(title_, "h"), table(listing, [width * 0.49, width * 0.16, width * 0.35], (1,), timestamps=(2,))]
                )
                continue
            if v["profile"] == "executive" and field == "branches":
                compact = [("Directory", "Logical size and share", "Files", "Directories")] + [
                    r[:4] for r in rows
                ]
                section = [
                    p(title_, "h"),
                    table(compact, [width * f for f in (0.43, 0.25, 0.16, 0.16)], (1, 2, 3)),
                ]
                if direct:
                    section.append(p(
                        f"Files in current directory: {shown_size(logical)} · {count_label(direct, 'regular file')}"
                        f" · {direct_file_coverage(v)} coverage · Latest modification {shown_time(v.get('direct_mtime_ns'))}.",
                        "small",
                    ))
                story[decision_table_index:decision_table_index] = section
                continue
            section = [
                p(title_, "h"),
                table(
                    [
                        (
                            "Relative path",
                            "Logical size",
                            "Files",
                            "Dirs",
                            "Latest mtime (local)",
                            "Coverage",
                        )
                    ]
                    + rows,
                    [width * f for f in (
                        (0.27, 0.14, 0.09, 0.08, 0.24, 0.18)
                        if profile == "technical" else (0.30, 0.17, 0.09, 0.08, 0.20, 0.16)
                    )],
                    (1, 2, 3),
                    timestamps=(4,),
                ),
            ]
            if field == "branches" and v["profile"] == "executive":
                story[decision_table_index:decision_table_index] = section
            else:
                story.extend(section)
        if v["profile"] != "executive":
            story += [
                p("Operational findings", "h"),
                p(
                    f"Candidate directories matching the activity rule: {formatted(v['candidate_count'])}. Displayed: {len(v['candidates'])}. Listed paths are bounded. Complete listings are separate explicitly generated artifacts."
                ),
            ]
            for name, mapping in (
                ("File size distribution", v["size_bins"]),
                ("File age distribution", v["age_count_bins"]),
                (
                    "Modification month (logical size)",
                    {
                        k: shown_size(n)
                        for k, n in sorted(
                            (v.get("local_period_bytes") or v["period_bytes"])["monthly"].items()
                        )
                    },
                ),
            ):
                if mapping:
                    story += [
                        p(name, "h"),
                        table(
                            [("Band", "Logical size" if "logical size" in name else "Files")]
                            + [
                                (k, formatted(n)) for k, n in report_categories(
                                    {"File size distribution": "File size", "File age distribution": "File age"}
                                    .get(name, "Modification month"), mapping
                                )[:30]
                            ],
                            [width * 0.55, width * 0.45],
                            (1,),
                        ),
                    ]
            if v.get("directory_age_counts"):
                counts = v["directory_age_counts"]
                age_bands = dict(zip(v["age_count_bins"], reversed(counts[:-1])))
                age_bands["Unknown or future"] = counts[-1]
                story += [
                    p("Directory age (own modification time)", "h"),
                    table(
                        [("Age", "Directories")]
                        + [(band, formatted(count)) for band, count in report_categories("Directory age", age_bands)],
                        [width * 0.6, width * 0.4],
                        (1,),
                    ),
                ]
            if v.get("operational_labels"):
                story += [
                    CondPageBreak(78),
                    p("Retained object findings", "table_title"),
                    table(
                        [("Measurement", "Object", "Value")]
                        + [
                            (m, k, n if n is not None else "N/A")
                            for m, k, n in (
                                v["operational_labels"]
                                if v["profile"] == "technical"
                                else v["operational_labels"][:12]
                            )
                        ],
                        [width * 0.32, width * 0.48, width * 0.20],
                        (2,),
                    ),
                ]
        if v.get("permission_detail_status") and v["permission_detail_status"] != "not collected":
            story.append(p("Permission evidence · " + v["permission_detail_status"], "h"))
            story.append(
                p(
                    "Collection scope: "
                    + {
                        "directories": "directories only",
                        "files": "regular files only",
                        "all": "directories and regular files",
                    }.get(v.get("permission_scope"), "unknown or restricted")
                    + ". Account-state lookup: "
                    + ("requested." if v["features"].get("directory_service") else "not requested.")
                )
            )
            story.append(
                p(
                    "Directory totals include the scanned root. Each regular file contributes its own logical size to its owner and group independently. Disabled and expired populations can overlap. Effective access was not evaluated.",
                    "small",
                )
            )
        if v.get("native_permissions"):
            story.append(
                p(
                    "Representative evidence shows up to eight distinct native descriptors and the first 24 lookup records. Repeated descriptors share a table. Full retained records are available in the authorized technical JSON.",
                    "small",
                )
            )
        for section_title, columns, rows in permission_sections(v):
            widths = {
                "Observed objects": 2.2,
                "Principal": 1.6,
                "Observed lookup facts": 4.2,
                "Observation": 1.8,
                "Native value / context": 1.6,
                "Configured rights": 2.1,
            }
            weights = [widths.get(c, 1) for c in columns]
            story.append(p(section_title, "h"))
            story.append(
                table(
                    [columns, *rows],
                    [width * w / sum(weights) for w in weights],
                    permission_numeric_columns(columns),
                )
            )
    doc.build(story)
    marker = f"%Diranalyser {v['report_id']} {v['result_id']} {v['revision']}\n".encode("ascii")
    with path.open("r+b") as stream:
        stream.seek(-64, 2)
        tail = stream.read()
        start = tail.rindex(b"startxref")
        stream.seek(start - len(tail), 2)
        stream.write(marker + tail[start:])


TABLE_REPORT_STYLE = (
    "<style>body{font:1rem/1.45 system-ui;color:#203b40;margin:2em auto;padding:0 2em;max-width:90em}"
    "h2{color:#246154}table{border-collapse:collapse;min-width:50%;margin:1em 0}"
    "th,td{text-align:left;padding:.45em .7em;vertical-align:top;overflow-wrap:anywhere}"
    "th{background:#215955;color:white}th.numeric,td.numeric{text-align:right}"
    "tr:nth-child(even){background:#eff5f4}.section{overflow-x:auto}</style>"
)


def html_table(stream, columns, rows, numeric=()):
    def cells(tag, row):
        parts = []
        for index, value in enumerate(row):
            style = ' class="numeric"' if index in numeric else ""
            escaped = html.escape("N/A" if value is None else str(value))
            parts.append(f"<{tag}{style}>{escaped}</{tag}>")
        return "".join(parts)

    stream.write("<table><thead><tr>" + cells("th", columns) + "</tr></thead><tbody>")
    for row in rows:
        stream.write("<tr>" + cells("td", row) + "</tr>")
    stream.write("</tbody></table>")


def html_file(view, path, kind):
    if "content_mode" in view:

        def escaped(value):
            return html.escape("N/A" if value is None else str(value))

        def grid(cols, rows, numeric=()):
            stream = io.StringIO()
            html_table(stream, cols, rows, numeric)
            return stream.getvalue()

        title = view["profile"].title() + " report"
        page = [
            '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
            "<title>" + title + " | Diranalyser</title>",
            TABLE_REPORT_STYLE,
            "<h1>" + title + "</h1>",
            "<p>" + LOCAL_TIME_NOTE + "</p>" if view["profile"] != "technical" else "",
            grid(("Observation context", "Value"), explicit_context(view)),
        ]
        raw_tables = {s["name"]: s["rows"] for s in view["sections"]}
        charts = {s["chart"]["title"] + " chart": s["chart"] for s in view["sections"] if s.get("chart")}
        for name, note, cols, rows in explicit_sections(view, local_timestamps=True):
            page.append(
                '<div class="section"><h2>' + escaped(name) + "</h2><p>" + escaped(note) + "</p>"
            )
            if name in charts and rows:
                unit, points = chart_fractions(charts[name])
                page.append(
                    "<table><thead><tr><th>Category</th><th>"
                    + escaped(unit)
                    + "</th><th>"
                    + escaped(charts[name]["scale"])
                    + " scale</th></tr></thead><tbody>"
                )
                for label, value, ratio in points:
                    page.append(
                        "<tr><td>"
                        + escaped(label)
                        + "</td><td>"
                        + escaped(formatted(value))
                        + '</td><td><meter min="0" max="1" value="'
                        + str(ratio)
                        + '"></meter></td></tr>'
                    )
                page.append("</tbody></table>")
            elif cols:
                numeric = {
                    i for i in range(len(cols))
                    if any(type(r[i]) in (int, float) for r in raw_tables.get(name, ()))
                }
                page.append(grid(cols, rows, numeric))
            page.append("</div>")
        path.write_text("".join(page) + "</html>", encoding="utf-8")
        return
    from jinja2 import BaseLoader, Environment, select_autoescape
    from markupsafe import Markup
    from plotly.offline import get_plotlyjs

    title, unit, data, divisor = chart_series(view, kind)

    def label(v):
        return html.escape(shorten(v, 120)).replace("$", "&#36;")

    payload = {
        "labels": [label(k) for k, _ in data[:30]],
        "values": [v for _, v in data[:30]],
        "unit": unit,
    }
    if len(data) > 30:
        title += f" (30 of {len(data)} rows)"
    payload["series"] = []
    if kind == "branch-age" and view["profile"] != "performance":
        for i, bin_name in enumerate(view["age_byte_bins"]):
            payload["series"].append(
                {"name": label(bin_name), "x": [r[i] / divisor for r in view["branch_age_bytes"][:30]]}
            )
    payload["curve"] = kind.startswith("cumulative") or kind in ("monthly", "yearly")
    js = (
        json.dumps(payload, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    env = Environment(loader=BaseLoader(), autoescape=select_autoescape(default=True))
    template = env.from_string("""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' blob:; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; worker-src blob:">
<meta name="generator" content="Diranalyser {{ application_version }}">
<title>{{ report_title }} | Diranalyser</title><style>
*{box-sizing:border-box}body{margin:0;color:#203944;font:16px/1.5 system-ui,sans-serif;background:#f2f6f5}main{max-width:1000px;margin:auto;padding:28px;background:white}
header{border-bottom:3px solid #206357;padding-bottom:20px}small{color:#36574f}h1{margin:8px 0}h2{color:#214e49}td,th{text-align:left;padding:6px 10px;overflow-wrap:anywhere;vertical-align:top}
th.numeric,td.numeric{text-align:right}
table{border-collapse:collapse;width:100%;table-layout:fixed;font-size:.9rem}th{background:#214e49;color:white}tr:nth-child(even){background:#f0f5f3}
#chart{height:{{ height }}px}caption{text-align:left;font-size:1.1rem;font-weight:bold;padding:1em 0 .3em}button{padding:.45rem .8rem}</style></head>
<body><main><header><small>DIRANALYSER</small><h1>{{ report_title }}</h1><strong>{{ status }} / {{ coverage }} coverage</strong></header>
{% if mount_note %}<p>{{ mount_note }}</p>{% endif %}
{% if limitations %}<p>{{ limitations }}</p><p>{{ next_steps }}</p>{% endif %}
<h2>{{ chart_title }}</h2>{% if has_data %}<button id="order" type="button">Reverse chart order</button><div id="chart" role="img" aria-label="{{ chart_title }}"></div>{% else %}<p>No applicable observations.</p>{% endif %}
{% if time_note %}<p>{{ time_note }}</p>{% endif %}
{% if criteria %}<h2>Scan criteria</h2><p>{{ criteria }}</p>{% endif %}
{% if directories %}<table><caption>Directories and direct files</caption><tr><th>Relative path</th><th class="numeric">Size</th><th class="numeric">Files</th><th class="numeric">Directories</th><th>Latest modification (local)</th><th>Coverage</th></tr>
{% for row in directories %}<tr><td>{{ row.label }}</td><td class="numeric">{{ human_size(row.logical_bytes) }}</td><td class="numeric">{{ formatted(row.files) }}</td><td class="numeric">{{ formatted(row.directories) }}</td><td>{{ local_time(row.newest_mtime_ns) }}</td><td>{{ row.coverage }}</td></tr>{% endfor %}</table>{% endif %}
{% macro align(numeric) %}{% if numeric %} class="numeric"{% endif %}{% endmacro %}
{% for title,columns,records,numeric in permissions %}<table><caption>{{ title }}</caption><thead><tr>{% for col in columns %}<th{{ align(loop.index0 in numeric) }}>{{ col }}</th>{% endfor %}</tr></thead><tbody>{% for row in records %}<tr>{% for cell in row %}<td{{ align(loop.index0 in numeric) }}>{{ cell }}</td>{% endfor %}</tr>{% endfor %}</tbody></table>{% endfor %}
<table><caption>Observation record</caption><thead><tr><th>Section</th><th>Field</th><th>Value</th></tr></thead><tbody>
{% for section,key,value,numeric in rows %}<tr><td>{{ section }}</td><td>{{ key }}</td><td{{ align(numeric) }}>{{ value }}</td></tr>{% endfor %}</tbody></table>
</main>{% if has_data %}<script>{{ library }}</script><script type="application/json" id="chart-values">{{ payload }}</script><script>
const d=JSON.parse(document.getElementById('chart-values').textContent);
let reversed=false;
function draw() {
  const ordered = (values) => reversed ? values.slice().reverse() : values.slice();
  const labels = ordered(d.labels), values = ordered(d.values), y = values.map((_, i) => i);
  const hover = {text:labels, hovertemplate:'%{text}: %{x}<extra></extra>'};
  const traces = d.series.length
    ? d.series.map(s=>({...hover,type:'bar',orientation:'h',name:s.name,x:ordered(s.x),y}))
    : [{...hover,type:d.curve?'scatter':'bar',...(d.curve?{mode:'lines+markers'}:{orientation:'h'}),x:values,y,marker:{color:'#247065'}}];
  return Plotly.react('chart',traces,{margin:{l:180,r:20,t:10,b:65},barmode:'stack',
    yaxis:{tickvals:y,ticktext:labels,autorange:'reversed',automargin:true},
    xaxis:{title:{text:d.unit}},showlegend:Boolean(d.series.length)},
    {responsive:true,displayModeBar:false,typesetMath:false});
}
document.getElementById('order').addEventListener('click',()=>{reversed=!reversed;draw()});draw();
</script>{% endif %}</body></html>""")
    report_title = (
        "Performance Summary"
        if view["profile"] == "performance"
        else "Executive Summary"
        if view["profile"] == "executive"
        else view["profile"].title() + " Report"
    )
    directories = list(view.get("branches", []))
    totals = view.get("totals", {})
    if totals.get("direct_files"):
        directories.append(
            dict(
                label="Files in current directory",
                logical_bytes=totals["direct_bytes"],
                files=totals["direct_files"],
                directories=0,
                newest_mtime_ns=view.get("direct_mtime_ns"),
                coverage=direct_file_coverage(view),
            )
        )
    page = template.render(
        report_title=report_title,
        application_version=view["application_version"],
        status=view["status"].upper(),
        coverage=view["coverage"],
        limitations=view.get("limitations", view.get("interpretation")),
        mount_note=mount_exclusion_note(view),
        next_steps=view.get("next_steps", ""),
        chart_title=title,
        has_data=bool(data),
        height=130 + 31 * min(len(data), 30),
        criteria=criteria_text(view["criteria"], view["profile"]) if "criteria" in view else "",
        directories=directories,
        human_size=lambda value: human_size(value, report_sizes(view)),
        formatted=formatted,
        local_time=lambda value: report_time(value, view["profile"]),
        time_note=LOCAL_TIME_NOTE if view["profile"] in ("executive", "standard") else "",
        permissions=(
            (title, columns, records, permission_numeric_columns(columns))
            for title, columns, records in permission_sections(view)
        ),
        rows=(
            (section, heading(k), display_value(k, val, profile=view["profile"], system=report_sizes(view)), observation_measurement(section, k, val))
            for section, k, val in items(
                {
                    k: v
                    for k, v in view.items()
                    if k
                    not in (
                        "principal_summaries",
                        "identity_evidence",
                        "native_permissions",
                        "permission_selection",
                        "permission_matches",
                    )
                }
            )
        ),
        library=Markup(get_plotlyjs()) if data else "",
        payload=Markup(js),
    )
    path.write_text(page, encoding="utf-8")


def xlsx_cell(sheet, value, cell_type):
    # Excel's numeric cells retain at most 15 significant decimal digits.
    if type(value) is int and abs(value) >= 10**15:
        value = str(value)
    cell = cell_type(sheet, value=value)
    if isinstance(value, str):
        cell.data_type = "s"
    return cell


@contextmanager
def delimited_stream(path, fmt, delimiter, encoding):
    with path.open("xb") as raw:
        if fmt.endswith(".gz"):
            data = gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0)
        else:
            data = raw
        with data, io.TextIOWrapper(data, encoding=encoding, newline="") as stream:
            yield csv.writer(stream, delimiter="\t" if fmt.startswith("tsv") else delimiter)


def tabular_file(view, fmt, path, delimiter=",", encoding="utf-8"):
    def safe(value):
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value

    def records():
        if "content_mode" not in view:
            yield ("Section", "Field", "Value")
            yield from items(view)
            return
        yield ("Observation context", "Value")
        yield from explicit_context(view, visual=False)
        for name, note, cols, rows in explicit_sections(view):
            yield ()
            yield (name, note)
            yield cols
            yield from rows

    if fmt in ("csv", "tsv", "csv.gz", "tsv.gz"):
        with delimited_stream(path, fmt, delimiter, encoding) as writer:
            writer.writerows(tuple(safe(x) for x in row) for row in records())
    else:
        from openpyxl import Workbook
        from openpyxl.cell import WriteOnlyCell

        book = Workbook(write_only=True)
        book.properties.creator = "Diranalyser"
        sheet = book.create_sheet("Summary")
        sheet.column_dimensions["A"].width = 25
        sheet.column_dimensions["B"].width = 32
        sheet.column_dimensions["C"].width = 70
        for row in records():
            sheet.append([xlsx_cell(sheet, value, WriteOnlyCell) for value in row])
        book.save(path)


def stream_search_workbook(path):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell

    book = Workbook(write_only=True)
    book.properties.creator = "Diranalyser"
    with path.with_name("search-tables.jsonl").open(encoding="utf-8") as source:
        sheet = None
        for line in source:
            record = json.loads(line)
            if isinstance(record, dict):
                sheet = book.create_sheet(record["sheet"])
                for column in ("A", "B", "C"):
                    sheet.column_dimensions[column].width = 28
                record = record["columns"]
            sheet.append([xlsx_cell(sheet, value, WriteOnlyCell) for value in record])
    book.save(path)


def main():
    fmt, chart, output = sys.argv[1:]
    view = json.load(sys.stdin.buffer)
    target = Path(output)
    if fmt == "pdf":
        pdf_file(view, target)
    elif fmt == "html":
        html_file(view, target, chart)
    elif fmt == "xlsx" and view.get("stream_search_tables") is True:
        stream_search_workbook(target)
    elif fmt in ("csv", "xlsx"):
        tabular_file(view, fmt, target)
    else:
        chart_file(view, chart, fmt, target)


if __name__ == "__main__":
    try:
        main()
    except ImportError as error:
        state, module = import_issue(error, sys.argv[1])
        print(f"Renderer dependency {state}: {module}", file=sys.stderr)
        sys.exit(1)
