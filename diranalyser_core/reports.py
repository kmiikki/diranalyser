"""Policy-filtered report projections and explicit, create-only output publication."""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .output import publish_file as _publish_file
from .ordering import analysis_order, ordered, ranked_records
from .policy import check_output
from .report_dependencies import ReportDependencyError
from . import report_content
from .report_content import selection_preview

SCHEMA = "diranalyser.report/1"
PROFILES = ("executive", "standard", "technical", "performance")
PROFILE_DESCRIPTIONS = {
    "executive": "Decision brief with storage, key findings and coverage. Up to 5 rows per analysis.",
    "standard": "Operational report with storage, selected findings, charts and coverage. Up to 50 rows per analysis.",
    "technical": "Audit detail with collection parameters, evidence identifiers and provenance. Up to 250 rows per analysis.",
    "performance": "Aggregate execution timing, counts, rates and memory observations. Source labels and analytical sections are excluded.",
}
FORMATS = ("evidence", "pdf", "html", "json", "csv", "tsv", "csv.gz", "tsv.gz", "xlsx", "png", "svg", "chart-pdf")
CHARTS = (
    "size",
    "files",
    "directories",
    "tree",
    "capacity",
    "used",
    "quota",
    "candidates",
    "largest-files",
    "file-size",
    "age-count",
    "age-bytes",
    "cumulative-age",
    "cumulative-bytes",
    "monthly",
    "yearly",
    "branch-age",
    "pareto",
)
ROW_LIMIT = {"executive": 5, "standard": 50, "technical": 250}
MAX_SAVED = 2 * 1024 * 1024
STATUS = {"completed", "cancelled", "failed", "termination_unresolved"}
COVERAGE = {"complete", "partial", "unknown"}
FEATURES = (
    "timestamps",
    "path_statistics",
    "directory_service",
    "age",
    "largest_files",
    "file_types",
    "size_histogram",
    "compatibility",
    "permissions",
    "identity",
    "inventory",
    "listing",
    "quota",
)
ADVICE = (
    "Review the largest observed branches with their data owners. Confirm retention, "
    "dependencies and backup requirements before making a decision. No execution is authorized."
)
LIMITATION = (
    "Logical bytes count observed regular-file entries. Links, sparse allocation and compression "
    "can affect physical usage. Reclaimable space and read activity are unknown."
)


def _number(value, *, integer=False):
    if type(value) is int and value >= 0:
        return value
    if not integer and type(value) is float and math.isfinite(value) and value >= 0:
        return value
    return None


def _metric_number(key, value):
    if key.endswith("_ns"):
        return value if type(value) is int and -(1 << 63) <= value < (1 << 63) else None
    return _number(value, integer=True)


def _enum(value, options, default="unknown"):
    return value if isinstance(value, str) and value in options else default


def _time(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.utcoffset() is not None:
            return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError, OverflowError:
        pass
    return None


def _identifier(value):
    try:
        return str(uuid.UUID(str(value)))
    except ValueError, TypeError:
        raise ValueError("Invalid observation identifier.") from None


def _literal(value):
    # Keep input text inert even in a terminal or when copied out of a report.
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def _safe_policy(policy):
    data = policy.as_dict() if hasattr(policy, "as_dict") else policy
    if not isinstance(data, dict) or data.get("aggregates") is not True:
        raise PermissionError("Aggregate export is restricted by policy.")
    return data


def _label(value, ordinal, identified, prefix):
    return _literal(value) if identified else f"{prefix} {ordinal}"


def _histograms(result):
    raw = result.get("histogram") or {}
    sizes = raw.get("size", [])
    age = raw.get("age_oldest_first", [])
    months = raw.get("age_months", [])
    size_labels = [
        "< 1 KiB",
        "1 KiB to < 1 MiB",
        "1 to < 10 MiB",
        "10 to < 100 MiB",
        "100 MiB to < 1 GiB",
        ">= 1 GiB",
    ]
    size_counts = {label: pair[0] for label, pair in zip(size_labels, sizes)}
    counts, amounts = {}, {}
    if months and len(age) == len(months) + 2:
        # Return youngest first so cumulative plots have an explicit chronological order.
        labels = [
            f"< {months[0]} months",
            *[f"{a} to < {b} months" for a, b in zip(months, months[1:])],
            f">= {months[-1]} months",
            "unknown or future",
        ]
        pairs = list(reversed(age[:-1])) + age[-1:]
        counts = {label: pair[0] for label, pair in zip(labels, pairs)}
        amounts = {label: pair[1] for label, pair in zip(labels, pairs)}
    return size_counts, counts, amounts


OWNERSHIP_METRICS = (
    *(f"identity_unique_{state}" for state in ("disabled", "expired", "unresolved")),
    "permissions_owner_count_retained",
    "permissions_group_count_retained",
    "permissions_unattributed_owner_objects",
    "permissions_unattributed_group_objects",
    "permissions_detail_count",
    "permissions_access_denied",
    "permissions_failures",
    *(
        f"identity_owned_{state}_{metric}"
        for state in ("disabled", "expired", "unresolved")
        for metric in ("objects", "logical_bytes")
    ),
)


def _performance(result):
    summary = result["summary"]
    seconds = _number(result.get("elapsed_seconds"))
    files = _number(summary.get("files"), integer=True)
    dirs = _number(summary.get("directories"), integer=True)
    from . import __version__

    paused = _number(result.get("paused_seconds"))
    active = max(0, seconds - paused) if seconds is not None and paused is not None else None
    objects = files + dirs if files is not None and dirs is not None else None
    exclusions = result.get("exclusions", {})
    return {
        "application_version": __version__,
        "started": _time(result.get("started")),
        "ended": _time(result.get("ended")),
        "architecture": _enum(
            platform.machine().lower(), {"amd64", "x86_64", "aarch64", "arm64", "armv7l", "i686"}
        ),
        "storage_protocol": _enum(result.get("storage_protocol"), {"SMB", "NFS", "local"}),
        "cache_condition": "unknown",
        "paused_seconds": paused,
        "active_seconds": active,
        "objects": objects,
        "objects_per_second": objects / seconds if seconds and objects is not None else None,
        "elapsed_seconds_per_object": seconds / objects if objects and seconds is not None else None,
        "average_regular_file_bytes": summary["logical_bytes"] / files if files else None,
        "scanner_peak_bytes": _number(result.get("scanner_peak_bytes")),
        "memory_method": (
            "worker peak working set (bytes)"
            if result.get("platform") == "Windows"
            else "Linux worker VmHWM before result transport"
            if result.get("memory_method") == "Linux worker VmHWM before result transport"
            else "worker process high-water RSS (bytes)"
        )
        if result.get("scanner_peak_bytes") is not None
        else "Not measured",
        "application_peak_bytes": None,
        "permission_work": {
            k: v
            for k, v in result.get("extensions", {}).get("permissions", {}).items()
            if k
            in (
                "scope",
                "os_resolution_requested",
                "directory_service_requested",
                "lookup_budget",
                "lookup_failures",
                "lookup_cache_hits",
                "additional_principal_lookups",
                "detail_limit",
                "detail_bytes_limit",
            )
        },
        "excluded_links": exclusions.get("LINK", 0),
        "exclusions": {
            k: exclusions[k]
            for k in (
                "LINK",
                "PATTERN",
                "DEPTH",
                "PLACEHOLDER",
                "FILESYSTEM_BOUNDARY",
                "SPECIAL",
                "CURRENT_OUTPUT",
            )
            if k in exclusions
        },
        "limits": {k: v for k, v in result.get("limits", {}).items() if type(v) is int},
        "resource_limit_events": result.get("reasons", {}).get("RESOURCE_LIMIT", 0),
        "schema_version": "diranalyser.performance/1",
        "profile": "performance",
        "platform": _enum(result.get("platform", platform.system()), {"Windows", "Linux", "Darwin"}),
        "storage_access": _enum(result.get("access_type"), {"local", "mounted-network", "UNC", "other"}),
        "scan_mode": "search" if "search" in result.get("extensions", {}) else
        _enum(result.get("profile"), {"quick", "detailed", "inactivity", "lifecycle"}),
        "features": _features(result),
        "status": _enum(result.get("status"), STATUS),
        "coverage": _enum(result.get("coverage"), COVERAGE),
        "elapsed_seconds": seconds,
        "rate_denominator": "elapsed wall seconds including pauses",
        "regular_files": files,
        "descendant_directories": dirs,
        "logical_bytes": _number(summary.get("logical_bytes"), integer=True),
        "files_per_second": files / seconds if seconds and files is not None else None,
        "directories_per_second": dirs / seconds if seconds and dirs is not None else None,
        "access_denied": _number(result.get("access_denied"), integer=True),
        "error_events": _number(result.get("errors"), integer=True),
        "file_size_counts": _histograms(result)[0],
        "interpretation": "Rates describe metadata processing. Actual physical I/O and network throughput were not measured.",
    }


def _features(result):
    source = result.get("features", {})
    mapping = {
        "age": "inactivity",
        "file_types": "distribution",
        "size_histogram": "distribution",
        "permissions": "acl",
    }
    flags = {k: bool(source.get(mapping.get(k, k))) for k in FEATURES}
    flags["timestamps"] = True
    flags["quota"] = result.get("quota_bytes") is not None or bool(
        result.get("extensions", {}).get("filesystem_quota")
    )
    return flags


def _rows(items, limit, identified, prefix, analysis):
    ordered = ranked_records(items, analysis)
    rows = []
    for ix, row in enumerate(ordered[:limit], 1):
        record = {"label": _label(row["path"], ix, identified, prefix)}
        for key in ("logical_bytes", "files", "directories"):
            record[key] = _number(row.get(key), integer=True)
        record["newest_mtime_ns"] = _metric_number(
            "newest_mtime_ns", row.get("newest_mtime_ns", row.get("mtime_ns"))
        )
        record["coverage"] = _enum(row.get("coverage"), COVERAGE)
        rows.append(record)
    return rows


def _extension_counts(result):
    ext = result.get("extensions", {})
    comp = ext.get("compatibility", {})
    acl = ext.get("permissions", {})
    fields = {}
    for source, prefix, keys in [
        (comp, "compatibility", ("objects_checked", "affected_objects", "affected_bytes")),
        (acl, "permissions", ("objects_checked", "descriptor_groups_retained")),
    ]:
        for key in keys:
            if key in source:
                fields[f"{prefix}_{key}"] = _number(source[key], integer=True)
    if acl:
        for key in ("owner_count_retained", "group_count_retained", "detail_count"):
            if key in acl:
                fields["permissions_" + key] = acl[key]
        for role, n in acl.get("unattributed_objects", {}).items():
            fields[f"permissions_unattributed_{role}_objects"] = n
        for key in ("ACCESS_DENIED", "FAILED"):
            if key in acl.get("acl_status_counts", {}):
                fields["permissions_" + ("failures" if key == "FAILED" else "access_denied")] = acl[
                    "acl_status_counts"
                ][key]
        fields["effective_access"] = "unknown"
    return fields


def _criteria(raw):
    safe = {}
    for k in ("cutoff", "reference", "departure", "earliest_review"):
        if k in raw:
            safe[k] = _time(raw[k])
            if k == "departure" and safe[k] is None and raw[k]:
                safe[k] = _time(str(raw[k]) + "T00:00:00+00:00")
    for k in (
        "cutoff_ns",
        "reference_ns",
        "departure_ns",
        "waiting_months",
        "traversal_depth",
        "retention_depth",
        "excluded_count",
        "cutoff_months",
    ):
        if k in raw:
            safe[k] = _metric_number(k, raw[k])
    for k in ("cross_mounts", "follow_links", "include_directory_times", "eligible"):
        if k in raw:
            safe[k] = raw[k] if type(raw[k]) is bool else None
    for k, opts in (
        ("rule", {"file_only", "files_and_directories"}),
        ("comparison", {"strictly_before"}),
        ("predicate", {"NO_OBSERVED_MTIME_AT_OR_AFTER_CUTOFF"}),
        ("preset", {"quick", "inactivity", "detailed", "lifecycle"}),
    ):
        if k in raw:
            safe[k] = _enum(raw[k], opts)
    return safe


def _lookup_json(facts, limit):
    """Keep an intact principal label when the full provider response exceeds its budget."""

    def encode(value):
        return json.dumps(value, ensure_ascii=True)

    raw = encode(facts)
    if len(raw) <= limit:
        return raw
    compact = {k: facts[k] for k in ("name", "resolution", "time", "enrichment") if k in facts}
    account = facts.get("account", {})
    if account:
        compact["account"] = {
            k: account[k] for k in ("name", "status", "disabled", "expired") if k in account
        }
    compact["detail_capped"] = True
    # Keep original printable Unicode characters within the serialized text limit.
    raw = json.dumps(compact, ensure_ascii=False)
    if len(raw) <= limit and _literal(raw) == raw:
        return raw
    for record in (compact.get("account", {}), compact):
        if "name" in record:
            record["name"] = record["name"][:100] + "…"
    return encode(compact)


def _permission_selection(selection, *, named, identity, enrichment):
    from .permission_selection import SELECTORS

    if not selection:
        return None
    filters = selection["filters"]
    state = filters.get("account_status")
    if state and (not identity or state != "unresolved" and not enrichment):
        return None
    return {
        **selection,
        "lookup": {
            key: value
            for key, value in selection.get("lookup", {}).items()
            if identity and (key != "enrichment" or enrichment)
        },
        "filters": {
            key: value if named or key not in SELECTORS else "restricted"
            for key, value in filters.items()
        },
    }


def report_view(
    result,
    *,
    policy,
    profile="executive",
    identified=None,
    quota_bytes=None,
    generated_at=None,
    selection=None,
):
    """Create a bounded report payload from sealed observations without source filesystem calls."""
    if profile not in PROFILES:
        raise ValueError("Unknown report profile.")
    current, source = _safe_policy(policy), _safe_policy(result.get("policy"))
    generated = generated_at or datetime.now(timezone.utc)
    if generated.tzinfo is None:
        raise ValueError("An export timestamp requires a timezone")
    generated = generated.astimezone(timezone.utc)
    if selection is not None and profile != "performance":
        return report_content.explicit_view(
            result, selection, profile, current, source, identified, generated
        )
    if profile == "performance":
        return {
            **(
                {"content_note": selection_preview(result, selection, profile)}
                if selection is not None
                else {}
            ),
            **_performance(result),
            "generated_at": generated.isoformat(timespec="seconds"),
            "report_id": str(uuid.uuid4()),
            "result_id": _identifier(result["result_id"]),
            "revision": result["revision"],
        }
    allowed = all(p.get("identifiers") and p.get("identified_reports", True) for p in (current, source))
    if identified is None:
        identified = allowed
    if identified and not allowed:
        raise PermissionError("Identifying output is restricted by policy.")
    from . import __version__

    summary = result["summary"]
    limit = ROW_LIMIT[profile]
    branch_nodes = [n for n in result["nodes"] if n["path"] not in (".", "") and "/" not in n["path"]]
    capacity = result.get("capacity") or {}
    quota = result.get("extensions", {}).get("quota", {})
    features = _features(result)
    features["largest_files"] &= bool(source.get("file_findings") and current.get("file_findings"))
    ended = _time(result.get("ended"))
    detail = result.get("detail", {})
    size_bins, age_counts, age_bytes = _histograms(result)
    scope = result.get("scope", {})
    freshness = result.get("freshness", "unknown")
    view = {
        "schema_version": SCHEMA,
        "application_version": __version__,
        "profile": profile,
        "report_id": str(uuid.uuid4()),
        "result_id": _identifier(result["result_id"]),
        "revision": _number(result["revision"], integer=True),
        "elapsed_seconds": _number(result.get("elapsed_seconds")),
        "generated_at": generated.isoformat(timespec="seconds"),
        "started": _time(result.get("started")),
        "ended": ended,
        "age_seconds_at_export": max(0, int((generated - datetime.fromisoformat(ended)).total_seconds()))
        if ended
        else None,
        "identified": bool(identified),
        "scope": _literal(result["root"]) if identified else "Redacted scan scope",
        "policy_id": str(result["policy_id"]),
        "history_permitted": bool(current.get("history") and source.get("history")),
        "scope_definition_id": hashlib.sha256(
            _json(
                [
                    result["root"],
                    scope.get("traversal_depth"),
                    scope.get("excludes", []),
                    scope.get("links"),
                    scope.get("filesystems"),
                    scope.get("size_metric"),
                ]
            )
        ).hexdigest()
        if identified
        else None,
        "metric_id": str(result.get("metric_id", "observed-logical-bytes")),
        "status": _enum(result.get("status"), STATUS),
        "coverage": _enum(result.get("coverage"), COVERAGE),
        "freshness": (
            "sealed"
            if freshness in ("sealed", "sealed observation interval")
            else "mixed"
            if "mixed" in freshness
            else "stale"
            if "stale" in freshness
            else "unknown"
        ),
        "criteria": {
            **_criteria(result.get("criteria", {})),
            "preset": result["profile"],
            "traversal_depth": scope.get("traversal_depth"),
            "retention_depth": scope.get("aggregation_depth"),
            "excluded_count": len(scope.get("excludes", [])),
            "follow_links": False,
            "cross_mounts": False,
        },
        "excluded_patterns": [_literal(pattern) for pattern in scope.get("excludes", [])]
        if identified
        else [],
        "features": features,
        "totals": {
            k: _metric_number(k, summary.get(k))
            for k in (
                "logical_bytes",
                "files",
                "directories",
                "direct_files",
                "direct_bytes",
                "allocated_bytes",
                "newest_mtime_ns",
            )
        },
        "capacity": {k: _number(capacity.get(k), integer=True) for k in ("total", "used", "free")},
        "quota_bytes": _number(
            quota_bytes
            if quota_bytes is not None
            else result.get("quota_bytes", quota.get("limit_bytes")),
            integer=True,
        ),
        "branches": _rows(branch_nodes, limit, identified, "Branch", "Storage distribution"),
        "branch_rows_available": len(branch_nodes),
        "display_cap": limit,
        "retained_detail": {
            k: v
            for k, v in detail.items()
            if k
            in (
                "nodes_omitted",
                "first_level_omitted",
                "candidates_omitted",
                "files_omitted",
                "nodes_capped",
                "candidates_capped",
                "largest_files_capped",
            )
            and isinstance(v, (int, bool))
        },
        "candidates": _rows(result.get("candidates", []), limit, identified, "Candidate", "Inactivity"),
        "candidate_count": _number(result.get("candidate_count"), integer=True)
        if features["age"]
        else None,
        "candidate_logical_bytes": _number(result.get("candidate_bytes"), integer=True)
        if features["age"]
        else None,
        "largest_files": _rows(
            result.get("largest_files", []),
            limit,
            identified,
            "File",
            "Largest files",
        )
        if profile != "executive" and current.get("file_findings") and source.get("file_findings")
        else [],
        "size_bins": size_bins,
        "age_count_bins": age_counts,
        "age_byte_bins": age_bytes,
        "additional_findings": _extension_counts(result),
        "assessment": "review required",
        "physical_reclaimable_bytes": None,
        "limitations": LIMITATION,
        "next_steps": ADVICE,
    }
    histogram = result.get("histogram") or {}
    view["period_bytes"] = {
        key: {label: pair[1] for label, pair in histogram.get(key, {}).items()}
        for key in ("monthly", "yearly")
    }
    view["local_period_bytes"] = {
        k: {label: pair[1] for label, pair in mapping.items()}
        for k, mapping in histogram.get("local_periods", {}).items()
    }
    view["branch_age_bytes"] = []
    if age_counts:
        for node in ranked_records(branch_nodes, "Storage distribution")[:limit]:
            bins = node.get("age_oldest_first")
            if not bins:
                break
            view["branch_age_bytes"].append(
                [pair[1] for pair in (list(reversed(bins[:-1])) + bins[-1:])]
            )
    permissions = result.get("extensions", {}).get("permissions", {})
    view["native_permissions"] = []
    if (
        identified
        and profile == "technical"
        and all(
            current.get(k) and source.get(k)
            for k in ("identifiers", "acl", "inventory", "file_findings")
        )
    ):
        for row in permissions.get("details", [])[:40]:
            native = row["descriptor"]
            descriptor = json.dumps(native, ensure_ascii=True, sort_keys=True)
            capped = len(descriptor) > 2048
            if capped:
                native = {k: v[:8] if isinstance(v, list) else v for k, v in native.items()}
                while len(descriptor) > 2048:
                    arrays = [v for v in native.values() if isinstance(v, list) and v]
                    if not arrays:
                        break
                    max(arrays, key=len).pop()
                    descriptor = json.dumps(native, ensure_ascii=True, sort_keys=True)
            view["native_permissions"].append(
                {
                    "label": _literal(row["path"])[:4096],
                    "descriptor": descriptor[:2048],
                    "capped": capped,
                }
            )
    gates = ("identifiers", "acl", "inventory", "file_findings")
    detail_allowed = identified and all(source.get(k) and current.get(k) for k in gates)
    lookup_allowed = current.get("identity") and source.get("identity")
    enrichment_allowed = lookup_allowed and current.get("enrichment") and source.get("enrichment")
    view["permission_scope"] = (
        permissions.get("scope", "not collected")
        if current.get("acl") and source.get("acl")
        else "restricted"
    )
    view["permission_detail_status"] = (
        "not collected"
        if not permissions
        else "aggregate management view"
        if profile == "executive"
        else "bounded authorized detail"
        if detail_allowed
        else "identifiable permission export restricted"
    )
    if current.get("acl") and source.get("acl"):
        selection = _permission_selection(
            {**permissions["selection"], "lookup": permissions.get("lookup_status_counts", {})}
            if permissions.get("selection")
            else None,
            named=bool(detail_allowed and profile != "executive"),
            identity=lookup_allowed,
            enrichment=enrichment_allowed,
        )
        if selection:
            view["permission_selection"] = selection
    selection_restricted = bool(permissions.get("selection")) and "permission_selection" not in view
    if selection_restricted:
        view["native_permissions"] = []
        view["additional_findings"].pop("permissions_detail_count", None)
        if detail_allowed and profile != "executive":
            view["permission_detail_status"] = "identifiable permission export restricted"
    if detail_allowed and view.get("permission_selection") and profile != "executive":
        for kind in ("directory", "file"):
            records = [row for row in permissions.get("details", []) if row["kind"] == kind]
            for row in records[:12]:
                view.setdefault("permission_matches", []).append(
                    dict(
                        label=_literal(row["path"])[:4096],
                        kind=kind,
                        logical_bytes=row["logical_bytes"],
                        size_complete=row.get("size_complete", True),
                    )
                )
    view["principal_summaries"] = []
    view["identity_evidence"] = []
    if profile == "technical" and detail_allowed and lookup_allowed:
        referenced = {
            (p["type"], p["id"])
            for row in permissions.get("details", [])[:40]
            if not selection_restricted
            for p in row.get("identities", [])
        }
        for i, entry in enumerate(permissions.get("accounts", [])):
            if i >= 24 and (
                (entry["type"], entry["id"]) not in referenced
                or not (entry.get("name") or entry.get("account", {}).get("name"))
            ):
                continue
            facts = {
                k: entry[k]
                for k in ("resolution", "name", "time", "current_process_group_member")
                if k in entry
            }
            if enrichment_allowed:
                facts.update({k: entry[k] for k in ("account", "enrichment") if k in entry})
                facts["provider"] = permissions.get("provider", "unknown")
            if i >= 24:
                facts = {k: facts[k] for k in ("resolution", "name") if k in facts} | (
                    {"account": {"name": facts["account"]["name"]}}
                    if facts.get("account", {}).get("name")
                    else {}
                )
            view["identity_evidence"].append(
                [
                    _literal(entry["type"]),
                    _literal(str(entry["id"]))[:1024],
                    _lookup_json(facts, 2304),
                ]
            )

    if detail_allowed and profile != "executive":
        for role, entries in permissions.get("ownership", {}).items():
            owners = ordered(
                entries, lambda r: r["logical_bytes"], analysis_order("Permissions and identity")[1],
                lambda r: str(r["id"]),
            )
            for row in owners[:8]:
                identity = row["identity"] if lookup_allowed else {}
                account = identity.get("account", {}) if enrichment_allowed else {}
                facts = {
                    k: identity[k]
                    for k in ("name", "resolution", "time", "current_process_group_member")
                    if k in identity
                }
                if enrichment_allowed and identity.get("enrichment"):
                    facts["enrichment"] = identity["enrichment"]
                if account:
                    facts["account"] = account
                matching = [
                    r["path"]
                    for r in permissions["details"]
                    if not selection_restricted and r["descriptor"].get(role) == row["id"]
                ][:3]
                view["principal_summaries"].append(
                    dict(
                        role=role,
                        identifier=_literal(str(row["id"]))[:1024],
                        directories=row["directories"],
                        files=row["files"],
                        logical_bytes=row["logical_bytes"],
                        lookup=_lookup_json(facts, 2048) if facts else "",
                        objects=[_literal(v)[:4096] for v in matching],
                    )
                )
    if lookup_allowed and current.get("acl") and source.get("acl"):
        for state, count in permissions.get("unique_principals", {}).items():
            if (
                enrichment_allowed
                or state == "unresolved"
                and not permissions.get("directory_service_requested")
            ):
                view["additional_findings"]["identity_unique_" + state] = count
        for state, metrics in permissions.get("owner_impacts", {}).items():
            if not enrichment_allowed and (
                state in ("disabled", "expired") or permissions.get("directory_service_requested")
            ):
                continue
            for metric, value in metrics.items():
                view["additional_findings"][f"identity_owned_{state}_{metric}"] = value
    view["protected_scopes"] = (
        [_literal(path) for path in result.get("source_scopes", [])[:4]] if identified else []
    )
    if (
        current.get("identity")
        and source.get("identity")
        and (
            result.get("features", {}).get("identity")
            or permissions.get("enrichment") not in (None, "NOT_CHECKED")
        )
    ):
        for status in (
            "RESOLVED",
            "UNRESOLVED",
            "PROVIDER_UNAVAILABLE",
            "ENABLED",
            "DISABLED",
            "EXPIRED",
            "NOT_FOUND_IN_SCOPE",
            "BUDGET_LIMIT",
        ):
            count = permissions.get("identity_status_counts", {}).get(status)
            if count is not None and (
                enrichment_allowed
                or status in ("RESOLVED", "UNRESOLVED", "BUDGET_LIMIT", "PROVIDER_UNAVAILABLE")
            ):
                view["additional_findings"]["identity_" + status.lower()] = count
    reason_keys = {
        "ACCESS_DENIED",
        "NETWORK_ERROR",
        "RESOURCE_LIMIT",
        "CONCURRENT_CHANGE",
        "REPLACED",
        "VANISHED",
        "DISAPPEARED",
        "EXCLUDED",
        "EXCLUDED_SCOPE",
        "LINK",
        "MOUNT",
        "IO_ERROR",
        "CANCELLED",
        "PLACEHOLDER",
    }
    view["reasons"] = {
        k: _number(v, integer=True) for k, v in result.get("reasons", {}).items() if k in reason_keys
    }
    view["exclusions"] = {
        k: v
        for k, v in result.get("exclusions", {}).items()
        if k
        in {
            "PATTERN",
            "PLACEHOLDER",
            "FILESYSTEM_BOUNDARY",
            "DEPTH",
            "LINK",
            "SPECIAL",
            "CURRENT_OUTPUT",
        }
    }
    other = sum(
        _number(v, integer=True) or 0
        for k, v in result.get("reasons", {}).items()
        if k not in reason_keys
    )
    if other:
        view["reasons"]["OTHER"] = other
    view["finality"] = (
        "provisional"
        if view["status"] != "completed" or view["freshness"] != "sealed"
        else "completed subtrees; maximality unresolved"
        if view["coverage"] != "complete"
        else "final for observed scope"
    )
    if not (current.get("acl") and source.get("acl")):
        view["additional_findings"] = {
            k: v
            for k, v in view["additional_findings"].items()
            if k.startswith(("compatibility_", "identity_"))
        }
    view["performance_metrics"] = {
        k: v
        for k, v in _performance(result).items()
        if k
        in (
            "files_per_second",
            "directories_per_second",
            "objects_per_second",
            "elapsed_seconds_per_object",
            "scanner_peak_bytes",
            "paused_seconds",
            "active_seconds",
        )
    }
    from .policy import Policy, from_dict

    observed_policy = from_dict(source)
    view["policy_profile"] = (
        "Administration"
        if observed_policy == Policy.administration()
        else "Personal"
        if observed_policy == Policy.personal()
        else "Restricted or custom"
    )
    view["policy_source"] = _enum(
        result.get("policy_source"), {"built-in", "user-selected", "deployment-required"}
    )
    view["policy_permissions"] = {
        k: bool(current.get(k) and source.get(k))
        for k in (
            "identifiers",
            "file_listing",
            "inventory",
            "history",
            "identity",
            "enrichment",
            "acl",
            "in_scope_output",
            "network_output",
            "identified_reports",
            "persistent_paths",
        )
    }
    view["effective_limits"] = result.get("limits", {}).copy()
    view["direct_mtime_ns"] = summary.get("direct_mtime_ns")
    from .report_renderer import direct_file_coverage

    view["direct_file_coverage"] = direct_file_coverage(summary)
    comp = result.get("extensions", {}).get("compatibility", {})
    view["compatibility_profile"] = comp.get("profile")
    view["compatibility_rules"] = {k: int(v["objects"]) for k, v in comp.get("rules", {}).items()}
    view["directory_age_counts"] = (histogram.get("directory_age_counts") or [])[:32]
    view["operational_labels"] = []
    if (
        profile != "executive"
        and identified
        and features["largest_files"] is not None
        and current.get("file_findings")
        and source.get("file_findings")
    ):
        from .findings import ranked_compatibility

        ranking = result.get("extensions", {}).get("path_statistics", {})
        for kind, entries in ranking.get("groups", {}).items():
            paths = ranked_records(entries, "Longest paths", value=lambda r: r["length"])
            for row in paths[:8]:
                view["operational_labels"].append(
                    [
                        f"Longest {kind} ({ranking['basis']}, {ranking['unit']})",
                        _literal(row["path"]),
                        row["length"],
                    ]
                )
        if not ranking:
            for kind, entries in comp.get("longest_by_kind", {}).items():
                for length, path in entries[:10]:
                    view["operational_labels"].append(
                        ["Longest " + kind + " path (code points)", _literal(path), length]
                    )
        file_types = ordered(
            histogram.get("types", {}).items(), lambda pair: pair[1], analysis_order("File type")[1],
            lambda pair: pair[0],
        )
        for ext, count in file_types:
            view["operational_labels"].append(
                ["File type (regular files)", _literal(ext) or "(no extension)", count]
            )
        for row in ranked_compatibility(comp)[:20]:
            view["operational_labels"].append(
                ["Compatibility: " + row["rule"], _literal(row.get("path", "Unknown")), row.get("value")]
            )
    return view


def _json(view):
    return (json.dumps(view, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _cancel(check):
    if check and (check() if callable(check) else check.is_set()):
        raise InterruptedError("Export cancelled before publication.")


def _run_renderer(view, fmt, chart, stage, check):
    target = stage / ("rendered-" + fmt)
    env = os.environ.copy()
    env.update(
        PYTHONDONTWRITEBYTECODE="1",
        MPLCONFIGDIR=str(stage / "mpl"),
        XDG_CACHE_HOME=str(stage / "cache"),
        XDG_CONFIG_HOME=str(stage / "config"),
        TMPDIR=str(stage),
        TEMP=str(stage),
        TMP=str(stage),
        MPLBACKEND="Agg",
    )
    env.pop("MATPLOTLIBRC", None)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-B",
            str(Path(__file__).with_name("report_renderer.py").resolve()),
            fmt,
            chart,
            str(target),
        ],
        cwd=stage,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        payload = _json(view)
        while True:
            _cancel(check)
            try:
                _, error = proc.communicate(payload, timeout=0.15)
                break
            except subprocess.TimeoutExpired:
                payload = None
        if proc.returncode:
            message = error.decode("ascii", "ignore").strip().splitlines()
            issue = re.fullmatch(r"Renderer dependency (missing|import): ([A-Za-z0-9_.]+)", message[-1]) if message else None
            if issue:
                raise ReportDependencyError(fmt, *issue.groups())
            raise RuntimeError(f"{fmt.upper()} rendering failed. Check output space and run python diranalyser.py doctor.")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.communicate()
    return target


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _write_view(
    view,
    destination,
    roots,
    fmt,
    chart,
    check,
    named_bundle=False,
    artifact_policy=None,
    csv_options=None,
):
    if fmt not in FORMATS or chart not in CHARTS:
        raise ValueError("Unknown report format or chart.")
    if view.get("schema_version") == report_content.SCHEMA and fmt in ("png", "svg", "chart-pdf"):
        if view["content_mode"] != "overview" or chart not in ("size", "files", "directories", "tree"):
            raise ValueError(
                "This standalone chart is unavailable for the selected content. Choose a table report or an overview branch chart."
            )
    if fmt == "evidence" and view["profile"] != "executive":
        raise ValueError("Decision evidence requires the Executive profile.")
    dest = Path(destination).absolute()
    if view["profile"] == "performance" and not re.fullmatch(
        r"(?:diranalyser-)?performance(?:-chart)?(?:[-_][0-9]+)*\.(?:pdf|html|json|xlsx|png|svg|(?:csv|tsv)(?:\.gz)?)",
        dest.name,
        re.I,
    ):
        raise ValueError("Use a neutral filename such as diranalyser-performance.pdf")
    if fmt == "evidence" and not named_bundle:
        if not dest.is_dir():
            raise ValueError("Choose an existing local output directory.")
        dest = dest / ("decision-" + view["report_id"])
    dest = check_output(dest, roots, artifact_policy=artifact_policy)
    _cancel(check)
    with tempfile.TemporaryDirectory(
        dir=dest.parent, prefix=".diranalyser-report-partial-"
    ) as stage_name:
        stage = Path(stage_name)
        preferences = csv_options or {}
        unit = preferences.get("size_unit", "auto")
        visual = dict(view, chart_unit=preferences.get("size_system", "SI") if unit == "auto" else unit)
        if fmt == "evidence":
            tmp_pdf = _run_renderer(visual, "pdf", chart, stage, check)
            pdf = stage / "executive.pdf"
            tmp_pdf.rename(pdf)
            summary = stage / "summary.json"
            summary.write_bytes(_json(view))
            manifest = {
                "schema_version": "diranalyser.integrity/1",
                "report_id": view["report_id"],
                "artifacts": [
                    {"filename": p.name, "type": kind, "sha256": _digest(p)}
                    for p, kind in ((pdf, "application/pdf"), (summary, "application/json"))
                ],
            }
            manifest_path = stage / "manifest.json"
            manifest_path.write_bytes(_json(manifest))
            _cancel(check)
            # Reserve a new bundle exclusively. The manifest is its commit marker.
            dest.mkdir(mode=0o700)
            published = []
            try:
                for source in (pdf, summary, manifest_path):
                    child = dest / source.name
                    _publish_file(source, child)
                    published.append(child)
            except BaseException:
                for child in reversed(published):
                    child.unlink(missing_ok=True)
                dest.rmdir()
                raise
        else:
            if dest.exists() or dest.is_symlink():
                raise FileExistsError("The output already exists.")
            if fmt == "json":
                staged = stage / "summary"
                staged.write_bytes(_json(view))
            elif fmt in ("csv", "tsv", "csv.gz", "tsv.gz"):
                from .report_renderer import tabular_file
                from .settings import valid_delimiter

                prefs = csv_options or {}
                delimiter = "\t" if fmt.startswith("tsv") else prefs.get("delimiter", ",")
                encoding = prefs.get("encoding", "utf-8")
                if not valid_delimiter(delimiter) or encoding not in ("utf-8", "utf-8-sig"):
                    raise ValueError("Invalid CSV settings")
                staged = stage / "summary.csv"
                tabular_file(view, fmt, staged, delimiter, encoding)
            else:
                staged = _run_renderer(visual if fmt != "xlsx" else view, fmt, chart, stage, check)
            staged.chmod(0o600)
            _cancel(check)
            _publish_file(staged, dest)
    return dest


def export_report(
    result,
    destination,
    *,
    policy,
    profile="executive",
    format="pdf",
    identified=None,
    cancelled=None,
    chart="size",
    quota_bytes=None,
    named_bundle=False,
    receipt=False,
    csv_options=None,
    selection=None,
):
    from .policy import from_dict

    policy.destination(destination)
    from_dict(result["policy"]).destination(destination)
    overview_chart = (
        format in ("png", "svg", "chart-pdf") and selection and selection.get("mode") == "overview"
    )
    view = report_view(
        result,
        policy=policy,
        profile=profile,
        identified=identified,
        quota_bytes=quota_bytes,
        selection=None if overview_chart else selection,
    )
    path = _write_view(
        view,
        destination,
        [result["root"], *result.get("source_scopes", [])],
        format,
        chart,
        cancelled,
        named_bundle,
        policy.intersect(from_dict(result["policy"])),
        csv_options=csv_options,
    )
    return (
        ("report", path, {k: view[k] for k in ("report_id", "result_id", "revision")})
        if receipt
        else path
    )


def _read_json(path, maximum):
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size > maximum:
        raise ValueError("Expected a bounded regular JSON file.")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("Summary size limit exceeded.")
    return json.loads(data)


def verify_evidence(bundle_or_manifest):
    try:
        path = Path(bundle_or_manifest)
        path = path / "manifest.json" if path.is_dir() else path
        manifest = _read_json(path, 32768)
        if manifest.get("schema_version") == "diranalyser.bundle/1":
            from .bundle import verify_manifest

            return verify_manifest(path, manifest)
        if manifest.get("schema_version") != "diranalyser.integrity/1":
            return False
        rows = manifest["artifacts"]
        allowed = {"executive.pdf": "application/pdf", "summary.json": "application/json"}
        if (
            not isinstance(rows, list)
            or len(rows) != 2
            or {r["filename"]: r["type"] for r in rows} != allowed
        ):
            return False
        for row in rows:
            item = path.parent / row["filename"]
            if not stat.S_ISREG(item.lstat().st_mode) or _digest(item) != row["sha256"]:
                return False
        view = _read_json(path.parent / "summary.json", MAX_SAVED)
        return (
            _identifier(manifest["report_id"]) == view["report_id"]
            and view["schema_version"] in (SCHEMA, report_content.SCHEMA)
            and view["profile"] == "executive"
        )
    except OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError:
        return False


def _require(test):
    if not test:
        raise ValueError("Invalid or unsupported saved summary.")


def _fields(record, allowed):
    _require(isinstance(record, dict) and record.keys() <= set(allowed))


def _counts(record, keys):
    _fields(record, keys)
    _require(all(v is None or _metric_number(k, v) is not None for k, v in record.items()))


def _valid_bins(bins, kind):
    if kind == "size":
        keys = {
            "< 1 KiB",
            "1 KiB to < 1 MiB",
            "1 to < 10 MiB",
            "10 to < 100 MiB",
            "100 MiB to < 1 GiB",
            ">= 1 GiB",
        }
    else:
        _require(isinstance(bins, dict) and len(bins) <= 18)
        keys = [
            k
            for k in bins
            if k == "unknown or future"
            or re.fullmatch(r"(?:< |>= |[0-9]{1,4} to < )[0-9]{1,4} months", k)
        ]
    _counts(bins, keys)


def load_view(path, policy):
    """Validate bounded versioned summaries before exposing any saved values."""
    current = _safe_policy(policy)
    data = _read_json(Path(path), MAX_SAVED)
    if isinstance(data, dict) and data.get("schema_version") == report_content.SCHEMA:
        return report_content.load_explicit(data, current)
    try:
        _require(isinstance(data, dict) and data["schema_version"] == SCHEMA)
        profile = data["profile"]
        _require(profile in ROW_LIMIT and type(data["identified"]) is bool)
        if data["identified"] and not (
            current.get("identifiers") and current.get("identified_reports", True)
        ):
            raise PermissionError("Identified summaries are restricted by current policy.")
        _require(data["status"] in STATUS | {"unknown"} and data["coverage"] in COVERAGE)
        _require(data["freshness"] in {"sealed", "mixed", "stale", "unknown"})
        _require(
            data["finality"]
            in {"provisional", "completed subtrees; maximality unresolved", "final for observed scope"}
        )
        _require(
            data["finality"] != "final for observed scope"
            or (
                data["coverage"] == "complete"
                and data["status"] == "completed"
                and data["freshness"] == "sealed"
            )
        )
        for k in ("report_id", "result_id"):
            _require(_identifier(data[k]) == data[k])
        for k in ("policy_id", "metric_id"):
            _require(re.fullmatch(r"[a-f0-9]{64}", data[k]))
        _require(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", data["application_version"]))
        for k in ("generated_at", "started", "ended"):
            _require(data[k] is None or _time(data[k]) is not None)
        for k in (
            "age_seconds_at_export",
            "revision",
            "branch_rows_available",
            "candidate_count",
            "candidate_logical_bytes",
            "quota_bytes",
        ):
            _require(data[k] is None or _number(data[k], integer=True) is not None)
        _require(data["revision"] and data["display_cap"] == ROW_LIMIT[profile])
        _require(data["physical_reclaimable_bytes"] is None)
        _require(
            data["assessment"] == "review required"
            and data["limitations"] == LIMITATION
            and data["next_steps"] == ADVICE
        )
        _require(
            data["scope"] == "Redacted scan scope"
            or (
                data["identified"]
                and len(data["scope"]) <= 32768
                and _literal(data["scope"]) == data["scope"]
            )
        )
        _require(
            data["scope_definition_id"] is None
            if not data["identified"]
            else re.fullmatch(r"[a-f0-9]{64}", data["scope_definition_id"])
        )
        _require(type(data["history_permitted"]) is bool)
        data["history_permitted"] &= bool(current.get("history"))
        _require(isinstance(data["features"], dict))
        for key in ("path_statistics", "directory_service"):
            data["features"].setdefault(key, False)
        _fields(data["features"], FEATURES)
        _require(
            data["features"].keys() == set(FEATURES)
            and all(type(v) is bool for v in data["features"].values())
        )
        _require(_criteria(data["criteria"]) == data["criteria"])
        _counts(
            data["totals"],
            (
                "logical_bytes",
                "files",
                "directories",
                "direct_files",
                "direct_bytes",
                "allocated_bytes",
                "newest_mtime_ns",
            ),
        )
        _counts(data["capacity"], ("total", "used", "free"))
        _counts(
            data["reasons"],
            (
                "ACCESS_DENIED",
                "NETWORK_ERROR",
                "RESOURCE_LIMIT",
                "CONCURRENT_CHANGE",
                "REPLACED",
                "VANISHED",
                "DISAPPEARED",
                "EXCLUDED",
                "EXCLUDED_SCOPE",
                "LINK",
                "MOUNT",
                "IO_ERROR",
                "CANCELLED",
                "PLACEHOLDER",
                "OTHER",
            ),
        )
        _counts(
            data["exclusions"],
            (
                "PATTERN",
                "PLACEHOLDER",
                "FILESYSTEM_BOUNDARY",
                "DEPTH",
                "LINK",
                "SPECIAL",
                "CURRENT_OUTPUT",
            ),
        )
        _counts(
            data["retained_detail"],
            ("nodes_omitted", "first_level_omitted", "candidates_omitted", "files_omitted"),
        )
        findings = data["additional_findings"]
        _require(isinstance(findings, dict))
        _counts(
            {k: v for k, v in findings.items() if k != "effective_access"},
            (
                "compatibility_objects_checked",
                "compatibility_affected_objects",
                "compatibility_affected_bytes",
                "permissions_objects_checked",
                "permissions_descriptor_groups_retained",
                "identity_resolved",
                "identity_unresolved",
                "identity_provider_unavailable",
                "identity_enabled",
                "identity_disabled",
                "identity_expired",
                "identity_not_found_in_scope",
                "identity_budget_limit",
                *OWNERSHIP_METRICS,
            ),
        )
        _require(findings.get("effective_access", "unknown") == "unknown")
        if not current.get("acl"):
            data["additional_findings"] = {
                k: v for k, v in findings.items() if k.startswith(("compatibility_", "identity_"))
            }
        if not current.get("identity"):
            data["additional_findings"] = {
                k: v for k, v in data["additional_findings"].items() if not k.startswith("identity_")
            }
        if not current.get("file_findings"):
            data["largest_files"] = []
            data["features"]["largest_files"] = False
        for k, prefix in (
            ("branches", "Branch"),
            ("candidates", "Candidate"),
            ("largest_files", "File"),
        ):
            _require(isinstance(data[k], list) and len(data[k]) <= ROW_LIMIT[profile])
            for ix, row in enumerate(data[k], 1):
                stamp = row.setdefault("newest_mtime_ns", None)
                _require(stamp is None or _metric_number("newest_mtime_ns", stamp) is not None)
                _require(
                    set(row)
                    == {"label", "logical_bytes", "files", "directories", "coverage", "newest_mtime_ns"}
                )
                if not data["identified"]:
                    _require(row["label"] == f"{prefix} {ix}")
                else:
                    _require(
                        isinstance(row["label"], str)
                        and len(row["label"]) <= 32768
                        and _literal(row["label"]) == row["label"]
                    )
                _require(row["coverage"] in COVERAGE)
                _counts(
                    {m: row[m] for m in ("logical_bytes", "files", "directories")},
                    ("logical_bytes", "files", "directories"),
                )
        for k in ("size_bins", "age_count_bins", "age_byte_bins"):
            _valid_bins(data[k], "size" if k == "size_bins" else "age")
        scopes = data.setdefault("protected_scopes", [])
        _require(isinstance(scopes, list) and len(scopes) <= 4 and (data["identified"] or not scopes))
        _require(
            all(
                isinstance(scope, str) and 0 < len(scope) <= 32768 and _literal(scope) == scope
                for scope in scopes
            )
        )
        _require(
            data.setdefault("permission_scope", "unknown")
            in ("directories", "files", "all", "unknown", "restricted", "not collected")
        )
        if not current.get("acl"):
            data["permission_scope"] = "restricted"
        selection = data.get("permission_selection")
        selection_restricted = False
        required = ("identifiers", "acl", "inventory", "file_findings")
        named_permissions = (
            data["identified"] and profile != "executive" and all(current.get(k) for k in required)
        )
        if selection is not None:
            from .permission_selection import COUNTS, SELECTORS, validate_filters

            _require(
                isinstance(selection, dict)
                and set(selection) == {"order", "filters", "objects", "lookup"}
            )
            _require(selection["order"] == "Largest first" and isinstance(selection["filters"], dict))
            validate_filters(
                {
                    key: value
                    for key, value in selection["filters"].items()
                    if key not in SELECTORS or value != "restricted"
                }
            )
            lookup = selection["lookup"]
            _fields(lookup, ("resolution", "enrichment"))
            for counts in lookup.values():
                _counts(
                    counts,
                    (
                        "UNRESOLVED",
                        "RESOLVED",
                        "NOT_CHECKED",
                        "BUDGET_LIMIT",
                        "PROVIDER_UNAVAILABLE",
                        "ENABLED",
                        "DISABLED",
                        "EXPIRED",
                        "NOT_FOUND_IN_SCOPE",
                        "UNKNOWN",
                        "AVAILABLE",
                    ),
                )
                _require(all(type(v) is int for v in counts.values()))
            objects = selection["objects"]
            _require(isinstance(objects, dict) and set(objects) == {"root", "directory", "file"})
            for stats in objects.values():
                _require(isinstance(stats, dict) and set(stats) == {*COUNTS, "limit", "byte_limit"})
                _require(
                    all(
                        (k == "largest_bytes" and v is None) or type(v) is int and 0 <= v < 2**63
                        for k, v in stats.items()
                    )
                )
                _require(stats["matching"] + stats["unknown"] <= stats["checked"])
                _require(
                    stats["matching"]
                    == stats["retained"]
                    + sum(stats[key] for key in ("omitted_limit", "omitted_bytes", "omitted_policy"))
                )
            selection = _permission_selection(
                selection,
                named=named_permissions,
                identity=current.get("identity"),
                enrichment=current.get("enrichment"),
            )
            if selection and current.get("acl"):
                data["permission_selection"] = selection
            else:
                data.pop("permission_selection", None)
                data["additional_findings"].pop("permissions_detail_count", None)
                selection_restricted = True
        matches = data.get("permission_matches", [])
        _require(isinstance(matches, list) and len(matches) <= 24)
        for row in matches:
            _require(
                isinstance(row, dict) and set(row) == {"label", "kind", "logical_bytes", "size_complete"}
            )
            _require(row["kind"] in ("directory", "file") and type(row["size_complete"]) is bool)
            _require(
                (
                    row["logical_bytes"] is None
                    and not row["size_complete"]
                    and row["kind"] == "directory"
                )
                or type(row["logical_bytes"]) is int
                and 0 <= row["logical_bytes"] < 2**63
            )
            _require(
                isinstance(row["label"], str)
                and len(row["label"]) <= 4096
                and _literal(row["label"]) == row["label"]
            )
        if not named_permissions or "permission_selection" not in data:
            data.pop("permission_matches", None)
        identities = data.setdefault("identity_evidence", [])
        _require(
            isinstance(identities, list)
            and len(identities) <= 536
            and (not identities or profile == "technical" and data["identified"])
        )
        for row in identities:
            _require(
                isinstance(row, list)
                and len(row) == 3
                and row[0] in ("user", "group", "sid")
                and all(isinstance(v, str) and _literal(v) == v and len(v) <= 4096 for v in row)
            )

        def os_only(raw):
            try:
                facts = json.loads(raw)
            except TypeError, ValueError, RecursionError:
                return ""
            if not isinstance(facts, dict):
                return ""
            allowed = {
                k: facts[k]
                for k in ("resolution", "name", "time", "current_process_group_member")
                if isinstance(facts.get(k), (bool, str))
            }
            return _lookup_json(allowed, 2048) if allowed else ""

        if not all(
            current.get(k) for k in ("identifiers", "acl", "inventory", "file_findings", "identity")
        ):
            identities.clear()
        elif not current.get("enrichment"):
            for row in identities:
                row[2] = os_only(row[2])
        principal_rows = data.setdefault("principal_summaries", [])
        detail_status = data.setdefault("permission_detail_status", "not collected")
        _require(
            detail_status
            in (
                "not collected",
                "aggregate management view",
                "bounded authorized detail",
                "identifiable permission export restricted",
            )
        )
        _require(
            isinstance(principal_rows, list)
            and len(principal_rows) <= 16
            and (not principal_rows or data["identified"] and profile != "executive")
        )
        for row in principal_rows:
            _require(
                isinstance(row, dict)
                and row.keys()
                == {"role", "identifier", "directories", "files", "logical_bytes", "lookup", "objects"}
                and row["role"] in ("owner", "group")
            )
            _require(
                all(
                    type(row[k]) is int and row[k] >= 0
                    for k in ("directories", "files", "logical_bytes")
                )
            )
            _require(
                isinstance(row["objects"], list)
                and len(row["objects"]) <= 3
                and all(
                    isinstance(v, str) and _literal(v) == v and len(v) <= 4096
                    for v in [row["identifier"], row["lookup"], *row["objects"]]
                )
            )
            if selection_restricted:
                row["objects"] = []
            if not current.get("identity"):
                row["lookup"] = ""
            elif not current.get("enrichment"):
                row["lookup"] = os_only(row["lookup"])
        if not all(current.get(k) for k in ("identifiers", "acl", "inventory", "file_findings")):
            principal_rows.clear()
            if detail_status == "bounded authorized detail":
                data["permission_detail_status"] = "identifiable permission export restricted"
        if not current.get("enrichment") or not current.get("acl"):
            for k in list(data["additional_findings"]):
                if (
                    current.get("acl")
                    and not data["features"]["directory_service"]
                    and (k.startswith("identity_owned_unresolved_") or k == "identity_unique_unresolved")
                ):
                    continue
                if k.startswith(
                    (
                        "identity_owned_",
                        "identity_unique_",
                        "identity_disabled",
                        "identity_enabled",
                        "identity_expired",
                    )
                ):
                    del data["additional_findings"][k]
        native = data.setdefault("native_permissions", [])
        _require(isinstance(native, list) and len(native) <= 40)
        if native:
            _require(data["identified"] and profile == "technical")
            for row in native:
                _require(
                    isinstance(row, dict)
                    and row.keys() == {"label", "descriptor", "capped"}
                    and type(row["capped"]) is bool
                    and all(
                        isinstance(row[k], str) and len(row[k]) <= cap and _literal(row[k]) == row[k]
                        for k, cap in (("label", 4096), ("descriptor", 2048))
                    )
                )
            if selection_restricted or not all(
                current.get(k) for k in ("identifiers", "acl", "inventory", "file_findings")
            ):
                data["native_permissions"] = []
                if selection_restricted and detail_status == "bounded authorized detail":
                    data["permission_detail_status"] = "identifiable permission export restricted"
        periods = data.setdefault("period_bytes", {"monthly": {}, "yearly": {}})
        for periods in [periods] + (
            [data["local_period_bytes"]] if data.get("local_period_bytes") else []
        ):
            _require(isinstance(periods, dict) and periods.keys() == {"monthly", "yearly"})
            for period, pattern in (("monthly", r"[0-9]{4}-(?:0[1-9]|1[0-2])"), ("yearly", r"[0-9]{4}")):
                mapping = periods[period]
                _require(isinstance(mapping, dict) and len(mapping) <= 8192)
                _require(
                    all(
                        (re.fullmatch(pattern, label) or label == "unknown_or_future")
                        and type(count) is int
                        and count >= 0
                        for label, count in mapping.items()
                    )
                )
        series = data.setdefault("branch_age_bytes", [])
        _require(
            isinstance(series, list)
            and len(series) <= len(data["branches"])
            and all(
                isinstance(row, list)
                and len(row) == len(data["age_count_bins"])
                and all(type(value) is int and value >= 0 for value in row)
                for row in series
            )
        )
        patterns = data.setdefault("excluded_patterns", [])
        _require(
            isinstance(patterns, list) and len(patterns) <= 128 and (data["identified"] or not patterns)
        )
        _require(all(isinstance(v, str) and len(v) <= 32768 and v == _literal(v) for v in patterns))
        elapsed = data.setdefault("elapsed_seconds", None)
        _require(elapsed is None or _number(elapsed) is not None)
        allowed = set(
            """schema_version application_version profile report_id result_id revision generated_at
                     started ended elapsed_seconds age_seconds_at_export identified scope policy_id metric_id status coverage freshness
                     criteria features totals capacity quota_bytes branches branch_rows_available display_cap retained_detail
                     candidates candidate_count candidate_logical_bytes largest_files size_bins age_count_bins age_byte_bins
                     additional_findings assessment physical_reclaimable_bytes limitations next_steps reasons finality exclusions
                     scope_definition_id history_permitted excluded_patterns period_bytes branch_age_bytes native_permissions principal_summaries identity_evidence permission_detail_status permission_scope protected_scopes""".split()
        )
        extra = {
            "policy_source",
            "policy_permissions",
            "effective_limits",
            "performance_metrics",
            "direct_mtime_ns",
            "compatibility_profile",
            "compatibility_rules",
            "directory_age_counts",
            "operational_labels",
        }
        from .compatibility import PROFILES as TARGETS, EXPLANATIONS

        if "policy_source" in data:
            _require(
                data["policy_source"] in {"built-in", "user-selected", "deployment-required", "unknown"}
            )
            _fields(data["policy_permissions"], set(current))
            _require(all(type(v) is bool for v in data["policy_permissions"].values()))
            _counts(
                data["effective_limits"],
                (
                    "max_nodes",
                    "max_frames",
                    "max_path_bytes",
                    "largest_files",
                    "rate_limit",
                    "candidate_limit",
                ),
            )
            _fields(
                data["performance_metrics"],
                (
                    "files_per_second",
                    "directories_per_second",
                    "objects_per_second",
                    "elapsed_seconds_per_object",
                    "scanner_peak_bytes",
                    "paused_seconds",
                    "active_seconds",
                ),
            )
            _require(
                all(v is None or _number(v) is not None for v in data["performance_metrics"].values())
            )
            _require(
                data["direct_mtime_ns"] is None
                or _metric_number("direct_mtime_ns", data["direct_mtime_ns"]) is not None
            )
            _require(data["compatibility_profile"] is None or data["compatibility_profile"] in TARGETS)
            _counts(data["compatibility_rules"], EXPLANATIONS)
            _require(
                len(data["directory_age_counts"]) <= 32
                and all(type(n) is int and n >= 0 for n in data["directory_age_counts"])
            )
            rows = data["operational_labels"]
            _require(
                isinstance(rows, list)
                and len(rows) <= 128
                and (data["identified"] or not rows)
                and all(
                    isinstance(row, list)
                    and len(row) == 3
                    and all(isinstance(v, str) and v == _literal(v) and len(v) <= 32768 for v in row[:2])
                    and (row[2] is None or _number(row[2], integer=True) is not None)
                    for row in rows
                )
            )
            if not current.get("file_findings"):
                rows.clear()
            allowed.update(extra)
        if "policy_profile" in data:
            _require(data["policy_profile"] in {"Administration", "Personal", "Restricted or custom"})
            allowed.add("policy_profile")
        if "local_period_bytes" in data:
            _require(isinstance(data["local_period_bytes"], dict))
            allowed.add("local_period_bytes")
        allowed.update(data.keys() & {"permission_selection", "permission_matches"})
        if "direct_file_coverage" in data:
            _require(data["direct_file_coverage"] in {"complete", "partial", "unknown"})
            allowed.add("direct_file_coverage")
        _require(data.keys() == allowed)
    except TypeError, KeyError, AttributeError, RecursionError:
        raise ValueError("Invalid or unsupported saved summary.") from None
    return data


def export_saved(
    source_path,
    destination,
    *,
    policy,
    format,
    source_root=None,
    cancelled=None,
    chart="size",
    identified=False,
):
    """Regenerate a new report from retained evidence without enumerating its source."""
    policy.destination(destination)
    view = load_view(source_path, policy)
    if source_root is None and not view["identified"]:
        raise ValueError("Declare the original source root for this redacted summary.")
    roots = [view["scope"], *view["protected_scopes"]] if view["identified"] else []
    if source_root is not None:
        roots.append(source_root)
    if view["identified"] and not Path(view["scope"]).is_absolute():
        raise ValueError("Cannot establish this saved scope on the current platform.")
    if identified is None:
        identified = view["identified"]
    if identified and not view["identified"]:
        raise ValueError("Source identifiers were not retained.")
    explicit = view["schema_version"] == report_content.SCHEMA
    if explicit and not identified:
        report_content.redact_view(view)
    elif not identified:
        view.pop("permission_matches", None)
        if "permission_selection" in view:
            view["permission_selection"] = _permission_selection(
                view["permission_selection"], named=False, identity=True, enrichment=True
            )
        view.update(
            identified=False,
            scope="Redacted scan scope",
            scope_definition_id=None,
            excluded_patterns=[],
            native_permissions=[],
            principal_summaries=[],
            identity_evidence=[],
            permission_detail_status="identifiable permission export restricted"
            if view.get("principal_summaries") or view.get("native_permissions")
            else view.get("permission_detail_status", "not collected"),
            protected_scopes=[],
        )
        if "operational_labels" in view:
            view["operational_labels"] = []
        for key, prefix in (
            ("branches", "Branch"),
            ("candidates", "Candidate"),
            ("largest_files", "File"),
        ):
            for index, row in enumerate(view[key], 1):
                row["label"] = f"{prefix} {index}"
    view["report_id"] = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    view["generated_at"] = now.isoformat(timespec="seconds")
    if view["ended"] and not explicit:
        view["age_seconds_at_export"] = max(
            0, int((now - datetime.fromisoformat(view["ended"])).total_seconds())
        )
    from dataclasses import replace

    permissions = view.get("policy_permissions", {})
    effective = replace(
        policy,
        in_scope_output=policy.in_scope_output and permissions.get("in_scope_output", False),
        network_output=policy.network_output and permissions.get("network_output", False),
    )
    return _write_view(view, destination, roots, format, chart, cancelled, artifact_policy=effective)
