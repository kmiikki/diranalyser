"""Shared bounded presentation rows. Paths are session navigation keys."""

from pathlib import PurePosixPath

from .cli import printable, size
from .ordering import ranked_records
from .report_renderer import count_label, direct_file_coverage

MOUNT_COVERAGE = "Mount boundary – not scanned"


def directory_rows(session, path):
    """Return selectable child rows and synthetic, non-navigable buckets."""
    _, node, children = session.view(path)
    return storage_rows(node, children) if node else []


def storage_rows(node, children):
    """Project immediate directory buckets for one supplied population."""
    rows = []
    mounts = []
    directories = []
    for child in children:
        if child.get("mount_boundary"):
            mounts.append(child)
        else:
            directories.append(child)
    for child in directories:
        key = child["path"]
        rows.append(
            {
                "key": key,
                "label": printable(PurePosixPath(key).name),
                "bytes": child["logical_bytes"],
                "files": child["files"],
                "directories": child["directories"],
                "coverage": child["coverage"],
                **{
                    key: child.get(key)
                    for key in (
                        "directory_mtime_ns",
                        "directory_birth_ns",
                        "newest_file_mtime_ns",
                        "newest_directory_mtime_ns",
                        "newest_mtime_ns",
                        "newest_birth_ns",
                        "objects_without_birth_time",
                        "missing_directory_mtimes",
                        "missing_file_mtimes",
                    )
                },
            }
        )
    direct = node["direct_files"]
    if direct:
        rows.append(
            {
                "key": "\0files",
                "label": "Files in current directory",
                "newest_file_mtime_ns": node.get("direct_mtime_ns"),
                "newest_mtime_ns": node.get("direct_mtime_ns"),
                "bytes": node["direct_bytes"],
                "files": direct,
                "directories": 0,
                "coverage": direct_file_coverage(node),
            }
        )
    if (node["direct_directories"] or 0) > len(directories) and not node.get("stale"):
        omitted = node["direct_directories"] - len(directories)

        # Subtract measured contributions only. The remainder is an observed subtotal.
        def remainder(field, observed):
            amount = node[field]
            return (
                max(0, amount - sum(v for v in observed if v is not None))
                if amount is not None
                else None
            )

        rows.append(
            {
                "key": None,
                "label": f"Other directories ({omitted:,})",
                "bytes": remainder("logical_bytes", (r["bytes"] for r in rows)),
                "files": remainder("files", (r["files"] for r in rows)),
                "directories": remainder(
                    "directories", (1 + (c["directories"] or 0) for c in directories)
                ),
                "coverage": "detail not retained",
            }
        )
    for mount in mounts:
        rows.append(
            {
                "key": mount["path"],
                "label": printable(PurePosixPath(mount["path"]).name),
                "bytes": None,
                "files": None,
                "directories": None,
                "coverage": MOUNT_COVERAGE,
                "mount_boundary": True,
            }
        )
    omitted_mounts = node.get("direct_mounts", 0) - len(mounts)
    if omitted_mounts > 0:
        rows.append(
            {
                "key": None,
                "label": f"Other mount boundaries ({omitted_mounts:,})",
                "bytes": None,
                "files": None,
                "directories": None,
                "coverage": MOUNT_COVERAGE,
                "mount_boundary": True,
            }
        )
    return rows


def batch_findings(
    result, request, system, identified=True, *, permission_page=1, permission_page_size=100
):
    lines = []
    # stdout is redirectable and subject to the export policy.
    current = request.policy.as_dict()
    source = result.get("policy", {})

    def permits(category):
        return current.get(category) is True and source.get(category) is True

    if not permits("aggregates"):
        return "Aggregate output restricted by policy."
    named = identified and permits("identifiers") and permits("identified_reports")
    named_files = named and permits("file_findings")
    summary = result["summary"]
    nodes = ranked_records(
        (
            n
            for n in result["nodes"]
            if n["path"] != "." and "/" not in n["path"] and n["logical_bytes"] is not None
        ),
        "Storage distribution",
    )
    total = summary["logical_bytes"]
    if nodes:
        lines.append("Largest immediate directories · observed logical bytes")
        for idx, node in enumerate(nodes[:10], 1):
            label = printable(node["path"]) if named else f"Branch {idx}"
            fraction = node["logical_bytes"] / total if total else 0
            lines.append(
                f"  {label}  {size(node['logical_bytes'], system)}  {fraction:.1%}  {'#' * round(fraction * 20)}"
            )
    if summary["direct_files"]:
        lines.append(
            f"  Files in current directory  {size(summary['direct_bytes'], system)}"
            f"  · {direct_file_coverage(summary)} coverage"
        )
    if result["detail"].get("first_level_omitted"):
        lines.append(
            f"First-level directories omitted from retained detail: {result['detail']['first_level_omitted']}"
        )
    capacity = result.get("capacity") or {}
    if capacity:
        lines.append(
            f"Reported capacity {size(capacity.get('total'), system)} · free {size(capacity.get('free'), system)}"
        )
    for label, records, enabled in (
        ("Largest files", result.get("largest_files", []), request.largest_files),
        (
            "Inactive branches for review",
            result.get("candidates", []),
            request.inactive or request.departure or request.profile in {"lifecycle", "inactivity"},
        ),
    ):
        if label == "Largest files" and not permits("file_findings"):
            continue
        if enabled:
            lines.append(label)
            for idx, row in enumerate(ranked_records(records, "Largest files" if label == "Largest files" else "Inactivity")):
                name = (
                    printable(row["path"])
                    if (named_files if label == "Largest files" else named)
                    else f"Item {idx + 1}"
                )
                lines.append(
                    f"  {name}  {size(row.get('logical_bytes', row.get('size', row.get('bytes'))), system)}"
                )
    if count := result["exclusions"].get("FILESYSTEM_BOUNDARY"):
        lines.append(
            f"Filesystem boundary entries skipped: {count:,}. Their contents are excluded from the totals."
        )
    ext = result.get("extensions", {})
    paths = ext.get("compatibility")
    if paths:
        lines.append(f"Compatibility ({printable(paths['profile'])}, rules v{paths['version']})")
        lines.append(
            f"  {paths['objects_checked']:,} checked · {paths['affected_objects']:,} affected · "
            f"{size(paths['affected_bytes'], system)} affected logical file bytes"
        )
        for rule, count in sorted(paths["rules"].items()):
            lines.append(
                f"  {printable(count['severity'])}  {printable(rule)}  "
                f"{count_label(count['objects'], 'object')}  {size(count['bytes'], system)}"
            )
        lines.append("  Sibling collision coverage: " + printable(paths["collision_coverage"]))
        if paths["logical_bytes_exceed_media"] is not None:
            lines.append(
                "  Logical bytes exceed selected media capacity: "
                + ("yes" if paths["logical_bytes_exceed_media"] else "no")
            )
        if paths["profile"] == "rock-ridge":
            lines.append("  Mastering-specific rules remain unverified.")
    permissions = ext.get("permissions")
    if permissions and (permits("acl") or permits("identity")):
        lines.append(
            f"Permissions and identity · {count_label(permissions['objects_checked'], 'object')} · "
            f"scope {printable(permissions['scope'])}"
        )
        if permits("acl") and request.acl:
            for state, count in sorted(permissions["acl_status_counts"].items()):
                lines.append(f"  Access ACL {printable(state)}: {count:,}")
            for state, count in sorted(permissions.get("default_acl_status_counts", {}).items()):
                lines.append(f"  Default ACL {printable(state)}: {count:,}")
            lines.append(f"  Retained descriptor groups: {permissions['descriptor_groups_retained']:,}")
            lines.append("  Effective access: UNKNOWN")
            lines.extend(
                permission_page_lines(
                    permissions,
                    system,
                    permission_page,
                    permission_page_size,
                    identified and named,
                    permitted_filters=permits("identifiers") and permits("identity"),
                )
            )
        if permits("identity") and (request.directory_service or request.identity):
            lines.append(f"  Directory enrichment: {printable(permissions['enrichment'])}")
            for state, count in sorted(permissions["identity_status_counts"].items()):
                lines.append(f"  Principal observations {printable(state)}: {count:,}")
    quota = ext.get("quota")
    if quota:
        lines.append(
            f"Manual scan-root target: {size(quota['limit_bytes'], system)} · "
            + (
                f"{quota['percent']:.1f}% observed logical size"
                if quota.get("percent") is not None
                else "N/A"
            )
        )
    native_quota = ext.get("filesystem_quota")
    if native_quota:
        lines.append(f"Filesystem quota for current user: {printable(native_quota['status'])}")
        if native_quota["status"] == "AVAILABLE":
            lines.append(
                f"  Soft limit {size(native_quota['soft_bytes'], system)} · "
                f"hard limit {size(native_quota['hard_bytes'], system)} · used {size(native_quota['used_bytes'], system)}"
            )
    if permits("inventory") and named:
        for target in result.get("outputs", []):
            lines.append("Output: " + printable(target))
    if feature_gaps(result):
        lines.append("One or more requested feature observations are incomplete.")
    return "\n".join(lines)


def feature_gaps(result):
    ext = result.get("extensions", {})
    if ext.get("provider_errors"):
        return True
    if "comparison" in ext and not ext["comparison"]["coverage"]["complete"]:
        return True
    p = ext.get("permissions", {})
    unavailable = {
        "UNSUPPORTED",
        "FAILED",
        "ACCESS_DENIED",
        "UNSUPPORTED_ENCODING",
        "UNRESOLVED",
        "PROVIDER_UNAVAILABLE",
        "BUDGET_LIMIT",
    }
    statuses = (
        p.get("acl_status_counts", {}),
        p.get("default_acl_status_counts", {}),
        p.get("identity_status_counts", {}),
    )
    if (
        any(unavailable.intersection(group) for group in statuses)
        or p.get("enrichment") == "PROVIDER_UNAVAILABLE"
    ):
        return True
    if ext.get("compatibility", {}).get("collision_coverage") == "capped":
        return True
    quota = ext.get("filesystem_quota")
    return bool(quota and quota.get("status") not in {"AVAILABLE", "NO_ACTIVE_QUOTA"})


def permission_page_lines(permissions, system, page, page_size, named, *, permitted_filters=True):
    from .cli import printable, size
    from .permission_selection import selection_lines

    selection = permissions.get("selection")
    if not selection:
        return []
    lines = selection_lines(selection, named=bool(named and permitted_filters))
    if not named:
        return lines
    for kind in ("root", "directory", "file"):
        records = [
            r for r in permissions["details"] if ("root" if r["path"] == "." else r["kind"]) == kind
        ]
        if not records:
            continue
        offset = 0 if kind == "root" else (page - 1) * page_size
        displayed = records[offset : offset + page_size]
        label = {"root": "Scan root", "directory": "Ranked directories", "file": "Ranked files"}[kind]
        if not displayed:
            lines.append(f"{label}: page {page} has no retained rows")
            continue
        lines.append(f"{label}: {offset + 1}–{offset + len(displayed)} of {len(records)} retained")
        from .permission_display import identity_index, observed_name

        for row in displayed:
            index = identity_index(row["identities"])
            desc = row["descriptor"]
            names = (
                observed_name("user", desc.get("owner"), index),
                observed_name("group", desc.get("group"), index),
            )
            lines.append(
                "  "
                + " | ".join(
                    (printable(row["path"]), size(row["logical_bytes"], system), *map(printable, names))
                )
            )
    return lines
