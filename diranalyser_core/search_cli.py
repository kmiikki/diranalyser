"""Shared Search commands for batch and the interactive shell."""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .search_criteria import CONDITIONS, TIMESTAMPS

OBJECT_SORTS = ("path", "name", "kind", "size", "depth", *TIMESTAMPS, "age", "match", "inclusion",
                "coverage", "subtree")
SUMMARY_SORTS = ("files", "directories", "matching_files", "matching_directories", "non_matching", "unknown",
                 "logical_bytes", "matching_bytes", "file_percentage", "byte_percentage", "errors", "excluded")
ANOMALY_SORTS = ("anomaly", "severity", "observed")
SUMMARY_FILTERS = ("full", "partial", "no-match", "any-match")
PERMISSION_ANOMALIES = {"unknown_owner", "unresolved_user_or_group", "missing_permission_information"}
VIEWS = {"flat": "summary-and-results", "tree": "hierarchical", "summary": "directory-summary",
         "anomalies": "anomalies", "exceptions": "exceptions"}
FORMATS = ("evidence", "html", "pdf", "json", "csv", "tsv", "csv.gz", "tsv.gz", "xlsx")
CONTENTS = ("summary", "results", "summary-and-results", "directory-summary", "hierarchical",
            "anomalies", "exceptions")
SCOPES = ("mode", "matches", "included", "top", "selected", "page")


def search_arguments(parser):
    parser.add_argument("path", nargs="?", help="Source directory (current scope in the interactive shell)")
    criteria = parser.add_argument_group("independent object criteria (AND)")
    criteria.add_argument("--object-type", choices=("all", "files", "directories"), default="all")
    criteria.add_argument("--name", help="Name text or pattern")
    criteria.add_argument("--name-mode", choices=("text", "wildcard", "regex"), default="text")
    criteria.add_argument("--relative-path", help="Relative path text or pattern")
    criteria.add_argument("--extension", action="append", default=[], dest="extensions",
                          help="File extension, repeat for more than one")
    for bound in ("min", "max"):
        criteria.add_argument(f"--{bound}-size", type=int, help="Logical size in bytes")
        criteria.add_argument(f"--{bound}-depth", type=int, help="Depth relative to the source root")
    criteria.add_argument("--case-sensitive", action="store_true")
    criteria.add_argument("--empty-directories", action="store_true")

    temporal = parser.add_argument_group("time criteria")
    temporal.add_argument("--timestamp", choices=TIMESTAMPS, default="modified")
    temporal.add_argument("--condition", choices=CONDITIONS, default="all")
    temporal.add_argument("--date", "--from-date", dest="date_from", metavar="YYYY-MM-DD")
    temporal.add_argument("--to-date", dest="date_to", metavar="YYYY-MM-DD")
    temporal.add_argument("--from-time", dest="time_from", metavar="HH:MM[:SS]")
    temporal.add_argument("--to-time", dest="time_to", metavar="HH:MM[:SS]")
    temporal.add_argument("--timezone", help="IANA time zone for date criteria (default: system local)")
    temporal.add_argument("--age", type=int, help="Size of the relative time window")
    temporal.add_argument("--age-unit", choices=("days", "weeks", "months", "years"), default="days")
    rank = temporal.add_mutually_exclusive_group()
    rank.add_argument("--top", type=int, help="Newest/oldest match count (default: 25)")
    rank.add_argument("--all-matches", action="store_true", help="Disable newest/oldest rank limit")

    diagnostics = parser.add_argument_group("metadata anomalies and diagnostics")
    diagnostics.add_argument("--anomaly", action="append", default=[], dest="anomalies",
                             help="Anomaly ID, repeat to enable multiple criteria")
    diagnostics.add_argument("--list-anomalies", action="store_true", help="List anomaly IDs without scanning")
    diagnostics.add_argument("--anomaly-logic", choices=("any", "all"), default="any")
    diagnostics.add_argument("--future-tolerance", type=int, default=60, help="Future tolerance in seconds")
    diagnostics.add_argument("--expected-from", help="First expected local date (YYYY-MM-DD)")
    diagnostics.add_argument("--expected-to", help="Last expected local date (YYYY-MM-DD)")
    diagnostics.add_argument("--acl", action="store_true", help="Explicitly authorize native permission analysis")
    diagnostics.add_argument("--identity", action=argparse.BooleanOptionalAction,
                             help="Resolve OS names for unresolved-user/group diagnostics when preferences and policy allow")
    diagnostics.add_argument("--error-details", action="store_true", help="Write projected error samples to stderr")

    traversal = parser.add_argument_group("scope and resource limits")
    traversal.add_argument("--exclude", action="append", default=[], help="Scope exclusion pattern")
    traversal.add_argument("--traversal-depth", type=int, help="Maximum depth to traverse")
    traversal.add_argument("--max-frames", type=int, help="Maximum number of open traversal frames")
    traversal.add_argument("--rate-limit", type=int, help="Maximum metadata entries per second")
    traversal.add_argument("--workspace-bytes", type=int, help="Budget for retained search evidence")
    traversal.add_argument("--search-disk-directory", type=Path, metavar="LOCAL_DIRECTORY",
                           help="Explicitly authorize temporary disk-backed evidence under the inventory policy")
    traversal.add_argument("--quiet", action="store_true", help="Suppress progress")
    presentation_arguments(parser)


def presentation_arguments(parser):
    from .report_renderer import UNITS

    presentation = parser.add_argument_group("result projection")
    mode = presentation.add_mutually_exclusive_group()
    mode.add_argument("--mode", choices=("normal", "strict"), help="Default: normal")
    mode.add_argument("--strict", action="store_const", const="strict", dest="mode", help="Use Strict Search")
    presentation.add_argument("--view", choices=tuple(VIEWS), help="Default: tree for Normal, flat for Strict and ranked searches")
    presentation.add_argument("--sort", choices=OBJECT_SORTS + SUMMARY_SORTS + ANOMALY_SORTS,
                              help="Sort key for the chosen view")
    presentation.add_argument("--descending", action=argparse.BooleanOptionalAction)
    filtering = presentation.add_mutually_exclusive_group()
    filtering.add_argument("--filter", choices=("all", "matching", "included", "unknown", "incomplete", *SUMMARY_FILTERS),
                           help="Filter the displayed view independently of the search criteria")
    filtering.add_argument("--min-match-percentage", type=float, metavar="0..100",
                           help="Minimum observed file match percentage in the summary view")
    presentation.add_argument("--page", type=int, default=1, help="Console page number, starting at 1")
    presentation.add_argument("--page-size", type=int, help="Console page length, 1..1000 (default: 100)")
    presentation.add_argument("--json", action="store_true", help="Print only the selected JSON page to stdout")
    presentation.add_argument("--unit", choices=UNITS, help="Display unit for text sizes")

    export = parser.add_argument_group("optional report or full export")
    export.add_argument("--format", choices=FORMATS)
    destination = export.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path, help="New export file or existing directory for evidence")
    destination.add_argument("--output-directory", type=Path, help="Use an automatic export filename here")
    export.add_argument("--report", choices=("executive", "standard", "technical", "performance"),
                        help="Apply an existing report profile")
    export.add_argument("--export-content", choices=CONTENTS, help="Default: summary-and-results")
    export.add_argument("--export-scope", choices=SCOPES, help="Default: all rows in the selected mode")
    export.add_argument("--report-limit", type=int, help="Maximum exported rows with --export-scope top")
    export.add_argument("--selected", action="append", default=[], help="Exact relative path for selected scope")
    export.add_argument("--columns", help="Comma-separated ordered export column IDs")
    export.add_argument("--delimiter", help="CSV field delimiter")
    privacy = export.add_mutually_exclusive_group()
    privacy.add_argument("--pseudonymise", dest="identified", action="store_false")
    privacy.add_argument("--identified", dest="identified", action="store_true")
    parser.set_defaults(identified=None)


def projection_options(args, policy, settings, previous=None):
    if previous is not None:
        if args.identified is None:
            args.identified = previous.identified
        if args.report is None:
            args.report = previous.report
    mode = args.mode or (previous.mode if previous else None) or "normal"
    mode_changed = previous is None or mode != previous.mode
    condition = getattr(args, "condition", None)
    ranked = condition in ("newest", "oldest")
    view = args.view or (previous.view if not mode_changed else None) or (
        "flat" if mode == "strict" or ranked else "tree"
    )
    page_size = args.page_size if args.page_size is not None else (previous.page_size if previous else 100)
    if not 1 <= page_size <= 1000 or not 1 <= args.page <= 1_000_000_000:
        raise ValueError("Select a page from 1 to 1000000000 and a page size from 1 to 1000")
    if args.identified is True and not (policy.identifiers and policy.identified_reports):
        raise PermissionError("Identified Search output is restricted by policy")
    filters = args.filter
    if args.min_match_percentage is not None:
        filters = args.min_match_percentage
        if not 0 <= filters <= 100 or view != "summary":
            raise ValueError("Set a minimum match percentage from 0 to 100 in the summary view")
    elif args.filter in SUMMARY_FILTERS and view != "summary":
        raise ValueError("Match-state filters apply to the summary view")
    elif args.filter is None and not mode_changed and view == previous.view:
        filters = previous.result_filter
    if isinstance(filters, str):
        filters = None if filters == "all" else filters.replace("-", "_")
    if filters is not None and view == "exceptions":
        raise ValueError("The exceptions view already filters incomplete or unknown observations")
    rank_column = args.timestamp if ranked and view == "flat" else None
    sort = args.sort or (previous.sort if previous and view == previous.view else None) or rank_column or "path"
    validate_sort(sort, view)
    descending = args.descending
    if descending is None:
        descending = (previous.descending if previous and view == previous.view else
                      bool(rank_column and args.sort is None and condition == "newest"))
    return {
        "mode": mode,
        "view": view,
        "sort": sort,
        "descending": descending,
        "page": args.page - 1,
        "page_size": page_size,
        "filter": filters,
        "identified": bool(policy.identifiers and policy.identified_reports
                           and args.identified is not False and (args.identified or not settings.values["pseudonymise"])
                           and args.report != "performance"),
    }


def validate_sort(sort, view):
    if sort in SUMMARY_SORTS and view != "summary" or sort in ANOMALY_SORTS and view != "anomalies":
        raise ValueError(f"Sort column {sort} is unavailable in the {view} view")


def search_request(args, policy, settings, default_path=None, *, prior_roots=()):
    from .model import ScanRequest
    from .search import SearchCriteria

    path = args.path or default_path
    if not path:
        raise ValueError("Specify a source directory")
    if args.identity is not None and not args.acl:
        raise ValueError("Select --acl before configuring OS name resolution")
    if PERMISSION_ANOMALIES.intersection(args.anomalies) and not args.acl:
        raise ValueError("Select --acl to authorize Search permission diagnostics")
    unresolved = "unresolved_user_or_group" in args.anomalies
    identity = bool(args.acl and unresolved and policy.identity and settings.values["resolve_os_names"]
                    and args.identity is not False)
    if args.identity and not identity:
        raise PermissionError("OS name resolution requires the unresolved-user/group diagnostic, its saved preference and policy permission")
    if args.condition not in ("newest", "oldest") and (args.top is not None or args.all_matches):
        raise ValueError("Top N and All matches apply only to newest and oldest")
    if args.condition not in ("before", "after", "between", "on") and any(
        value is not None for value in (args.date_from, args.date_to, args.time_from, args.time_to)
    ):
        raise ValueError("Date and clock limits require before, after, between or on")
    if (args.date_to is not None and args.condition != "between"
        or args.time_to is not None and args.condition not in ("between", "on")):
        raise ValueError("The selected condition does not use this end date or clock time")
    if args.condition not in ("within", "older") and (args.age is not None or args.age_unit != "days"):
        raise ValueError("An age requires within or older")
    criteria_keys = (
        "object_type", "name", "name_mode", "relative_path", "extensions", "min_size", "max_size",
        "min_depth", "max_depth", "case_sensitive", "empty_directories", "timestamp", "condition",
        "date_from", "date_to", "time_from", "time_to", "age", "age_unit", "anomalies", "anomaly_logic",
        "future_tolerance", "expected_from", "expected_to", "timezone",
    )
    values = {key: getattr(args, key) for key in criteria_keys if getattr(args, key) is not None}
    if args.all_matches:
        values["top"] = None
    elif args.top is not None:
        values["top"] = args.top
    criteria = SearchCriteria.parse(values)
    options = {"acl_scope": "all"} if args.acl else {}
    if args.workspace_bytes is not None:
        options["search_max_bytes"] = args.workspace_bytes
    if args.search_disk_directory is not None:
        if not args.search_disk_directory.is_absolute():
            raise ValueError("Select an absolute local Search workspace")
        options["search_disk_directory"] = str(args.search_disk_directory)
    request = ScanRequest(
        root=path, policy=policy, excludes=tuple(args.exclude),
        traversal_depth=args.traversal_depth,
        rate_limit=settings.values["rate_limit"] if args.rate_limit is None else args.rate_limit,
        max_frames=64 if args.max_frames is None else args.max_frames,
        acl=args.acl,
        identity=identity,
        options=options, source_scopes=tuple(sorted(prior_roots)),
    )
    return request, criteria


def export_options(args, root, policy, settings, view, *, approve=False, prior_roots=()):
    from .output import filename, output_directory, publication_risk, report_extension, validate_directory
    from .policy import check_output
    from .settings import valid_delimiter

    if not args.format:
        if args.output or args.output_directory or args.export_content or args.export_scope or args.columns:
            raise ValueError("Select --format to export Search results")
        if args.selected or args.report_limit is not None or args.delimiter is not None:
            raise ValueError("Select --format to use export-specific options")
        return None, {}
    if not policy.aggregates:
        raise PermissionError("Search exports are restricted by policy")
    if args.format == "evidence" and args.report not in (None, "executive"):
        raise ValueError("Decision evidence requires the Executive report profile")
    identified = view["identified"]
    scope = args.export_scope or "mode"
    content = args.export_content or (VIEWS[view["view"]] if scope == "page" else "summary-and-results")
    if content != "summary" and args.report != "performance":
        export_view = {"directory-summary": "summary", "anomalies": "anomalies"}.get(content, "flat")
        validate_sort(view["sort"], export_view)
    if args.report_limit is not None and (scope != "top" or args.report_limit < 1):
        raise ValueError("Select a positive --report-limit only with --export-scope top")
    if scope == "top" and args.report_limit is None:
        raise ValueError("Specify --report-limit with --export-scope top")
    if (scope == "selected") != bool(args.selected):
        raise ValueError("Select relative paths with --selected only with --export-scope selected")
    if args.delimiter is not None and not valid_delimiter(args.delimiter):
        raise ValueError("Select a valid CSV delimiter")
    prefs = dict(settings.values)
    if args.delimiter is not None:
        prefs["delimiter"] = args.delimiter
    target = args.output
    roots = {*prior_roots, root}
    if args.format == "evidence":
        target = validate_directory(target or output_directory(settings, args.output_directory), roots, policy)
        parent = target
    elif target is None:
        if not prefs["automatic_filename"]:
            raise ValueError("Automatic filenames are disabled. Specify --output")
        parent = validate_directory(output_directory(settings, args.output_directory), roots, policy)
        target = filename(parent, root, args.report or "search", report_extension(args.format, prefs["delimiter"]),
                          prefs, identified, datetime.now(timezone.utc))
    else:
        target = check_output(target, roots, artifact_policy=policy)
        parent = target.parent
    if identified and not approve and publication_risk(parent):
        raise ValueError("Choose a different output directory or explicitly use --approve-publication-risk")
    return target, {
        "content": content,
        "scope": scope,
        "limit": args.report_limit,
        "selected": tuple(args.selected),
        "columns": tuple(item.strip() for item in args.columns.split(",")) if args.columns else None,
        "format": args.format,
        "preferences": prefs,
        "profile": args.report,
    }


def list_anomalies():
    from .search import ANOMALIES

    for code in sorted(ANOMALIES):
        print(code)


def observe(args, policy, request, criteria):
    from .cli import wait_job
    from .search import SearchJob

    job = SearchJob(request, criteria)
    result, interrupted = wait_job(request, args.quiet or not policy.aggregates, job=job)
    return result, job.store, interrupted


def status_code(result, interrupted=False, *, limited=False):
    if interrupted or result["status"] == "cancelled":
        return 130
    if result["status"] != "completed" or result.get("output_error"):
        return 4
    search = result.get("extensions", {}).get("search", {})
    complete = result["coverage"] == search.get("coverage", result["coverage"]) == "complete"
    return 0 if complete and not limited else 3


def display_result(args, result, store, policy, settings, view):
    from .cli import display_unit, printable

    status = result["status"]
    if not policy.aggregates:
        restricted = {"status": status, "aggregate_output": "restricted"}
        print(json.dumps(restricted) if args.json else f"Search {status}. Aggregate output restricted by policy.")
        return
    data = {"status": status, "coverage": result["coverage"], "reasons": result.get("reasons", {})}
    if result.get("search_error"):
        data["error"] = result["search_error"]
    if store is not None:
        from .search_export import project_search

        options = dict(view)
        content = VIEWS[options.pop("view")]
        if options["filter"] is None:
            del options["filter"]
        projection = project_search(result, store, policy, content=content, scope="page", profile=args.report,
                                    **options)
        data["metadata"] = projection.metadata
        data["coverage"] = projection.metadata["coverage"]
        data["pagination"] = {"page": args.page, "page_size": view["page_size"]}
        data["tables"] = {
            table.name: {"columns": dict(table.columns), "count": table.count, "rows": list(table.rows())}
            for table in projection.tables
        }
    if args.json:
        print(json.dumps(data, ensure_ascii=True))
    else:
        print(f"Search {status} | {data['coverage']} coverage")
        if data.get("error"):
            print(printable(data["error"]))
        if store is not None:
            counts = data["metadata"]["counts"]
            print(f"Page {args.page} | {counts['match_count']} matches | {counts['listed_count']} listed objects")
            for name, table in data["tables"].items():
                print_table(name, table, args.unit or display_unit(settings))
    if getattr(args, "error_details", False):
        for record in result.get("diagnostics", ()):
            detail = dict(record)
            if not view["identified"]:
                for key in ("source", "name", "relative_path", "message"):
                    detail[key] = None
            print(json.dumps(detail, ensure_ascii=True), file=sys.stderr)
        print(f"Additional diagnostic samples omitted: {result.get('diagnostics_omitted', 0)}", file=sys.stderr)


def print_table(name, table, units):
    from .cli import printable
    from .report_renderer import local_time, size

    sizes = {"size", "logical_bytes", "matching_bytes"}
    times = {*TIMESTAMPS, "observed"}
    columns = table["columns"]
    print(printable(name))
    print(" | ".join(columns[key].replace(" (UTC)", " (local)") for key in columns))
    for row in table["rows"]:
        cells = []
        for key in columns:
            value = row.get(key)
            if key in times:
                value = local_time(value, detail="offset")
            elif key in sizes:
                value = size(value, units)
            cells.append(printable(value if value is not None else "Unavailable"))
        print(" | ".join(cells))


def write_export(result, store, target, policy, view, options):
    from .cli import printable
    from .search_export import export_search

    projection = {key: value for key, value in view.items() if key not in ("view", "filter")}
    if view["filter"] is not None and options["scope"] == "page" and options["content"] == VIEWS[view["view"]]:
        projection["filter"] = view["filter"]
    receipt = export_search(result, store, target, policy, **projection, **options)
    print("Search report written to " + printable(receipt), file=sys.stderr)


def batch_search(args, policy, settings):
    if args.list_anomalies:
        list_anomalies()
        return 0
    view = projection_options(args, policy, settings)
    request, criteria = search_request(args, policy, settings)
    target, options = export_options(args, request.root, policy, settings, view,
                                     approve=args.approve_publication_risk)
    result, store, interrupted = observe(args, policy, request, criteria)
    try:
        code = status_code(result, interrupted, limited=bool(store and store.limited))
        display_result(args, result, store, policy, settings, view)
        if target is not None and code in (0, 3):
            if store is None:
                raise RuntimeError("No Search evidence is available for export")
            write_export(result, store, target, policy, view, options)
        return code
    finally:
        if store is not None:
            store.close()
