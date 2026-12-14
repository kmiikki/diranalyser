"""Portable command line and shared request construction."""

import argparse
import importlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path

from . import __version__

from .report_renderer import UNITS, size

APP_DIR = Path(__file__).resolve().parent.parent


def _policy_options(parser):
    parser.add_argument(
        "--approve-publication-risk",
        action="store_true",
        help="Approve identifiable output to a repository, installation or recognised sync directory",
    )
    parser.add_argument("--policy", type=Path, help="Required deployment policy JSON")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--administration", action="store_true", help="Use the default administration profile"
    )
    mode.add_argument(
        "--personal",
        action="store_true",
        help="Authorize personal-mode features within deployment policy",
    )
    parser.add_argument(
        "--config", type=Path, help="Existing preference JSON, relative to current directory"
    )


def _report_options(parser, *, saved=False):
    if not saved:
        parser.add_argument(
            "--report",
            choices=("executive", "standard", "technical", "performance"),
        )
    parser.add_argument(
        "--format", choices=("evidence", "html", "pdf", "json", "csv", "xlsx", "png", "svg", "chart-pdf")
    )
    parser.add_argument(
        "--output", type=Path, help="New output file, or existing directory for an evidence bundle"
    )
    parser.add_argument("--chart", help="Chart series for a standalone figure")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--pseudonymise", dest="identified", action="store_false")
    group.add_argument(
        "--identified", action="store_true", help="Include permitted identifiers in an explicit export"
    )

    parser.set_defaults(identified=None)


def parser():
    command = argparse.ArgumentParser(
        prog="diranalyser", description="Read-only storage analysis and cleanup decision support"
    )
    command.add_argument("--version", action="version", version=f"Diranalyser {__version__}")
    commands = command.add_subparsers(dest="command")
    for name in ("gui", "cli"):
        frontend = commands.add_parser(name, help=f"Open the {name.upper()} interface")
        _policy_options(frontend)
        frontend.add_argument("path", nargs="?", help="Initial source directory")
    from .search_cli import search_arguments

    search = commands.add_parser("search", help="Search filesystem metadata and diagnostics")
    _policy_options(search)
    search_arguments(search)
    diag = commands.add_parser("doctor", help="Inspect installed capabilities without scanning")
    diag.add_argument(
        "--output-directory", type=Path, help="Check existing output directory permissions"
    )
    diag.add_argument("--json", action="store_true")
    scan = commands.add_parser("scan", help="Run a supervised metadata scan")
    scan.add_argument("path")
    _policy_options(scan)
    scan.add_argument("--profile", choices=("quick", "inactivity", "detailed", "lifecycle"))
    scan.add_argument("--inactive", help="Calendar age, such as 5y or 6m")
    scan.add_argument("--modified-before", help="Strict absolute cutoff (ISO date or timestamp)")
    scan.add_argument(
        "--file-only", action="store_true", help="Exclude directory mtimes from inactivity predicate"
    )
    scan.add_argument("--departure", help="Explicit departure date (ISO)")
    scan.add_argument("--waiting-months", type=int, default=4)
    scan.add_argument("--distribution", action="store_true", help="Collect size and type histograms")
    for opt in (
        "largest-files",
        "traversal-depth",
        "aggregation-depth",
        "max-nodes",
        "max-path-bytes",
        "max-frames",
        "candidate-limit",
        "rate-limit",
    ):
        scan.add_argument("--" + opt, type=int)
    scan.add_argument("--workers", type=int, choices=(1,), default=1)
    scan.add_argument("--exclude", action="append", help="Scope exclusion pattern", default=[])
    scan.add_argument("--compatibility", help="Target profile ID")
    scan.add_argument("--custom-profile", type=Path, help="Custom compatibility rule JSON")
    scan.add_argument("--media-capacity-bytes", type=int)
    permission_arguments(scan)
    scan.add_argument("--ldap-host", help="Explicit LDAPS hostname")
    scan.add_argument("--ldap-base", help="Authorized directory search base")
    scan.add_argument(
        "--retain-partial", action="store_true", help="Keep authorized incomplete listing or inventory"
    )
    scan.add_argument("--output-budget-bytes", type=int)
    scan.add_argument(
        "--exact-csv", action="store_true", help="Preserve literal path fields for machine processing"
    )
    scan.add_argument("--projected-root", help="Simulated target root (no destination access)")
    scan.add_argument(
        "--acl",
        action="store_true",
        help="Read native ownership and permissions; OS names default on and may use network services",
    )
    scan.add_argument(
        "--identity",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Resolve OS names during permission analysis (may contact directory services); --no-identity uses native IDs",
    )
    scan.add_argument(
        "--alternate-auth", action="store_true", help="Check alternate connection availability"
    )
    scan.add_argument("--nested-groups", type=int, choices=range(33), metavar="0..32", default=0)
    scan.add_argument(
        "--directory-service",
        action="store_true",
        help="Request separately authorized directory enrichment",
    )
    scan.add_argument("--quota-bytes", type=int, help="Manual limit for the scan scope in bytes")
    scan.add_argument(
        "--query-quota", action="store_true", help="Query current-user filesystem quota when supported"
    )
    scan.add_argument("--quota-file", type=Path, help="Import manual quota from scoped JSON or CSV")
    scan.add_argument("--output-directory", type=Path, help="Directory for automatic export names")
    scan.add_argument("--inventory", type=Path, help="Explicit new local SQLite inventory")
    scan.add_argument("--listing", type=Path, help="Explicit new CSV/TSV/gzip/JSONL listing")
    scan.add_argument("--list-all-files", action="store_true", help="Use --output for a file listing")
    scan.add_argument("--extended-listing", action="store_true")
    scan.add_argument("--delimiter")
    scan.add_argument("--columns", help="Comma-separated listing column names")
    scan.add_argument("--bom", action="store_true")
    scan.add_argument("--absolute-paths", action="store_true")
    scan.add_argument("--json", action="store_true", help="Print aggregate executive JSON")
    scan.add_argument(
        "--error-details",
        action="store_true",
        help="Print bounded diagnostic samples as JSON lines on stderr",
    )
    scan.add_argument(
        "--analysis-scope",
        choices=("first-level", "normal"),
        help="Group recursive lifecycle results by immediate branch or show retained directories at all depths",
    )
    scan.add_argument(
        "--analysis",
        choices=("size", "files", "directories", "modification", "creation"),
        help="Show observed directory rankings or recursive timestamps",
    )
    comparison = scan.add_argument_group("duplicates and similarity (metadata-only by default)")
    comparison.add_argument("--duplicates", choices=("files", "directories"),
                            help="Compare files or non-overlapping recursive branches across depths")
    comparison.add_argument("--comparison-scope", choices=("normal", "first-level"), default="normal")
    comparison.add_argument("--match-by", metavar="KEY,KEY",
                            help="name, size, modified, created, path (files default to name,size; directories to size,path)")
    comparison.add_argument("--sha256", action="store_true",
                            help="Explicitly read candidates on supported Linux, Windows and network sources when policy allows")
    comparison.add_argument("--strict", action="store_true", help="Show only exact comparison groups")
    comparison.add_argument("--similarity", type=int, default=90, metavar="0..100",
                            help="Minimum directory similarity percent (default 90; 0 disables the threshold)")
    comparison.add_argument("--difference-limit", type=int,
                            help="Enable the maximum differing files criterion (default off)")
    comparison.add_argument("--similarity-basis", choices=("count", "bytes"), default="count")
    comparison.add_argument("--minimum-files", type=int, default=1)
    comparison.add_argument("--include-empty-directories", action="store_true")
    comparison.add_argument("--comparison-output", type=Path, metavar="NEW_FILE",
                            help="Export complete comparison groups as CSV or PDF independently of report profiles")
    comparison.add_argument("--comparison-details", action="store_true", help="Include directory differences in the export")
    comparison.add_argument("--partial-comparison", action="store_true", help="Allow a disclosed partial comparison export")
    directory = scan.add_argument_group("complete first-level directory summary")
    directory.add_argument(
        "--directory-summary",
        type=Path,
        metavar="NEW_FILE",
        help="Export all immediate branches (CSV, PDF, JSON or XLSX); authorizes temporary local summary staging during this scan",
    )
    directory.add_argument("--directory-mode", choices=("all", "filtered", "top"), default="all")
    from .branch_export import COLUMNS

    directory.add_argument(
        "--directory-sort",
        choices=tuple(COLUMNS),
        default="name",
        help="Directory sort column, unknown values last",
    )
    directory.add_argument("--directory-descending", action="store_true")
    directory.add_argument(
        "--directory-columns", metavar="KEY,KEY", help="Ordered selection of directory summary columns"
    )
    directory.add_argument("--directory-limit", type=int, default=50, help="Row limit in top mode only")
    for bound in ("min", "max"):
        directory.add_argument(f"--directory-{bound}-bytes", type=int)
        directory.add_argument(f"--directory-{bound}-age-days", type=float)
    scan.add_argument("--quiet", action="store_true", help="Suppress progress")
    scan.add_argument("--unit", choices=UNITS)
    _report_options(scan)
    check = commands.add_parser("verify", help="Verify a detached evidence manifest")
    check.add_argument("bundle", type=Path)
    compare = commands.add_parser("compare", help="Compare authorized saved observations")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)
    compare.add_argument("--inventories", action="store_true")
    _policy_options(compare)
    inv = commands.add_parser(
        "export-list", help="Export an authorized saved inventory without rescanning"
    )
    inv.add_argument("inventory", type=Path)
    inv.add_argument("output", type=Path)
    _policy_options(inv)
    saved = commands.add_parser("report", help="Render a saved summary offline")
    saved.add_argument("source", type=Path)
    saved.add_argument("--source-root", type=Path, help="Declare source scope for output checks")
    _report_options(saved, saved=True)
    _policy_options(saved)
    inspect = commands.add_parser("inspect", help="Read an authorized saved summary")
    inspect.add_argument("source", type=Path)
    _policy_options(inspect)
    for name, description in (
        ("inventory-info", "Read authorized inventory metadata"),
        ("resume-inventory", "Resume a retained inventory into a new output"),
        ("remove-inventory", "Remove a registered Diranalyser inventory"),
    ):
        task = commands.add_parser(name, help=description)
        task.add_argument("inventory", type=Path)
        if name != "inventory-info":
            task.add_argument("--source-root", type=Path, required=True)
        if name == "resume-inventory":
            task.add_argument("output", type=Path)
        if name == "remove-inventory":
            task.add_argument(
                "--confirm-id", required=True, help="Result UUID recorded in this inventory"
            )
        _policy_options(task)
    return command


def qt_binding():
    """Select one installed binding without initializing a GUI or loading Qt."""
    allowed = ("PySide6", "PyQt5")
    preference = os.environ.get("DIRANALYSER_QT")
    if preference and preference not in allowed:
        raise ValueError("DIRANALYSER_QT must be PySide6 or PyQt5")
    loaded = [name for name in allowed if name + ".QtCore" in sys.modules]
    if len(loaded) > 1 or (loaded and preference and loaded != [preference]):
        raise RuntimeError("Conflicting Qt bindings. Start a fresh process.")
    order = loaded or ([preference] if preference else allowed)
    return next((name for name in order if importlib.util.find_spec(name)), None)


def _check_import(module):
    if module != "matplotlib.figure":
        importlib.import_module(module)
        return
    with tempfile.TemporaryDirectory(prefix="diranalyser-doctor-") as config:
        previous = os.environ.get("MPLCONFIGDIR")
        os.environ["MPLCONFIGDIR"] = config
        try:
            importlib.import_module(module)
        finally:
            if previous is None:
                os.environ.pop("MPLCONFIGDIR", None)
            else:
                os.environ["MPLCONFIGDIR"] = previous


def doctor(destination=None):
    packages = {}
    imports = {}
    binding = qt_binding()
    for name, module in {
        "PySide6": "PySide6.QtWidgets",
        "PyQt5": "PyQt5.QtWidgets",
        "matplotlib": "matplotlib.figure",
        "reportlab": "reportlab.pdfgen.canvas",
        "pypdf": "pypdf",
        "plotly": "plotly.offline",
        "Jinja2": "jinja2",
        "openpyxl": "openpyxl",
        "ldap3": "ldap3",
        "pillow": "PIL.Image",
        "psutil": "psutil",
        "gssapi": "gssapi",
    }.items():
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = "not installed"
            imports[name] = "not installed"
            continue
        # Importing both Qt bindings in one process is unsafe on some platforms.
        if name in ("PySide6", "PyQt5") and name != binding:
            imports[name] = "not checked (inactive Qt binding)"
            continue
        try:
            _check_import(module)
        except ModuleNotFoundError as error:
            imports[name] = f"missing module {error.name}"
        except (ImportError, OSError) as error:
            imports[name] = f"import failed ({type(error).__name__})"
        except Exception as error:
            imports[name] = f"initialization failed ({type(error).__name__})"
        else:
            imports[name] = "available"
    from .features import capabilities

    return {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
        "architecture": platform.machine(),
        "packages": packages,
        "package_imports": imports,
        "providers": capabilities(),
        "gui": binding if imports.get(binding) == "available" else "unavailable",
        "display": "available or offscreen" if desktop() else "headless",
        "retention_default": "session only",
        "report_scratch": "private temporary staging beside authorized output",
        "output_directory_writable": (destination.is_dir() and os.access(destination, os.W_OK))
        if destination
        else None,
    }


def desktop():
    return sys.platform in {"win32", "darwin"} or any(
        os.environ.get(k) for k in ("DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM")
    )


def permission_arguments(parser):
    from .permission_selection import ACCOUNT_STATES, LIMITS, SCOPES

    parser.add_argument("--acl-scope", choices=SCOPES, help="Permission scope (default: directories)")
    for key, help_text in (
        ("permission_limit", "Maximum retained permission rows, plus root"),
        ("permission_page_size", "Retained permission rows per output page"),
        ("permission_detail_bytes", "Byte budget for retained permission detail"),
    ):
        default, low, high = LIMITS[key]
        parser.add_argument(
            "--" + key.replace("_", "-"),
            type=int,
            metavar=f"{low}..{high}",
            help=f"{help_text} (default: {default})",
        )
    parser.add_argument(
        "--permission-page", type=int, default=1, help="Page of retained permission findings"
    )
    parser.add_argument("--permission-owner", help="Owning user, exact name, UID or SID")
    parser.add_argument("--permission-group", help="Owning group, exact name, GID or SID")
    parser.add_argument("--permission-principal", help="UID/GID/SID in ownership or ACL")
    parser.add_argument("--permission-acl-principal", help="Principal referenced by the native ACL")
    parser.add_argument("--permission-account-status", choices=ACCOUNT_STATES)
    parser.add_argument(
        "--permission-native",
        metavar="CRITERION",
        help="Octal mode, acl-present, acl-absent, dacl-empty/null/absent or ace-allow/deny",
    )
    parser.add_argument("--permission-minimum", help="Minimum observed logical size")
    parser.add_argument("--permission-size-unit", choices=UNITS[3:])


def permission_options(args, settings):
    from .findings import exact_bytes
    from .permission_selection import CRITERIA, LIMITS

    effective = {}
    for key, (_, low, high) in LIMITS.items():
        value = getattr(args, key)
        effective[key] = settings.values[key] if value is None else value
        if not low <= effective[key] <= high:
            raise ValueError(f"{key} must be from {low} to {high}")
    if args.permission_page < 1:
        raise ValueError("Permission page must be positive")
    filters = {
        key: getattr(args, "permission_" + key)
        for key in CRITERIA
        if key != "minimum_bytes" and getattr(args, "permission_" + key)
    }
    minimum = (
        args.permission_minimum
        if args.permission_minimum is not None
        else settings.values["permission_minimum"]
    )
    filters["minimum_bytes"] = exact_bytes(
        minimum, args.permission_size_unit or settings.values["permission_size_unit"]
    )
    return dict(
        acl_scope=args.acl_scope or settings.values["permission_scope"],
        permission_filters=filters,
        permission_limit=effective["permission_limit"],
        permission_detail_bytes=effective["permission_detail_bytes"],
    ), effective["permission_page_size"]


def make_request(args, policy, settings):
    from .model import ScanRequest, source_path

    if args.alternate_auth:
        raise ValueError(
            "Alternate authentication unavailable. Establish authorized OS access externally and scan the mounted path or UNC share."
        )
    if args.compatibility:
        from .compatibility import PROFILES

        if args.compatibility not in PROFILES:
            raise ValueError("Unknown compatibility profile; see doctor for available profiles")
    if args.modified_before and args.inactive:
        raise ValueError("Select one activity cutoff")
    if args.quota_file and args.quota_bytes:
        raise ValueError("Select one quota source")
    if not args.path:
        raise ValueError("Specify a source directory")
    root = source_path(args.path)
    quota = args.quota_bytes if args.quota_bytes is not None else settings.values["manual_quota"] or None
    if args.quota_file:
        from .features import import_quota

        quota = import_quota(args.quota_file, root)
    from .output import (
        filename,
        output_directory,
        publication_risk,
        validate_directory,
        report_extension,
    )
    from datetime import datetime, timezone

    if args.output and args.output_directory:
        raise ValueError("Select an output filename or output directory")
    args.report = args.report or settings.values["report_profile"]

    def automatic(profile, extension, named):
        if not settings.values["automatic_filename"]:
            raise ValueError("Automatic filenames are disabled. Specify --output")
        directory = validate_directory(output_directory(settings, args.output_directory), [root], policy)
        return filename(
            directory,
            Path(root),
            profile,
            extension,
            settings.values,
            named,
            datetime.now(timezone.utc),
        )

    listing = args.listing
    if args.list_all_files:
        if args.listing or args.format or args.chart:
            raise ValueError("Select a separate listing or report export")
        from .settings import listing_extension

        ext = listing_extension(
            {**settings.values, "delimiter": args.delimiter or settings.values["delimiter"]}
        )
        listing, args.output = (
            args.output
            or automatic("filelist", ext, policy.identifiers and not settings.values["pseudonymise"]),
            None,
        )
    args.named_bundle = False
    if args.format and not args.output:
        args.named_bundle = args.format == "evidence"
        ext = report_extension(args.format, args.delimiter or settings.values["delimiter"])
        args.output = automatic(args.report, ext, args.identified)
    if args.output_directory and not (listing or args.format):
        raise ValueError("Select --list-all-files or an export format")
    sensitive = [Path(path).parent for path in (listing, args.inventory) if path]
    if args.directory_summary and args.identified:
        sensitive.append(args.directory_summary.parent)
    if args.output and args.identified and args.report != "performance":
        sensitive.append(
            args.output if args.format == "evidence" and not args.named_bundle else args.output.parent
        )
    if not args.approve_publication_risk and any(publication_risk(path) for path in sensitive):
        raise ValueError(
            "Selected directory may be published or synchronised. Choose another directory or explicitly use --approve-publication-risk"
        )

    sink = {}
    if args.inventory or listing:
        sink["retain_partial"] = args.retain_partial
        if args.output_budget_bytes is not None:
            sink["budget_bytes"] = args.output_budget_bytes
        if args.inventory:
            sink["inventory"] = str(args.inventory)
        if listing:
            sink["listing"] = str(listing)
        sink.update(
            delimiter=args.delimiter or settings.values["delimiter"],
            bom=args.bom or settings.values["encoding"] == "utf-8-sig",
            absolute_paths=args.absolute_paths or args.list_all_files,
            extended=args.extended_listing or settings.values["extended_listing"],
            basic=args.list_all_files and not args.columns,
            exact_csv=args.exact_csv or (settings.values["exact_csv"] and policy.exact_csv),
        )
        if args.columns:
            sink["columns"] = args.columns.split(",")
    profile = args.profile or settings.values["profile"]
    inactive = args.inactive or args.modified_before
    opts = {
        "root": root,
        "policy": policy,
        "profile": profile,
        "inactive": inactive,
        "departure": args.departure,
        "file_only": args.file_only,
        "waiting_months": args.waiting_months,
        "excludes": tuple(args.exclude),
        "compatibility": args.compatibility,
        "projected_root": args.projected_root,
        "acl": bool(args.acl or args.identity or args.directory_service),
        "identity": args.identity
        if args.identity is not None
        else bool(args.acl and settings.values["resolve_os_names"] and policy.identity),
        "directory_service": args.directory_service,
        "quota_bytes": quota,
        "sink": sink or None,
        "distribution": args.distribution,
    }
    for key in (
        "aggregation_depth",
        "largest_files",
        "rate_limit",
        "traversal_depth",
        "candidate_limit",
        "max_nodes",
        "max_path_bytes",
        "max_frames",
    ):
        val = getattr(args, key)
        if val is None:
            val = settings.values.get(key)
        if val is not None:
            opts[key] = val
    extra = {
        "acl_scope": args.acl_scope or "all",
        "nested_groups": args.nested_groups,
        "query_quota": args.query_quota,
    }
    if opts["acl"]:
        extra.update(permission_options(args, settings)[0])
    for key in ("ldap_host", "ldap_base", "media_capacity_bytes"):
        if getattr(args, key) is not None:
            extra[key] = getattr(args, key)
    if args.custom_profile:
        from .policy import bounded_json

        extra["custom_profile"] = bounded_json(args.custom_profile)
        opts["compatibility"] = "custom"
    if args.duplicates:
        comparison = dict(
            kind=args.duplicates, scope=args.comparison_scope, strict=args.strict,
            minimum=None if args.similarity == 0 else args.similarity, maximum=args.difference_limit,
            basis=args.similarity_basis, minimum_files=args.minimum_files, empty=args.include_empty_directories,
        )
        if args.match_by is not None or args.sha256:
            selected = (args.match_by if args.match_by is not None else
                        "name,size" if args.duplicates == "files" else "size,path")
            indicators = [value.strip() for value in selected.split(",")] if selected else []
            if "sha256" in indicators:
                raise ValueError("Select --sha256 explicitly to authorize checksums")
            if args.sha256:
                indicators.append("sha256")
            comparison["indicators"] = indicators
        extra["comparison"] = comparison
    elif args.comparison_output or args.sha256:
        raise ValueError("Select --duplicates to enable comparison options")
    return ScanRequest(**opts, options=extra)


def display_unit(settings):
    return (
        settings.values["size_system"]
        if settings.values["size_unit"] == "auto"
        else settings.values["size_unit"]
    )


def wait_job(request, quiet=True, *, branch_consumer=None, job=None):
    from .report_renderer import count_label
    from .supervisor import ScanJob

    if job is None:
        job = ScanJob(request, branch_consumer=branch_consumer)
    job.start()
    prev = None
    interrupted = False
    while True:
        try:
            result = job.poll()
            if result is not None:
                return result, interrupted
            progress = job.progress
            if not quiet and progress and progress != prev:
                phase = progress.get("comparison_phase")
                if phase:
                    from .comparison_hash import progress_text

                    message = progress_text(progress)
                else:
                    message = (f"{job.state}  {count_label(progress.get('files', 0), 'file')}  "
                               f"{count_label(progress.get('directories', 0), 'directory', 'directories')}")
                print(
                    message,
                    file=sys.stderr,
                    flush=True,
                )
                prev = progress.copy()
            time.sleep(0.04)
        except KeyboardInterrupt:
            interrupted = True
            job.cancel()


def printable(text):
    from .policy import literal

    safe = literal(str(text))
    enc = sys.stdout.encoding or "utf-8"
    return safe.encode(enc, "backslashreplace").decode(enc)


def summary(result, system="SI"):
    from .report_renderer import count_label

    s = result["summary"]

    def count(value, singular, plural=None):
        prefix = "observed " if value is not None and observed else ""
        return count_label(value, prefix + singular, prefix + (plural or singular + "s"))

    observed = " observed" if result["coverage"] != "complete" else ""
    logical = size(s["logical_bytes"], system) + (observed if s["logical_bytes"] is not None else "")
    return (
        f"{str(result['status']).title()} | {result['coverage']} coverage\n"
        f"{logical} logical  |  {count(s['files'], 'file')}  |  "
        f"{count(s['directories'], 'descendant directory', 'descendant directories')}\n"
        f"Inactivity candidates: {result['candidate_count'] if result.get('criteria', {}).get('cutoff') else 'not assessed'}  |  "
        f"Errors and limitations: {json.dumps(result.get('reasons', {}), ensure_ascii=True)}"
    )


def directory_analysis(result, mode, scope, identified):
    from .fileview import stamp
    from .findings import lifecycle_nodes, timestamp_status

    title = {
        "size": "Largest directories",
        "files": "Regular file count",
        "directories": "Descendant directory count",
        "modification": "Directory modification times",
        "creation": "Directory creation times",
    }[mode]
    nodes = lifecycle_nodes(result, title, first_level=scope == "first-level")
    rows = []
    for ordinal, node in enumerate(nodes, 1):
        row = {key: node.get(key) for key in ("logical_bytes", "files", "directories", "coverage")}
        row.update(
            directory=node["path"] if identified else f"Directory {ordinal}",
            latest_modification=stamp(node.get("newest_mtime_ns")) or None,
            latest_creation=stamp(node.get("newest_birth_ns")) or None,
            modification_status=timestamp_status(node, "newest_mtime_ns"),
            creation_status=timestamp_status(node, "newest_birth_ns"),
        )
        rows.append(row)
    return {
        "analysis": title,
        "scope": scope,
        "result_id": result["result_id"],
        "revision": result["revision"],
        "coverage": result["coverage"],
        "retained_rows": len(rows),
        "detail": result["detail"],
        "rows": rows,
    }


def analysis_selection(analysis, identified):
    if analysis is None:
        return None
    fields = (
        "directory",
        "logical_bytes",
        "files",
        "directories",
        "latest_modification",
        "latest_creation",
        "coverage",
        "modification_status",
        "creation_status",
    )
    labels = (
        "Directory",
        "Logical bytes",
        "Regular files",
        "Descendant directories",
        "Latest modification in subtree (UTC)",
        "Latest creation in subtree (UTC)",
        "Coverage",
        "Modification time coverage",
        "Creation time coverage",
    )
    return {
        "mode": "current",
        "scope": analysis["scope"],
        "sections": [
            {
                "name": analysis["analysis"],
                "result_id": analysis["result_id"],
                "revision": analysis["revision"],
                "identified": identified,
                "columns": labels,
                "rows": [[row[k] for k in fields] for row in analysis["rows"]],
                "note": "Ordered observed branch measurements. Unknown times and incomplete coverage limit lifecycle conclusions.",
            }
        ],
    }


def scan_with_directory_export(request, args, settings, quiet):
    from .branch_export import DirectoryStage, export_directories

    destination = args.directory_summary
    if destination.exists():
        raise FileExistsError("Directory summary destination already exists")
    fmt = destination.suffix.lstrip(".").lower()
    if fmt not in ("pdf", "csv", "json", "xlsx"):
        raise ValueError("Directory summaries require .csv, .pdf, .json or .xlsx")
    columns = args.directory_columns.split(",") if args.directory_columns else None
    options = dict(
        policy=request.policy,
        identified=args.identified,
        columns=columns,
        sort=args.directory_sort,
        descending=args.directory_descending,
    )
    filters = dict(
        minimum_bytes=args.directory_min_bytes,
        maximum_bytes=args.directory_max_bytes,
        min_age_days=args.directory_min_age_days,
        max_age_days=args.directory_max_age_days,
    )
    if args.directory_mode == "all" and any(v is not None for v in filters.values()):
        raise ValueError("Select filtered or top mode to apply directory filters")
    with DirectoryStage(request, destination, **options) as stage:
        result, interrupted = wait_job(request, quiet, branch_consumer=stage.add)
        if not interrupted and result["status"] == "completed":
            export_directories(
                result,
                destination,
                staged=stage,
                format=fmt,
                mode=args.directory_mode,
                limit=args.directory_limit,
                csv_options={
                    **settings.values,
                    "delimiter": args.delimiter or settings.values["delimiter"],
                    "encoding": "utf-8-sig" if args.bom else settings.values["encoding"],
                    "exact_csv": args.exact_csv
                    or (request.policy.exact_csv and settings.values["exact_csv"]),
                },
                **filters,
                **options,
            )
            print("Directory summary written to " + printable(destination), file=sys.stderr)
    return result, interrupted


def main(argv=None):
    cmd = parser()
    args = cmd.parse_args(argv)
    if not args.command:
        args = cmd.parse_args(["gui"])
    try:
        if args.command == "doctor":
            print(json.dumps(doctor(args.output_directory), indent=2))
            return 0
        from .policy import load_policy

        policy = load_policy(getattr(args, "policy", None), personal=getattr(args, "personal", False))
        if args.command == "verify":
            from .reports import verify_evidence

            good = verify_evidence(args.bundle)
            print("Verified" if good else "Verification failed")
            return 0 if good else 4
        from .settings import Settings

        interactive = args.command in ("cli", "gui")
        settings = Settings(APP_DIR, args.config, fallback=interactive, policy=policy)
        if hasattr(args, "identified") and args.identified is None:
            args.identified = bool(
                policy.identifiers and policy.identified_reports and not settings.values["pseudonymise"]
            )
            if args.command == "report" and args.identified:
                args.identified = None
        if getattr(settings, "warning", None):
            print(printable(settings.warning), file=sys.stderr)
        if args.command == "gui":
            if not desktop() or not qt_binding():
                print(
                    "GUI unavailable. Use 'diranalyser.py cli' or 'diranalyser.py scan PATH'.",
                    file=sys.stderr,
                )
                return 4
            from .gui import launch

            return launch(policy, settings, args.path)
        if args.command == "cli":
            from .shell import interactive_cli

            return interactive_cli(policy, settings, args.path)
        if args.command == "search":
            from .search_cli import batch_search

            return batch_search(args, policy, settings)
        if args.command in {
            "inspect",
            "report",
            "compare",
            "export-list",
            "inventory-info",
            "resume-inventory",
            "remove-inventory",
        }:
            return saved_command(args, policy)
        request = make_request(args, policy, settings)
        if bool(args.output) != bool(args.format or args.chart):
            raise ValueError("Select an explicit --output and --format for a report export")
        quiet = args.quiet or not policy.aggregates
        if args.directory_summary:
            result, interrupted = scan_with_directory_export(request, args, settings, quiet)
        else:
            result, interrupted = wait_job(request, quiet)
        if args.error_details and policy.aggregates:
            named = (
                args.identified
                and policy.identifiers
                and policy.identified_reports
                and args.report != "performance"
            )
            for record in result.get("diagnostics", []):
                detail = dict(record)
                if not named:
                    for field in ("name", "relative_path", "source", "message"):
                        detail[field] = None
                print(json.dumps(detail, ensure_ascii=True), file=sys.stderr)
            print(
                f"Additional diagnostic samples omitted: {result.get('diagnostics_omitted', 0)}",
                file=sys.stderr,
            )
        analysis = None
        if policy.aggregates and (args.analysis or args.analysis_scope):
            if args.report == "performance":
                raise ValueError("Directory analyses require an analytical report profile")
            analysis = directory_analysis(
                result,
                args.analysis or "size",
                args.analysis_scope or settings.values["analysis_scope"],
                args.identified and policy.identifiers and policy.identified_reports,
            )
        selection = analysis_selection(analysis, args.identified)
        compared = result.get("extensions", {}).get("comparison")
        if compared is not None:
            from .comparison_export import export_comparison, report_section, summary as comparison_summary
            from .reports import ROW_LIMIT

            section = report_section(result, policy, args.identified, ROW_LIMIT.get(args.report, 0))
            if selection:
                selection["mode"] = "selected"
                selection["sections"].append(section)
            else:
                selection = {"mode": "current", "scope": "normal", "sections": [section]}
            if args.comparison_output and not interrupted and result["status"] == "completed":
                if compared["coverage"]["complete"] or args.partial_comparison:
                    path = export_comparison(
                        result, args.comparison_output, policy, identified=args.identified,
                        format=args.comparison_output.suffix[1:].lower(),
                        complete=compared["coverage"]["complete"], include_details=args.comparison_details,
                    )
                    print("Comparison written to " + printable(path), file=sys.stderr)
                else:
                    print("Comparison evidence is partial. Use --partial-comparison to export it.", file=sys.stderr)
        if not policy.aggregates:
            if args.json:
                print(json.dumps({"status": result["status"], "aggregate_output": "restricted"}))
            else:
                print("Scan " + result["status"] + ". Aggregate output restricted by policy.")
        elif args.json:
            from .reports import report_view

            print(
                json.dumps(
                    analysis
                    if analysis is not None and compared is None
                    else report_view(
                        result, policy=policy, profile=args.report, identified=args.identified,
                        selection=selection if compared is not None else None,
                    ),
                    ensure_ascii=True,
                )
            )
        else:
            print(summary(result, args.unit or display_unit(settings)))
            if compared is not None:
                print(printable(comparison_summary(compared)))
            from .presentation import batch_findings

            if analysis is not None:
                from .report_renderer import count_label, local_time

                print(
                    f"{analysis['analysis']} | {analysis['scope']} | {count_label(analysis['retained_rows'], 'retained row')}"
                )
                print(
                    "Directory | Logical size | Files | Descendant directories | Latest modification (local) | "
                    "Latest creation (local) | Coverage | Modification time coverage | Creation time coverage"
                )
                for row in analysis["rows"]:
                    print(
                        printable(row["directory"]),
                        size(row["logical_bytes"], args.unit or display_unit(settings)),
                        row["files"] if row["files"] is not None else "N/A",
                        row["directories"] if row["directories"] is not None else "N/A",
                        local_time(row["latest_modification"]) if row["latest_modification"] else "N/A",
                        local_time(row["latest_creation"]) if row["latest_creation"] else "N/A",
                        row["coverage"],
                        row["modification_status"],
                        row["creation_status"],
                        sep=" | ",
                    )
            else:
                print(
                    batch_findings(
                        result,
                        request,
                        args.unit or display_unit(settings),
                        identified=args.identified and args.report != "performance",
                        permission_page=args.permission_page,
                        permission_page_size=args.permission_page_size
                        or settings.values["permission_page_size"],
                    )
                )
        if args.output and not interrupted and result["status"] == "completed":
            from .reports import export_report

            if args.format == "evidence" and args.report == "executive":
                from .bundle import export_bundle
                from datetime import datetime, timezone

                receipt = export_bundle(
                    result,
                    args.output.parent if args.named_bundle else args.output,
                    policy=policy,
                    preferences=settings.values,
                    identified=args.identified,
                    moment=datetime.now(timezone.utc),
                    all_reports=False,
                    fmt="evidence",
                    quota_bytes=request.quota_bytes,
                    selection=selection,
                )
            else:
                receipt = export_report(
                    result,
                    args.output,
                    policy=policy,
                    profile=args.report,
                    format=args.format or args.output.suffix.lstrip("."),
                    identified=args.identified,
                    chart=args.chart or "size",
                    quota_bytes=request.quota_bytes,
                    named_bundle=args.named_bundle,
                    selection=selection,
                    csv_options={
                        **settings.values,
                        "delimiter": args.delimiter or settings.values["delimiter"],
                    },
                )
            print("Report written to " + printable(receipt), file=sys.stderr)
        if interrupted or result["status"] == "cancelled":
            return 130
        if result.get("output_error"):
            print("Output failed: " + printable(result["output_error"]), file=sys.stderr)
            return 4
        if result["status"] != "completed":
            return 4
        from .presentation import feature_gaps

        return 0 if result["coverage"] == "complete" and not feature_gaps(result) else 3
    except (ValueError, PermissionError) as exc:
        print("Request refused: " + printable(exc), file=sys.stderr)
        return 2
    except (RuntimeError, OSError, ImportError) as exc:
        print("Operation failed: " + printable(exc), file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        return 130


def saved_command(args, policy):
    from . import features, reports

    if args.command in {"export-list", "resume-inventory", "report"} and args.output:
        from .output import publication_risk

        parent = args.output if getattr(args, "format", None) == "evidence" else args.output.parent
        if publication_risk(parent) and not args.approve_publication_risk:
            if args.command != "report" or (
                args.identified is not False and reports.load_view(args.source, policy)["identified"]
            ):
                raise ValueError(
                    "Choose a different output directory or explicitly use --approve-publication-risk"
                )
    if args.command == "inspect":
        data = reports.load_view(args.source, policy)
    elif args.command == "report":
        if not args.output or not args.format:
            raise ValueError("Select --output and --format")
        reports.export_saved(
            args.source,
            args.output,
            policy=policy,
            format=args.format,
            source_root=args.source_root,
            chart=args.chart or "size",
            identified=args.identified,
        )
        return 0
    elif args.command == "export-list":
        features.list_inventory(args.inventory, args.output, policy)
        return 0
    elif args.command == "inventory-info":
        data = features.inventory_info(args.inventory, policy)
    elif args.command == "resume-inventory":
        data = features.resume_inventory(args.inventory, args.output, policy, args.source_root)
        if policy.aggregates:
            print(json.dumps(data, ensure_ascii=True, indent=2))
        else:
            print("Inventory resume " + printable(data["status"]))
        if data["status"] == "cancelled":
            return 130
        if data["status"] != "completed":
            return 4
        return 0 if data["coverage"] == "complete" else 3
    elif args.command == "remove-inventory":
        features.remove_inventory(args.inventory, args.source_root, args.confirm_id, policy)
        print("Removed the confirmed Diranalyser inventory.")
        return 0
    elif not policy.history:
        raise PermissionError("History comparison requires explicit policy permission")
    elif args.inventories:
        data = features.compare_inventories(args.first, args.second, policy)
    else:
        data = features.compare_summaries(
            reports.load_view(args.first, policy), reports.load_view(args.second, policy)
        )
    print(json.dumps(data, ensure_ascii=True, indent=2))
    return 0
