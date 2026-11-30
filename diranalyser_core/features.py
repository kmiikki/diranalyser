"""Optional metadata capabilities shared by all entry points."""

import csv
import io
import os
import sys
from importlib.util import find_spec
from pathlib import Path
from sqlite3 import Error as DatabaseError

from .compatibility import PROFILES, Compatibility
from .inventory import (
    compare_inventories,
    finish_sink,
    inventory_info,
    list_inventory,
    prepare_sink,
    remove_inventory,
    resume_inventory,
)
from .model import authentication_status
from .policy import bounded_json

__all__ = [
    "Features",
    "PROFILES",
    "authentication_status",
    "capabilities",
    "compare_inventories",
    "compare_summaries",
    "finish_sink",
    "import_quota",
    "inventory_info",
    "list_inventory",
    "prepare_sink",
    "quota_summary",
    "remove_inventory",
    "resume_inventory",
]


def capabilities():
    return {
        "compatibility_profiles": list(PROFILES),
        "acl": (
            "Windows security descriptors"
            if os.name == "nt"
            else "POSIX UID/GID/mode and Linux ACL xattrs"
            if sys.platform.startswith("linux")
            else "POSIX mode"
        ),
        "os_names": "explicit opt-in; resolver may use network",
        "ldap": "provider installed; configured LDAPS and Kerberos required"
        if find_spec("ldap3")
        else "provider unavailable",
        "existing_network_access": "Use a previously authorized mounted path or Windows UNC path",
        "alternate_authentication": "unavailable: external connection required",
        "direct_smb": "unsupported",
        "quota": "manual scoped target or import; optional Linux VFS current-user quota query",
        "inventory": "explicit policy-gated local SQLite or streaming listing",
    }


def import_quota(path, scope):
    path = Path(path)
    if path.suffix.lower() == ".json":
        record = bounded_json(path)
    elif path.suffix.lower() == ".csv":
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError("Quota import exceeds size limit")
        rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
        if len(rows) != 1:
            raise ValueError("Expected one scoped quota record")
        record = rows[0]
    else:
        raise ValueError("Quota import supports JSON and CSV")
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("scope"), str)
        or not os.path.isabs(record["scope"])
    ):
        raise ValueError("A quota requires an absolute scope")
    if os.path.normcase(os.path.normpath(record["scope"])) != os.path.normcase(os.path.abspath(scope)):
        raise ValueError("Quota scope differs from the scan")
    n = record.get("limit_bytes")
    if isinstance(n, str) and n.isascii() and n.isdecimal() and len(n) < 32:
        n = int(n)
    if type(n) is not int or not 0 < n < 2**96:
        raise ValueError("Quota limit_bytes must be a positive byte count")
    return n


def quota_summary(logical_bytes, limit_bytes):
    return {
        "source": "manual",
        "limit_bytes": limit_bytes,
        "logical_bytes": logical_bytes,
        "percent": logical_bytes / limit_bytes * 100
        if limit_bytes and logical_bytes is not None
        else None,
        "scope": "scan-root",
        "enforced": False,
    }


def compare_summaries(left, right):
    if not all(view.get("history_permitted") is True for view in (left, right)):
        raise ValueError("Saved policy does not authorize history comparison")
    if not all(view.get("identified") and view.get("scope_definition_id") for view in (left, right)):
        raise ValueError("Scope compatibility cannot be established from these saved summaries")
    if left["scope"] != right["scope"] or left["scope_definition_id"] != right["scope_definition_id"]:
        raise ValueError("Saved observation scopes differ")
    complete = all(
        view.get("coverage") == "complete" and view.get("status") == "completed"
        for view in (left, right)
    )

    def delta(a, b):
        return b - a if type(a) is int and type(b) is int else None

    totals = {
        k: delta(left["totals"].get(k), right["totals"].get(k))
        for k in ("logical_bytes", "files", "directories", "allocated_bytes")
    }
    same_cutoff = all(
        left["criteria"].get(k) == right["criteria"].get(k) for k in ("cutoff", "rule", "predicate")
    )

    def bin_deltas(key):
        a, b = left.get(key, {}), right.get(key, {})
        return {k: delta(a[k], b[k]) for k in a} if a and a.keys() == b.keys() else None

    return {
        "age_count_deltas": bin_deltas("age_count_bins"),
        "age_byte_deltas": bin_deltas("age_byte_bins"),
        "additional_metric_deltas": {
            k: delta(v, right.get("additional_findings", {}).get(k))
            for k, v in left.get("additional_findings", {}).items()
            if type(v) is int
        },
        "observed_deltas": totals,
        "coverage": "complete" if complete else "partial or unknown",
        "candidate_delta": delta(left.get("candidate_count"), right.get("candidate_count"))
        if same_cutoff and complete
        else None,
        "before": left.get("ended"),
        "after": right.get("ended"),
        "same_policy": left.get("policy_id") == right.get("policy_id"),
        "same_features": left.get("features") == right.get("features"),
        "same_cutoff": same_cutoff,
        "confirmed_deletions": None,
    }


class Features:
    def __init__(self, request, criteria=None):
        self.request = request
        self.diagnostic = None
        self.provider_errors = {}
        self.logical_bytes = 0
        self.paths = (
            Compatibility(
                request.compatibility,
                request.projected_root,
                request.options,
                request.policy.identifiers and request.policy.file_findings,
            )
            if request.compatibility
            else None
        )
        from .compatibility import PathStatistics

        self.ranks = PathStatistics(request) if "path_statistics" in request.options else None
        self.inspection = request.options.get("inspect_files")
        self.inspected, self.matches, self.inspection_bytes = [], 0, 0
        self.match = None
        self.inspect_before = None
        if self.inspection is not None:
            if not request.policy.file_findings or not request.policy.identifiers:
                raise PermissionError("File inspection restricted by policy")
            self.inspect_before = (
                (criteria or {}).get("cutoff_ns")
                if self.inspection.get("inactive_files")
                else self.inspection.get("before_ns")
            )
            if self.inspection.get("group") is not None:
                from .findings import group_filter

                self.match = group_filter(
                    self.inspection, self.inspection["mode"], self.inspection["group"]
                )
        self.permissions = None
        if request.acl or request.identity or request.directory_service:
            from .permissions import Permissions

            self.permissions = Permissions(request)
        self.output = None
        self.output_error = None
        if request.sink:
            from .inventory import InventoryWriter

            self.output = InventoryWriter(request)

    def observe(self, relative_path, absolute_path, st, kind, *, parent_fd=None):
        ownership = None
        if self.ranks:
            try:
                self.ranks.observe(relative_path, absolute_path, kind)
            except (OSError, ValueError, OverflowError) as exc:
                self.provider_error("Path statistics", relative_path, kind, exc)
        if self.paths:
            try:
                self.paths.observe(relative_path, absolute_path, st, kind)
            except (OSError, ValueError, OverflowError) as exc:
                self.provider_error("Compatibility analysis", relative_path, kind, exc)
        if self.permissions:
            acl_path = absolute_path
            if parent_fd is not None and sys.platform.startswith("linux"):
                acl_path = f"/proc/self/fd/{parent_fd}/" + relative_path.rpartition("/")[2]
            try:
                ownership = self.permissions.observe(relative_path, acl_path, st, kind)
            except (OSError, ValueError, OverflowError, RuntimeError) as exc:
                self.provider_error("Permission descriptor retrieval", relative_path, kind, exc)
        if kind == "file":
            if self.inspection is not None:
                from .fileview import stamp

                modified = stamp(getattr(st, "st_mtime_ns", None))
                row = (absolute_path, st.st_size, modified, os.path.splitext(relative_path)[1].lower())
                cutoff = self.inspect_before
                mtime = getattr(st, "st_mtime_ns", None)
                if (
                    (not self.match or self.match(row))
                    and st.st_size >= self.inspection.get("minimum", 0)
                    and (cutoff is None or mtime is not None and mtime < cutoff)
                ):
                    self.matches += 1
                    cost = len(os.fsencode(absolute_path)) + len(os.fsencode(row[3])) + 96
                    if len(self.inspected) < 1000 and self.inspection_bytes + cost <= 1 << 20:
                        self.inspected.append(row)
                        self.inspection_bytes += cost
            self.logical_bytes += st.st_size
            if self.output and self.output_error is None:
                try:
                    self.output.observe(relative_path, absolute_path, st)
                except (OSError, ValueError, DatabaseError) as exc:
                    self.output_failure(relative_path, kind, "file output write", exc)
        return ownership

    def output_failure(self, path, kind, operation, exc):
        from .output import friendly_error

        self.output_error = friendly_error(exc)
        if self.diagnostic:
            self.diagnostic(path, kind, operation, exc)

    def provider_error(self, operation, path, kind, exc):
        self.provider_errors[operation] = self.provider_errors.get(operation, 0) + 1
        if self.diagnostic:
            self.diagnostic(path, kind, operation, exc)

    def leave(self, relative_path, complete=True, logical_bytes=0):
        if self.permissions:
            try:
                self.permissions.leave(relative_path, logical_bytes, complete)
            except (OSError, RuntimeError, ValueError, OverflowError) as exc:
                self.provider_error("Permission branch finalization", relative_path, "directory", exc)
        if self.paths:
            try:
                self.paths.leave(relative_path)
            except (OSError, RuntimeError, ValueError, OverflowError) as exc:
                self.provider_error("Compatibility branch finalization", relative_path, "directory", exc)
        if self.output and self.output_error is None:
            try:
                self.output.checkpoint(relative_path, complete)
            except (OSError, ValueError, DatabaseError) as exc:
                self.output_failure(relative_path, "directory", "file output checkpoint", exc)

    def finish(self, coverage="complete"):
        result = {}
        if self.inspection is not None:
            result["inspection"] = dict(rows=self.inspected, matches=self.matches, limit=1000)

        def finish_provider(key, function, *args):
            try:
                result[key] = function(*args)
            except (OSError, RuntimeError, ValueError, OverflowError) as exc:
                self.provider_error(key + " finalization", ".", "directory", exc)

        if self.ranks:
            finish_provider("path_statistics", self.ranks.result)
        if self.paths:
            finish_provider("compatibility", self.paths.result, coverage)
        if self.permissions:
            finish_provider("permissions", self.permissions.result)
        if self.request.options.get("query_quota"):
            from .quota import filesystem_quota

            finish_provider("filesystem_quota", filesystem_quota, self.request.root)
        if self.request.quota_bytes:
            result["quota"] = quota_summary(self.logical_bytes, self.request.quota_bytes)
        if self.output and self.output_error is None:
            try:
                result["sink"] = self.output.finish()
            except (OSError, ValueError, DatabaseError) as exc:
                self.output_failure(".", "directory", "file output finalization", exc)
        if self.provider_errors:
            result["provider_errors"] = self.provider_errors
        return result

    def close(self):
        if self.output:
            try:
                self.output.stack.close()
            except (OSError, ValueError, DatabaseError) as exc:
                self.output_failure(".", "directory", "file output close", exc)
        if self.permissions and self.permissions.provider:
            try:
                self.permissions.provider.close()
            except (OSError, RuntimeError, ValueError) as exc:
                self.provider_error("Directory service close", ".", "directory", exc)
