"""Immutable requests and calendar/time definitions used by every frontend."""

import errno
import json
import os
import re
from calendar import monthrange
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from uuid import uuid4

from .policy import Policy


def source_path(value):
    """Expand the local home directory and make a source absolute without following links."""
    path = os.fsdecode(value)
    if path == "~" or path.startswith("~/") or (os.name == "nt" and path.startswith("~\\")):
        path = os.path.expanduser(path)
    return os.path.abspath(path)


def utc_now():
    return datetime.now(timezone.utc)


def month_shift(date, count):
    year, month = divmod(date.year * 12 + date.month - 1 + count, 12)
    return date.replace(year=year, month=month + 1, day=min(date.day, monthrange(year, month + 1)[1]))


def date_value(value):
    if not isinstance(value, str):
        raise ValueError("Specify a UTC date or ISO timestamp")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def timestamp_ns(value):
    return (value - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(microseconds=1) * 1000


def cutoff(value, reference):
    if not value:
        return None
    match = re.fullmatch(r"([0-9]{1,4})([ymdw])", value)
    if match:
        n = int(match[1])
        if match[2] in ("m", "y"):
            return month_shift(reference, -n * (12 if match[2] == "y" else 1))
        return reference - timedelta(days=n * (7 if match[2] == "w" else 1))
    return date_value(value)


@dataclass(frozen=True)
class ScanRequest:
    root: str
    profile: str = "quick"
    policy: Policy = field(default_factory=Policy.administration)
    generation: int = 0
    job_id: str = field(default_factory=lambda: str(uuid4()))
    aggregation_depth: int = 2
    traversal_depth: int | None = None
    excludes: tuple = ()
    largest_files: int = 0
    inactive: str | None = None
    file_only: bool = False
    departure: str | None = None
    waiting_months: int = 4
    candidate_limit: int = 100
    max_nodes: int = 4096
    max_path_bytes: int = 1048576
    max_frames: int = 64
    rate_limit: int = 0
    compatibility: str | None = None
    projected_root: str | None = None
    acl: bool = False
    identity: bool | None = None
    directory_service: bool = False
    distribution: bool = False
    quota_bytes: int | None = None
    sink: dict | None = None
    options: dict = field(default_factory=dict)
    source_scopes: tuple = ()
    navigation_anchor: tuple | None = None
    age_months: tuple = (1, 3, 12, 24, 60, 120)

    def __post_init__(self):
        if not self.root or self.profile not in ("quick", "inactivity", "detailed", "lifecycle"):
            raise ValueError("Invalid scope or scan profile")
        object.__setattr__(self, "root", source_path(self.root))
        for key, low, high in [
            ("aggregation_depth", 1, 128),
            ("largest_files", 0, 1000),
            ("candidate_limit", 0, 1000),
            ("max_nodes", 1, 50000),
            ("max_path_bytes", 128, 16 << 20),
            ("max_frames", 1, 128),
            ("waiting_months", 0, 1200),
            ("rate_limit", 0, 10000000),
        ]:
            v = getattr(self, key)
            if type(v) is not int or not low <= v <= high:
                raise ValueError(f"{key} must be an integer from {low} to {high}")
        if self.traversal_depth is not None and (
            type(self.traversal_depth) is not int or self.traversal_depth < 0
        ):
            raise ValueError("Invalid traversal depth")
        if self.quota_bytes is not None and (type(self.quota_bytes) is not int or self.quota_bytes <= 0):
            raise ValueError("Quota must be a positive integer byte limit")
        if len(self.excludes) > 128 or any(type(v) is not str or len(v) > 4096 for v in self.excludes):
            raise ValueError("Invalid exclusion patterns")
        if (
            not 0 < len(self.age_months) <= 16
            or any(type(n) is not int or not 1 <= n <= 1200 for n in self.age_months)
            or tuple(sorted(set(self.age_months))) != tuple(self.age_months)
        ):
            raise ValueError("Age bin boundaries must be strictly increasing calendar months")
        if self.largest_files and not self.policy.file_findings:
            raise ValueError("Individual file findings are disabled by policy")
        if self.identity is None:
            object.__setattr__(self, "identity", bool(self.acl and self.policy.identity))
        if self.identity or self.directory_service:
            if not self.policy.identity:
                raise ValueError("Identity resolution is disabled by policy")
        if self.acl and not self.policy.acl:
            raise ValueError("ACL acquisition is disabled by policy")
        if self.directory_service and not self.policy.enrichment:
            raise ValueError("Directory enrichment is disabled by policy")
        if self.compatibility:
            from .compatibility import Compatibility

            Compatibility(self.compatibility, self.projected_root, self.options)
        if "inspect_files" in self.options and not (
            self.policy.identifiers and self.policy.file_findings
        ):
            raise PermissionError("Session-only file inspection restricted by policy")
        if "comparison" in self.options:
            from .comparison import Criteria

            Criteria.parse(self.options["comparison"]).authorize(self.policy)
        if self.acl or self.identity or self.directory_service:
            from .permission_selection import LIMITS, SCOPES, SELECTORS, validate_filters

            if self.options.get("acl_scope", "directories") not in SCOPES:
                raise ValueError("Select a permission scope")
            for key in ("permission_limit", "permission_detail_bytes"):
                default, low, high = LIMITS[key]
                value = self.options.get(key, default)
                if type(value) is not int or not low <= value <= high:
                    raise ValueError(f"{key} must be an integer from {low} to {high}")
            if self.options.get("acl_scope") == "all" and self.options.get("permission_limit") == 1:
                raise ValueError("Retain at least two results to rank directories and files separately")
            filters = self.options.get("permission_filters", {})
            validate_filters(filters)
            if any(key in filters for key in SELECTORS) and not self.policy.identifiers:
                raise PermissionError("Principal filters are restricted by policy")
            state = filters.get("account_status")
            if state and (
                not self.policy.identity or state != "unresolved" and not self.policy.enrichment
            ):
                raise PermissionError("Account status filters are restricted by policy")
        if self.directory_service and self.options.get("ldap_host"):
            from .identity import ActiveDirectory

            ActiveDirectory(self.options)  # Validates local settings without connecting.
        if "path_statistics" in self.options:
            from .compatibility import validate_ranking

            validate_ranking(self.options["path_statistics"])
        if self.sink:
            self.policy.authorize_sink(self.sink)
        self.criteria(utc_now())

    def criteria(self, reference):
        value = (
            self.inactive
            or self.departure
            or ("5y" if self.profile in ("inactivity", "lifecycle") else None)
        )
        limit = cutoff(value, reference)
        review = month_shift(date_value(self.departure), self.waiting_months) if self.departure else None
        return dict(
            cutoff=limit.isoformat() if limit else None,
            cutoff_ns=timestamp_ns(limit) if limit else None,
            reference=reference.isoformat(),
            rule="file_only" if self.file_only else "files_and_directories",
            predicate="NO_OBSERVED_MTIME_AT_OR_AFTER_CUTOFF" if limit else None,
            comparison="strictly_before",
            departure=self.departure,
            earliest_review=review.isoformat() if review else None,
            waiting_months=self.waiting_months if review else None,
            eligible=(reference >= review) if review else None,
        )

    def metric_id(self, criteria):
        # A reference instant affects calendar age semantics only when age data is requested.
        age = self.distribution or self.profile != "quick" or bool(criteria["cutoff"])
        doc = dict(
            version=3,
            size="regular logical bytes per path",
            traversal="no-follow/same-filesystem",
            scope=self.root,
            profile=self.profile,
            aggregation_depth=self.aggregation_depth,
            traversal_depth=self.traversal_depth,
            excludes=self.excludes,
            age_months=self.age_months,
            criteria=criteria if age else None,
            largest_files=self.largest_files,
            limits=[self.max_nodes, self.max_frames, self.max_path_bytes, self.candidate_limit],
            compatibility=[
                self.compatibility,
                1,
                self.projected_root,
                self.options.get("custom_profile"),
            ],
            distribution=self.distribution,
            acl=self.acl,
            identity=self.identity,
            enrichment=self.directory_service,
            options=self.options,
            stream_output=bool(self.sink),
        )
        if self.navigation_anchor and self.excludes:
            doc["exclusion_root"] = self.navigation_anchor[0]
        return sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def authentication_status(error_code=None, *, windows=None):
    if error_code is None:
        return "EXISTING_SESSION"
    windows = os.name == "nt" if windows is None else windows
    if windows:
        return {
            1219: "SESSION_CONFLICT",
            1326: "AUTHENTICATION_FAILED",
            86: "AUTHENTICATION_FAILED",
            53: "NETWORK_PATH_UNAVAILABLE",
            67: "MISSING_SHARE",
            5: "ACCESS_DENIED",
            2: "MISSING_PATH",
            3: "MISSING_PATH",
            1223: "CANCELLED",
            1231: "NETWORK_UNREACHABLE",
        }.get(error_code, "UNKNOWN")
    return {
        errno.ENETUNREACH: "NETWORK_UNREACHABLE",
        errno.EHOSTUNREACH: "HOST_UNREACHABLE",
        errno.ENOENT: "MISSING_PATH",
        errno.EACCES: "ACCESS_DENIED",
        errno.EPERM: "ACCESS_DENIED",
        errno.ETIMEDOUT: "TIMEOUT",
    }.get(error_code, "UNKNOWN")
