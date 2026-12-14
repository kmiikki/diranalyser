"""Validated Search criteria, nanosecond boundaries and independent matching."""

import fnmatch
import re
from dataclasses import asdict, dataclass, fields
from datetime import date, datetime, time, timedelta, timezone
from pathlib import PurePosixPath
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .model import month_shift, timestamp_ns, utc_now

TIMESTAMPS = ("modified", "created", "accessed", "changed")
CONDITIONS = ("all", "newest", "oldest", "before", "after", "between", "on", "within", "older")
_LABELS = {
    "modified": "modification", "created": "creation", "accessed": "access", "changed": "metadata change",
}
ANOMALIES = {
    **{f"missing_{label.replace(' ', '_')}_time": f"Missing {label} time" for label in _LABELS.values()},
    **{f"future_{label}_time": f"Future {label} time" for label in list(_LABELS.values())[:3]},
    "invalid_timestamp": "Invalid timestamp",
    "suspicious_timestamp": "Suspicious timestamp",
    "modification_before_creation": "Modification before creation",
    "access_before_creation": "Access before creation",
    "timestamp_outside_expected_range": "Timestamp outside expected range",
    "zero_byte_files": "Zero-byte files",
    "empty_directories": "Empty directories",
    "unavailable_file_size": "Unavailable file size",
    "metadata_read_failure": "Metadata read failure",
    "directory_enumeration_failure": "Directory enumeration failure",
    "access_denied": "Access denied",
    "broken_symbolic_links": "Broken symbolic links",
    "unavailable_link_target": "Unavailable link target",
    "link_loop": "Link loop",
    "unknown_owner": "Unknown owner",
    "unresolved_user_or_group": "Unresolved user or group",
    "missing_permission_information": "Missing permission information",
    "invalid_filename_encoding": "Invalid filename encoding",
    "unsupported_object_type": "Unsupported object type",
    "changed_during_scan": "Changed during scan",
    "disappeared_during_scan": "Disappeared during scan",
    "io_error": "I/O error",
    "stale_file_handle": "Stale file handle",
}


def _day(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("Enter dates as yyyy-MM-dd")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError("Invalid calendar date") from None


def _zone(name):
    if name is None:
        return None  # astimezone(None) uses the system zone at the supplied date.
    if name in ("UTC", "Etc/UTC"):
        return timezone.utc
    try:
        return ZoneInfo(name)
    except (ValueError, ZoneInfoNotFoundError, TypeError):
        raise ValueError("Unknown time zone") from None


def _local(naive, zone, *, day_boundary=False):
    instant = [naive.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc) for fold in (0, 1)]
    roundtrip = [value.astimezone(zone).replace(tzinfo=None) for value in instant]
    valid = {value for value, local in zip(instant, roundtrip) if local == naive}
    if len(valid) == 1 or valid and day_boundary:
        return min(valid)
    if day_boundary:
        # A skipped midnight or calendar day starts at the offset transition.
        # Find that instant rather than applying a fixed 24-hour day length.
        low, high = sorted(instant)
        if low != high and low.astimezone(zone).replace(tzinfo=None) < naive:
            while high - low > timedelta(microseconds=1):
                middle = low + (high - low) // 2
                if middle.astimezone(zone).replace(tzinfo=None) < naive:
                    low = middle
                else:
                    high = middle
            return high
    raise ValueError("Ambiguous local time" if valid else "Local time does not exist in this time zone")


def _boundary(day, clock, zone, *, next_day=False):
    try:
        if next_day:
            day += timedelta(days=1)
        if not clock:
            return timestamp_ns(_local(datetime.combine(day, time()), zone, day_boundary=True))
        match = re.fullmatch(r"([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.([0-9]{1,9}))?)?", clock)
        if not match:
            raise ValueError("Use HH:mm or HH:mm:ss with up to nine fractional digits")
        hour, minute, seconds, fraction = match.groups()
        local = datetime.combine(day, time(int(hour), int(minute), int(seconds or 0)))
        return timestamp_ns(_local(local, zone)) + int((fraction or "").ljust(9, "0"))
    except (OverflowError, OSError):
        raise ValueError("Date boundary is outside the supported calendar") from None


def _safe_regex(pattern, case_sensitive):
    # A single non-nested repeat of a character atom bounds backtracking. Reject
    # assertions, references, repeated groups, and large alternation expressions.
    from re import _constants as op, _parser

    flags = 0 if case_sensitive else re.IGNORECASE
    budget, repeats = 128, 0
    atom = {op.LITERAL, op.NOT_LITERAL, op.IN, op.ANY, op.CATEGORY}

    def check(items):
        nonlocal budget, repeats
        for command, args in items:
            budget -= 1
            if budget < 0:
                raise ValueError("Search regular expression is too complex")
            if command in atom or command == op.AT:
                continue
            if command == op.SUBPATTERN:
                check(args[3])
            elif command == op.BRANCH:
                for branch in args[1]:
                    check(branch)
            elif command in (op.MAX_REPEAT, op.MIN_REPEAT) and len(args[2]) == 1 and args[2][0][0] in atom:
                repeats += 1
                if repeats > 1 or args[0] > 256 or 256 < args[1] < op.MAXREPEAT:
                    raise ValueError("Search regular expressions allow one bounded-complexity repeat")
            else:
                raise ValueError("Unsupported search regular expression feature")

    try:
        check(_parser.parse(pattern, flags))
        return re.compile(pattern, flags)
    except (re.error, RecursionError, OverflowError):
        raise ValueError("Invalid search regular expression") from None


def tri(conditions, *, any_of=False):
    decided = True if any_of else False
    uncertain = False
    for condition in conditions:
        if condition is decided:
            return decided
        uncertain |= condition is None
    return None if uncertain else not decided


@dataclass(frozen=True)
class SearchCriteria:
    object_type: str = "all"
    name: str = ""
    name_mode: str = "text"
    relative_path: str = ""
    extensions: tuple = ()
    min_size: int | None = None
    max_size: int | None = None
    min_depth: int | None = None
    max_depth: int | None = None
    case_sensitive: bool = False
    empty_directories: bool = False
    timestamp: str = "modified"
    condition: str = "all"
    date_from: str | None = None
    date_to: str | None = None
    time_from: str | None = None
    time_to: str | None = None
    age: int | None = None
    age_unit: str = "days"
    top: int | None = 25
    anomalies: tuple = ()
    anomaly_logic: str = "any"
    future_tolerance: int = 60
    expected_from: str | None = None
    expected_to: str | None = None
    timezone: str | None = None

    @classmethod
    def parse(cls, values):
        if isinstance(values, cls):
            values = values.document()
        if not isinstance(values, dict) or set(values) - {field.name for field in fields(cls)}:
            raise ValueError("Unknown search criterion")
        values = dict(values)
        for key in ("extensions", "anomalies"):
            value = values.get(key, ())
            if not isinstance(value, (tuple, list)) or len(value) > 64 or any(
                not isinstance(text, str) or not 1 <= len(text) <= 128 for text in value
            ):
                raise ValueError(f"Invalid search {key}")
            values[key] = tuple(dict.fromkeys(value))
        result = cls(**values)
        Evaluator(result, utc_now())
        return result

    def document(self):
        result = asdict(self)
        return {key: list(value) if isinstance(value, tuple) else value for key, value in result.items()}

    def authorize(self, request):
        if not (request.policy.identifiers and request.policy.file_findings):
            raise PermissionError("Session Search detail is restricted by policy")
        if {"unknown_owner", "unresolved_user_or_group", "missing_permission_information"}.intersection(self.anomalies):
            if not (request.acl and request.policy.acl):
                raise PermissionError("Explicitly select and authorize owner or permission diagnostics")
        if "unresolved_user_or_group" in self.anomalies and not request.identity:
            raise PermissionError("Enable and authorize OS identity resolution for this diagnostic")
        if request.directory_service or request.sink or "comparison" in request.options:
            raise ValueError("Search requires a standalone metadata scan")


class Evaluator:
    def __init__(self, criteria, reference):
        self.criteria = c = criteria
        self.reference = timestamp_ns(reference)
        for name, options in {
            "object_type": ("all", "files", "directories"), "name_mode": ("text", "wildcard", "regex"),
            "timestamp": TIMESTAMPS, "condition": CONDITIONS, "age_unit": ("days", "weeks", "months", "years"),
            "anomaly_logic": ("any", "all"),
        }.items():
            if getattr(c, name) not in options:
                raise ValueError(f"Invalid search {name}")
        for name, minimum, maximum, optional in (
            ("min_size", 0, (1 << 63) - 1, True), ("max_size", 0, (1 << 63) - 1, True),
            ("min_depth", 0, 128, True), ("max_depth", 0, 128, True),
            ("age", 1, 100000, True), ("top", 1, 1000000, True), ("future_tolerance", 0, 31536000, False),
        ):
            value = getattr(c, name)
            if not (value is None and optional) and (type(value) is not int or not minimum <= value <= maximum):
                raise ValueError(f"Invalid search {name}")
        for low, high in ((c.min_size, c.max_size), (c.min_depth, c.max_depth)):
            if low is not None and high is not None and low > high:
                raise ValueError("Search minimum exceeds maximum")
        if type(c.case_sensitive) is not bool or type(c.empty_directories) is not bool:
            raise ValueError("Invalid search toggle")
        if not isinstance(c.name, str) or len(c.name) > 256 or not isinstance(c.relative_path, str) or len(c.relative_path) > 4096:
            raise ValueError("Search name or relative path limit exceeded")
        if any(key not in ANOMALIES for key in c.anomalies):
            raise ValueError("Unknown anomaly criterion")
        if any(not extension.strip().lstrip(".") or "/" in extension or "\\" in extension for extension in c.extensions):
            raise ValueError("Invalid search extension")
        self.zone = _zone(c.timezone)
        self.zone_label = c.timezone or "System local"
        self.fold = (lambda text: text) if c.case_sensitive else str.casefold
        self.name = self.fold(c.name)
        self.path = self.fold(c.relative_path)
        self.extensions = {self.fold(x.strip().lstrip(".")) for x in c.extensions}
        self.regex = _safe_regex(c.name, c.case_sensitive) if c.name and c.name_mode == "regex" else None
        self.lower, self.upper = self._interval(reference)
        self.expected_lower = _boundary(_day(c.expected_from), None, self.zone) if c.expected_from else None
        self.expected_upper = _boundary(_day(c.expected_to), None, self.zone, next_day=True) if c.expected_to else None
        if self.expected_lower is not None and self.expected_upper is not None and self.expected_lower >= self.expected_upper:
            raise ValueError("Reversed expected timestamp range")
        if "timestamp_outside_expected_range" in c.anomalies and self.expected_lower is None and self.expected_upper is None:
            raise ValueError("Enter an expected timestamp range")

    def _interval(self, reference):
        c, zone = self.criteria, self.zone
        if c.condition in ("all", "newest", "oldest"):
            return None, None
        if c.condition in ("within", "older"):
            if c.age is None:
                raise ValueError("Enter a positive relative age")
            local = reference.astimezone(zone)
            try:
                if c.age_unit in ("months", "years"):
                    wall = month_shift(local.replace(tzinfo=None), -c.age * (12 if c.age_unit == "years" else 1))
                    limit = _local(wall, zone, day_boundary=True)
                else:
                    limit = reference - timedelta(days=c.age * (7 if c.age_unit == "weeks" else 1))
            except (OverflowError, OSError):
                raise ValueError("Relative age is outside the supported calendar") from None
            ns = timestamp_ns(limit)
            return (ns, self.reference + 1) if c.condition == "within" else (None, ns)
        first = _day(c.date_from)
        if c.time_from is not None and not isinstance(c.time_from, str) or c.time_to is not None and not isinstance(c.time_to, str):
            raise ValueError("Invalid clock time")
        start = _boundary(first, c.time_from, zone)
        if c.condition == "before":
            return None, start
        if c.condition == "after":
            return (start + 1 if c.time_from else _boundary(first, None, zone, next_day=True)), None
        end_day = _day(c.date_to) if c.condition == "between" else first
        if c.condition == "on" and c.time_from and not c.time_to:
            precision = 60 * 10**9 if c.time_from.count(":") == 1 else 10**9
            if "." in c.time_from:
                precision = 10 ** (9 - len(c.time_from.partition(".")[2]))
            return start, start + precision
        end = _boundary(end_day, c.time_to, zone, next_day=not c.time_to) + (1 if c.time_to else 0)
        if start >= end:
            raise ValueError("Reversed search date interval")
        return start, end

    def test(self, row, anomaly_state):
        c = self.criteria
        kind, path, depth, size = (row[key] for key in ("kind", "path", "depth", "size"))
        unknown_type = c.object_type != "all" and kind == "entry"
        if not unknown_type and c.object_type != "all" and kind != {"files": "file", "directories": "directory"}[c.object_type]:
            return -2
        name = self.fold(row["name"])
        conditions = [None] if unknown_type else []
        if self.name:
            conditions.append(bool(self.regex.search(row["name"][:4096])) if self.regex else
                              fnmatch.fnmatchcase(name, self.name) if c.name_mode == "wildcard" else self.name in name)
        if self.path:
            conditions.append(fnmatch.fnmatchcase(self.fold(path), self.path) if any(x in self.path for x in "*?[")
                              else self.path in self.fold(path))
        if self.extensions:
            suffix = PurePosixPath(name).suffix.lstrip(".")
            conditions.append(suffix in self.extensions if kind == "file" else None if kind == "entry" else False)
        if c.empty_directories:
            conditions.append(row["empty"] if kind == "directory" else None if kind == "entry" else False)
        if c.min_depth is not None:
            conditions.append(depth >= c.min_depth)
        if c.max_depth is not None:
            conditions.append(depth <= c.max_depth)
        if c.min_size is not None or c.max_size is not None:
            conditions.append(None if size is None else (c.min_size is None or size >= c.min_size)
                              and (c.max_size is None or size <= c.max_size))
        if c.condition != "all":
            stamp = row[c.timestamp]
            conditions.append(None if stamp is None else (self.lower is None or stamp >= self.lower)
                              and (self.upper is None or stamp < self.upper))
        if c.anomalies:
            conditions.append(tri((anomaly_state.get(key, False) for key in c.anomalies), any_of=c.anomaly_logic == "any"))
        return tri(conditions)
