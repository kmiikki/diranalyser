"""Single-pass iterative post-order scan; only isolated workers call native I/O."""

import bisect
import errno
import fnmatch
import heapq
import json
import os
import platform
import shutil
import stat
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from .diagnostics import Diagnostics
from .model import authentication_status, month_shift, timestamp_ns, utc_now
from .ordering import analysis_order
from .policy import NETWORK_TYPES, mount_view


INACTIVITY_FIELD, INACTIVITY_DESCENDING = analysis_order("Inactivity")


class Cancelled(Exception):
    """Cooperative cancellation at an entry boundary."""


def reason(exc):
    if getattr(exc, "replaced", False):
        return "REPLACED"
    winerror = getattr(exc, "winerror", None)
    if winerror == 5:
        return "ACCESS_DENIED"
    if winerror in (2, 3):
        return "DISAPPEARED"
    code = (
        authentication_status(winerror, windows=True)
        if winerror is not None
        else authentication_status(getattr(exc, "errno", None), windows=False)
    )
    if code in {
        "SESSION_CONFLICT",
        "AUTHENTICATION_FAILED",
        "NETWORK_PATH_UNAVAILABLE",
        "MISSING_SHARE",
        "NETWORK_UNREACHABLE",
        "HOST_UNREACHABLE",
        "TIMEOUT",
    }:
        return code
    return {
        errno.ENOSPC: "INSUFFICIENT_STORAGE",
        errno.EACCES: "ACCESS_DENIED",
        errno.EPERM: "ACCESS_DENIED",
        errno.ENOENT: "DISAPPEARED",
        errno.ENOTDIR: "REPLACED",
        errno.ELOOP: "REPLACED",
        errno.EMFILE: "RESOURCE_LIMIT",
        errno.ENFILE: "RESOURCE_LIMIT",
        getattr(errno, "ESTALE", -1): "REPLACED",
    }.get(getattr(exc, "errno", None), "IO_ERROR")


def extreme(a, b, op):
    if a is None:
        return b
    if b is None:
        return a
    return op(a, b)


class Ranked:
    """Worst row comes first, including reverse lexical order on equal sizes."""

    __slots__ = ("rank", "row", "size")

    def __init__(self, rank, row, cost=None):
        self.rank, self.row = rank, row
        self.size = len(os.fsencode(row["path"])) if cost is None else cost

    def __lt__(self, other):
        if self.rank != other.rank:
            return self.rank < other.rank
        return self.row["path"] > other.row["path"]


class Bounded:
    def __init__(self, count, budget):
        self.count, self.budget, self.used = count, budget, 0
        self.heap = []
        self.byte_capped = False

    def add(self, row, rank, cost=None):
        if not self.count:
            return
        item = Ranked(rank, row, cost)
        if item.size > self.budget:
            self.byte_capped = True
            return
        if len(self.heap) == self.count:
            if not self.heap[0] < item:
                return
            self.used -= heapq.heappop(self.heap).size
        heapq.heappush(self.heap, item)
        self.used += item.size
        while self.used > self.budget:
            self.used -= heapq.heappop(self.heap).size
            self.byte_capped = True

    def rows(self):
        return [v.row for v in sorted(self.heap, reverse=True)]


def ns(st, field):
    value = getattr(st, field, None)
    return value if type(value) is int and -(1 << 63) <= value < (1 << 63) else None


def directory_changed(message):
    error = OSError(getattr(errno, "ESTALE", errno.EIO), message)
    error.replaced = True
    error.operation = "identity validation"
    return error


def entry_kind(entry):
    """Consult native type hints only after metadata failed, never follow links."""
    for method, kind in (("is_dir", "directory"), ("is_file", "file")):
        probe = getattr(entry, method, None)
        try:
            if probe is not None and probe(follow_symlinks=False):
                return kind
        except OSError:
            break
    return "entry"


class Frame:
    """Active directory and post-order reducer. Directory count excludes this frame."""

    def __init__(self, rel, st, depth, candidate_k, candidate_budget, age_bin_count=0):
        self.rel, self.depth = rel, depth
        self.iterator = self.fd = None
        self.logical_bytes = self.files = self.directories = self.direct_bytes = self.direct_files = 0
        self.direct_mounts = 0
        self.direct_dirs = self.entries = self.skipped = self.file_unknown = self.dir_unknown = 0
        self.empty_dirs = self.no_file_dirs = 0
        self.complete = True
        self.direct_complete = True
        self.direct_file_error = False
        self.enumerated = self.observed_entry = False
        self.errors = 0
        self.dir_time = ns(st, "st_mtime_ns")
        self.dir_unknown = int(self.dir_time is None)
        self.newest_dir = self.oldest = self.dir_time
        self.direct_latest = self.newest_file = None
        self.own_birth = self.oldest_birth = self.newest_birth = ns(st, "st_birthtime_ns")
        self.birth_missing = int(self.oldest_birth is None)
        self.allocated_observed = self.allocation_missing = 0
        self.before_count = self.before_bytes = 0
        self.has_cutoff = False
        self.object_key = (getattr(st, "st_dev", 0), getattr(st, "st_ino", 0))
        self.owner = self.group = None
        self.largest_file = None
        self.compatibility_start = self.compatibility_affected = None
        self.age_bins = [[0, 0] for _ in range(age_bin_count)]
        self.size_bins = [[0, 0] for _ in range(6)] if depth <= 1 and age_bin_count else None
        self.direct_age_bins = (
            [[0, 0] for _ in range(age_bin_count)] if not depth and age_bin_count else None
        )
        self.type_counts = Counter() if self.size_bins else None
        self.type_bytes = Counter() if self.size_bins else None
        self.oldest_access = self.newest_access = None
        self.future_files = self.future_dirs = 0
        self.candidate_count = self.candidate_bytes = 0
        self.details = Bounded(candidate_k, candidate_budget)
        self.observed_start = utc_now().isoformat()

    def file(self, size, mtime):
        self.logical_bytes += size
        self.direct_bytes += size
        self.files += 1
        self.direct_files += 1
        if mtime is None:
            self.file_unknown += 1
        else:
            if self.direct_latest is None or mtime > self.direct_latest:
                self.direct_latest = mtime
            self.newest_file = extreme(self.newest_file, mtime, max)
            self.oldest = extreme(self.oldest, mtime, min)

    def merge(self, child):
        for key in (
            "logical_bytes",
            "files",
            "directories",
            "skipped",
            "errors",
            "file_unknown",
            "dir_unknown",
            "candidate_count",
            "candidate_bytes",
            "future_files",
            "future_dirs",
            "empty_dirs",
            "no_file_dirs",
        ):
            setattr(self, key, getattr(self, key) + getattr(child, key))
        if child.complete and child.entries == 0:
            self.empty_dirs += 1
        if child.complete and child.files == 0:
            self.no_file_dirs += 1
        for key in (
            "birth_missing",
            "allocated_observed",
            "allocation_missing",
            "before_count",
            "before_bytes",
        ):
            setattr(self, key, getattr(self, key) + getattr(child, key))
        for parent_pair, child_pair in zip(self.age_bins, child.age_bins):
            parent_pair[0] += child_pair[0]
            parent_pair[1] += child_pair[1]
        self.complete &= child.complete
        for key, op in (
            ("newest_dir", max),
            ("newest_file", max),
            ("oldest", min),
            ("oldest_birth", min),
            ("newest_birth", max),
            ("oldest_access", min),
            ("newest_access", max),
        ):
            setattr(self, key, extreme(getattr(self, key), getattr(child, key), op))
        self.details.byte_capped |= child.details.byte_capped
        for row in child.details.rows():
            self.details.add(row, self.inactivity_rank(row[INACTIVITY_FIELD]))

    @staticmethod
    def inactivity_rank(stamp):
        return stamp if INACTIVITY_DESCENDING else -stamp

    def assess(self, criteria):
        threshold = criteria["cutoff_ns"]
        if (
            threshold is None
            or criteria["eligible"] is False
            or not self.complete
            or self.skipped
            or not self.files
        ):
            return
        file_only = criteria["rule"] == "file_only"
        observed = self.newest_file if file_only else extreme(self.newest_file, self.newest_dir, max)
        if (
            self.file_unknown
            or self.future_files
            or (not file_only and (self.dir_unknown or self.future_dirs))
            or observed is None
            or observed >= threshold
        ):
            return
        self.candidate_count, self.candidate_bytes = 1, self.logical_bytes
        self.details = Bounded(self.details.count, self.details.budget)
        self.details.add(
            dict(
                path=self.rel,
                logical_bytes=self.logical_bytes,
                files=self.files,
                directories=self.directories,
                newest_mtime_ns=observed,
                classification="INACTIVITY_REVIEW_CANDIDATE",
                coverage="complete",
            ),
            self.inactivity_rank(observed),
        )

    @property
    def measured(self):
        return self.observed_entry or self.enumerated and (self.complete or self.entries == 0)

    def row(self):
        measured = self.measured
        direct_complete = self.enumerated and not self.direct_file_error
        direct_measured = direct_complete or self.direct_files > 0
        row = dict(
            path=self.rel,
            object_key=self.object_key if self.object_key[1] else None,
            owner=self.owner,
            group=self.group,
            logical_bytes=self.logical_bytes if measured else None,
            files=self.files if measured else None,
            directories=self.directories if measured else None,
            direct_files=self.direct_files if direct_measured else None,
            direct_bytes=self.direct_bytes if direct_measured else None,
            direct_file_coverage="complete"
            if direct_complete
            else "partial"
            if direct_measured
            else "unknown",
            direct_directories=self.direct_dirs if measured else None,
            direct_mounts=self.direct_mounts,
            direct_complete=self.direct_complete and self.enumerated,
            errors=self.errors,
            direct_mtime_ns=self.direct_latest,
            directory_mtime_ns=self.dir_time,
            directory_birth_ns=self.own_birth,
            newest_file_mtime_ns=self.newest_file,
            newest_directory_mtime_ns=self.newest_dir,
            newest_mtime_ns=extreme(self.newest_file, self.newest_dir, max),
            allocated_bytes=None
            if self.allocation_missing or not self.complete
            else self.allocated_observed,
            observed_allocated_bytes=self.allocated_observed if measured else None,
            files_without_allocation=self.allocation_missing,
            objects_without_birth_time=self.birth_missing,
            age_oldest_first=(self.age_bins or None) if measured else None,
            files_before_cutoff=self.before_count if self.has_cutoff and measured else None,
            bytes_before_cutoff=self.before_bytes if self.has_cutoff and measured else None,
            oldest_mtime_ns=self.oldest,
            oldest_birth_ns=self.oldest_birth,
            newest_birth_ns=self.newest_birth,
            oldest_access_ns=self.oldest_access,
            newest_access_ns=self.newest_access,
            missing_file_mtimes=self.file_unknown,
            missing_directory_mtimes=self.dir_unknown,
            future_mtimes=self.future_files + self.future_dirs,
            excluded=self.skipped,
            coverage="complete" if self.complete else "partial",
            confirmed_empty=self.complete and self.entries == 0,
            empty_directories=self.empty_dirs if measured else None,
            no_regular_file_directories=self.no_file_dirs if measured else None,
            observed_start=self.observed_start,
            observed_end=utc_now().isoformat(),
        )
        if self.largest_file is not None:
            row["largest_file" if self.depth else "largest_direct_file"] = self.largest_file
        if self.size_bins is not None:
            prefix = "" if self.depth else "direct_"
            row[prefix + "size_bins"] = self.size_bins if measured else None
            row[prefix + "type_counts"] = dict(self.type_counts) if measured else None
            row[prefix + "type_bytes"] = dict(self.type_bytes) if measured else None
        if self.direct_age_bins is not None:
            row["direct_age_oldest_first"] = self.direct_age_bins if measured else None
        if self.compatibility_affected is not None:
            row["compatibility_affected_objects"], row["compatibility_affected_bytes"] = (
                self.compatibility_affected
            )
        return row


def mounted_volume(path, st):
    """Recognize Windows volume-mounted folders without accepting ordinary junctions."""
    if os.name != "nt" or getattr(st, "st_reparse_tag", 0) != 0xA0000003:
        return None
    from .windows_security import mounted_volume_name

    return mounted_volume_name(path)


class NativeFS:
    """Open POSIX directories relative to pinned parents and verify pre-open identity."""

    anchored = (
        os.name == "posix"
        and os.scandir in os.supports_fd
        and hasattr(os, "O_NOFOLLOW")
        and os.open in os.supports_dir_fd
    )

    _navigation_fd = None
    _navigation_path = None

    _root_volume = None

    def navigation_stat(self, root, anchor):
        base, base_key, target_key, authorized = anchor
        relative = Path(root).relative_to(base)

        def check(st, key=None, volume=None):
            if (
                not (stat.S_ISDIR(st.st_mode) or volume)
                or (getattr(st, "st_file_attributes", 0) & 0x400 and not volume)
                or key
                and tuple(key) != (st.st_dev, st.st_ino)
            ):
                raise directory_changed("Navigation directory changed")
            return st

        def check_boundary(prefix, boundary, st, volume=None):
            approved = authorized.get(prefix)
            if bool(approved) != bool(boundary):
                raise OSError(errno.EXDEV, "Navigation encountered a different mount boundary")
            if approved:
                if approved.get("volume") != volume:
                    raise directory_changed("Mounted volume changed")
                check(st, approved["object_key"], volume)

        if not self.anchored:
            current = Path(base)
            previous = self.root_stat(base)
            check(previous, base_key)
            for part in relative.parts:
                current /= part
                st = os.lstat(current)
                volume = mounted_volume(current, st)
                check(st, volume=volume)
                boundary = volume or (previous.st_dev and st.st_dev and st.st_dev != previous.st_dev)
                check_boundary(current.relative_to(base).as_posix(), boundary, st, volume)
                previous = os.stat(current) if volume else st
                self._root_volume = volume
            return check(previous, target_key)

        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(base, flags)
        try:
            previous = check(os.fstat(fd), base_key)
            if sys.platform.startswith("linux"):
                resolved = Path(os.readlink(f"/proc/self/fd/{fd}"))
                _, mounts = mount_view([resolved], descendants=True)
            else:
                resolved, mounts = Path(os.path.realpath(base)), set()
            prefix = Path()
            for part in relative.parts:
                prefix /= part
                key = prefix.as_posix()
                if key in mounts and key not in authorized:
                    raise OSError(errno.EXDEV, "Navigation crossed a mount boundary")
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
                st = os.fstat(fd)
                check_boundary(key, key in mounts or st.st_dev != previous.st_dev, st)
                previous = st
            st = check(previous, target_key)
            self._navigation_path = str(resolved / relative)
            self._navigation_fd, fd = fd, None
            return st
        finally:
            if fd is not None:
                os.close(fd)

    def close_navigation(self):
        self._root_volume = None
        if self._navigation_fd is not None:
            os.close(self._navigation_fd)
            self._navigation_fd = self._navigation_path = None

    def boundaries(self, root):
        if sys.platform.startswith("linux"):
            try:
                records, children = mount_view(
                    [self._navigation_path or os.path.realpath(root)], descendants=True
                )
                access = "mounted-network" if records[0] and records[0][2] in NETWORK_TYPES else "local"
                mount_type = records[0][2] if records[0] else ""
                self.protocol = (
                    "NFS"
                    if mount_type.startswith("nfs")
                    else "SMB"
                    if mount_type in {"cifs", "smbfs", "smb3"}
                    else "local"
                    if access == "local"
                    else "unknown"
                )
                return children, "mount_table_and_device", access
            except OSError:
                return set(), "device_only_mount_table_unavailable", "unknown"
        if os.name == "nt":
            import ctypes
            from pathlib import Path

            drive_type = ctypes.windll.kernel32.GetDriveTypeW(Path(root).anchor)
            access = (
                "UNC"
                if root.startswith(chr(92) * 2)
                else "mounted-network"
                if drive_type == 4
                else "local"
            )
            return set(), "device_and_reparse_attributes", access
        return set(), "device_only", "unknown"

    def root_stat(self, root):
        st = os.lstat(root)
        self._root_volume = mounted_volume(root, st)
        return os.stat(root) if self._root_volume else st

    def volume(self, root):
        if self._navigation_fd is not None and hasattr(os, "fstatvfs"):
            usage = os.fstatvfs(self._navigation_fd)
            return dict(
                total=usage.f_blocks * usage.f_frsize,
                used=(usage.f_blocks - usage.f_bfree) * usage.f_frsize,
                free=usage.f_bavail * usage.f_frsize,
            )
        return shutil.disk_usage(root)._asdict()

    def open(self, frame, absolute, parent, name, st):
        if self.anchored:
            fd = (
                os.dup(self._navigation_fd)
                if parent is None and self._navigation_fd is not None
                else os.open(
                    name if parent else absolute,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=parent.fd if parent else None,
                )
            )
            frame.fd = fd
            try:
                actual = os.fstat(fd)
                if (st.st_dev, st.st_ino) != (actual.st_dev, actual.st_ino):
                    raise directory_changed("Directory changed")
            except OSError as exc:
                exc.operation = "identity validation"
                raise
            return os.scandir(fd)
        try:
            actual = os.lstat(absolute)
        except OSError as exc:
            exc.operation = "identity validation"
            raise
        if parent is None and self._root_volume:
            if mounted_volume(absolute, actual) != self._root_volume:
                raise directory_changed("Mounted volume changed")
            actual = os.stat(absolute)
        # Windows DirEntry may report zero IDs when enumeration metadata has no
        # file index. Never treat that as a reliable identity or volume mismatch.
        changed = (
            st.st_ino and actual.st_ino and (actual.st_dev, actual.st_ino) != (st.st_dev, st.st_ino)
        )
        if (
            not stat.S_ISDIR(actual.st_mode)
            or getattr(actual, "st_file_attributes", 0) & 0x400
            or changed
        ):
            raise directory_changed("Directory changed")
        if actual.st_ino:
            frame.object_key = (actual.st_dev, actual.st_ino)
        return os.scandir(absolute)

    def close(self, frame):
        if frame.iterator is not None:
            frame.iterator.close()
        if frame.fd is not None:
            os.close(frame.fd)

    def metadata(self, entry):
        return entry.stat(follow_symlinks=False)


def scan(
    request,
    checkpoint=lambda: None,
    progress=lambda snapshot: None,
    fs=None,
    *,
    reference=None,
    result_id=None,
    recover=None,
    branch_consumer=None,
    search_consumer=None,
    search_criteria=None,
):
    fs = fs or NativeFS()
    reference = reference or utc_now()
    now_ns = timestamp_ns(reference)
    clock = time.monotonic()
    result_id = result_id or str(uuid4())
    criteria = request.criteria(reference)
    retained = Bounded(request.max_nodes - 1, request.max_path_bytes // 2)
    biggest = Bounded(request.largest_files, request.max_path_bytes // 4)
    # The root gets the full final candidate budget. Other frames share a fixed pool.
    pool = request.max_path_bytes // 8
    mount_rows = Bounded(min(request.max_nodes, 1024), min(pool, 128 << 10))
    reasons, exclusions, counters = Counter(), Counter(), Counter()
    search = None
    if search_consumer is not None:
        from .search_metadata import SearchCollector

        search = SearchCollector(request, search_criteria, search_consumer, reason)
        if type(fs) is not NativeFS:
            search.statx = None
    diagnostics = Diagnostics(request, clock, counters, reason, search.diagnostic if search else None)
    shapes = (
        request.distribution
        or request.profile in ("detailed", "lifecycle", "inactivity")
        or bool(criteria["cutoff"])
    )
    age_bounds = [timestamp_ns(month_shift(reference, -n)) for n in reversed(request.age_months)]
    age = [[0, 0] for _ in range(len(age_bounds) + 2)]
    sizes = [[0, 0] for _ in range(6)]
    file_types = Counter()
    type_bytes = Counter()
    periods = {"monthly": {}, "yearly": {}}
    # Valid signed 64-bit nanoseconds span fewer than 7,100 UTC calendar months.
    # One conversion per distinct observed UTC day is unnecessary: cache the last day.
    last_day = last_month = last_year = None
    local_periods = {"monthly": {}, "yearly": {}}
    last_second = local_month = None
    output_ids = set(map(tuple, (request.sink or {}).get("_stage_ids", {}).values()))
    output_names = {
        os.path.normcase(os.path.basename(request.sink[k]))
        for k in (request.sink or {}).get("_stage_ids", {})
    }
    dir_ages = [0] * len(age)
    depths = Counter()
    feature = None
    comparison = None
    cap = None
    stack = []
    status = "completed"
    next_progress = 0
    terminal = None
    eligible_nodes = 0
    ext = {}
    recent_branches = []
    branch_sample_bytes = 0
    boundaries, boundary_method, access_type = set(), "device_only", "unknown"
    navigation = request.navigation_anchor
    exclude_prefix = ""
    if navigation and request.excludes:
        relative = Path(request.root).relative_to(navigation[0])
        if relative.parts:
            exclude_prefix = relative.as_posix() + "/"

    def snapshot():
        elapsed = time.monotonic() - clock
        return dict(
            files=counters["files"],
            directories=counters["directories"],
            logical_bytes=counters["logical_bytes"],
            elapsed_seconds=elapsed,
            completed_branches=counters["completed_branches"],
            errors=sum(reasons.values()),
            access_denied=reasons["ACCESS_DENIED"],
            file_rate=counters["files"] / elapsed if elapsed else None,
        )

    def recovery_snapshot():
        # A partial root contains only committed reductions and the active stack.
        # Capture no inventory, optional ranking heaps or file paths.
        root = stack[0]
        summary = root.row()
        summary.pop("largest_direct_file", None)
        observed = root.measured
        summary.update(coverage="partial", direct_complete=False, confirmed_empty=False)
        for key in ("logical_bytes", "files", "directories"):
            summary[key] = counters[key] if observed else None
        summary["allocated_bytes"] = None
        summary["errors"] = sum(reasons.values())
        for field, attr, operation in (
            ("newest_file_mtime_ns", "newest_file", max),
            ("newest_directory_mtime_ns", "newest_dir", max),
            ("oldest_mtime_ns", "oldest", min),
            ("oldest_birth_ns", "oldest_birth", min),
            ("newest_birth_ns", "newest_birth", max),
        ):
            values = [getattr(f, attr) for f in stack if getattr(f, attr) is not None]
            summary[field] = operation(values) if values else None
        summary["newest_mtime_ns"] = extreme(
            summary["newest_file_mtime_ns"], summary["newest_directory_mtime_ns"], max
        )
        summary["future_mtimes"] = sum(f.future_files + f.future_dirs for f in stack)
        for key in (
            "age_oldest_first",
            "size_bins",
            "type_counts",
            "type_bytes",
            "files_before_cutoff",
            "bytes_before_cutoff",
            "oldest_access_ns",
            "newest_access_ns",
        ):
            summary[key] = None
        for key, attr in (
            ("files_without_allocation", "allocation_missing"),
            ("objects_without_birth_time", "birth_missing"),
            ("missing_file_mtimes", "file_unknown"),
            ("missing_directory_mtimes", "dir_unknown"),
            ("observed_allocated_bytes", "allocated_observed"),
            ("empty_directories", "empty_dirs"),
            ("no_regular_file_directories", "no_file_dirs"),
            ("excluded", "skipped"),
        ):
            summary[key] = sum(getattr(f, attr) for f in stack) if observed else None
        # The recovery channel has a separate small sample cap.
        recover(
            dict(
                result_id=result_id,
                ended=summary["observed_end"],
                summary=summary,
                nodes=recent_branches,
                reasons=dict(reasons),
                exclusions=dict(exclusions),
                counters=dict(counters),
                retries=diagnostics.retries,
                optional_errors=dict(diagnostics.optional),
                storage_protocol=getattr(fs, "protocol", "unknown"),
                access_type=access_type,
                filesystems=boundary_method,
                diagnostics=diagnostics.rows[:2],
                diagnostic_total=diagnostics.total,
                progress=snapshot(),
            )
        )

    def enter(
        rel,
        st,
        depth,
        parent=None,
        name=None,
        ownership=None,
        metadata_failed=False,
        compatibility_start=None,
    ):
        frame = Frame(
            rel,
            st,
            depth,
            request.candidate_limit,
            pool if not depth else pool // request.max_frames,
            len(age) if shapes else 0,
        )
        frame.has_cutoff = criteria["cutoff_ns"] is not None
        frame.compatibility_start = compatibility_start
        if search is not None:
            frame.search_row = search.observe(rel, st, "directory", parent.fd if parent else None, name)
            frame.search_excluded = frame.search_direct_excluded = frame.search_missing_size = 0
        if ownership:
            frame.owner, frame.group = ownership.get("owner"), ownership.get("group")
        frame.future_dirs = int(frame.dir_time is not None and frame.dir_time > now_ns)
        stack.append(frame)
        if metadata_failed:
            frame.complete = False
            frame.errors = 1
            return
        if len(stack) > request.max_frames or (
            parent and sum(len(os.fsencode(f.rel)) for f in stack) > request.max_path_bytes
        ):
            reasons["RESOURCE_LIMIT"] += 1
            diagnostics.record(
                rel, "directory", "directory open", OSError(errno.EMFILE, "Frame or path budget reached")
            )
            frame.errors += 1
            frame.complete = False
            return
        if request.traversal_depth is not None and depth >= request.traversal_depth:
            exclusions["DEPTH"] += 1
            frame.skipped += 1
            frame.complete = False
            if search is not None:
                frame.search_excluded += 1
            return
        try:
            absolute = os.path.join(request.root, rel.replace("/", os.sep)) if depth else request.root
            try:
                frame.iterator = fs.open(frame, absolute, parent, name, st)
            except OSError as exc:

                def reopen():
                    # A failed identity check or scandir may already own a descriptor.
                    fs.close(frame)
                    frame.fd = frame.iterator = None
                    return fs.open(frame, absolute, parent, name, st)

                frame.iterator = diagnostics.retry(
                    exc, rel, "directory", "directory open", reopen, checkpoint
                )
        except OSError as exc:
            reasons[reason(exc)] += 1
            frame.complete = False
            frame.errors += 1

    def finish_frame():
        nonlocal eligible_nodes, terminal, branch_sample_bytes
        f = stack.pop()
        try:
            fs.close(f)
        except OSError as exc:
            diagnostics.record(f.rel, "directory", "directory close", exc)
            reasons[reason(exc)] += 1
            f.complete = False
            f.errors += 1
        if feature:
            feature.leave(f.rel, f.complete, f.logical_bytes if f.measured else None)
            if f.compatibility_start is not None:
                affected, size = f.compatibility_start
                f.compatibility_affected = feature.paths.affected - affected, feature.paths.bytes - size
        if comparison:
            comparison.leave(f.rel, f.complete, f.files if f.measured else None)
        if search is not None:
            search.directory(f.search_row, f)
            if stack:
                stack[-1].search_excluded += f.search_excluded
                stack[-1].search_missing_size += f.search_missing_size
        f.assess(criteria)
        if stack:
            if shapes:
                depths[f.depth] += 1
                dir_ages[
                    -1
                    if f.dir_time is None or f.dir_time > now_ns
                    else bisect.bisect_left(age_bounds, f.dir_time)
                ] += 1
            if f.depth <= request.aggregation_depth:
                eligible_nodes += 1
                row = f.row()
                cost = len(os.fsencode(f.rel))
                if f.type_counts:
                    cost += sum(64 + len(key) * 4 for key in f.type_counts)
                if f.largest_file and f.largest_file.get("path"):
                    cost += len(os.fsencode(f.largest_file["path"]))
                retained.add(row, (-f.depth, row["logical_bytes"] is not None, f.logical_bytes), cost)
            stack[-1].merge(f)
            if f.depth == 1:
                if f.complete:
                    counters["completed_branches"] += 1
                if branch_consumer is not None:
                    # The complete-directory stream never needs an individual file record.
                    branch_consumer({k: v for k, v in row.items() if k != "largest_file"})
                if recover and len(recent_branches) < 8 and branch_sample_bytes < 16 << 10:
                    sample = {k: v for k, v in row.items() if k != "largest_file"}
                    cost = len(json.dumps(sample, ensure_ascii=True))
                    if branch_sample_bytes + cost <= 16 << 10:
                        recent_branches.append(sample)
                        branch_sample_bytes += cost
                        # The next sibling could block or terminate the worker.
                        recovery_snapshot()
        else:
            terminal = f

    try:
        try:
            checkpoint()

            def read_root():
                if navigation and isinstance(fs, NativeFS):
                    return fs.navigation_stat(request.root, navigation)
                return fs.root_stat(request.root)

            try:
                st = read_root()
            except OSError as exc:
                st = diagnostics.retry(
                    exc,
                    ".",
                    "directory",
                    "identity validation" if navigation else "root lstat",
                    read_root,
                    checkpoint,
                )
            if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                exc = OSError(errno.ENOTDIR, "Root must be an ordinary directory")
                diagnostics.record(".", "directory", "identity validation", exc)
                raise exc
            root_device = st.st_dev
            if hasattr(fs, "boundaries"):
                try:
                    boundaries, boundary_method, access_type = fs.boundaries(request.root)
                except OSError as exc:
                    diagnostics.record(".", "directory", "filesystem boundary validation", exc)
                    raise
            try:
                cap = fs.volume(request.root)
            except (OSError, ValueError, OverflowError) as exc:
                diagnostics.optional_failure(".", "directory", "volume metadata", exc)
            ownership = None
            if (
                request.compatibility
                or search is None and (request.acl or request.identity)
                or request.directory_service
                or request.sink
                or request.quota_bytes
                or "inspect_files" in request.options
                or request.options.get("path_statistics")
                or request.options.get("query_quota")
            ):
                from .features import Features

                feature = Features(request, criteria)
                feature.diagnostic = diagnostics.optional_failure
                if feature.permissions is not None:
                    feature.permissions.diagnostic = diagnostics.optional_failure
                ownership = feature.observe(".", request.root, st, "directory")
            if "comparison" in request.options:
                from .comparison import Collector

                comparison = Collector()
                comparison.observe(".", st, "directory")
            enter(".", st, 0, ownership=ownership)
            while stack:
                checkpoint()
                t = time.monotonic()
                if t >= next_progress:
                    progress(snapshot())
                    if recover:
                        recovery_snapshot()
                    next_progress = t + 0.5
                f = stack[-1]
                try:
                    entry = next(f.iterator) if f.iterator is not None else None
                except StopIteration:
                    f.enumerated = True
                    entry = None
                except OSError as exc:
                    diagnostics.record(
                        f.rel,
                        "directory",
                        "directory enumeration",
                        exc,
                        outcome="iterator ended; entries already processed retained",
                    )
                    reasons[reason(exc)] += 1
                    f.errors += 1
                    f.complete = f.direct_complete = False
                    entry = None
                if entry is None:
                    finish_frame()
                    continue
                f.entries += 1
                rel = entry.name if f.depth == 0 else f.rel + "/" + entry.name
                if any(
                    fnmatch.fnmatchcase(exclude_prefix + rel, pattern) for pattern in request.excludes
                ):
                    exclusions["PATTERN"] += 1
                    f.observed_entry = True
                    f.skipped += 1
                    if search is not None:
                        f.search_excluded += 1
                        f.search_direct_excluded += 1
                    continue
                hint = "entry"
                try:
                    try:
                        item = fs.metadata(entry)
                    except OSError as exc:
                        hint = entry_kind(entry)
                        item = diagnostics.retry(
                            exc,
                            rel,
                            hint,
                            "entry stat/lstat",
                            lambda item=entry: fs.metadata(item),
                            checkpoint,
                        )
                    counters["metadata_calls"] += 1
                    # Windows enumeration can omit the file index. Only stat candidates
                    # with a staged basename so aliases of the scan root need no special casing.
                    if output_ids and not item.st_ino and os.path.normcase(entry.name) in output_names:
                        try:
                            item = os.lstat(os.path.join(request.root, rel.replace("/", os.sep)))
                        except OSError as exc:
                            diagnostics.record(rel, hint, "output identity validation", exc)
                            raise
                        counters["metadata_calls"] += 1
                except OSError as exc:
                    reasons[reason(exc)] += 1
                    f.complete = False
                    # The directory entry can carry a native type even when lstat failed.
                    # Use it only to preserve a name, never to traverse without validated metadata.
                    if hint == "directory":
                        f.observed_entry = True
                        f.directories += 1
                        f.direct_dirs += 1
                        counters["directories"] += 1
                        enter(rel, None, f.depth + 1, f, entry.name, metadata_failed=True)
                    else:
                        if search is not None:
                            search.observe(rel, None, hint)
                            f.search_missing_size += 1
                        f.direct_file_error = True
                        if hint == "entry":
                            f.direct_complete = False
                        f.errors += 1
                    continue
                f.observed_entry = True
                if output_ids and item.st_ino and (item.st_dev, item.st_ino) in output_ids:
                    exclusions["CURRENT_OUTPUT"] += 1
                    continue
                attr = getattr(item, "st_file_attributes", 0)
                if attr & (0x1000 | 0x40000 | 0x400000):
                    f.skipped += 1
                    exclusions["PLACEHOLDER"] += 1
                    if search is not None:
                        f.search_excluded += 1
                        f.search_direct_excluded += 1
                    continue
                volume = None
                if stat.S_ISLNK(item.st_mode) or attr & 0x400:
                    kind = "link"
                    if getattr(item, "st_reparse_tag", 0) == 0xA0000003:
                        try:
                            volume = mounted_volume(os.path.join(request.root, rel), item)
                        except OSError as exc:
                            diagnostics.record(
                                rel, "reparse point", "filesystem boundary validation", exc
                            )
                            reasons[reason(exc)] += 1
                            f.complete = False
                            f.errors += 1
                            continue
                elif stat.S_ISDIR(item.st_mode):
                    kind = "directory"
                elif stat.S_ISREG(item.st_mode):
                    kind = "file"
                else:
                    kind = "special"
                if (
                    volume
                    or (item.st_dev and root_device and item.st_dev != root_device)
                    or rel in boundaries
                ):
                    f.skipped += 1
                    exclusions["FILESYSTEM_BOUNDARY"] += 1
                    if search is not None:
                        f.search_excluded += 1
                        f.search_direct_excluded += 1
                    if kind == "directory" or volume:
                        f.direct_mounts += 1
                        if f.depth < request.aggregation_depth:
                            marker = {
                                "path": rel,
                                "mount_boundary": True,
                                "volume": volume,
                                "object_key": (item.st_dev, item.st_ino) if item.st_ino else None,
                                "coverage": "excluded (filesystem boundary)",
                                "errors": 0,
                                "directory_mtime_ns": ns(item, "st_mtime_ns"),
                                "directory_birth_ns": ns(item, "st_birthtime_ns"),
                            }
                            mount_rows.add(marker, -f.depth)
                            if f.depth == 0 and branch_consumer is not None:
                                branch_consumer(marker)
                    continue
                ownership = compatibility_start = None
                if search is not None and kind != "directory":
                    search.observe(rel, item, kind, f.fd, entry.name)
                if comparison:
                    comparison.observe(rel, item, kind)
                if feature:
                    if feature.paths and kind == "directory" and f.depth == 0:
                        compatibility_start = feature.paths.affected, feature.paths.bytes
                    ownership = feature.observe(
                        rel,
                        os.path.join(request.root, rel.replace("/", os.sep)),
                        item,
                        kind,
                        parent_fd=f.fd,
                    )
                if kind == "directory":
                    f.directories += 1
                    f.direct_dirs += 1
                    counters["directories"] += 1
                    enter(
                        rel,
                        item,
                        f.depth + 1,
                        f,
                        entry.name,
                        ownership,
                        compatibility_start=compatibility_start,
                    )
                elif kind == "file":
                    size, mtime = item.st_size, ns(item, "st_mtime_ns")
                    if search is not None and (type(size) is not int or not 0 <= size < (1 << 63)):
                        f.search_missing_size += 1
                        f.direct_file_error = True
                        f.complete = False
                        size = 0  # Storage partial sum of known bytes only.
                    f.file(size, mtime)
                    blocks = getattr(item, "st_blocks", None)
                    if type(blocks) is int and blocks >= 0:
                        f.allocated_observed += blocks * 512
                    else:
                        f.allocation_missing += 1
                    birth = ns(item, "st_birthtime_ns")
                    f.birth_missing += int(birth is None)
                    if birth is not None:
                        f.oldest_birth = extreme(f.oldest_birth, birth, min)
                        f.newest_birth = extreme(f.newest_birth, birth, max)
                    if (
                        criteria["cutoff_ns"] is not None
                        and mtime is not None
                        and mtime <= now_ns
                        and mtime < criteria["cutoff_ns"]
                    ):
                        f.before_count += 1
                        f.before_bytes += size
                    f.future_files += int(mtime is not None and mtime > now_ns)
                    counters["files"] += 1
                    counters["logical_bytes"] += size
                    if request.largest_files:
                        biggest.add(dict(path=rel, logical_bytes=size, mtime_ns=mtime), size)
                        branch = stack[1] if len(stack) > 1 else f
                        previous = branch.largest_file
                        if (
                            previous is None
                            or size > previous["logical_bytes"]
                            or (size == previous["logical_bytes"] and rel < (previous["path"] or ""))
                        ):
                            branch.largest_file = dict(
                                path=rel if request.policy.identifiers else None,
                                logical_bytes=size,
                                mtime_ns=mtime,
                            )
                    if shapes:
                        # Oldest first. Exact calendar boundary belongs to the older age interval.
                        ai = (
                            len(age) - 1
                            if mtime is None or mtime > now_ns
                            else bisect.bisect_left(age_bounds, mtime)
                        )
                        si = bisect.bisect_right((1024, 1 << 20, 10 << 20, 100 << 20, 1 << 30), size)
                        if ai == len(age) - 1:
                            month, year = "unknown_or_future", "unknown_or_future"
                        else:
                            day = mtime // 86400000000000
                            if day != last_day:
                                date = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(days=day)
                                last_year = f"{date.year:04d}"
                                last_month = f"{last_year}-{date.month:02d}"
                                last_day = day
                            month, year = last_month, last_year
                        if ai == len(age) - 1:
                            local_label = "unknown_or_future"
                        else:
                            second = mtime // 10**9
                            if second != last_second:
                                try:
                                    local_month = (
                                        (
                                            datetime(1970, 1, 1, tzinfo=timezone.utc)
                                            + timedelta(seconds=second)
                                        )
                                        .astimezone()
                                        .strftime("%Y-%m")
                                    )
                                except ValueError, OverflowError, OSError:
                                    local_month = "unknown_or_future"
                                last_second = second
                            local_label = local_month
                        local_year = (
                            local_label[:4] if local_label != "unknown_or_future" else local_label
                        )
                        for bucket in (
                            local_periods["monthly"].setdefault(local_label, [0, 0]),
                            local_periods["yearly"].setdefault(local_year, [0, 0]),
                            age[ai],
                            sizes[si],
                            f.age_bins[ai],
                            periods["monthly"].setdefault(month, [0, 0]),
                            periods["yearly"].setdefault(year, [0, 0]),
                        ):
                            bucket[0] += 1
                            bucket[1] += size
                        ext_name = os.path.splitext(entry.name)[1].lower()
                        category = (
                            ext_name
                            if len(ext_name) <= 32 and (ext_name in file_types or len(file_types) < 64)
                            else "(other)"
                        )
                        file_types[category] += 1
                        type_bytes[category] += size
                        branch = stack[1] if len(stack) > 1 else f
                        branch.size_bins[si][0] += 1
                        branch.size_bins[si][1] += size
                        branch.type_counts[category] += 1
                        branch.type_bytes[category] += size
                        if branch.direct_age_bins is not None:
                            branch.direct_age_bins[ai][0] += 1
                            branch.direct_age_bins[ai][1] += size
                        f.oldest_access = extreme(f.oldest_access, ns(item, "st_atime_ns"), min)
                        f.newest_access = extreme(f.newest_access, ns(item, "st_atime_ns"), max)
                else:
                    f.skipped += 1
                    exclusions[kind.upper()] += 1
                if request.rate_limit:
                    while (
                        delay := clock
                        + counters["metadata_calls"] / request.rate_limit
                        - time.monotonic()
                    ) > 0:
                        checkpoint()
                        time.sleep(min(delay, 0.1))
        except Cancelled:
            status = "cancelled"
            reasons["CANCELLED"] += 1
        except OSError as exc:
            status = "failed"
            reasons[reason(exc)] += 1
        finally:
            while stack:
                stack[-1].complete = stack[-1].direct_complete = False
                finish_frame()
        has_root = terminal is not None
        if not has_root:
            terminal = Frame(".", None, 0, 0, 0)
            terminal.complete = False
            terminal.errors = sum(reasons.values())
        summary = terminal.row()
        if status == "failed" and not has_root:
            summary["coverage"] = "unknown"
        if feature:
            feature.logical_bytes = summary["logical_bytes"]
            ext = feature.finish(summary["coverage"])
        if comparison:
            from .comparison import analyze_request

            evidence = comparison.seal(summary["coverage"], access_type, boundary_method)
            ext["comparison"] = analyze_request(request, evidence, checkpoint, progress)
        if search is not None:
            counters["search_native_calls"] = search.native_calls
    finally:
        if isinstance(fs, NativeFS):
            try:
                fs.close_navigation()
            except OSError as exc:
                diagnostics.optional_failure(".", "directory", "navigation handle close", exc)
        if feature:
            feature.close()

    output_status = {}
    if feature and feature.output_error:
        # A writer failure must neither discard measured siblings nor publish its partial
        # stream. Keep coverage of the storage measurement independently inspectable.
        output_status.update(output_error=feature.output_error, storage_coverage=summary["coverage"])
        ext.pop("sink", None)
        if status != "cancelled":
            status = "failed"
        summary["coverage"] = "partial" if has_root else "unknown"
        reasons["OUTPUT_FAILED"] += 1
        summary["errors"] += 1
    nodes = [summary] + retained.rows()
    candidates = terminal.details.rows()
    first = sum(r["path"] != "." and "/" not in r["path"] for r in nodes)
    measurements = snapshot()
    for field in ("files", "directories", "logical_bytes"):
        measurements[field] = summary[field]
    if summary["files"] is None:
        measurements["file_rate"] = None
    return dict(
        schema_version=1,
        job_id=request.job_id,
        generation=request.generation,
        result_id=result_id,
        revision=1,
        policy=request.policy.as_dict(),
        policy_id=request.policy.id,
        policy_source=getattr(request.policy, "_source", "built-in"),
        collection=dict(
            profile=request.profile,
            aggregation_depth=request.aggregation_depth,
            file_only=request.file_only,
            departure=request.departure,
            waiting_months=request.waiting_months,
            distribution=shapes,
            identity=request.identity,
            directory_service=request.directory_service,
            largest_files=request.largest_files,
            compatibility=request.compatibility,
            projected_root=request.projected_root,
            options=request.options,
            inactive=request.inactive or ("5y" if criteria["cutoff"] else None),
            acl=request.acl,
        ),
        limits={
            key: getattr(request, key)
            for key in (
                "max_nodes",
                "max_frames",
                "max_path_bytes",
                "largest_files",
                "rate_limit",
                "candidate_limit",
            )
        },
        metric_id=request.metric_id(criteria),
        access_type=access_type,
        storage_protocol=getattr(fs, "protocol", "unknown"),
        platform=platform.system(),
        root=request.root,
        source_scopes=list(request.source_scopes or (request.root,)),
        status=status,
        coverage=summary["coverage"],
        usable_observation=has_root and (status == "completed" or terminal.measured),
        reasons=dict(reasons),
        diagnostics=diagnostics.rows,
        diagnostics_omitted=diagnostics.total - len(diagnostics.rows),
        retries=diagnostics.retries,
        optional_errors=dict(diagnostics.optional),
        exclusions=dict(exclusions),
        started=reference.isoformat(),
        ended=utc_now().isoformat(),
        **measurements,
        summary=summary,
        nodes=nodes,
        mounts=mount_rows.rows(),
        candidates=candidates,
        candidate_count=terminal.candidate_count,
        candidate_bytes=terminal.candidate_bytes,
        largest_files=biggest.rows(),
        capacity=cap,
        criteria=criteria,
        quota_bytes=request.quota_bytes,
        scope=dict(
            traversal_depth=request.traversal_depth,
            aggregation_depth=request.aggregation_depth,
            excludes=list(request.excludes),
            links="excluded",
            filesystems=boundary_method,
            mount_scope=max(navigation[3], key=len, default=None) if navigation else None,
            size_metric="logical regular file bytes per path",
        ),
        profile=request.profile,
        features=dict(
            inactivity=bool(criteria["cutoff"]),
            path_statistics="path_statistics" in request.options,
            directory_service=request.directory_service,
            largest_files=bool(request.largest_files),
            distribution=shapes,
            acl=request.acl,
            identity=request.identity,
            compatibility=request.compatibility,
            inventory=bool((request.sink or {}).get("inventory")),
            listing=bool((request.sink or {}).get("listing")),
        ),
        extensions=ext,
        **output_status,
        counters=dict(counters),
        timestamp_provenance=dict(
            mtime="stat modification time, signed Unix nanoseconds UTC; includes directory objects",
            birth="native st_birthtime_ns when available; never inferred from ctime",
            atime="regular-file st_atime_ns, detailed profiles only; access evidence is limited",
        ),
        allocated_size_source="reported st_blocks times 512 bytes per regular path, including repeated hard links",
        histogram=dict(
            directory_age_counts=dir_ages,
            directory_depths=dict(depths),
            local_periods=local_periods,
            age_months=list(request.age_months),
            monthly=periods["monthly"],
            yearly=periods["yearly"],
            age_oldest_first=age,
            size_upper_bounds=[1024, 1 << 20, 10 << 20, 100 << 20, 1 << 30],
            size=sizes,
            types=dict(file_types),
            type_bytes=dict(type_bytes),
        )
        if shapes
        else None,
        detail=dict(
            nodes_omitted=eligible_nodes + 1 - len(nodes),
            first_level_omitted=terminal.direct_dirs - first
            if summary["direct_directories"] is not None
            else None,
            candidates_omitted=terminal.candidate_count - len(candidates),
            candidate_ranking="sample" if terminal.details.byte_capped else "oldest activity",
            largest_file_ranking="sample" if biggest.byte_capped else "largest",
        ),
        finality=(
            "final_for_completed_scope"
            if summary["coverage"] == "complete" and status == "completed"
            else "completed_subtrees_only"
        ),
        freshness="sealed observation interval",
    )
