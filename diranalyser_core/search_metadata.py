"""Collect Search-only native evidence through the scanner's existing no-follow walk."""

import ctypes
import errno
import os
import stat
import sys
from functools import lru_cache

from .search_criteria import TIMESTAMPS

_MIN_NS, _MAX_NS = -(1 << 63), (1 << 63) - 1


class _StatxTime(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_int64), ("nanos", ctypes.c_uint32), ("reserved", ctypes.c_int32)]


class _Statx(ctypes.Structure):
    _fields_ = [
        ("mask", ctypes.c_uint32), ("block_size", ctypes.c_uint32), ("attributes", ctypes.c_uint64),
        ("nlink", ctypes.c_uint32), ("uid", ctypes.c_uint32), ("gid", ctypes.c_uint32),
        ("mode", ctypes.c_uint16), ("spare", ctypes.c_uint16), ("inode", ctypes.c_uint64),
        ("size", ctypes.c_uint64), ("blocks", ctypes.c_uint64), ("attribute_mask", ctypes.c_uint64),
        ("atime", _StatxTime), ("btime", _StatxTime), ("ctime", _StatxTime), ("mtime", _StatxTime),
        ("rdev_major", ctypes.c_uint32), ("rdev_minor", ctypes.c_uint32),
        ("dev_major", ctypes.c_uint32), ("dev_minor", ctypes.c_uint32), ("reserved", ctypes.c_byte * 112),
    ]


def _linux_statx():
    provider = getattr(ctypes.CDLL(None, use_errno=True), "statx", None)
    if provider is not None:
        provider.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Statx)]
        provider.restype = ctypes.c_int
    return provider


def _ns(value):
    if value is None:
        return None, "unknown"
    if type(value) is int and _MIN_NS <= value <= _MAX_NS:
        return value, "available"
    return None, "invalid"


class SearchCollector:
    def __init__(self, request, criteria, consume, classify):
        self.request, self.consume, self.classify = request, consume, classify
        self.selected = set(criteria.anomalies)
        self.statx = _linux_statx() if sys.platform.startswith("linux") else None
        self.native_calls = 0
        self.ownership = self.selected & {"unknown_owner", "unresolved_user_or_group", "missing_permission_information"}
        self.links = self.selected & {"broken_symbolic_links", "unavailable_link_target", "link_loop"}
        self.resolve = lru_cache(maxsize=256)(self._resolve)

    def diagnostic(self, path, kind, operation, exc, attempt=1, outcome="failed"):
        from .model import utc_now

        self.consume("diagnostic", [path, kind, getattr(exc, "operation", operation), getattr(exc, "errno", None),
                                    getattr(exc, "winerror", None), self.classify(exc), attempt, outcome,
                                    utc_now().isoformat(), bool(getattr(exc, "replaced", False))])

    def _birth(self, path, st, parent_fd, name):
        if self.statx is None:
            return None, "unsupported"
        # Never re-open a traversed POSIX ancestor by name. Root is lstat'ed
        # outside a parent; directory opens still validate that identity.
        if parent_fd is None and path != ".":
            return None, "unknown"
        value = _Statx()
        base = os.fsencode(self.request.root if path == "." else name)
        self.native_calls += 1
        if self.statx(-100 if parent_fd is None else parent_fd, base, 0x900, 0xFFF, ctypes.byref(value)):
            code = ctypes.get_errno()
            if code in (errno.ENOSYS, errno.ENOTSUP, errno.EINVAL):
                return None, "unsupported"
            self.diagnostic(path, "entry", "statx birth time", OSError(code, os.strerror(code)), outcome="optional observation unavailable")
            return None, "unknown"
        device = os.makedev(value.dev_major, value.dev_minor)
        if not value.mask & 0x100 or (value.inode, device) != (st.st_ino, st.st_dev):
            from .engine import directory_changed

            self.diagnostic(path, "entry", "statx identity validation", directory_changed("Observed entry identity changed"))
            return None, "unknown"
        if not value.mask & 0x800:
            return None, "unsupported"
        return _ns(value.btime.seconds * 10**9 + value.btime.nanos)

    def _resolve(self, kind, key):
        from .permissions import resolve_identifier
        from .windows_security import account_name, smb_server

        try:
            name = account_name(key, smb_server(self.request.root)) if os.name == "nt" else resolve_identifier(kind, key)
        except KeyError:
            return False
        except OSError:
            return None
        return bool(name)

    def _permissions(self, path, st, kind):
        if not self.ownership or kind not in ("file", "directory"):
            return None, None, "not checked", None
        absolute = os.path.join(self.request.root, path.replace("/", os.sep))
        owner = group = None
        status = "unknown"
        if st is not None:
            if os.name == "nt":
                from .windows_security import security_descriptor

                try:
                    descriptor = security_descriptor(absolute, "missing_permission_information" in self.selected)
                except (OSError, ValueError) as exc:
                    self.diagnostic(path, kind, "native security descriptor", exc, outcome="optional observation unavailable")
                    descriptor = getattr(exc, "partial_descriptor", {})
                owner, group = descriptor.get("owner"), descriptor.get("group")
                if descriptor.get("dacl"):
                    status = "available"
            else:
                owner, group = getattr(st, "st_uid", None), getattr(st, "st_gid", None)
                status = "available" if type(getattr(st, "st_mode", None)) is int else "unknown"
        unresolved = None
        if "unresolved_user_or_group" in self.selected:
            states = [self.resolve(name, key) if key is not None else None for name, key in (("user", owner), ("group", group))]
            unresolved = True if False in states else None if None in states else False
        return owner, group, status, unresolved

    def observe(self, path, st, kind, parent_fd=None, name=None):
        stamps = {}
        for field, attr in zip(TIMESTAMPS, ("st_mtime_ns", "st_birthtime_ns", "st_atime_ns", "st_ctime_ns")):
            value = getattr(st, attr, None)
            if st is not None and field == "created" and value is None:
                stamps[field] = self._birth(path, st, parent_fd, name)
            elif st is not None and field == "changed" and os.name != "posix":
                stamps[field] = None, "unsupported"
            else:
                stamps[field] = _ns(value)
        size = getattr(st, "st_size", None) if kind == "file" else None
        size = size if type(size) is int and 0 <= size <= _MAX_NS else None
        target, link = None, None
        if self.links and kind == "link":
            if not stat.S_ISLNK(st.st_mode) or os.name == "nt" and getattr(st, "st_reparse_tag", 0) not in (0xA000000C,):
                link = "unsupported"
            else:
                try:
                    if parent_fd is not None and os.readlink in os.supports_dir_fd:
                        target = os.readlink(name, dir_fd=parent_fd)
                    elif os.name == "nt":
                        target = os.readlink(os.path.join(self.request.root, path.replace("/", os.sep)))
                    link = "observed" if target is not None else "unknown"
                except OSError as exc:
                    self.diagnostic(path, kind, "readlink", exc, outcome="optional observation unavailable")
                    link = "access denied" if isinstance(exc, PermissionError) else "unknown"
        owner, group, permissions, unresolved = self._permissions(path, st, kind)
        row = dict(path=path, kind=kind, size=size, stamps=stamps, owner=owner, group=group,
                   permissions=permissions, unresolved=unresolved, link=link, target=target,
                   metadata="available" if st is not None else "unknown")
        if kind == "directory":
            return row
        self.consume("object", row)
        return None

    def directory(self, row, frame):
        partial = not frame.complete or bool(frame.search_excluded)
        row.update(
            size=frame.logical_bytes if not partial and not frame.search_missing_size else None,
            observed_size=frame.logical_bytes if frame.measured else None,
            coverage="partial" if partial else "complete",
            direct_complete=frame.enumerated and frame.direct_complete and not frame.direct_file_error and not frame.search_direct_excluded,
            empty=(frame.entries == 0) if frame.enumerated else False if frame.entries else None,
            errors=frame.errors,
            excluded=frame.search_excluded,
        )
        self.consume("object", row)
