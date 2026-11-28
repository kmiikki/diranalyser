"""Application policy, literal rendering and local output checks."""

import json
import os
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, fields
from hashlib import sha256
from pathlib import Path


@dataclass(frozen=True)
class Policy:
    aggregates: bool = True
    identifiers: bool = False
    inventory: bool = False
    history: bool = False
    identity: bool = False
    acl: bool = True
    file_findings: bool = True

    @classmethod
    def personal(cls):
        return cls(True, True, True, True, True, True, True)

    def as_dict(self):
        return {"schema_version": 1, **asdict(self)}

    @property
    def id(self):
        return sha256(json.dumps(self.as_dict(), sort_keys=True).encode()).hexdigest()

    def intersect(self, other):
        return Policy(**{f.name: getattr(self, f.name) and getattr(other, f.name) for f in fields(self)})


def bounded_json(path, limit=65536):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON field")
            result[key] = value
        return result

    try:
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("JSON input exceeds size limit")
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    except (OSError, UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Cannot read a valid UTF-8 JSON document") from exc


def from_dict(data):
    names = {f.name for f in fields(Policy)}
    if (
        not isinstance(data, dict)
        or type(data.get("schema_version")) is not int
        or data["schema_version"] != 1
        or data.keys() - names - {"schema_version"}
    ):
        raise ValueError("Invalid policy schema")
    values = {k: v for k, v in data.items() if k in names}
    if any(type(v) is not bool for v in values.values()):
        raise ValueError("Policy permissions must be booleans")
    return Policy(**values)


def load_policy(path=None, personal=False):
    requested = (
        from_dict(bounded_json(path))
        if path is not None
        else (Policy.personal() if personal else Policy())
    )
    required = os.environ.get("DIRANALYSER_POLICY")
    if required is not None:
        requested = requested.intersect(from_dict(bounded_json(required)))
    return requested


def literal(value):
    """One-line visible text; the original domain value preserves exact native names."""
    out = []
    for ch in str(value):
        code = ord(ch)
        if 0xDC80 <= code <= 0xDCFF:
            out.append(f"\\x{code - 0xDC00:02x}")
        elif unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            out.append(ascii(ch)[1:-1])
        else:
            out.append(ch)
    return "".join(out)


NETWORK_TYPES = frozenset(
    (
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "smbfs",
        "ceph",
        "afs",
        "9p",
        "fuse.sshfs",
        "fuse.rclone",
        "davfs",
        "glusterfs",
    )
)


def _mount_field(raw):
    return os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), raw))


def mount_view(paths, *, descendants=False):
    """Inspect mount topology only for the requested target paths on Linux.

    For each containing mount retain its device and filesystem-relative path.
    This catches ordinary bind aliases whose lexical paths have no common prefix.
    """
    points = [Path(p) for p in paths]
    selected = [None] * len(points)
    depths = [-1] * len(points)
    children = set()
    if not sys.platform.startswith("linux"):
        return selected, children
    with open("/proc/self/mountinfo", "rb") as entries:
        for line in entries:
            first, _, second = line.partition(b" - ")
            left, right = first.split(), second.split()
            if len(left) < 5 or not right:
                raise ValueError("Cannot verify mount topology")
            at = Path(_mount_field(left[4]))
            for i, p in enumerate(points):
                if p.is_relative_to(at) and len(at.parts) >= depths[i]:
                    depths[i] = len(at.parts)
                    origin = Path(_mount_field(left[3])) / p.relative_to(at)
                    selected[i] = (left[2], origin, os.fsdecode(right[0]))
                elif descendants and i == 0 and at.is_relative_to(p):
                    if len(children) >= 16384:
                        raise ValueError("Mount-boundary budget exceeded")
                    children.add(at.relative_to(p).as_posix())
    return selected, children


def _windows_output_namespace(path):
    """Compare resolved drive/UNC paths even when only one spelling uses an extended prefix."""
    from pathlib import PureWindowsPath

    name = str(path).replace("/", "\\")
    upper = name.upper()
    if upper.startswith("\\\\?\\UNC\\"):
        name = "\\\\" + name[8:]
    elif upper.startswith("\\\\?\\"):
        name = name[4:]
        if not re.match(r"^[A-Za-z]:\\", name):
            raise ValueError("Cannot verify this Windows device namespace for output")
    elif upper.startswith(("\\\\.\\", "\\??\\")):
        raise ValueError("Windows device namespace is unavailable for output")
    normalized = PureWindowsPath(name)
    if not normalized.is_absolute():
        raise ValueError("An absolute Windows path is required for output validation")
    return normalized


LOCAL_FILESYSTEMS = frozenset(
    {
        "ext2",
        "ext3",
        "ext4",
        "btrfs",
        "xfs",
        "zfs",
        "f2fs",
        "jfs",
        "reiserfs",
        "tmpfs",
        "ramfs",
        "vfat",
        "msdos",
        "exfat",
        "ntfs3",
        "ntfs",
        "hfsplus",
        "bcachefs",
        "overlay",
    }
)


def _local_output(path, sources):
    if sys.platform.startswith("linux"):
        entries, _ = mount_view([path, *sources])
        location, *scopes = entries
        if location is None or location[2] not in LOCAL_FILESYSTEMS:
            raise ValueError("Select a verified local output destination")
        for scope in scopes:
            if scope is None:
                raise ValueError("Cannot establish source mount identity")
            if scope[0] == location[0] and location[1].is_relative_to(scope[1]):
                raise ValueError("Output aliases an analysed scope")
    elif os.name == "nt":
        import ctypes
        import ntpath

        target = _windows_output_namespace(path)
        if ntpath.isreserved(str(target)):
            raise ValueError("Reserved Windows output name or alternate stream")
        if any(target.is_relative_to(_windows_output_namespace(scope)) for scope in sources):
            raise ValueError("Output aliases an analysed Windows scope")
        # DRIVE_UNKNOWN, NO_ROOT_DIR and DRIVE_REMOTE cannot authorize local output.
        if ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) not in (2, 3, 6):
            raise ValueError("Select a verified local output drive")


def check_output(destination, roots):
    """Require existing resolved parent outside all declared source scopes."""
    path = Path(destination).absolute()
    if not path.name or path.name in (".", ".."):
        raise ValueError("Specify an output filename")
    if path.is_symlink():
        raise ValueError("Symlink destinations are refused")
    try:
        path = path.parent.resolve(strict=True) / path.name
        sources = [Path(root).resolve(strict=False) for root in roots]
        for resolved in sources:
            if path == resolved or path.is_relative_to(resolved):
                raise ValueError("Output is inside an analysed scope")
        _local_output(path, sources)
    except (RuntimeError, OSError) as exc:
        raise ValueError("Cannot verify destination") from exc
    return path
