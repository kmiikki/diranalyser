"""Descriptor-based checksum access on local Linux and coherent network mounts."""

from contextlib import ExitStack
import ctypes
import errno
from functools import lru_cache, partial
import os
from pathlib import Path
import stat
from struct import unpack_from
import sys

from .comparison_hash import Changed, Unavailable, Version
from .engine import NativeFS, ns

LOCAL_TYPES = {"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay", "zfs", "f2fs"}
SMB_TYPES = {"cifs", "smb3"}
NFS_TYPES = {"nfs", "nfs4"}
BAD_SMB_ATTRIBUTES = 0x40 | 0x400 | 0x1000 | 0x40000 | 0x400000
STATX_REQUIRED = 0x001 | 0x002 | 0x040 | 0x080 | 0x100 | 0x200


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        for line in stream:
            if line.startswith(b"mnt_id:"):
                return int(line.split()[1])
    raise Unavailable("Mount identity unavailable")


def mount_options(identity):
    with open("/proc/self/mountinfo", "rb") as stream:
        for line in stream:
            head, _, tail = line.partition(b" - ")
            fields, filesystem = head.split(), tail.split()
            if len(fields) >= 6 and len(filesystem) >= 3 and fields[0] == identity:
                return filesystem[0].decode("ascii"), set(filesystem[2].decode("ascii").split(","))
    raise Unavailable("Mount capabilities unavailable")


def provider_kind(filesystem, options):
    if filesystem in LOCAL_TYPES:
        return "Local Linux", False
    if filesystem in SMB_TYPES and "serverino" in options and not (
        {"noserverino", "cache=loose", "cache=singleclient", "vers=1.0", "vers=1"} & options
    ):
        fresh_names = "actimeo=0" in options or {"acdirmax=0", "acregmax=0"} <= options
        if fresh_names and options & {"cache=strict", "cache=none"}:
            return "Linux SMB/CIFS", True
        raise Unavailable("SMB requires strict or disabled data caching and disabled attribute caching")
    if filesystem in NFS_TYPES and "lookupcache=none" in options and "nocto" not in options:
        return "Linux NFS", True
    if filesystem in NFS_TYPES:
        raise Unavailable("NFS requires server-validated lookups and close-to-open consistency")
    raise Unavailable("The mount does not expose a supported identity and cache configuration")


@lru_cache(maxsize=1)
def statx():
    call = getattr(ctypes.CDLL(None, use_errno=True), "statx", None)
    if call is None:
        raise Unavailable("Fresh network metadata queries are unavailable")
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    call.restype = ctypes.c_int
    return call


def fresh_version(fd):
    data = ctypes.create_string_buffer(256)
    if statx()(fd, b"", 0x1000 | 0x2000, STATX_REQUIRED, data):
        number = ctypes.get_errno()
        if number in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            raise Unavailable("The provider cannot synchronize file metadata")
        raise OSError(number, os.strerror(number))
    mask = unpack_from("=I", data, 0)[0]
    if mask & STATX_REQUIRED != STATX_REQUIRED:
        raise Unavailable("The provider does not expose required file metadata")
    mode = unpack_from("=H", data, 28)[0]
    ino, size = unpack_from("=QQ", data, 32)
    changed, changed_ns = unpack_from("=qI", data, 96)
    modified, modified_ns = unpack_from("=qI", data, 112)
    major, minor = unpack_from("=II", data, 136)
    if not stat.S_ISREG(mode):
        raise Changed
    if not ino or not (changed or changed_ns):
        raise Unavailable("The provider does not expose file identity and change time")
    return Version((os.makedev(major, minor), ino), size, modified * 10**9 + modified_ns,
                   changed * 10**9 + changed_ns)


class LinuxSource:
    def __init__(self, root, evidence):
        if not NativeFS.anchored or not hasattr(os, "O_PATH"):
            raise Unavailable("Descriptor-anchored file access is unavailable")
        self.root = Path(root)
        self.directories = {row[0]: tuple(row[2:]) for row in evidence["directories"]}
        with ExitStack() as stack:
            source = self.root_handle(stack)
            self.mount = mount_id(source)
            filesystem, options = mount_options(str(self.mount).encode("ascii"))
        self.provider, self.network = provider_kind(filesystem, options)
        self.smb = filesystem in SMB_TYPES
        if self.network:
            statx()

    @staticmethod
    def open_directory(stack, name, parent=None):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        return fd

    def root_handle(self, stack):
        fd = self.open_directory(stack, self.root.anchor)
        for part in self.root.parts[1:]:
            fd = self.open_directory(stack, part, fd)
        root = os.fstat(fd)
        expected = self.directories.get(".")
        if not expected or not root.st_ino:
            raise Unavailable("The source directory has no reliable identity")
        if expected != (root.st_dev, root.st_ino):
            raise Changed
        return fd

    def parent(self, stack, filename):
        fd = self.root_handle(stack)
        if mount_id(fd) != self.mount:
            raise Changed
        prefix = []
        for part in filename.split("/")[:-1]:
            prefix.append(part)
            fd = self.open_directory(stack, part, fd)
            item = os.fstat(fd)
            if (mount_id(fd) != self.mount
                    or self.directories.get("/".join(prefix)) != (item.st_dev, item.st_ino)):
                raise Changed
        return fd

    def probe(self, stack, filename):
        fd = os.open(filename.rsplit("/", 1)[-1], os.O_PATH | os.O_NOFOLLOW,
                     dir_fd=self.parent(stack, filename))
        stack.callback(os.close, fd)
        return fd

    def current(self, fd):
        if mount_id(fd) != self.mount:
            raise Changed
        if self.network:
            version = fresh_version(fd)
        else:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise Changed
            version = Version((info.st_dev, info.st_ino), info.st_size, ns(info, "st_mtime_ns"),
                              ns(info, "st_ctime_ns"), ns(info, "st_birthtime_ns"))
        if self.smb:
            try:
                value = os.getxattr(f"/proc/self/fd/{fd}", "user.cifs.dosattrib")
            except OSError as exc:
                if exc.errno in (errno.ENODATA, errno.EOPNOTSUPP):
                    raise Unavailable("The SMB mount does not expose offline and reparse attributes") from exc
                raise
            if len(value) != 4 or int.from_bytes(value, sys.byteorder) & BAD_SMB_ATTRIBUTES:
                raise Unavailable("SMB object attributes prevent content access")
        return version

    def open(self, stack, row):
        filename, size, modified, created, dev, ino, changed = row
        if not ino or modified is None or changed is None:
            raise Unavailable("The observation has no stable file identity or timestamps")
        fd = self.probe(stack, filename)
        before = self.current(fd)
        if ((before.identity, before.size, before.modified, before.changed) != ((dev, ino), size, modified, changed)
                or before.created is not None and created is not None and before.created != created):
            raise Changed
        return LinuxCandidate(self, filename, fd, before)


class LinuxCandidate:
    def __init__(self, source, filename, fd, before):
        self.source, self.filename, self.fd, self.before = source, filename, fd, before

    def reader(self, stack):
        # The O_PATH handle identifies the regular file before any open for data.
        fd = os.open(f"/proc/self/fd/{self.fd}", os.O_RDONLY | os.O_NONBLOCK)
        stack.callback(os.close, fd)
        if self.source.current(fd) != self.before:
            raise Changed
        return partial(os.read, fd)

    def recheck(self):
        if self.source.current(self.fd) != self.before:
            raise Changed
        with ExitStack() as fresh:
            if self.source.current(self.source.probe(fresh, self.filename)) != self.before:
                raise Changed
