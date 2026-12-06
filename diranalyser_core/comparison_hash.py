"""Read-only, descriptor-anchored file verification for supported sources."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
import time

from .engine import NativeFS, ns
from .policy import mount_view

MAX_BYTES = 4 << 30
MAX_SECONDS = 120
CHUNK = 1 << 20
LOCAL_TYPES = {"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay", "zfs"}


def supported():
    return sys.platform.startswith("linux") and NativeFS.anchored and hasattr(os, "O_PATH")


def version(st):
    return st.st_size, ns(st, "st_mtime_ns"), st.st_dev, st.st_ino, ns(st, "st_ctime_ns")


class Verifier:
    def __init__(self, request, evidence, checkpoint, progress):
        self.root = Path(request.root)
        self.checkpoint = checkpoint
        self.progress = progress
        self.deadline = time.monotonic() + MAX_SECONDS
        self.bytes = self.files = 0
        self.next_progress = 0.0
        self.cache = evidence["digests"]
        self.digests = {}
        self.directories = {row[0]: tuple(row[2:]) for row in evidence["directories"]}
        self.boundaries = set()
        self.available = False
        if supported() and evidence["access"] == "local":
            try:
                mount, boundaries = mount_view([self.root], descendants=True)
                self.available = bool(mount[0] and mount[0][2] in LOCAL_TYPES)
                self.boundaries = boundaries
            except (OSError, ValueError):
                pass

    @staticmethod
    def open_directory(stack, name, parent=None):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, fd)
        return fd

    @staticmethod
    def mount_id(fd):
        with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
            for line in stream:
                if line.startswith(b"mnt_id:"):
                    return int(line.split()[1])
        raise OSError("Mount identity unavailable")

    def parent(self, stack, filename):
        fd = self.open_directory(stack, self.root.anchor)
        for part in self.root.parts[1:]:
            fd = self.open_directory(stack, part, fd)
        root = os.fstat(fd)
        if self.directories.get(".") != (root.st_dev, root.st_ino) or not root.st_ino:
            raise OSError("Comparison source changed")
        mount = self.mount_id(fd)
        rel = []
        for part in filename.split("/")[:-1]:
            rel.append(part)
            path = "/".join(rel)
            if path in self.boundaries:
                raise OSError("File crosses a mount boundary")
            fd = self.open_directory(stack, part, fd)
            item = os.fstat(fd)
            if (item.st_dev != root.st_dev or self.mount_id(fd) != mount
                    or self.directories.get(path) != (item.st_dev, item.st_ino)):
                raise OSError("Comparison directory changed")
        return fd, mount

    def __call__(self, index, row):
        filename, size, modified, _, dev, ino, changed = row
        if (not self.available or not ino or modified is None or changed is None
                or time.monotonic() >= self.deadline
                or any(part in ("", ".", "..") for part in filename.split("/"))):
            return None
        expected = size, modified, dev, ino, changed
        name = filename.rsplit("/", 1)[-1]
        try:
            with ExitStack() as stack:
                parent, mount = self.parent(stack, filename)
                # O_PATH validates the object without opening a replaced device for I/O.
                probe = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
                stack.callback(os.close, probe)
                before = os.fstat(probe)
                if (not stat.S_ISREG(before.st_mode) or version(before) != expected
                        or self.mount_id(probe) != mount):
                    return None
                checksum = self.digests.get(expected) or self.cache.get(str(index))
                if checksum is None:
                    if size > MAX_BYTES - self.bytes:
                        return None
                    fd = os.open(f"/proc/self/fd/{probe}", os.O_RDONLY | os.O_NONBLOCK)
                    stack.callback(os.close, fd)
                    if version(os.fstat(fd)) != expected:
                        return None
                    checksum = self.read(fd, size)
                    if checksum is None:
                        return None
                if version(os.fstat(probe)) != expected:
                    return None
                with ExitStack() as fresh:
                    live_parent, live_mount = self.parent(fresh, filename)
                    live = os.stat(name, dir_fd=live_parent, follow_symlinks=False)
                    if not stat.S_ISREG(live.st_mode) or version(live) != expected or live_mount != mount:
                        return None
                self.files += 1
                self.digests[expected] = checksum
                self.update()
                return checksum
        except (OSError, ValueError, OverflowError):
            return None

    def read(self, fd, size):
        digest, received = sha256(), 0
        while True:
            self.checkpoint()
            if time.monotonic() >= self.deadline:
                return None
            chunk = os.read(fd, min(CHUNK, size - received + 1))
            if not chunk:
                break
            self.bytes += len(chunk)
            received += len(chunk)
            if received > size:
                return None
            digest.update(chunk)
            self.update()
        return digest.hexdigest() if received == size else None

    def update(self):
        now = time.monotonic()
        if now >= self.next_progress:
            self.progress(dict(comparison_phase="Verifying SHA-256", comparison_files=self.files,
                               comparison_bytes=self.bytes))
            self.next_progress = now + 0.25
