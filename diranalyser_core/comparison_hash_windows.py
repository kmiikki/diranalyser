"""Handle-relative checksum access on Windows disk files and compatible SMB shares."""

import ctypes as C
from contextlib import ExitStack
from ctypes import wintypes as W
from functools import lru_cache, partial
from pathlib import PureWindowsPath
import re
from struct import unpack_from

from .comparison_hash import Changed, Unavailable, Version
from .windows_security import _function

P = C.c_void_p
U32 = C.c_uint32
READ_DATA = 0x0001
TRAVERSE = 0x0020
READ_ATTRIBUTES = 0x0080
SYNCHRONIZE = 0x00100000
SHARE_READ = 1
SHARE_WRITE = 2
VALID_DISK = 1
BAD_ATTRIBUTES = 0x0040 | 0x0400 | 0x1000 | 0x40000 | 0x400000
TICKS_TO_UNIX = 116_444_736_000_000_000
# Windows errors for unsupported information classes or provider operations.
UNSUPPORTED_ERRORS = {1, 50, 87, 124}


class UnicodeString(C.Structure):
    _fields_ = [("length", C.c_uint16), ("capacity", C.c_uint16), ("buffer", P)]


class ObjectAttributes(C.Structure):
    _fields_ = [("length", U32), ("parent", P), ("name", C.POINTER(UnicodeString)),
                ("flags", U32), ("descriptor", P), ("qos", P)]


class IoStatus(C.Structure):
    # The first member is a union of NTSTATUS and a pointer.
    _fields_ = [("status", P), ("information", C.c_size_t)]


class BasicInfo(C.Structure):
    _fields_ = [("creation", C.c_int64), ("access", C.c_int64), ("write", C.c_int64),
                ("change", C.c_int64), ("attributes", U32)]


class StandardInfo(C.Structure):
    _fields_ = [("allocation", C.c_int64), ("size", C.c_int64), ("links", U32),
                ("delete_pending", C.c_ubyte), ("directory", C.c_ubyte)]


class IdentityInfo(C.Structure):
    _fields_ = [("serial", C.c_uint64), ("file_id", C.c_ubyte * 16)]


@lru_cache(maxsize=1)
def bindings():
    kernel = C.WinDLL("kernel32", use_last_error=True)
    ntdll = C.WinDLL("ntdll")
    k, n = partial(_function, kernel), partial(_function, ntdll)
    return {
        "anchor": k("CreateFileW", P, [W.LPCWSTR, U32, U32, P, U32, U32, P]),
        "info": k("GetFileInformationByHandleEx", W.BOOL, [P, C.c_int, P, U32]),
        "type": k("GetFileType", U32, [P]),
        "read": k("ReadFile", W.BOOL, [P, P, U32, C.POINTER(U32), P]),
        "close": k("CloseHandle", W.BOOL, [P]),
        "drive": k("GetDriveTypeW", U32, [W.LPCWSTR]),
        "relative": n("NtCreateFile", C.c_int32, [
            C.POINTER(P), U32, C.POINTER(ObjectAttributes), C.POINTER(IoStatus),
            P, U32, U32, U32, U32, P, U32,
        ]),
        "error": n("RtlNtStatusToDosError", U32, [C.c_int32]),
    }


def split_source(root):
    path = PureWindowsPath(root)
    anchor = path.anchor
    extended = "\\\\?\\"
    unc = "\\\\"
    if anchor.upper().startswith(extended + "UNC\\"):
        anchor = unc + anchor[8:]
    elif anchor.startswith(extended):
        anchor = anchor[4:]
    if re.fullmatch(r"[A-Za-z]:\\", anchor):
        return extended + anchor, anchor, path.parts[1:]
    if re.fullmatch(r"\\\\[^\\:]+\\[^\\:]+\\", anchor) and anchor[2] not in ".?":
        return extended + "UNC\\" + anchor[2:], anchor, path.parts[1:]
    raise Unavailable("The source is not an ordinary Windows volume or UNC share")


def timestamp(ticks):
    return (ticks - TICKS_TO_UNIX) * 100 if ticks > 0 else None


def require_smb_protocol(raw):
    version, length, protocol, major = unpack_from("<HHIH", raw)
    if not version or length < 64 or protocol != 0x20000 or major < 2:
        raise Unavailable("The remote handle does not establish SMB 2 or SMB 3 capabilities")
    if unpack_from("<I", raw, 60)[0] & 3:
        raise Unavailable("DFS referrals cannot establish a stable checksum scope")


class WindowsSource:
    def __init__(self, root, evidence):
        self.api = bindings()
        self.anchor, drive, self.source_parts = split_source(root)
        self.network = drive.startswith("\\\\") or self.api["drive"](drive) == 4
        self.provider = "Windows SMB/UNC" if self.network else "Local Windows"
        self.directories = {row[0]: tuple(row[2:]) for row in evidence["directories"]}
        if not self.directories.get(".", (0, 0))[1]:
            raise Unavailable("The Windows scan did not establish the source identity")

    def get_info(self, handle, kind, output):
        if not self.api["info"](handle, kind, C.byref(output), C.sizeof(output)):
            code = C.get_last_error()
            if code in UNSUPPORTED_ERRORS:
                raise Unavailable("The Windows provider does not expose required handle information")
            raise C.WinError(code)
        return output

    def disk_identity(self, handle, directory):
        if self.api["type"](handle) != VALID_DISK:
            raise Unavailable("The object is not backed by a Windows disk file")
        basic = self.get_info(handle, 0, BasicInfo())
        if basic.attributes & BAD_ATTRIBUTES:
            raise Unavailable("Reparse and offline objects are excluded from verification")
        standard = self.get_info(handle, 1, StandardInfo())
        if bool(standard.directory) != directory or standard.delete_pending:
            raise Changed
        info = self.get_info(handle, 18, IdentityInfo())
        file_id = int.from_bytes(info.file_id, "little")
        if not file_id or not info.serial:
            raise Unavailable("The Windows provider did not return a reliable file ID")
        return (int(info.serial), file_id), basic, standard

    def file_version(self, handle):
        identity, basic, standard = self.disk_identity(handle, False)
        if basic.change <= 0 or basic.write <= 0 or standard.size < 0:
            raise Unavailable("The Windows provider did not return file change information")
        if self.network:
            require_smb_protocol(self.get_info(handle, 13, C.create_string_buffer(256)))
        return Version(identity, standard.size, timestamp(basic.write), timestamp(basic.change),
                       timestamp(basic.creation))

    def relative(self, stack, parent, part, *, directory=False, read=False):
        if part in ("", ".", "..") or any(char in part for char in "\\/:\0"):
            raise Unavailable("Invalid native path component")
        raw = part.encode("utf-16-le", errors="surrogatepass")
        if len(raw) > 65532:
            raise Unavailable("The path component exceeds the native string limit")
        buffer = C.create_string_buffer(raw, len(raw) + 2)
        name = UnicodeString(len(raw), len(raw) + 2, C.cast(buffer, P))
        # OBJ_DONT_REPARSE plus a single component and FILE_OPEN_REPARSE_POINT
        # keeps resolution bound to the validated parent handle.
        obj = ObjectAttributes(C.sizeof(ObjectAttributes), parent, C.pointer(name), 0x1040, None, None)
        handle = P()
        access = READ_ATTRIBUTES | SYNCHRONIZE
        if directory or read:
            access |= TRAVERSE if directory else READ_DATA
        options = 0x00200000 | 0x20 | (0x01 if directory else 0x40)
        status = self.api["relative"](C.byref(handle), access, C.byref(obj), C.byref(IoStatus()),
                                      None, 0, SHARE_READ if read else SHARE_READ | SHARE_WRITE,
                                      1, options, None, 0)
        if status < 0:
            code = self.api["error"](status)
            if status & 0xFFFFFFFF == 0xC000050B or code in UNSUPPORTED_ERRORS:
                raise Unavailable("A provider cannot open this component without following reparses")
            raise C.WinError(code)
        stack.callback(self.api["close"], handle)
        return handle

    def parent(self, stack, filename):
        flags = 0x02000000 | 0x00200000  # Directory-capable and open-reparse-point.
        handle = self.api["anchor"](self.anchor, READ_ATTRIBUTES | TRAVERSE,
                                    SHARE_READ | SHARE_WRITE, None, 3, flags, None)
        if handle in (None, P(-1).value):
            raise C.WinError(C.get_last_error())
        stack.callback(self.api["close"], handle)
        self.disk_identity(handle, True)
        for part in self.source_parts:
            handle = self.relative(stack, handle, part, directory=True)
            self.disk_identity(handle, True)
        root, _, _ = self.disk_identity(handle, True)
        if self.directories["."] != root:
            raise Changed
        prefix = []
        for part in filename.split("/")[:-1]:
            prefix.append(part)
            expected = self.directories.get("/".join(prefix))
            if expected is None:
                raise Unavailable("The parent directory is absent from the observation")
            handle = self.relative(stack, handle, part, directory=True)
            actual, _, _ = self.disk_identity(handle, True)
            if actual[0] != root[0] or expected[1] and expected != actual:
                raise Changed
        return handle, root[0]

    def open(self, stack, row):
        filename, size, modified, created, dev, ino, _ = row
        if modified is None:
            raise Unavailable("The observation did not retain the modification timestamp")
        parent, volume = self.parent(stack, filename)
        name = filename.rsplit("/", 1)[-1]
        probe = self.relative(stack, parent, name)
        before = self.file_version(probe)
        if (before.identity[0] != volume or ino and before.identity != (dev, ino)
                or size != before.size or modified != before.modified
                or created is not None and created != before.created):
            raise Changed
        # Keep a share-read-only data handle across verification and cache validation.
        handle = self.relative(stack, parent, name, read=True)
        if self.file_version(handle) != before:
            raise Changed
        return WindowsCandidate(self, filename, handle, before)


class WindowsCandidate:
    def __init__(self, source, filename, handle, before):
        self.source, self.filename, self.handle, self.before = source, filename, handle, before

    def reader(self, stack):
        def read(size):
            buffer, count = C.create_string_buffer(size), U32()
            if not self.source.api["read"](self.handle, buffer, size, C.byref(count), None):
                error = C.get_last_error()
                if error == 38:  # ERROR_HANDLE_EOF
                    return b""
                raise C.WinError(error)
            return C.string_at(buffer, count.value)
        return read

    def recheck(self):
        if self.source.file_version(self.handle) != self.before:
            raise Changed
        with ExitStack() as stack:
            parent, volume = self.source.parent(stack, self.filename)
            handle = self.source.relative(stack, parent, self.filename.rsplit("/", 1)[-1])
            if volume != self.before.identity[0] or self.source.file_version(handle) != self.before:
                raise Changed
