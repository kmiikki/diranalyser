"""Read a Windows handle-bound security descriptor using the caller's existing token."""

import ctypes as C
import re
import struct
from ctypes import wintypes as W
from functools import lru_cache, partial

P = C.c_void_p
PP = C.POINTER(P)
DWORD = W.DWORD
BOOL = W.BOOL


def _function(lib, name, result, params):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = params, result
    return fn


@lru_cache(maxsize=1)
def _bindings():
    api = C.WinDLL("advapi32", use_last_error=True)
    kernel = C.WinDLL("kernel32", use_last_error=True)
    a = partial(_function, api)
    k = partial(_function, kernel)
    return {
        "open": k("CreateFileW", P, [W.LPCWSTR, DWORD, DWORD, P, DWORD, DWORD, P]),
        "close": k("CloseHandle", BOOL, [P]),
        "free": k("LocalFree", P, [P]),
        "get": a("GetSecurityInfo", DWORD, [P, C.c_int, DWORD, PP, PP, PP, PP, PP]),
        "sid": a("ConvertSidToStringSidW", BOOL, [P, PP]),
        "control": a("GetSecurityDescriptorControl", BOOL, [P, C.POINTER(W.WORD), C.POINTER(DWORD)]),
        "valid_acl": a("IsValidAcl", BOOL, [P]),
        "dacl": a("GetSecurityDescriptorDacl", BOOL, [P, C.POINTER(BOOL), PP, C.POINTER(BOOL)]),
        "tosid": a("ConvertStringSidToSidW", BOOL, [W.LPCWSTR, PP]),
        "lookup": a(
            "LookupAccountSidW",
            BOOL,
            [W.LPCWSTR, P, W.LPWSTR, C.POINTER(DWORD), W.LPWSTR, C.POINTER(DWORD), C.POINTER(C.c_int)],
        ),
    }


def _sid(api, pointer):
    dst = P()
    if not pointer:
        return None
    if not api["sid"](pointer, C.byref(dst)):
        raise C.WinError(C.get_last_error())
    try:
        return C.wstring_at(dst)
    finally:
        api["free"](dst)


def _sid_bytes(raw):
    if len(raw) < 8 or raw[0] != 1 or len(raw) < 8 + 4 * raw[1]:
        raise ValueError("Invalid native SID length")
    authority = int.from_bytes(raw[2:8], "big")
    parts = struct.unpack_from("<" + "I" * raw[1], raw, 8)
    return "-".join(["S", "1", str(authority), *(str(part) for part in parts)])


def decode_dacl(raw):
    """Decode the ordered entries from a bounded copy of an OS-validated ACL."""
    if len(raw) < 8:
        raise ValueError("Truncated native ACL")
    revision, _, size, count, _ = struct.unpack_from("<BBHHH", raw)
    if size != len(raw):
        raise ValueError("Invalid native ACL length")
    rows = []
    offset = 8
    for _ in range(count):
        if offset + 4 > size:
            raise ValueError("Truncated native ACE header")
        tag, flags, length = struct.unpack_from("<BBH", raw, offset)
        if length < 4 or length % 4 or offset + length > size:
            raise ValueError("Invalid native ACE length")
        record = raw[offset : offset + length]
        row = {"type": tag, "flags": flags, "inherited": bool(flags & 0x10)}
        if tag in (0, 1, 5, 6, 9, 10, 11, 12):
            if length < 16:
                raise ValueError("Truncated access ACE")
            row.update(
                mask=struct.unpack_from("<I", record, 4)[0],
                effect="allow" if tag in (0, 5, 9, 11) else "deny",
            )
            sid_at = 8
            if tag in (5, 6, 11, 12):
                object_flags = struct.unpack_from("<I", record, 8)[0]
                sid_at = 12 + 16 * (bool(object_flags & 1) + bool(object_flags & 2))
                row["object_flags"] = object_flags
            row["sid"] = _sid_bytes(record[sid_at:])
        if tag not in (0, 1):
            # Keep object GUIDs, callbacks and unknown forms exactly in their original order.
            row["native_hex"] = record.hex()
        rows.append(row)
        offset += length
    return revision, rows


def security_descriptor(path, include_dacl=True):
    api = _bindings()
    # READ_CONTROL, all share modes, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
    handle = api["open"](path, 0x20000, 7, None, 3, 0x02200000, None)
    if handle == P(-1).value:
        raise C.WinError(C.get_last_error())
    descriptor, owner, group, acl = P(), P(), P(), P()
    flags = 7 if include_dacl else 3
    result = {}
    try:
        err = api["get"](
            handle,
            1,
            flags,
            C.byref(owner),
            C.byref(group),
            C.byref(acl) if include_dacl else None,
            None,
            C.byref(descriptor),
        )
        if err:
            raise C.WinError(err)
        result = dict(
            provider="windows",
            status="AVAILABLE" if include_dacl else "NOT_REQUESTED",
        )
        for field, pointer in (("owner", owner), ("group", group)):
            try:
                result[field] = _sid(api, pointer)
            except OSError as exc:
                result[field] = None
                result.setdefault("_failures", []).append((field + " SID", exc))
        if not include_dacl:
            return result
        present, defaulted = BOOL(), BOOL()
        if not api["dacl"](descriptor, C.byref(present), C.byref(acl), C.byref(defaulted)):
            raise C.WinError(C.get_last_error())
        control, revision = W.WORD(), DWORD()
        if not api["control"](descriptor, C.byref(control), C.byref(revision)):
            raise C.WinError(C.get_last_error())
        # When PRESENT is false, the documented DACL/defaulted output pointers are undefined.
        aces = []
        acl_revision = None
        if not present.value:
            state = "ABSENT"
        elif not acl:
            state = "NULL"
        else:
            if not api["valid_acl"](acl):
                raise ValueError("Invalid native ACL")
            size = C.c_uint16.from_address(acl.value + 2).value
            acl_revision, aces = decode_dacl(C.string_at(acl, size))
            state = "NONEMPTY" if aces else "EMPTY"
        result.update(
            dacl=state,
            aces=aces,
            defaulted=bool(defaulted.value) if present.value else None,
            descriptor_control=control.value,
            descriptor_revision=revision.value,
            acl_revision=acl_revision,
        )
        return result
    except (OSError, ValueError) as exc:
        # Ownership was read from the same handle before DACL decoding failed.
        if result:
            exc.partial_descriptor = result
        raise
    finally:
        if descriptor:
            api["free"](descriptor)
        api["close"](handle)


def smb_server(path):
    """Return the target computer for ordinary and extended UNC share paths."""
    unc = str(path).replace("/", "\\")
    if unc.upper().startswith("\\\\?\\UNC\\"):
        unc = "\\\\" + unc[8:]
    match = re.match(r"^\\\\([^\\]+)\\([^\\]+)(?:\\|$)", unc)
    if not match or match[1] in (".", "?") or ":" in match[1]:
        return None
    return match[1].casefold()


_UNIX_PREFIX = "S-1-5-21-2038298172-1297133386-"


def unix_identity(sid):
    """Recognize only NetApp's documented UNIX permission SID namespace."""
    if not isinstance(sid, str) or not sid.startswith(_UNIX_PREFIX):
        return {}
    suffix = sid[len(_UNIX_PREFIX) :]
    if suffix == "33333":
        return {"unix_kind": "other"}
    match = re.fullmatch(r"(11111|22222)-(0|[1-9][0-9]{0,9})", suffix)
    if not match or int(match[2]) > 0xFFFFFFFF:
        return {}
    return {"unix_kind": "user" if match[1] == "11111" else "group", "unix_id": int(match[2])}


def account_name(sid, system=None):
    api = _bindings()
    ptr = P()
    if not api["tosid"](sid, C.byref(ptr)):
        raise C.WinError(C.get_last_error())
    try:
        name_size, domain_size, use = DWORD(), DWORD(), C.c_int()
        api["lookup"](system, ptr, None, C.byref(name_size), None, C.byref(domain_size), C.byref(use))
        if not name_size.value or name_size.value + domain_size.value > 8192:
            raise C.WinError(C.get_last_error())
        name = C.create_unicode_buffer(name_size.value)
        domain = C.create_unicode_buffer(max(1, domain_size.value))
        if not api["lookup"](
            system, ptr, name, C.byref(name_size), domain, C.byref(domain_size), C.byref(use)
        ):
            raise C.WinError(C.get_last_error())
        return f"{domain.value}\\{name.value}" if domain.value else name.value
    finally:
        api["free"](ptr)


def mounted_volume_name(path):
    """Return the native volume GUID only for a mounted folder recognized by Windows."""
    api = C.WinDLL("kernel32", use_last_error=True).GetVolumeNameForVolumeMountPointW
    api.argtypes = [W.LPCWSTR, W.LPWSTR, W.DWORD]
    api.restype = W.BOOL
    name = C.create_unicode_buffer(64)
    if api(str(path).rstrip("\\/") + "\\", name, len(name)):
        return name.value.casefold()
    return None
