"""Read the current user's Linux VFS block quota on a selected filesystem."""

import ctypes
import errno
import os
import platform
import sys


class Dqblk(ctypes.Structure):
    _fields_ = [
        (name, ctypes.c_uint64)
        for name in ("bhard", "bsoft", "curspace", "ihard", "isoft", "curinodes", "btime", "itime")
    ] + [("valid", ctypes.c_uint32)]


def quota_record(data):
    hard = data.bhard * 1024 if data.valid & 1 and data.bhard else None
    soft = data.bsoft * 1024 if data.valid & 1 and data.bsoft else None
    used = data.curspace if data.valid & 2 else None
    return {
        "status": "AVAILABLE",
        "hard_bytes": hard,
        "soft_bytes": soft,
        "used_bytes": used,
        "hard_headroom_bytes": max(0, hard - used) if hard and used is not None else None,
        "hard_percent": used / hard * 100 if hard and used is not None else None,
    }


def filesystem_quota(root):
    result = {"source": "Linux VFS user quota", "scope": "current effective user on root filesystem"}
    if (
        not sys.platform.startswith("linux")
        or platform.machine().lower() not in {"x86_64", "aarch64"}
        or ctypes.sizeof(ctypes.c_void_p) != 8
    ):
        return {**result, "status": "UNSUPPORTED"}
    # Linux UAPI (asm-generic and x86_64): quotactl_fd, QCMD(Q_GETQUOTA, USRQUOTA).
    # Q_GETQUOTA for one's own UID is read-only and does not need quota administration.
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_long, ctypes.c_long, ctypes.POINTER(Dqblk)]
    try:
        fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            data = Dqblk()
            rc = syscall(443, fd, 0x80000700, os.geteuid(), ctypes.byref(data))
        finally:
            os.close(fd)
    except OSError:
        return {**result, "status": "UNAVAILABLE"}
    if rc == -1:
        err = ctypes.get_errno()
        return {
            **result,
            "status": {
                errno.EPERM: "ACCESS_DENIED",
                errno.EACCES: "ACCESS_DENIED",
                errno.ESRCH: "NO_ACTIVE_QUOTA",
                errno.ENOSYS: "UNSUPPORTED",
                errno.EOPNOTSUPP: "UNSUPPORTED",
            }.get(err, "UNAVAILABLE"),
        }
    return {**result, **quota_record(data)}
