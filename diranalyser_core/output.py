"""Portable export names, destination selection and public failure messages."""

import errno
import os
import re
import unicodedata
from pathlib import Path

from .policy import check_output


def output_directory(settings, override=None):
    return Path(override or settings.values["output_directory"] or settings.startup_cwd)


def validate_directory(directory, roots, policy):
    directory = Path(directory).resolve(strict=True)
    if not directory.is_dir():
        raise NotADirectoryError
    check_output(directory / ".diranalyser-destination-check", roots, artifact_policy=policy)
    policy.destination(directory)
    if not os.access(directory, os.W_OK | os.X_OK):
        raise PermissionError
    return directory


def publication_risk(directory):
    directory = Path(directory).resolve()
    if directory.is_relative_to(Path(__file__).resolve().parent.parent):
        return True
    for parent in (directory, *directory.parents):
        marker = parent / ".git"
        if (
            marker.is_file()
            or (marker / "HEAD").exists()
            or parent.name.casefold().startswith(
                ("onedrive", "dropbox", "google drive", "icloud drive", "nextcloud")
            )
        ):
            return True
    return any(
        directory.is_relative_to(Path(value).resolve())
        for key in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")
        if (value := os.environ.get(key))
    )


def component(text):
    normalized = unicodedata.normalize("NFC", str(text))
    name = "".join("-" if c in '<>:"/\\|?*' or not c.isprintable() else c for c in normalized)
    name = name.strip(" .")
    if re.fullmatch(r"(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])(?:\..*)?", name, re.I):
        name = "_" + name
    return name


def report_extension(fmt, delimiter):
    if fmt == "evidence":
        return ""
    if fmt == "csv" and delimiter == "\t":
        return ".tsv"
    return ".pdf" if fmt == "chart-pdf" else "." + fmt


def filename(
    directory, root, profile, extension, preferences, identified, moment, reserved=(), *, planned=False
):
    private = identified and profile != "performance"
    parts = []
    if preferences["include_program"]:
        parts.append("diranalyser")
    # Reserve space for the type, timestamp, collision suffix and file extension.
    name_limit = 76 if preferences["include_source"] and preferences["custom_stem"] else 152

    def bounded_part(value):
        return component(value).encode("utf-8")[:name_limit].decode("utf-8", "ignore").rstrip(" .")

    if private and preferences["custom_stem"]:
        parts.append(bounded_part(preferences["custom_stem"]))
    if private and preferences["include_source"]:
        parts.append(bounded_part(Path(root).name))
    if preferences["include_type"] or profile == "performance":
        parts.append(profile)
    if preferences["include_datetime"]:
        parts.append(moment.astimezone().strftime(preferences["datetime_format"]))
    stem = component("-".join(filter(None, parts))) or "report"
    stem = component(stem.encode("utf-8")[:210].decode("utf-8", "ignore")) or "report"
    for count in range(1, 100001):
        suffix = "" if count == 1 else "-" + str(count)
        path = Path(directory) / (stem + suffix + extension)
        if path not in reserved and (planned or not os.path.lexists(path)):
            return path
    raise FileExistsError


def publish_file(source, dest):
    """Publish recorded bytes exclusively, retaining their native object identity."""
    if os.name == "nt":
        os.rename(source, dest)
        return
    try:
        os.link(source, dest)
    except OSError as exc:
        import sys

        if not sys.platform.startswith("linux") or exc.errno not in (
            errno.EPERM,
            errno.EOPNOTSUPP,
            errno.ENOSYS,
        ):
            raise
        # Some FAT and network mounts support exclusive rename but not hard links.
        import ctypes

        rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
        if rename is None:
            raise
        if rename(-100, os.fsencode(source), -100, os.fsencode(dest), 1) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))


def friendly_error(exc):
    """Return actionable messages without rendering OS paths or arbitrary exception text."""
    from .report_dependencies import ReportDependencyError

    if isinstance(exc, ReportDependencyError):
        return str(exc)
    message = str(exc).lower()
    code = getattr(exc, "errno", None)
    win = getattr(exc, "winerror", None)
    if "verification failed" in message or "integrity check failed" in message:
        return "Evidence verification failed. Review the manifest and original artifacts."
    if "original listing" in message:
        return "The original listing is unavailable or has changed. Restore the original or disable listing inclusion and retry."
    if "policy" in message or "restricted" in message:
        return "The active policy restricts this operation. Choose a permitted option or destination."
    if "scope" in message and ("inside" in message or "alias" in message):
        return "Output is inside the scanned tree. Choose a directory outside every source."
    if isinstance(exc, FileExistsError) or "new output filename" in message:
        return "An output with that name already exists. Choose another name and retry."
    if isinstance(exc, FileNotFoundError):
        return "The directory could not be found. Select an existing directory."
    if isinstance(exc, NotADirectoryError):
        return "The destination is not a directory. Browse to an existing output directory."
    if code in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)) or "budget" in message:
        return "There is insufficient storage or output allowance. Free space or choose another destination."
    if win in (86, 1219, 1326) or "authentication" in message:
        return "Authentication failed. Reconnect using an authorized operating system session and retry."
    if win in (53, 67, 1231) or code in (
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ETIMEDOUT,
        errno.ECONNRESET,
    ):
        return "The network location is unavailable. Check the connection and retry."
    if isinstance(exc, PermissionError) or code == errno.EROFS:
        return "Access denied. Choose a writable directory or check your operating system permissions."
    if isinstance(exc, ImportError) or "dependenc" in message or "unavailable renderer" in message:
        return "A required component is unavailable. Run doctor or choose another export format."
    if isinstance(exc, InterruptedError):
        return "Export cancelled. You can retry from the current observation."
    if "xlsx table exceeds" in message or "xlsx cell exceeds" in message:
        return "The selection exceeds an Excel row or cell limit. Choose CSV, TSV or JSON."
    if isinstance(exc, ValueError):
        return (
            "The selection is invalid or unavailable. Check the options and choose a valid destination."
        )
    return (
        "The operation could not be completed. Check the destination and retry. Technical category: "
        + type(exc).__name__
    )


def scan_issue(reasons):
    if {"AUTHENTICATION_FAILED", "SESSION_CONFLICT"} & reasons.keys():
        return "Authentication failed. Reconnect using an authorized operating system session."
    if {
        "NETWORK_PATH_UNAVAILABLE",
        "MISSING_SHARE",
        "NETWORK_UNREACHABLE",
        "HOST_UNREACHABLE",
        "TIMEOUT",
    } & reasons.keys():
        return "A network location was unavailable. Check the connection and share permissions."
    if "INSUFFICIENT_STORAGE" in reasons:
        return "The output volume is full. Free space or choose another directory and retry."
    if "ACCESS_DENIED" in reasons:
        return "Access denied for part of the source. Check access rights and review coverage."
    if "DISAPPEARED" in reasons:
        return "A source path could not be found. Check the directory and review coverage."
    return "Some observations are unavailable. Review Findings for coverage details."
