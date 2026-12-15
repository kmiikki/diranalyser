"""Versioned, portable preferences. Output paths require an explicit save and policy permission."""

import errno
import json
import os
import tempfile
from hashlib import sha256
from pathlib import Path

from .policy import OutputScopeConflict, check_output
from .permission_selection import LIMITS, SCOPES

DEFAULTS = dict(
    profile="quick",
    analysis_scope="first-level",
    search_view="tree",
    resolve_os_names=True,
    permission_columns={},
    permission_scope="directories",
    permission_minimum="0",
    permission_size_unit="B",
    **{key: spec[0] for key, spec in LIMITS.items()},
    aggregation_depth=2,
    size_unit="auto",
    size_system="SI",
    show_grid=True,
    compact_layout=True,
    largest_files=0,
    delimiter=",",
    extended_listing=False,
    bundle_subfolder=True,
    bundle_source=True,
    bundle_listing=True,
    open_bundle=False,
    manual_quota=0,
    rate_limit=0,
    output_directory="",
    report_profile="executive",
    output_format="pdf",
    automatic_filename=True,
    include_program=True,
    include_source=True,
    include_type=True,
    include_datetime=True,
    datetime_format="%Y%m%d-%H%M%S",
    custom_stem="",
    pseudonymise=False,
    encoding="utf-8",
    compression=False,
    exact_csv=False,
)
OPTIONS = {
    "analysis_scope": {"first-level", "normal"},
    "search_view": {"flat", "tree", "summary", "anomalies"},
    "permission_scope": set(SCOPES),
    "report_profile": {"executive", "standard", "technical", "performance"},
    "output_format": {"pdf", "json", "html", "csv", "xlsx", "png", "svg", "chart-pdf", "evidence"},
    "datetime_format": {"%Y%m%d-%H%M%S", "%Y-%m-%d_%H-%M-%S", "%Y%m%d"},
    "encoding": {"utf-8", "utf-8-sig"},
    "profile": {"quick", "inactivity", "detailed", "lifecycle"},
    "size_unit": {"auto", "B", "kB", "MB", "GB", "TB", "PB", "KiB", "MiB", "GiB", "TiB", "PiB"},
    "size_system": {"SI", "IEC"},
}
RANGES = {
    "aggregation_depth": (1, 128),
    "largest_files": (0, 1000),
    "rate_limit": (0, 10000000),
    **{key: (low, high) for key, (_, low, high) in LIMITS.items()},
}


def valid_delimiter(value):
    return (
        isinstance(value, str)
        and len(value) == 1
        and (
            value == "\t"
            or (value.isprintable() and not value.isalnum() and not value.isspace() and value != '"')
        )
    )


def listing_extension(values):
    return (".tsv" if values["delimiter"] == "\t" else ".csv") + (".gz" if values["compression"] else "")


def validate(values):
    if not isinstance(values, dict) or values.keys() - DEFAULTS.keys():
        raise ValueError("Unrecognized preference fields")
    for key, value in values.items():
        if type(value) is not type(DEFAULTS[key]):
            raise ValueError(f"Invalid {key} preference type")
        if key == "output_directory" and value and (not Path(value).is_absolute() or len(value) > 32767):
            raise ValueError("Select an absolute output directory")
        if key == "permission_columns":
            from .permission_display import valid_columns

            if not valid_columns(value):
                raise ValueError("Invalid permission column selection")
        if key == "custom_stem" and len(value) > 200:
            raise ValueError("Use a shorter custom filename")
        if key == "delimiter" and not valid_delimiter(value):
            raise ValueError("Use a single punctuation character or tab as delimiter")
        if key == "manual_quota" and not 0 <= value <= 2**63 - 1:
            raise ValueError("Invalid analytical quota")
        if key in OPTIONS and (type(value) is not str or value not in OPTIONS[key]):
            raise ValueError(f"Invalid {key} preference")
        if key in RANGES and (type(value) is not int or not RANGES[key][0] <= value <= RANGES[key][1]):
            raise ValueError(f"Invalid {key} preference")
    preferences = {**DEFAULTS, "permission_columns": {}, **values}
    from .findings import exact_bytes

    exact_bytes(preferences["permission_minimum"], preferences["permission_size_unit"])
    return preferences


class Settings:
    def __init__(self, directory, config=None, fallback=False, policy=None):
        self.startup_cwd = Path.cwd()
        self.policy = policy
        self.default = Path(directory).absolute() / "diranalyser.json"
        self.target = self.default if config is None else Path(config).absolute()
        self.auto = config is None and not self.default.exists()
        self.values = validate({})
        self.digest = None
        self.warning = None
        if not self.auto:
            try:
                self.reload()
            except ValueError as exc:
                if not fallback:
                    raise
                self.warning = str(exc)

    def load(self, path):
        path = Path(path).absolute()
        # Hash exactly the bytes we validated, including original whitespace.
        try:
            with path.open("rb") as src:
                raw = src.read(65537)
            if len(raw) > 65536:
                raise ValueError("Preference file exceeds size limit")
            doc = json.loads(raw.decode("utf-8"))
            if (
                not isinstance(doc, dict)
                or type(doc.get("schema_version")) is not int
                or doc.pop("schema_version") != 1
            ):
                raise ValueError("Invalid preference schema version")
            values = validate(doc)
        except (UnicodeError, OSError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("Cannot load preference JSON") from exc
        self.values, self.digest = values, sha256(raw).hexdigest()
        self.target, self.auto, self.warning = path, False, None

    def reload(self):
        self.load(self.target)

    def restore(self):
        self.values = validate({})

    def save(self, path=None, overwrite=False, roots=(), auto_create=False):
        target = check_output(path or self.target, roots)
        data = {"schema_version": 1, **validate(self.values)}
        if auto_create or (self.policy and not self.policy.persistent_paths):
            data["output_directory"] = ""
        raw = (json.dumps(data, indent=2) + "\n").encode()
        fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=".diranalyser-settings-")
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            # Exclusive creation also serializes concurrent first exits.
            try:
                try:
                    if os.name == "nt":
                        os.rename(temporary, target)  # Windows rename refuses an existing destination.
                    else:
                        os.link(temporary, target)
                except OSError as exc:
                    # Some portable filesystems reject hard links before reporting
                    # an existing target. Exclusive creation still detects conflicts.
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.ENOSYS) and getattr(
                        exc, "winerror", None
                    ) not in (1, 50):
                        raise
                    with target.open("xb") as stream:
                        try:
                            stream.write(raw)
                            stream.flush()
                            os.fsync(stream.fileno())
                        except OSError:
                            stream.close()
                            target.unlink(missing_ok=True)
                            raise
            except FileExistsError:
                if not overwrite:
                    raise
                # Atomic sibling lock coordinates writers to this application-owned target.
                lock = target.with_name("." + target.name + ".save-lock")
                guard = lock.open("xb")
                try:
                    if (
                        self.digest is not None
                        and target == self.target.parent.resolve() / self.target.name
                    ):
                        with target.open("rb") as stream:
                            current = stream.read(65537)
                        if sha256(current).hexdigest() != self.digest:
                            raise ValueError("Settings changed on disk; reload before saving")
                    os.replace(temporary, target)
                finally:
                    guard.close()
                    lock.unlink()
            self.digest = sha256(raw).hexdigest()
            self.target, self.auto, self.warning = target, False, None
        finally:
            Path(temporary).unlink(missing_ok=True)

    def close(self, roots=()):
        if self.auto and not self.target.exists():
            try:
                self.save(roots=roots, auto_create=True)
            except FileExistsError:
                pass
            except OutputScopeConflict as exc:
                self.warning = (
                    f"Could not create default preferences. {exc}. "
                    "Use Save settings as… outside the scanned sources, or close a session "
                    "that keeps the installation outside the scanned scope."
                )
            except (ValueError, OSError) as exc:
                from .output import friendly_error

                self.warning = "Could not create default preferences. " + friendly_error(exc)
        self.auto = False
        return self.warning
