"""Default analysis order and comparison of raw, optionally unavailable values."""

from dataclasses import dataclass


ANALYSIS_ORDER = {
    "Largest files": ("logical_bytes", True),
    "Largest directories": ("logical_bytes", True),
    "Storage distribution": ("logical_bytes", True),
    "Regular file count": ("files", True),
    "Descendant directory count": ("directories", True),
    "Directory modification times": ("newest_mtime_ns", True),
    "Most recently modified": ("newest_mtime_ns", True),
    "Oldest modification": ("oldest_mtime_ns", False),
    "Directory creation times": ("newest_birth_ns", True),
    "Inactivity": ("newest_mtime_ns", False),
    "Show all directories": ("path", False),
    "Longest paths": ("Measured length", True),
    "Longest file paths": ("Measured length", True),
    "Longest directory paths": ("Measured length", True),
    "Longest components": ("Measured length", True),
    "Compatibility": ("Excess", True),
    ("Compatibility", "branches"): ("Observed affected objects", True),
    "Directory compatibility": ("Excess", True),
    "File compatibility": ("Excess", True),
    "Permissions and identity": ("logical_bytes", True),
    ("Permissions and identity", "Summary"): ("Metric", False),
    ("Permissions and identity", "Account status"): ("Principal", False),
    ("Permissions and identity", "Unresolved identities"): ("Principal", False),
    "File listing": ("path", False),
    "File type": ("count", True),
    "File size": ("category", True),
    "File age": ("category", False),
    "Directory age": ("category", False),
    "Directory depth": ("category", False),
    "Modification month": ("category", False),
    "Distributions": ("category", False),
    "Observation": ("Metric", False),
    "Size / Quota": ("Metric", False),
    "Coverage and exclusions": ("Metric", False),
    "Technical JSON": (None, False),
}

COLUMNS = {
    "logical_bytes": ("Logical size", "Logical bytes", "Observed file bytes"),
    "files": ("Regular files",),
    "directories": ("Descendant directories",),
    "newest_mtime_ns": (
        "Latest modification in subtree (local)",
        "Latest file modification in subtree (local)",
        "Latest modification (local)",
        "Modified (local)",
    ),
    "oldest_mtime_ns": ("Oldest modification in subtree (local)",),
    "newest_birth_ns": ("Latest creation in subtree (local)",),
    "newest_file_mtime_ns": ("Latest file modification in subtree (local)",),
    "path": ("Directory", "Path", "Relative path"),
}


def analysis_order(mode, variant=None):
    return ANALYSIS_ORDER.get((mode, variant), ANALYSIS_ORDER[mode])


def analysis_column(headings, field):
    return next((headings.index(c) for c in COLUMNS.get(field, (field,)) if c in headings), None)


def category_order(mode, rows):
    """Use calendar keys and the native order of bounded numeric histogram bands."""
    keys = {}
    for i, (label, _, _) in enumerate(rows):
        if label.casefold() in ("unknown or future", "unknown_or_future"):
            keys[label] = None
        elif mode == "Directory depth":
            keys[label] = int(label)
        elif mode in ("Directory age", "File age"):
            keys[label] = -i
        elif mode == "File size":
            keys[label] = i
        else:
            keys[label] = label
    return keys


@dataclass(frozen=True)
class Descending:
    value: object

    def __lt__(self, other):
        return other.value < self.value


def sort_key(value, descending, tie):
    # Keep numeric IDs and measurements exact. Text is case-insensitive, with
    # the raw observation identity as the final, direction-independent tiebreaker.
    if value is None:
        return True, (), tie
    if isinstance(value, (str, bytes)):
        if isinstance(value, str):
            value = value.casefold()
        return False, (1, Descending(value) if descending else value), tie
    return False, (0, -value if descending else value), tie


def ordered(rows, value, descending, tie):
    return sorted(rows, key=lambda row: sort_key(value(row), descending, tie(row)))


def ranked_records(rows, mode, *, value=None):
    field, descending = analysis_order(mode)
    return ordered(rows, value or (lambda row: row.get(field)), descending, lambda row: row["path"])
