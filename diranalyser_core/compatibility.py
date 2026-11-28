"""Metadata-only target simulations, independent of the source path dialect."""

import heapq
import ntpath
import os
import re
import unicodedata
from collections import Counter

PROFILES = (
    "windows-legacy",
    "windows-long",
    "ntfs",
    "fat32",
    "exfat",
    "ext4",
    "apfs",
    "iso9660-1",
    "iso9660-2",
    "iso9660-3",
    "joliet",
    "rock-ridge",
    "udf",
    "custom",
)
VERSION = 1
WINDOWS = frozenset(PROFILES[:5])
RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])$", re.I)
FORBIDDEN = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
REFERENCES = {
    "win32": "https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file",
    "max_path": "https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation",
    "filesystems": "https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison",
    "exfat": "https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification",
    "ext4": "https://docs.kernel.org/filesystems/ext4/directory.html",
    "apfs": "https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/APFS_Guide/FAQ/FAQ.html",
    "iso_primary": "https://ecma-international.org/wp-content/uploads/ECMA-119_5th_edition_december_2024.pdf",
    "joliet": "https://ecma-international.org/wp-content/uploads/ECMA-119_6th_edition_december_2025.pdf",
    "udf": "https://ecma-international.org/wp-content/uploads/ECMA_TR-112-2_1st_edition_december_2023.pdf",
}


EXPLANATIONS = {
    "unencodable_name": "The source name cannot be represented as Unicode under the selected encoding.",
    "control_or_format_character": "A control or formatting code point can hide or reorder part of the name.",
    "leading_space": "A leading space may be difficult to distinguish in a destination interface.",
    "shell_quoting_needed": "The name contains characters that can have special meaning in a shell.",
    "normalization_difference": "The original spelling differs from Unicode NFC.",
    "win32_character": "The component contains a character reserved by conventional Win32 naming.",
    "win32_device_name": "The component's stem matches a reserved Win32 device identifier.",
    "win32_trailing_character": "A conventional Win32 client may discard a final dot or space.",
    "component_utf16_limit": "The component exceeds the profile's UTF-16 code-unit budget.",
    "legacy_path_including_nul": "The projected absolute path plus NUL exceeds 260 UTF-16 units.",
    "legacy_path_warning_band": "The projected path is near a legacy Win32 API boundary.",
    "extended_path_api_limit": "The projection reaches the approximate extended-path API limit.",
    "fat32_file_size": "The logical file size exceeds the largest FAT32 file.",
    "component_filesystem_bytes": "The component exceeds the ext4 byte limit in the measured encoding.",
    "iso_d_characters": "The name uses characters outside the basic ISO primary d-character set.",
    "iso_level1_identifier": "The primary level 1 name exceeds its stem, extension or directory limit.",
    "iso_identifier_length": "The ISO primary file or directory identifier exceeds its length limit.",
    "iso_primary_depth": "The primary volume descriptor's eight directory levels would be exceeded.",
    "iso_primary_recorded_path": "The length estimate for the recorded primary path exceeds 255.",
    "iso_single_section_size": "A single ISO file section cannot describe the observed size.",
    "joliet_ucs2_identifier": "The identifier cannot fit the UCS-2 Joliet field.",
    "joliet_recorded_path": "The simulated Joliet identifier and directory path exceed 240 bytes.",
    "joliet_identifier_character": "The identifier contains a reserved Joliet character.",
    "udf_compressed_unicode": "The simulated UDF compressed-Unicode identifier may be unsupported.",
    "max_component": "The component exceeds the configured length.",
    "max_path": "The projected path exceeds the configured length.",
    "custom_file_size": "The file exceeds the configured logical byte limit.",
    "link_preservation": "The selected target may represent links differently.",
    "hardlink_preservation": "The target may expand this multiply-linked regular file into separate copies.",
    "sparse_representation": "The target may expand an object whose allocated bytes are below its logical size.",
    "compression_preservation": "On-disk compression may not survive conversion.",
    "simulated_sibling_collision": "An earlier sibling has the same simulated target spelling.",
    "possible_merged_namespace": "Colliding directory spellings can merge otherwise separate child namespaces.",
}


def lengths(text):
    """None means the name cannot be encoded using the requested encoding."""
    result = {"codepoints": len(text)}
    for encoding, key, divisor in (("utf-8", "utf8_bytes", 1), ("utf-16-le", "utf16_units", 2)):
        try:
            result[key] = len(text.encode(encoding)) // divisor
        except UnicodeError:
            result[key] = None
    try:
        result["filesystem_bytes"] = len(os.fsencode(text))
    except UnicodeError:
        result["filesystem_bytes"] = None
    return result


def validate_ranking(spec):
    if (
        not isinstance(spec, dict)
        or spec.get("unit") not in lengths("")
        or spec.get("basis") not in ("relative", "absolute")
        or type(spec.get("limit")) is not int
        or not 1 <= spec["limit"] <= 1000
    ):
        raise ValueError("Select a path unit, relative or absolute paths, and a limit from 1 to 1000")


class PathStatistics:
    def __init__(self, request):
        from .engine import Bounded

        self.spec = request.options["path_statistics"]
        self.named = request.policy.identifiers
        self.files = request.policy.file_findings
        self.ranks = {
            k: Bounded(self.spec["limit"], request.max_path_bytes // 3)
            for k in ("file", "directory", "component")
        }
        self.counts = Counter()
        self.unknown = Counter()

    def observe(self, rel, absolute, kind):
        if rel == "." or kind not in ("file", "directory") or (kind == "file" and not self.files):
            return
        component = rel.rsplit("/", 1)[-1]
        path = absolute if self.spec["basis"] == "absolute" else os.path.normpath(rel)
        for group, text in ((kind, path), ("component", component)):
            self.counts[group] += 1
            n = lengths(text)[self.spec["unit"]]
            if n is None:
                self.unknown[group] += 1
                continue
            visible = self.named and (kind == "directory" or self.files)
            self.ranks[group].add({"path": rel if visible else "", "kind": kind, "length": n}, n)

    def result(self):
        return {
            **self.spec,
            "counts": dict(self.counts),
            "unmeasurable": dict(self.unknown),
            "groups": {k: v.rows() for k, v in self.ranks.items()},
            "byte_capped": {k: v.byte_capped for k, v in self.ranks.items()},
        }


class Compatibility:
    def __init__(self, profile, projected_root=None, options=None, identifiers=False):
        if profile not in PROFILES:
            raise ValueError("Unknown target profile")
        options = options or {}
        self.profile = profile
        self.windows = profile in WINDOWS
        if projected_root:
            if self.windows:
                projected_root = projected_root.replace("/", chr(92))
                if not ntpath.isabs(projected_root) or not ntpath.splitdrive(projected_root)[0]:
                    raise ValueError("Specify an absolute drive or UNC projection root")
            elif not projected_root.startswith("/"):
                raise ValueError("Specify an absolute target projection root")
        self.target = projected_root
        self.identifiers = identifiers
        self.warning_bands = options.get("path_warning_bands", (200, 240, 248, 260))
        if (
            not isinstance(self.warning_bands, (list, tuple))
            or len(self.warning_bands) > 16
            or any(type(n) is not int or not 1 <= n <= 65536 for n in self.warning_bands)
        ):
            raise ValueError("Invalid path warning bands")
        self.warning_counts = Counter()
        self.max_keys = min(32768, max(0, int(options.get("collision_limit", 8192))))
        self.max_bytes = min(4 << 20, max(0, int(options.get("collision_bytes", 512 << 10))))
        self.max_details = min(1000, max(0, int(options.get("finding_limit", 64))))
        self.custom = options.get("custom_profile", {})
        if profile == "custom":
            if (
                not isinstance(self.custom, dict)
                or not self.custom
                or set(self.custom)
                - {
                    "max_component",
                    "max_path",
                    "max_bytes",
                    "unit",
                    "case_sensitive",
                }
            ):
                raise ValueError("Define a custom profile with explicit measured limits")
            if self.custom.get("unit") not in lengths(""):
                raise ValueError("Invalid custom length unit")
            if not any(
                k in self.custom for k in ("max_component", "max_path", "max_bytes", "case_sensitive")
            ):
                raise ValueError("Set at least one custom limit or case rule")
            if "case_sensitive" in self.custom and type(self.custom["case_sensitive"]) is not bool:
                raise ValueError("Select a valid case-sensitivity rule")
            if "max_path" in self.custom and not projected_root:
                raise ValueError(
                    "A projected absolute destination root is required for a custom path limit"
                )
            for field in ("max_component", "max_path", "max_bytes"):
                if field in self.custom and (
                    type(self.custom[field]) is not int or self.custom[field] < 1
                ):
                    raise ValueError("Custom limits must be positive integers")
        self.key_bytes = self.key_count = 0
        self.capped = self.detail_bytes = 0
        self.names = {}
        self.rules = {}
        self.checked = self.affected = self.bytes = self.depth = 0
        self.details = []
        self.maxima = {}
        self.bands = Counter()
        self.branches = {}
        self.branch_overflow = False
        self.longest = []
        self.longest_names = []
        self.longest_by_kind = {"file": [], "directory": []}
        self.media_capacity = options.get("media_capacity_bytes")
        if self.media_capacity is not None and (
            type(self.media_capacity) is not int or self.media_capacity < 0
        ):
            raise ValueError("Media capacity must be a nonnegative byte count")
        self.total_bytes = 0

    def observe(self, rel, absolute, st, kind):
        if rel in ("", "."):
            return
        name = rel.rsplit("/", 1)[-1]
        parts = rel.split("/")
        prefix = self.target
        separator = "\\" if self.windows else "/"
        projected = (prefix.rstrip(separator) + separator if prefix else "") + separator.join(parts)
        measured = {
            key: lengths(value)
            for key, value in (
                ("source", absolute),
                ("relative", rel),
                ("component", name),
                ("projected", projected),
            )
        }
        for item, data in measured.items():
            for unit, value in data.items():
                if value is not None:
                    key = item + "_" + unit
                    self.maxima[key] = max(self.maxima.get(key, 0), value)
        size = st.st_size if kind == "file" else 0
        self.total_bytes += size
        issues = {}
        profile = self.profile
        key = name
        if measured["component"]["utf8_bytes"] is None and profile != "ext4":
            issues["unencodable_name"] = "VIOLATION"
        if any(unicodedata.category(c) in {"Cc", "Cf"} for c in name):
            issues["control_or_format_character"] = "WARNING"
        if name.startswith(" "):
            issues["leading_space"] = "WARNING"
        if re.search(r"[$;&`'!]", name):
            issues["shell_quoting_needed"] = "WARNING"
        if unicodedata.normalize("NFC", name) != name:
            issues["normalization_difference"] = "POSSIBLE"
        units = measured["component"]["utf16_units"]
        if self.windows:
            if FORBIDDEN.search(name):
                issues["win32_character"] = "VIOLATION"
            if RESERVED.fullmatch(name.split(".")[0].rstrip(" ")):
                issues["win32_device_name"] = "VIOLATION"
            if name.endswith((".", " ")):
                issues["win32_trailing_character"] = "WARNING"
            if units is not None and units > 255:
                issues["component_utf16_limit"] = "VIOLATION"
            key = FORBIDDEN.sub("_", name).rstrip(" .").casefold()
            if profile == "windows-legacy" and prefix:
                total = measured["projected"]["utf16_units"]
                if total is not None:
                    for band in self.warning_bands:
                        if total >= band:
                            self.warning_counts[str(band)] += 1
                    if total + 1 > 260:
                        issues["legacy_path_including_nul"] = "VIOLATION"
                    elif self.warning_bands and total >= min(self.warning_bands):
                        issues["legacy_path_warning_band"] = "WARNING"
            if (
                profile == "windows-long"
                and prefix
                and (measured["projected"]["utf16_units"] or 0) >= 32767
            ):
                issues["extended_path_api_limit"] = "WARNING"
            if profile == "fat32" and size >= 2**32:
                issues["fat32_file_size"] = "VIOLATION"
        elif profile == "ext4":
            if (measured["component"]["filesystem_bytes"] or 0) > 255:
                issues["component_filesystem_bytes"] = "VIOLATION"
        elif profile == "apfs":
            key = unicodedata.normalize("NFD", name).casefold()
        elif profile.startswith("iso9660"):
            # ECMA-119 primary volume descriptor using the basic d-character set.
            first = profile.endswith("-1")
            stem, dot, ext = name.partition(".") if kind == "file" else (name, "", "")
            if not re.fullmatch(r"[A-Z0-9_]*", stem) or not re.fullmatch(r"[A-Z0-9_]*", ext):
                issues["iso_d_characters"] = "VIOLATION"
            if first and (len(stem) > 8 or len(ext) > 3):
                issues["iso_level1_identifier"] = "VIOLATION"
            if len(stem + ext) > (30 if kind == "file" else 31):
                issues["iso_identifier_length"] = "VIOLATION"
            if len(parts) + (kind == "directory") > 8:
                issues["iso_primary_depth"] = "VIOLATION"
            # Version number 1 and the separators in the recorded primary file identifier.
            projected_length = sum(map(len, parts)) + len(parts) - 1 + 2 + int(not dot)
            if kind == "file" and projected_length > 255:
                issues["iso_primary_recorded_path"] = "VIOLATION"
            if not profile.endswith("-3") and size >= 2**32:
                issues["iso_single_section_size"] = "VIOLATION"
            stem = re.sub("[^A-Z0-9_]", "_", stem.upper())
            ext = re.sub("[^A-Z0-9_]", "_", ext.upper())
            key = stem[:8] + dot + ext[:3] if first else (stem + dot + ext)[:31]
        elif profile == "joliet":
            if len(name) > 64 or any(ord(c) > 0xFFFF for c in name):
                issues["joliet_ucs2_identifier"] = "VIOLATION"
            if kind == "file" and 2 * sum(map(len, parts)) + len(parts) - 1 > 240:
                issues["joliet_recorded_path"] = "VIOLATION"
            if any(ch in "*/:;?" + chr(92) for ch in name):
                issues["joliet_identifier_character"] = "VIOLATION"
            key = name[:64].casefold()
        elif profile == "udf":
            length = 1 + len(name) * (1 if all(ord(c) < 256 for c in name) else 2)
            if length > 255 or any(ord(c) > 0xFFFF for c in name):
                issues["udf_compressed_unicode"] = "POSSIBLE"
        elif profile == "custom":
            unit = self.custom["unit"]
            for measure, item in (("max_component", "component"), ("max_path", "projected")):
                observed = measured[item][unit]
                if (
                    measure in self.custom
                    and (item != "projected" or prefix)
                    and observed is not None
                    and observed > self.custom[measure]
                ):
                    issues[measure] = "VIOLATION"
            if "max_bytes" in self.custom and size > self.custom["max_bytes"]:
                issues["custom_file_size"] = "VIOLATION"
            if not self.custom.get("case_sensitive", True):
                key = key.casefold()
        if kind == "link" and profile in (
            "exfat",
            "fat32",
            "joliet",
            "iso9660-1",
            "iso9660-2",
            "iso9660-3",
        ):
            issues["link_preservation"] = "POSSIBLE"
        if kind == "file" and profile in ("exfat", "fat32"):
            if st.st_nlink > 1:
                issues["hardlink_preservation"] = "POSSIBLE"
            if hasattr(st, "st_blocks") and st.st_blocks * 512 < size:
                issues["sparse_representation"] = "POSSIBLE"
            if getattr(st, "st_file_attributes", 0) & 0x800:
                issues["compression_preservation"] = "POSSIBLE"
        if key != name or self.windows or profile not in ("ext4", "rock-ridge"):
            parent = rel.rpartition("/")[0]
            keys = self.names.get(parent)
            cost = len(key.encode("utf-8", "surrogatepass")) + 96
            if keys is not None and key in keys[0]:
                issues["simulated_sibling_collision"] = "POSSIBLE"
                if kind == "directory":
                    issues["possible_merged_namespace"] = "POSSIBLE"
            elif self.key_count < self.max_keys and self.key_bytes + cost <= self.max_bytes:
                if keys is None:
                    keys = self.names[parent] = [set(), 0]
                keys[0].add(key)
                keys[1] += cost
                self.key_count += 1
                self.key_bytes += cost
            else:
                self.capped += 1
        depth = len(parts)
        self.depth = max(self.depth, depth)
        self.checked += 1
        self.bands[
            str(next((n for n in (64, 128, 200, 240, 248, 260, 1024) if len(rel) <= n), ">1024"))
        ] += 1
        if self.identifiers and len(rel.encode("utf8", "surrogatepass")) <= 4096:
            heaps = [(self.longest, (len(rel), rel)), (self.longest_names, (len(name), name))]
            if kind in self.longest_by_kind:
                heaps.append((self.longest_by_kind[kind], (len(rel), rel)))
            for heap, pair in heaps:
                if len(heap) < 10:
                    heapq.heappush(heap, pair)
                elif pair > heap[0]:
                    heapq.heapreplace(heap, pair)
        if issues:
            self.affected += 1
            self.bytes += size
            if self.identifiers:
                branch = parts[0] if len(parts) > 1 or kind == "directory" else "."
                if branch in self.branches or (len(self.branches) < 128 and len(branch) <= 1024):
                    stats = self.branches.setdefault(branch, {"objects": 0, "bytes": 0})
                    stats["objects"] += 1
                    stats["bytes"] += size
                else:
                    self.branch_overflow = True
        for rule, severity in issues.items():
            count = self.rules.setdefault(rule, {"objects": 0, "bytes": 0, "severity": severity})
            count["objects"] += 1
            count["bytes"] += size
            cost = 1024 + 4 * (len(rel) + len(projected))
            if len(self.details) < self.max_details and self.detail_bytes + cost <= 256 * 1024:
                mitigation = (
                    "Review distinct destination names or a case-sensitive target."
                    if "collision" in rule or "namespace" in rule
                    else "Review metadata preservation and space requirements with the destination provider."
                    if "preservation" in rule or rule == "sparse_representation"
                    else "Check the selected application, target format and proposed namespace before transfer."
                )
                row = {
                    "rule": rule,
                    "profile": profile,
                    "version": VERSION,
                    "severity": severity,
                    "kind": kind,
                    "lengths": measured,
                    "explanation": EXPLANATIONS[rule],
                    "mitigation": mitigation,
                }
                metric = None
                if rule == "component_utf16_limit":
                    metric = ("component", units, "utf16_units", 255)
                elif rule == "component_filesystem_bytes":
                    metric = (
                        "component",
                        measured["component"]["filesystem_bytes"],
                        "filesystem_bytes",
                        255,
                    )
                elif rule == "legacy_path_including_nul":
                    metric = ("projected path including NUL", total + 1, "utf16_units", 260)
                elif rule == "legacy_path_warning_band":
                    metric = ("projected path", total, "utf16_units", min(self.warning_bands))
                elif rule == "extended_path_api_limit":
                    metric = (
                        "projected path",
                        measured["projected"]["utf16_units"],
                        "utf16_units",
                        32767,
                    )
                elif rule in ("max_component", "max_path"):
                    scope = "component" if rule == "max_component" else "projected"
                    metric = (scope, measured[scope][unit], unit, self.custom[rule])
                elif rule in ("fat32_file_size", "iso_single_section_size", "custom_file_size"):
                    metric = ("file size", size, "bytes", self.custom.get("max_bytes", 2**32 - 1))
                elif rule == "iso_level1_identifier":
                    part = name.partition(".")
                    metric = (
                        ("stem", len(part[0]), "codepoints", 8)
                        if len(part[0]) > 8
                        else ("extension", len(part[2]), "codepoints", 3)
                    )
                elif rule == "iso_identifier_length":
                    metric = (
                        "identifier",
                        len(name.replace(".", "", 1)) if kind == "file" else len(name),
                        "codepoints",
                        30 if kind == "file" else 31,
                    )
                elif rule == "iso_primary_depth":
                    metric = ("directory depth", len(parts) + (kind == "directory"), "levels", 8)
                elif rule == "iso_primary_recorded_path":
                    metric = ("recorded path", projected_length, "codepoints", 255)
                elif rule == "joliet_recorded_path":
                    metric = ("recorded path", 2 * sum(map(len, parts)) + len(parts) - 1, "bytes", 240)
                elif rule == "joliet_ucs2_identifier" and len(name) > 64:
                    metric = ("component", len(name), "codepoints", 64)
                elif rule == "udf_compressed_unicode" and length > 255:
                    metric = ("component", length, "bytes", 255)
                if metric:
                    row["measurement"], row["value"], row["unit"], row["limit"] = metric
                    row["excess"] = max(0, metric[1] - metric[3])
                if self.identifiers:
                    row["path"] = rel
                    row["projected"] = projected if prefix else None
                self.details.append(row)
                self.detail_bytes += cost

    def leave(self, rel):
        entry = self.names.pop("" if rel == "." else rel, None)
        if entry:
            self.key_count -= len(entry[0])
            self.key_bytes -= entry[1]

    def result(self, coverage):
        notes = [
            "Simulation uses an empty destination and approximate comparison keys.",
            "Unobserved ACLs, streams, encryption, timestamps and extended attributes have unknown preservation.",
        ]
        if self.profile == "rock-ridge":
            notes.append("Rock Ridge mastering extension and underlying ISO constraints are unverified.")
        if not self.target:
            notes.append(
                "No destination prefix supplied. Absolute target path limits were not evaluated."
            )
        return {
            "profile": self.profile,
            "version": VERSION,
            "objects_checked": self.checked,
            "affected_objects": self.affected,
            "affected_bytes": self.bytes,
            "rules": self.rules,
            "scope_coverage": coverage,
            "collision_coverage": "capped" if self.capped else "within simulation",
            "collision_keys_omitted": self.capped,
            "details": self.details,
            "maxima": self.maxima,
            "projected_legacy_warning_counts": dict(self.warning_counts),
            "max_depth": self.depth,
            "relative_codepoint_bands": dict(self.bands),
            "longest_relative": sorted(self.longest, reverse=True),
            "longest_by_kind": {k: sorted(v, reverse=True) for k, v in self.longest_by_kind.items()},
            "longest_components": sorted(self.longest_names, reverse=True),
            "affected_branches": self.branches,
            "branches_capped": self.branch_overflow,
            "capacity_bytes": self.media_capacity,
            "logical_bytes_exceed_media": self.total_bytes > self.media_capacity
            if self.media_capacity is not None
            else None,
            "notes": notes,
        }
