"""Create-only publication of related reports from one sealed observation."""

import hashlib
import os
import re
from datetime import timezone
import stat
import tempfile
from pathlib import Path

from .output import component, filename, report_extension, validate_directory
from .policy import from_dict
from .reports import _cancel, _digest, _json, _publish_file, _write_view, report_view
from .inventory import _unlink_owned

SCHEMA = "diranalyser.bundle/1"
MEDIA = {
    "jsonl": "application/x-ndjson",
    "pdf": "application/pdf",
    "json": "application/json",
    "html": "text/html",
    "csv": "text/csv",
    "tsv": "text/tab-separated-values",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "svg": "image/svg+xml",
    "png": "image/png",
    "gz": "application/gzip",
}


def _directory(base, stem):
    for i in range(1, 100001):
        target = base / (stem if i == 1 else f"{stem}-{i}")
        try:
            target.mkdir(mode=0o700)
            return target
        except FileExistsError:
            continue
    raise FileExistsError("No unused bundle name")


def export_bundle(
    result,
    base,
    *,
    policy,
    preferences,
    identified,
    moment,
    all_reports=True,
    fmt="pdf",
    chart="size",
    quota_bytes=None,
    selection=None,
    cancelled=None,
):
    effective = policy.intersect(from_dict(result["policy"]))
    named = identified and effective.identifiers and effective.identified_reports
    base = validate_directory(base, result.get("source_scopes", [result["root"]]), effective)
    if moment.tzinfo is None:
        raise ValueError("Export timestamp requires a timezone")
    moment = moment.astimezone(timezone.utc)
    stamp = moment.astimezone().strftime("%Y%m%d-%H%M%S")
    source = component(Path(result["root"]).name).encode()[:140].decode("utf-8", "ignore")
    stem = "-".join(
        filter(None, ("diranalyser", source if named and preferences["bundle_source"] else "", stamp))
    )
    nested = preferences["bundle_subfolder"]
    receipt = result.get("listing_receipt")
    rows = []
    listing_status = "Not requested"
    reserved = set()
    with tempfile.TemporaryDirectory(dir=base, prefix=".diranalyser-report-partial-") as temp:
        stage = Path(temp)

        def target(profile, extension):
            if nested:
                name = profile + extension
            else:
                path = filename(
                    base, result["root"], profile, extension, preferences, named, moment, reserved
                )
                reserved.add(path)
                name = path.name
            return stage / name

        def record(path, role, report_id=None):
            rows.append(
                dict(
                    filename=path.name,
                    role=role,
                    type=MEDIA[path.suffix[1:]],
                    sha256=_digest(path),
                    report_id=report_id,
                )
            )

        for profile in (
            ("executive", "standard", "technical", "performance") if all_reports else ("executive",)
        ):
            view = report_view(
                result,
                policy=policy,
                profile=profile,
                identified=named,
                quota_bytes=quota_bytes,
                generated_at=moment,
                selection=selection,
            )
            formats = ["pdf", "json"] if profile == "executive" else ["pdf"]
            if fmt not in ("evidence", *formats):
                formats.append(fmt)
            for kind in formats:
                suffix = report_extension(kind, preferences["delimiter"])
                label = "summary" if profile == "executive" and kind == "json" else profile
                if kind == "chart-pdf":
                    label += "-chart"
                path = target(label, suffix)
                render_view = view
                if (
                    kind in ("png", "svg", "chart-pdf")
                    and selection
                    and selection.get("mode") == "overview"
                ):
                    render_view = report_view(
                        result,
                        policy=policy,
                        profile=profile,
                        identified=named,
                        quota_bytes=quota_bytes,
                        generated_at=moment,
                    )
                    render_view["report_id"] = view["report_id"]
                _write_view(
                    render_view,
                    path,
                    [],
                    kind,
                    chart,
                    cancelled,
                    artifact_policy=effective,
                    csv_options=preferences,
                )
                role = suffix[1:] if suffix in (".tsv", ".csv.gz", ".tsv.gz") else kind
                record(path, profile + "-" + role, view["report_id"])

        if all_reports and preferences["bundle_listing"]:
            listing_status = "No complete listing attached to this observation"
            if not (named and effective.file_listing):
                listing_status = "Omitted by identification preference or policy"
            elif (
                receipt
                and receipt["result_id"] == result["result_id"]
                and receipt["revision"] == result["revision"]
            ):
                original = Path(receipt["path"])
                suffix = (
                    "".join(original.suffixes[-2:]) if original.name.endswith(".gz") else original.suffix
                )
                if suffix not in (".csv", ".tsv", ".csv.gz", ".tsv.gz", ".jsonl"):
                    raise ValueError("Unsupported retained listing")
                copy = target("filelist", suffix)
                if original.is_symlink() or not original.is_file():
                    raise ValueError("The original listing is unavailable")
                digest = hashlib.sha256()
                with original.open("rb") as src, copy.open("xb") as dst:
                    if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                        raise ValueError("Original listing changed")
                    while data := src.read(1 << 20):
                        _cancel(cancelled)
                        digest.update(data)
                        dst.write(data)
                if digest.hexdigest() != receipt["sha256"]:
                    raise ValueError("Original listing changed since this observation")
                record(copy, "file-listing")
                rows[-1].update(
                    result_id=receipt["result_id"], revision=receipt["revision"], rows=receipt["rows"]
                )
                listing_status = "Verified copy of original listing"
        manifest = target("manifest", ".json")
        manifest.write_bytes(
            _json(
                dict(
                    schema_version=SCHEMA,
                    result_id=result["result_id"],
                    revision=result["revision"],
                    report_id=rows[0]["report_id"],
                    generated_at=moment.isoformat(timespec="seconds"),
                    listing_status=listing_status,
                    all_reports=all_reports,
                    artifacts=rows,
                )
            )
        )
        _cancel(cancelled)
        directory = _directory(base, stem) if nested else base
        owned = []
        try:
            for name in [r["filename"] for r in rows] + [manifest.name]:
                _cancel(cancelled)
                src = stage / name
                src.chmod(0o600)
                st = src.stat()
                _publish_file(src, directory / name)
                owned.append((directory / name, st.st_dev, st.st_ino))
        except BaseException:
            for child, dev, ino in reversed(owned):
                _unlink_owned(child, dev, ino)
            if nested:
                try:
                    directory.rmdir()
                except OSError:
                    pass
            raise
    return directory / manifest.name


def verify_manifest(path, manifest):
    from .reports import _identifier, _read_json, MAX_SAVED, SCHEMA as REPORT_SCHEMA

    rows = manifest["artifacts"]
    if (
        not isinstance(rows, list)
        or not 2 <= len(rows) <= 16
        or type(manifest["all_reports"]) is not bool
    ):
        return False
    report_id = _identifier(manifest["report_id"])
    result_id = _identifier(manifest["result_id"])
    revision = manifest["revision"]
    if type(revision) is not int or revision < 1:
        return False
    seen = set()
    by_role = {}
    ids = {}
    for row in rows:
        name, role = row["filename"], row["role"]
        if (
            component(name) != name
            or not name
            or name.casefold() in seen
            or role in by_role
            or name == path.name
        ):
            return False
        seen.add(name.casefold())
        item = path.parent / name
        if (
            item.is_symlink()
            or not item.is_file()
            or _digest(item) != row["sha256"]
            or MEDIA.get(item.suffix[1:]) != row["type"]
        ):
            return False
        by_role[role] = item
        if role == "file-listing":
            if (
                (row.get("result_id"), row.get("revision")) != (result_id, revision)
                or type(row.get("rows")) is not int
                or row["rows"] < 0
                or row["report_id"] is not None
                or not name.endswith((".tsv", ".csv", ".tsv.gz", ".csv.gz", ".jsonl"))
            ):
                return False
            continue
        profile, kind = role.split("-", 1)
        if profile not in ("executive", "standard", "technical", "performance") or kind not in (
            *MEDIA,
            "chart-pdf",
            "csv.gz",
            "tsv.gz",
        ):
            return False
        suffix = "".join(item.suffixes[-2:]) if kind.endswith(".gz") else item.suffix
        if suffix != ("." + ("pdf" if kind == "chart-pdf" else kind)):
            return False
        rid = _identifier(row["report_id"])
        if ids.setdefault(profile, rid) != rid:
            return False
        if kind == "json":
            payload = _read_json(item, MAX_SAVED)
            if payload["generated_at"] != manifest["generated_at"]:
                return False
            if (payload["report_id"], payload["result_id"], payload["revision"], payload["profile"]) != (
                rid,
                result_id,
                revision,
                profile,
            ):
                return False
        if kind == "pdf" and not pdf_matches(item, rid, result_id, revision):
            return False
    profiles = (
        {"executive", "standard", "technical", "performance"}
        if manifest["all_reports"]
        else {"executive"}
    )
    if set(ids) != profiles or len(set(ids.values())) != len(ids) or ids["executive"] != report_id:
        return False
    if not all(p + "-pdf" in by_role for p in profiles):
        return False
    view = _read_json(by_role["executive-json"], MAX_SAVED)
    from .report_content import SCHEMA as ANALYSIS_SCHEMA

    return view["schema_version"] in (REPORT_SCHEMA, ANALYSIS_SCHEMA) and (
        view["profile"],
        view["result_id"],
        view["revision"],
        view["report_id"],
    ) == ("executive", result_id, revision, report_id)


def pdf_matches(path, report_id, result_id, revision):
    # The renderer writes a bounded provenance comment before its final EOF marker.
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 512))
        expected = f"%Diranalyser {report_id} {result_id} {revision}\n".encode()
        return (
            re.search(re.escape(expected) + rb"startxref\s+\d+\s+%%EOF\s*\Z", stream.read()) is not None
        )
