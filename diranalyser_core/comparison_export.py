"""Policy-filtered group projections for report sections and full CSV/PDF exports."""

import csv
import re
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory

from .comparison import Criteria, INDICATORS, TITLE, difference_rows
from .inventory import spreadsheet_string
from .output import publish_file
from .policy import check_output, from_dict

LABELS = {
    "group": "Group", "path": "Path", "match": "Match",
    "verification": "Verification", "count_score": "File-count similarity (%)",
    "byte_score": "Logical-byte similarity (%)", "differences": "Differing files",
}
STATUSES = {
    "Metadata match", "Checksum-verified match", "Metadata-based similarity",
    "Content-based directory similarity", "No regular files to verify",
    "Same metadata, different content",
}
TYPES = {"exact": "Exact", "similar": "Similar pair", "conflict": "Verification issue"}
VERIFICATION_OUTCOMES = {
    "unavailable": "verification unavailable", "failed": "verification failed",
    "changed": "file changed", "cancelled": "verification cancelled", "limited": "verification limited",
}


def summary(comparison):
    c = comparison["coverage"]
    evidence = comparison["evidence"]
    state = "Complete" if c["complete"] else "Partial"
    text = (
        f"{state} comparison · {c['analysed']:,} of {c['eligible']:,} analysed"
        f" · {c['unknown']:,} insufficient evidence"
    )
    if evidence["coverage"] != "complete":
        text += " · Incomplete traversal"
    if evidence["limited"]:
        text += " · Metadata retention limit reached"
    if c["comparison_limited"]:
        text += " · Comparison or result limit reached"
    if c["cancelled"]:
        text += " · Cancelled"
    if comparison["hash_supported"] is False:
        text += " · SHA-256 unavailable for this source"
        limitation = comparison.get("hash_limitation")
        if limitation:
            text += " · " + limitation
    if comparison["verification_interval"]:
        if comparison.get("hash_supported"):
            text += " · SHA-256 provider " + comparison["hash_provider"]
        text += f" · {c['verified']:,} of {c['hash_candidates']:,} candidates verified"
        for outcome, label in VERIFICATION_OUTCOMES.items():
            if count := c.get("verification_outcomes", {}).get(outcome, 0):
                text += f" · {count:,} {label}"
        if pending := c.get("verification_pending", 0):
            text += f" · {pending:,} verification pending"
        if comparison["selected_verification"]:
            text += " · Selected match only"
    return text


def verification_note(comparison):
    interval = comparison["verification_interval"]
    return " · Verification UTC " + " / ".join(interval) if interval else ""


def project(observation, policy, identified):
    effective = policy.intersect(from_dict(observation["policy"]))
    if not effective.aggregates:
        raise PermissionError("Comparison export is restricted by policy")
    comparison = observation["extensions"].get("comparison")
    if comparison is None:
        raise ValueError("Collect a comparison for this observation first")
    named = bool(identified and effective.identifiers and effective.identified_reports
                 and effective.file_findings)
    return comparison, effective, named


def member_rows(observation, comparison, named):
    aliases = {}
    kind = comparison["criteria"]["kind"]
    for number, item in enumerate(comparison["matches"], 1):
        for member in item["members"]:
            label = (str(Path(observation["root"], member)) if named else
                     f"{'File' if kind == 'files' else 'Directory'} "
                     f"{aliases.setdefault(member, len(aliases) + 1)}")
            count = item.get("count")
            weight = item.get("bytes")
            count_raw, weight_raw = count, weight
            if item["type"] == "exact" and kind == "directories":
                count = weight = (1, 1)
            yield dict(
                group=number, path=label, match=TYPES[item["type"]],
                verification=item["verification"],
                count_score=100 * count[0] / count[1] if count else None,
                byte_score=100 * weight[0] / weight[1] if weight else None,
                differences=item.get("differences", 0 if count and item["type"] == "exact" else None),
                count_matches=count_raw[0] if count_raw else None,
                count_total=count_raw[1] if count_raw else None,
                byte_matches=weight_raw[0] if weight_raw else None,
                byte_total=weight_raw[1] if weight_raw else None,
            )


def report_section(observation, policy, identified, limit):
    comparison, _, named = project(observation, policy, identified)
    return dict(
        name=TITLE, columns=list(LABELS.values()), available_rows=sum(
            len(item["members"]) for item in comparison["matches"]
        ),
        rows=[[row[key] for key in LABELS] for row in islice(member_rows(observation, comparison, named), limit)],
        note=summary(comparison) + verification_note(comparison),
        settings=Criteria.parse(comparison["criteria"]).description(),
        result_id=observation["result_id"], revision=observation["revision"], identified=named,
        requires=["file_findings"] if named else [],
    )


def anonymous_section(section):
    """Keep only constrained comparison facts when regenerating untrusted JSON."""
    columns = list(LABELS.values())
    safe_statuses = STATUSES | set(TYPES.values())
    rows = []
    for number, row in enumerate(section["rows"], 1):
        values = dict(zip(section["columns"], row))
        cleaned = []
        for column in columns:
            value = values.get(column)
            if column == "Path":
                if not isinstance(value, str) or not re.fullmatch(r"(?:File|Directory) [1-9][0-9]{0,8}", value):
                    value = f"Item {number}"
            elif column in ("Match", "Verification"):
                if not isinstance(value, str) or value not in safe_statuses:
                    value = None
            elif type(value) not in (int, float):
                value = None
            cleaned.append(value)
        rows.append(cleaned)
    settings = []
    for part in section["settings"].split(" · "):
        if part in {"Files", "Directories", "Normal", "First-Level", "Selected", "Strict",
                    "Empty directories included", "Empty directories excluded", "Difference limit off"} or (
            part and set(part.split(", ")) <= set(INDICATORS.values())
        ) or re.fullmatch(r"Minimum files [0-9]{1,6}|Maximum differing files [0-9]{1,6}|"
                          r"Minimum similarity [0-9]{1,3}% \((?:bytes|count)\)|"
                          r"Similarity threshold off \((?:bytes|count)\)", part):
            settings.append(part)
    safe_notes = [part for part in section["note"].split(" · ") if re.fullmatch(
        r"(?:Complete|Partial) comparison|[0-9,]+ of [0-9,]+ (?:analysed|candidates verified)|"
        r"[0-9,]+ insufficient evidence|Incomplete traversal|Comparison or result limit reached|"
        r"Metadata retention limit reached|Cancelled|SHA-256 unavailable for this source|Selected match only|"
        r"SHA-256 provider (?:Local Linux|Linux NFS|Linux SMB/CIFS|Local Windows|Windows SMB/UNC)|"
        r"[0-9,]+ (?:verification unavailable|verification failed|file changed|verification cancelled|"
        r"verification limited|verification pending)|"
        r"Verification UTC [0-9T:.+Z-]{20,35} / [0-9T:.+Z-]{20,35}", part
    )]
    return dict(section, columns=columns, rows=rows, settings=" · ".join(settings),
                note=" · ".join(safe_notes), identified=False, requires=[])


def export_comparison(observation, destination, policy, *, identified=False, format="csv",
                      complete=True, include_details=False, cancelled=None):
    """Stream sealed results independently of GUI pages and report profile limits."""
    comparison, effective, named = project(observation, policy, identified)
    if complete and not comparison["coverage"]["complete"]:
        raise ValueError("Complete export is unavailable for partial evidence")
    if format not in ("csv", "pdf"):
        raise ValueError("Select CSV or PDF")
    scopes = [observation["root"], *observation.get("source_scopes", ())]
    path = check_output(destination, scopes, artifact_policy=effective)
    if path.exists():
        raise FileExistsError(path)
    detail_columns = {"change": "Difference", "left": "Left relative path",
                      "right": "Right relative path", "fields": "Changed indicators"}
    criteria = Criteria.parse(comparison["criteria"])
    labels = dict(LABELS)
    if format == "csv":
        labels.update(count_matches="Matched occurrences", count_total="File-count denominator",
                      byte_matches="Matched logical bytes", byte_total="Logical-byte denominator")
    if include_details and criteria.kind == "directories":
        labels.update(detail_columns)
    if format == "pdf" and include_details:
        # Keep each row narrow enough for paginated display. CSV includes both scores.
        labels.pop("byte_score" if criteria.basis == "count" else "count_score", None)

    def check():
        if cancelled and cancelled():
            raise InterruptedError("Comparison export cancelled")

    def rows():
        for row in member_rows(observation, comparison, named):
            check()
            yield row

    def details():
        if "change" not in labels:
            return
        for number, item in enumerate(comparison["matches"], 1):
            if item["type"] == "conflict":
                continue
            members = item["members"]
            for other in members[1:]:
                check()
                pair = dict(item, members=[members[0], other])
                for difference, (change, left, right, fields) in enumerate(difference_rows(comparison, pair), 1):
                    check()
                    if not named:
                        if left is not None:
                            left = f"Left item {difference}"
                        if right is not None:
                            right = f"Right item {difference}"
                    yield dict(group=number, match=TYPES[item["type"]], change=change, left=left,
                               right=right, fields=fields)

    info = dict(
        comparison=True, result_id=observation["result_id"], revision=observation["revision"],
        scope=observation["root"] if named else "Redacted scan scope",
        started=observation["started"], ended=observation["ended"],
        status=observation["status"], coverage="complete" if complete else "partial",
        selection="Complete results" if complete else "Partial results",
        filters=criteria.description(), note=summary(comparison),
        verification_interval=comparison["verification_interval"],
        rows=sum(len(item["members"]) for item in comparison["matches"]),
        method=comparison["method"], comparison_revision=comparison.get("revision", 1),
    )
    with TemporaryDirectory(dir=path.parent, prefix=".diranalyser-comparison-") as stage:
        temporary = Path(stage, "comparison." + format)
        check()
        if format == "pdf":
            from itertools import chain
            from .directory_pdf import directory_pdf

            directory_pdf(temporary, tuple(labels), labels, lambda: chain(rows(), details()), info, {})
        else:
            with temporary.open("x", encoding="utf-8-sig", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(("Diranalyser comparison", "Method", info["method"]))
                for key in ("result_id", "revision", "comparison_revision", "scope", "started", "ended", "selection",
                            "filters", "note", "verification_interval"):
                    value = info[key]
                    if isinstance(value, (tuple, list)):
                        value = " / ".join(value)
                    writer.writerow((key, spreadsheet_string(value) if isinstance(value, str) else value))
                writer.writerow(labels.values())
                for block in (rows(), details()):
                    for row in block:
                        writer.writerow([spreadsheet_string(row[key]) if isinstance(row.get(key), str)
                                         else row.get(key) for key in labels])
        temporary.chmod(0o600)
        check()
        publish_file(temporary, path)
    return path
