"""Bounded table projections of sealed findings, shared by the GUI and CSV export."""

import csv
import os
import tempfile
from pathlib import Path

from .inventory import spreadsheet_string
from .policy import check_output, from_dict
from .reports import _publish_file

COMPAT_HEADINGS = (
    "Path",
    "Object type",
    "Measurement",
    "Measured length",
    "Unit",
    "Limit",
    "Excess",
    "Rule / profile",
    "Status",
)


def compatibility_rows(data, named):
    for index, row in enumerate(data.get("details", ()), 1):
        yield (
            row.get("path") if named else f"Finding {index}",
            row["kind"],
            row.get("measurement"),
            row.get("value"),
            row.get("unit"),
            row.get("limit"),
            row.get("excess"),
            row["rule"] + " / " + row["profile"],
            row["severity"],
        )


def compatibility_csv(result, destination, policy, identified):
    effective = policy.intersect(from_dict(result["policy"]))
    if not effective.aggregates:
        raise PermissionError("Aggregate output restricted by policy")
    data = result["extensions"]["compatibility"]
    path = check_output(destination, [result["root"], *result.get("source_scopes", [])])
    effective.destination(path)
    named = (
        identified and effective.identifiers and effective.identified_reports and effective.file_findings
    )
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".diranalyser-csv-") as stage:
        staged = Path(stage, "findings.csv")
        with staged.open("x", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream, delimiter=";")
            writer.writerow(COMPAT_HEADINGS)
            for row in compatibility_rows(data, named):
                writer.writerow([spreadsheet_string(v) if isinstance(v, str) else v for v in row])
        os.chmod(staged, 0o600)
        _publish_file(staged, path)
    return path


def metric_rows(data, prefix=""):
    """Walk bounded aggregate structures without encoding JSON into table cells."""
    for key, value in data.items():
        label = (prefix + " / " if prefix else "") + str(key).replace("_", " ")
        if isinstance(value, dict):
            yield from metric_rows(value, label)
        elif isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                yield from metric_rows({str(index + 1): item}, label)
        else:
            yield label, value
