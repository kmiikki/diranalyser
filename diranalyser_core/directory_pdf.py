"""Paginated first-level directory tables with bounded per-row layout work."""

from html import escape
from pathlib import Path


def directory_pdf(path, keys, labels, rows, info, preferences):
    from reportlab import __file__ as reportlab_path
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT, TA_RIGHT
    from reportlab.lib.pagesizes import A3, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.platypus import Paragraph

    from .report_renderer import LOCAL_TIME_NOTE, report_time, size as format_size

    system = preferences.get("size_unit", "auto")
    if system == "auto":
        system = preferences.get("size_system", "SI")

    for name, font in (("BranchTable", "Vera.ttf"), ("BranchTable-Bold", "VeraBd.ttf")):
        pdfmetrics.registerFont(TTFont(name, str(Path(reportlab_path).parent / "fonts" / font)))
    glyphs = pdfmetrics.getFont("BranchTable").face.charWidths
    width, height = landscape(A3)
    margin = 32
    available = width - 2 * margin
    canvas = Canvas(str(path), pagesize=(width, height), pageCompression=1)
    comparison = info.get("comparison", False)
    title = "Duplicates & Similarity" if comparison else "First-level directory summary"
    canvas.setTitle(title)
    canvas.setAuthor("Diranalyser")
    dark, accent = colors.HexColor("#183D43"), colors.HexColor("#21605A")
    styles = {}
    for kind, size, leading, bold, color in (
        ("cell", 9, 12, False, dark),
        ("number", 9, 12, False, dark),
        ("label", 9, 12, True, colors.white),
        ("meta", 9, 13, False, dark),
        ("title", 20, 26, True, dark),
    ):
        styles[kind] = ParagraphStyle(
            kind,
            fontName="BranchTable-Bold" if bold else "BranchTable",
            fontSize=size,
            leading=leading,
            textColor=color,
            alignment=TA_RIGHT if kind == "number" else TA_LEFT,
            splitLongWords=True,
        )

    def paragraph(value, kind):
        from .policy import literal

        text = "".join(c if ord(c) in glyphs else ascii(c)[1:-1] for c in literal(value))
        return Paragraph(escape(text), styles[kind])

    def captions(value, y, kind):
        p = paragraph(value, kind)
        _, h = p.wrap(available, height)
        p.drawOn(canvas, margin, y - h)
        return y - h - 4

    def draw_line(values, widths, y, kinds, background):
        cells = [paragraph(value, k) for value, k in zip(values, kinds)]
        heights = [cell.wrap(w - 12, height)[1] for cell, w in zip(cells, widths)]
        line = max(heights) + 8
        if y - line < 40:
            return None
        canvas.setFillColor(background)
        canvas.rect(margin, y - line, available, line, fill=1, stroke=0)
        x = margin
        for cell, w, h in zip(cells, widths, heights):
            cell.drawOn(canvas, x + 6, y - 4 - h)
            x += w
        return y - line

    numeric = {
        "logical_bytes",
        "files",
        "directories",
        "errors",
        "mtime_age_days",
        "birth_age_days",
        "percent_observed",
    }
    first, *extras = keys
    bands = ([list(keys)] if comparison else
             [[first, *extras[i : i + 9]] for i in range(0, len(extras), 9)] or [[first]])
    for band_number, band in enumerate(bands, 1):
        weights = [
            3.2 if comparison and key in ("path", "left", "right") else
            0.55 if comparison and key == "group" else
            2.0 if key in ("name", "path", "timestamp_completeness")
            else 1.65
            if key.endswith("_ns")
            else 1.15
            if key in ("logical_bytes", "group", "owner")
            else 0.9
            for key in band
        ]
        widths = [available * w / sum(weights) for w in weights]

        def page_header(first):
            y = height - margin
            y = captions(title, y, "title")
            y = captions(
                f"Observation {info['result_id']}  /  revision {info['revision']}  /  {info['status']}  /  {info['coverage']} coverage",
                y,
                "meta",
            )
            if first and comparison:
                interval = " to ".join(report_time(value, "standard")
                                       for value in (info["started"], info["ended"]))
                y = captions(f"Source scope: {info['scope']} · Observed {interval}", y, "meta")
                y = captions(f"{info['selection']} · Method {info['method']} · {info['filters']}", y, "meta")
                y = captions(info["note"], y, "meta")
                if info["verification_interval"]:
                    stamps = " to ".join(report_time(value, "standard") for value in info["verification_interval"])
                    y = captions(f"Verification interval: {stamps}", y, "meta")
            elif first:
                y = captions("Source scope: " + info["scope"], y, "meta")
                y = captions(
                    "Observation interval: "
                    + report_time(info["started"], "standard")
                    + " to "
                    + report_time(info["ended"], "standard")
                    + ".   Fixed age reference: "
                    + report_time(info["age_reference"], "standard"),
                    y,
                    "meta",
                )
                y = captions(
                    f"Exported directories: {info['rows']:,}.   Selection: {info['selection']}.   Sort: {info['sorting']}.   Filters: {info['filters']}.",
                    y,
                    "meta",
                )
                y = captions(
                    "Root enumeration: "
                    + info["root_enumeration"]
                    + ".   N/A means unavailable. Partial rows contain observed values. " + LOCAL_TIME_NOTE,
                    y,
                    "meta",
                )
            if len(bands) > 1:
                y = captions(f"Column group {band_number} of {len(bands)}", y, "meta")
            canvas.setFillColor(accent)
            canvas.setFont("BranchTable", 8)
            footer = "Comparison results" if comparison else "Observed recursive branch summaries"
            canvas.drawString(margin, 20, "DIRANALYSER  /  " + footer)
            canvas.drawRightString(width - margin, 20, f"Page {canvas.getPageNumber()}")
            compact = {
                "logical_bytes": "Logical size",
                "mtime_age_days": "Modified age (days)",
                "birth_age_days": "Creation age (days)",
                "newest_mtime_ns": "Latest subtree modification",
                "newest_birth_ns": "Latest subtree creation",
            }
            return draw_line(
                [compact.get(k, labels[k]) for k in band], widths, y - 5, ["label"] * len(band), accent
            )

        y = page_header(True)
        for i, row in enumerate(rows()):
            values = []
            for key in band:
                val = row.get(key)
                if val is None:
                    val = "N/A"
                elif key.endswith("_ns"):
                    val = report_time(val, "standard")
                elif key == "logical_bytes":
                    val = format_size(val, system)
                elif isinstance(val, float):
                    val = f"{val:,.3f}"
                elif isinstance(val, int):
                    val = f"{val:,}"
                values.append(val)
            styles_for_row = ["number" if k in numeric else "cell" for k in band]
            bg = colors.white if i % 2 == 0 else colors.HexColor("#edf4f2")
            next_y = draw_line(values, widths, y, styles_for_row, bg)
            if next_y is None:
                canvas.showPage()
                y = page_header(False)
                next_y = draw_line(values, widths, y, styles_for_row, bg)
            if next_y is None:
                raise ValueError(
                    "A table row exceeds the PDF page. Choose CSV for its full text."
                )
            y = next_y
        canvas.showPage()
    canvas.save()
