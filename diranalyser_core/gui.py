"""Qt desktop client. Filesystem jobs and report exports run off the UI thread."""

import html
import json
import math
import os
import platform
import re
import threading
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from queue import Empty, SimpleQueue

from . import __release_status__, __version__
from .cli import APP_DIR, qt_binding

if qt_binding() == "PySide6":
    from PySide6 import QtCore as C
    from PySide6 import QtGui as G
    from PySide6 import QtWidgets as W
    from PySide6 import __version__ as BINDING_VERSION

    Signal, Shortcut = C.Signal, G.QShortcut
    BINDING = "PySide6"
else:
    from PyQt5 import QtCore as C
    from PyQt5 import QtGui as G
    from PyQt5 import QtWidgets as W

    Signal, Shortcut = C.pyqtSignal, W.QShortcut
    BINDING, BINDING_VERSION = "PyQt5", C.PYQT_VERSION_STR

from .output import filename, friendly_error, output_directory, publication_risk, validate_directory
from .report_renderer import count_label, direct_file_coverage, formatted, local_time, lookup_description
from . import permission_display as pd
from .permission_selection import ACCOUNT_STATES, LIMITS, MODES, SCOPES, SELECTORS, selection_lines
from .chart_axis import linear_axis, logarithmic_axis, size_axis, tick_text
from .cli import UNITS, size
from .model import ScanRequest, source_path
from .ordering import analysis_column, analysis_order, ordered
from .policy import literal, load_policy
from .presentation import storage_rows
from .output import report_extension
from .settings import listing_extension
from .session import Session
from .supervisor import ScanJob

Qt = C.Qt
READ = Qt.ItemDataRole.DisplayRole
ROLE = Qt.ItemDataRole.UserRole
PLAIN = Qt.TextFormat.PlainText
RIGHT = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter


def table_time(value):
    return local_time(value, detail="compact") if value is not None and value != "" else "N/A"


class TableWidths:
    """Keep operator widths separate from automatic sizing at each redraw."""

    def __init__(self, table):
        self.table = table
        self.manual = {}
        self.headings = ()
        self.updating = False
        table.horizontalHeader().sectionResized.connect(self.remember)

    def remember(self, column, old_width, width):
        if not self.updating and column < len(self.headings) and not self.table.isColumnHidden(column):
            self.manual[self.headings[column]] = width

    def apply(self, headings, widths=None):
        table = self.table
        self.updating = True
        try:
            if widths is None:
                table.resizeColumnsToContents()
                widths = {
                    j: min(table.columnWidth(j) + 12, 208)
                    if headings[j].endswith(" (local)") else table.columnWidth(j) + 12
                    for j in range(1, len(headings))
                    if not table.isColumnHidden(j)
                }
                occupied = sum(self.manual.get(headings[j], width) for j, width in widths.items())
                widths[0] = max(min(360, table.columnWidth(0)), table.viewport().width() - occupied)
            for j, width in widths.items():
                if not table.isColumnHidden(j):
                    table.setColumnWidth(j, self.manual.get(headings[j], width))
        finally:
            self.headings = headings
            self.updating = False


def label(text="", style=None):
    widget = W.QLabel()
    widget.setTextFormat(PLAIN)
    widget.setText(text)
    if style:
        widget.setObjectName(style)
    return widget


def button(text, slot, primary=False):
    b = W.QPushButton(text)
    b.clicked.connect(slot)
    if primary:
        b.setObjectName("primary")
    return b


def combo(items):
    widget = W.QComboBox()
    widget.addItems(items)
    return widget


class Coordinator(C.QThread):
    progress = Signal(str, object)
    completed = Signal(object)
    search_completed = Signal(object, object)
    failure = Signal(str)

    def __init__(self, request, replay=None, search=None):
        super().__init__()
        self.request = request
        self.replay = replay
        self.search = search
        self.commands = SimpleQueue()

    def run(self):
        try:
            if self.search is not None:
                from .search import SearchJob

                job = SearchJob(self.request, self.search)
            elif self.replay is None:
                job = ScanJob(self.request)
            else:
                job = ScanJob(self.request, replay=self.replay)
            job.start()
            old = None
            while True:
                try:
                    command = self.commands.get_nowait()
                    getattr(job, command)()
                except Empty:
                    pass
                data = job.poll()
                if data is not None:
                    if self.search is not None:
                        self.search_completed.emit(data, job.store)
                    else:
                        self.completed.emit(data)
                    return
                info = (job.state, job.progress)
                if info != old:
                    self.progress.emit(*info)
                    old = (job.state, dict(job.progress))
                time.sleep(0.04)
        except (ValueError, RuntimeError, OSError) as exc:
            self.failure.emit(friendly_error(exc))


class Export(C.QThread):
    done = Signal(object, str)

    def __init__(self, tasks):
        super().__init__()
        self.tasks = tasks
        self.stop = threading.Event()

    def run(self):
        last = None
        messages = []
        for name, operation in self.tasks:
            if self.stop.is_set():
                messages.append(name + ": cancelled")
                continue
            try:
                last = operation(self.stop.is_set)
                messages.append(name + ": exported")
            except Exception as exc:
                messages.append(name + ": " + friendly_error(exc))
        self.done.emit(last, " · ".join(messages))


class TableModel(C.QAbstractTableModel):
    headings = (
        "Directory",
        "Logical size",
        "Files",
        "Directories",
        "Coverage",
        "Latest modification in subtree (local)",
        "Own directory modification (local)",
        "Latest file modification (local)",
        "Latest creation in subtree (local)",
    )
    fields = (
        "label",
        "bytes",
        "files",
        "directories",
        "coverage",
        "newest_mtime_ns",
        "directory_mtime_ns",
        "newest_file_mtime_ns",
        "newest_birth_ns",
    )

    def __init__(self):
        super().__init__()
        self.rows = []
        self.system = "SI"
        self.column, self.descending = 1, True

    def rowCount(self, parent=C.QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=C.QModelIndex()):
        return len(self.fields)

    def data(self, index, role=READ):
        if not index.isValid() or index.row() >= len(self.rows):
            return None
        row = self.rows[index.row()]
        if role == ROLE:
            return row["key"]
        if role == Qt.ItemDataRole.TextAlignmentRole and 1 <= index.column() <= 3:
            return RIGHT.value if hasattr(RIGHT, "value") else int(RIGHT)
        if role == Qt.ItemDataRole.ToolTipRole:
            field = self.fields[index.column()]
            if field.endswith("_ns"):
                from .findings import timestamp_status

                return local_time(row.get(field)) + " · " + timestamp_status(row, field)
            detail = (
                row["coverage"]
                if row.get("bytes") is None
                else f"{count_label(row['bytes'], 'byte')} · {row['coverage']}"
            )
            return "<p>" + html.escape(row["label"] + " · " + detail) + "</p>"
        if role == READ:
            val = row.get(self.fields[index.column()])
            if row.get("mount_boundary") and index.column() not in (0, 4):
                return "N/A"
            if val is None:
                return "N/A"
            if index.column() >= 5:
                if row["key"] == "\0files" and index.column() == 6:
                    return "N/A"
                return table_time(val)
            if index.column() == 1:
                return size(val, self.system)
            return f"{val:,}" if isinstance(val, int) else val
        return None

    def headerData(self, section, orientation, role=READ):
        if role == READ and orientation == Qt.Orientation.Horizontal:
            return self.headings[section]
        return None

    def ordered(self, rows):
        field = self.fields[self.column]
        return ordered(rows, lambda r: r.get(field), self.descending, lambda r: r["key"] or "")

    def replace(self, rows):
        self.beginResetModel()
        self.rows = self.ordered(rows)
        self.endResetModel()

    def sort(self, column, order):
        if column >= 0:
            self.column, self.descending = column, order == Qt.SortOrder.DescendingOrder
            self.layoutAboutToBeChanged.emit()
            before = self.persistentIndexList()
            identities = [(self.rows[i.row()], i.column()) for i in before]
            self.rows = self.ordered(self.rows)
            indices = {id(row): idx for idx, row in enumerate(self.rows)}
            self.changePersistentIndexList(
                before, [self.index(indices[id(row)], col) for row, col in identities]
            )
            self.layoutChanged.emit()


class DirectoryChart(W.QWidget):
    selected = Signal(str)
    opened = Signal(str)
    up = Signal()

    def __init__(self):
        super().__init__()
        self.rows, self.hit = [], []
        self.key = None
        self.chart_metric, self.scale, self.system = "Logical size", "Linear", "SI"
        self.denominator = None
        self.limit = 10
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName("Interactive directory bar chart")
        self.setMinimumSize(280, 190)
        self.vertical = self.preserve_order = False
        self.show_grid = True
        self.compact_layout = False
        self.compact_scroll = W.QScrollBar(Qt.Orientation.Vertical, self)
        self.compact_scroll.setAccessibleName("Scroll Compact chart rows")
        self.compact_scroll.valueChanged.connect(self.update)
        self.compact_scroll.hide()
        self.compact_selection = None

    def amount(self, row):
        if self.chart_metric in {"Files", "Directories"}:
            return row[self.chart_metric.lower()]
        return row["bytes"]

    def measured_rows(self):
        return [
            row for row in self.rows if not row.get("mount_boundary") and self.amount(row) is not None
        ]

    def chart_total(self, rows):
        if self.denominator is not None:
            return self.denominator
        return sum(self.amount(row) or 0 for row in rows)

    def value_text(self, amount, total, *, exact=False):
        if amount is None or (self.chart_metric.endswith("%") and not total):
            return "N/A"
        if self.chart_metric.endswith("%"):
            return f"{100 * amount / total:.9g}%" if exact else f"{amount / total:.1%}"
        if self.chart_metric == "Logical size":
            return f"{amount:,} B" if exact else size(amount, self.system)
        return f"{amount:,}"

    def paintEvent(self, _):
        p = G.QPainter(self)
        self.hit = []
        p.fillRect(self.rect(), G.QColor("#fbfcfa"))
        rows = self.measured_rows()
        unknown = sum(not row.get("mount_boundary") and self.amount(row) is None for row in self.rows)
        ranked = (
            rows
            if self.preserve_order
            else sorted(rows, key=lambda row: (self.amount(row) is None, -(self.amount(row) or 0)))[
                : self.limit
            ]
        )
        measured = [self.amount(row) for row in ranked if self.amount(row) is not None]
        total = self.chart_total(rows) if self.chart_metric.endswith("%") else None
        compact = self.compact_layout and not self.vertical
        if not ranked or (not compact and (not measured or total == 0)):
            self.compact_scroll.hide()
            message = (
                "No directory bars"
                if not ranked
                else "Percentage unavailable · denominator unknown or zero"
                if total == 0
                else "No measured values"
            )
            p.drawText(
                self.rect(),
                Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap,
                message + (f" · {unknown} N/A" if unknown else ""),
            )
            p.end()
            return

        largest = max(measured, default=0)
        divisor, title = 1, self.chart_metric
        if total is not None:
            divisor = total / 100 if total else None
            title = title.removesuffix(" %") + " (%)"
        elif self.chart_metric == "Logical size":
            unit, divisor = size_axis(largest, self.system)
            title += f" ({unit})"
        log = self.scale == "Log"
        if log:
            title += " · Log10"
        peak = largest / divisor if divisor else 0
        if total is not None and (not compact or not peak):
            peak = max(100, peak)
        font = p.fontMetrics()
        line = font.height() + 3
        width = self.width()
        if compact:
            ranked, width = self.compact_page(ranked, line)
        else:
            self.compact_scroll.hide()
        labels = [self.value_text(self.amount(row), total) for row in ranked]
        if unknown:
            title += f" · {unknown} N/A omitted"
        if any(row.get("coverage") == "partial" for row in self.rows):
            title += " · observed"
        numeric_length = (
            self.height() - 3 * line if self.vertical else width - 48 if compact else self.width() * 0.55
        )
        tick_spacing = line + 4 if self.vertical else 70
        if log:
            smallest = min((n / divisor for n in measured if n > 0 and divisor), default=0)
            axis = logarithmic_axis(smallest, peak, numeric_length, tick_spacing, exact_end=compact)
        else:
            axis = linear_axis(
                peak,
                max(1, min(7, int(numeric_length / tick_spacing))),
                integer=self.chart_metric in {"Files", "Directories"} or divisor == 1 and total is None,
                exact_end=compact,
            )
        tick_labels = [tick_text(tick) for tick in axis.ticks]
        tick_width = max(map(font.horizontalAdvance, tick_labels))
        bounds = self.rect()
        if self.vertical:
            # The category labels may use the full slot width below the baseline.
            left = line + tick_width + 13
            plot = C.QRectF(
                left, line, max(1, bounds.width() - left - 8), max(1, bounds.height() - 2 * line - 8)
            )
            if font.horizontalAdvance(title) > plot.height():
                title = title.replace("Size / ", "").replace("Logical size", "Size")
        elif compact:
            margin = max(12, math.ceil(tick_width / 2) + 3)
            plot = C.QRectF(
                margin,
                line / 2,
                max(1, width - 2 * margin),
                min(bounds.height() - 3 * line, len(ranked) * (line + 22)),
            )
        else:
            left = min(max(70, int(bounds.width() * 0.24)), 170)
            right = min(
                max(tick_width // 2 + 5, max(map(font.horizontalAdvance, labels)) + 13),
                int(bounds.width() * 0.33),
            )
            plot = C.QRectF(
                left,
                line / 2,
                max(1, bounds.width() - left - right),
                min(bounds.height() - 3 * line, len(ranked) * 46),
            )
        self.draw_bars(p, plot, ranked, labels, divisor, axis, tick_labels, title, line)
        p.end()

    def compact_page(self, rows, line):
        height = self.height() - 3 * line
        page_size = max(1, int(height // (line + 17)))
        scroll = self.compact_scroll
        scroll.setPageStep(page_size)
        scroll.setRange(0, max(0, len(rows) - page_size))
        width = self.width()
        if scroll.maximum():
            scroll_width = scroll.sizeHint().width()
            width -= scroll_width
            scroll.setGeometry(width, line // 2, scroll_width, height)
            scroll.show()
        else:
            scroll.hide()
        if self.key != self.compact_selection:
            self.compact_selection = self.key
            if self.key is not None:
                index = next((i for i, row in enumerate(rows) if row["key"] == self.key), None)
                if index is not None:
                    scroll.setValue(min(index, max(scroll.value(), index - page_size + 1)))
        return rows[scroll.value() : scroll.value() + page_size], width

    def draw_bars(self, p, plot, rows, labels, divisor, axis, tick_labels, title, line):
        vertical = self.vertical
        step = (plot.width() if vertical else plot.height()) / len(rows)
        for i, row in enumerate(rows):
            slot = (
                C.QRectF(plot.left() + i * step, plot.top(), step, plot.height() + line)
                if vertical
                else C.QRectF(3, plot.top() + i * step, self.width() - 6, step)
            )
            self.hit.append((slot.toRect(), row))
            if row["key"] and row["key"] == self.key:
                p.fillRect(slot, G.QColor("#d9eee8"))

        def point(value):
            return (
                plot.bottom() - plot.height() * axis.fraction(value)
                if vertical
                else (plot.left() + plot.width() * axis.fraction(value))
            )

        if self.show_grid:
            length = plot.height() if vertical else plot.width()
            p.save()
            for ticks, color, width in (
                (axis.minor_grid(length), "#e3ece7", 0.6),
                (axis.major_grid, "#dbe5df", 1.0),
            ):
                p.setRenderHint(G.QPainter.RenderHint.Antialiasing, width < 1)
                pen = G.QPen(G.QColor(color))
                pen.setWidthF(width)
                p.setPen(pen)
                for tick in ticks:
                    at = point(tick)
                    endpoints = (
                        (plot.left(), at, plot.right(), at)
                        if vertical
                        else (at, plot.top(), at, plot.bottom())
                    )
                    p.drawLine(C.QLineF(*endpoints))
            p.restore()

        font = p.fontMetrics()
        every = max(1, math.ceil((54 if vertical else line) / step))
        for i, (row, value) in enumerate(zip(rows, labels)):
            amount = self.amount(row)
            ratio = (
                min(1, max(0, axis.fraction(amount / divisor))) if amount is not None and divisor else 0
            )
            color = G.QColor("#24776c" if row["key"] else "#899994")
            at = plot.left() + i * step if vertical else plot.top() + i * step
            center = at + step / 2
            p.setPen(G.QColor("#213a36"))
            if vertical:
                height = plot.height() * ratio
                span = step * 0.68
                p.fillRect(C.QRectF(center - span / 2, plot.bottom() - height, span, height), color)
                if font.horizontalAdvance(value) + 4 <= step:
                    p.drawText(
                        C.QRectF(at, plot.bottom() - height - line, step, line),
                        Qt.AlignmentFlag.AlignCenter,
                        value,
                    )
                if i % every == 0:
                    available = step * min(every, 2 * i + 1, 2 * (len(rows) - i) - 1) - 2
                    category = font.elidedText(
                        row["label"], Qt.TextElideMode.ElideRight, max(0, int(available))
                    )
                    p.drawText(
                        C.QRectF(center - available / 2, plot.bottom() + 5, available, line),
                        Qt.AlignmentFlag.AlignCenter,
                        category,
                    )
                    p.setPen(G.QColor("#61746e"))
                    p.drawLine(C.QLineF(center, plot.bottom(), center, plot.bottom() + 3))
            elif self.compact_layout:
                self.draw_compact_bar(p, plot, at, step, line, ratio, color, row["label"], value)
            else:
                thickness = min(12, step * 0.62)
                p.fillRect(
                    C.QRectF(plot.left(), center - thickness / 2, plot.width() * ratio, thickness), color
                )
                if i % every == 0:
                    category = font.elidedText(
                        row["label"], Qt.TextElideMode.ElideRight, int(plot.left() - 13)
                    )
                    p.drawText(
                        C.QRectF(4, center - line / 2, plot.left() - 12, line),
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                        category,
                    )
                    p.drawText(
                        C.QRectF(
                            plot.right() + 6, center - line / 2, self.width() - plot.right() - 10, line
                        ),
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                        value,
                    )
                    p.setPen(G.QColor("#61746e"))
                    p.drawLine(C.QLineF(plot.left() - 3, center, plot.left(), center))

        p.setPen(G.QColor("#61746e"))
        p.drawLine(plot.bottomLeft(), plot.bottomRight())
        if vertical or not self.compact_layout:
            p.drawLine(plot.bottomLeft(), plot.topLeft())
        # Thin tick labels when adjacent text would collide in a narrow pane.
        previous_right = -math.inf if self.compact_layout and not vertical else -1
        for tick, label_text in zip(axis.ticks, tick_labels):
            at = point(tick)
            if vertical:
                p.drawLine(C.QLineF(plot.left() - 4, at, plot.left(), at))
                p.drawText(
                    C.QRectF(line + 2, at - line / 2, plot.left() - line - 9, line),
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                    label_text,
                )
            else:
                p.drawLine(C.QLineF(at, plot.bottom(), at, plot.bottom() + 4))
                width = font.horizontalAdvance(label_text) + 2
                if at - width / 2 > previous_right + 5:
                    p.drawText(
                        C.QRectF(at - width / 2, plot.bottom() + 5, width, line),
                        Qt.AlignmentFlag.AlignCenter,
                        label_text,
                    )
                    previous_right = at + width / 2

        p.setPen(G.QColor("#213a36"))
        if vertical:
            p.save()
            p.translate(0, plot.bottom())
            p.rotate(-90)
            p.drawText(C.QRectF(0, 2, plot.height(), line), Qt.AlignmentFlag.AlignCenter, title)
            p.restore()
        else:
            p.drawText(
                C.QRectF(4, plot.bottom() + line + 5, self.width() - 8, line),
                Qt.AlignmentFlag.AlignCenter,
                title,
            )

    @staticmethod
    def draw_compact_bar(p, plot, top, step, line, ratio, color, name, value):
        font = p.fontMetrics()
        value_width = font.horizontalAdvance(value) + 2
        name_width = max(1, plot.width() - value_width - 14)
        p.drawText(
            C.QRectF(plot.left(), top, name_width, line),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            font.elidedText(name, Qt.TextElideMode.ElideRight, int(name_width)),
        )
        p.drawText(
            C.QRectF(plot.right() - value_width, top, value_width, line),
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
            value,
        )
        thickness = min(9, max(1, step - line - 9))
        p.fillRect(C.QRectF(plot.left(), top + line + 4, plot.width() * ratio, thickness), color)

    def row_at(self, event):
        return next(
            (
                row
                for rect, row in self.hit
                if rect.contains(
                    event.pos() if not hasattr(event, "position") else event.position().toPoint()
                )
            ),
            None,
        )

    def mousePressEvent(self, event):
        row = self.row_at(event)
        if row and row["key"] and event.button() == Qt.MouseButton.LeftButton:
            self.selected.emit(row["key"])

    def mouseDoubleClickEvent(self, event):
        row = self.row_at(event)
        if row and row["key"] and event.button() == Qt.MouseButton.LeftButton:
            self.opened.emit(row["key"])

    def mouseMoveEvent(self, event):
        row = self.row_at(event)
        if row:
            amount = self.amount(row)
            if self.chart_metric.endswith("%"):
                total = self.chart_total(self.measured_rows())
                value = (
                    f"{self.value_text(amount, total, exact=True)} ({amount:,} / {total:,} B)"
                    if amount is not None and total
                    else "N/A"
                )
            else:
                value = self.value_text(amount, None, exact=True)
            text = f"{row['label']}\n{value} · {row['coverage']}"
            W.QToolTip.showText(
                (
                    event.globalPosition().toPoint()
                    if hasattr(event, "globalPosition")
                    else event.globalPos()
                ),
                "<p>" + html.escape(text).replace("\n", "<br>") + "</p>",
                self,
            )

    def wheelEvent(self, event):
        scroll = self.compact_scroll
        delta = event.angleDelta().y() or event.pixelDelta().y()
        if scroll.isVisible() and delta:
            scroll.setValue(scroll.value() - (1 if delta > 0 else -1))
            event.accept()
        else:
            super().wheelEvent(event)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Backspace:
            self.up.emit()
        elif event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.key:
            self.opened.emit(self.key)
        else:
            super().keyPressEvent(event)


class SourcePicker(W.QDialog):
    """User-directed, bounded directory browser with no persisted recent locations."""

    def __init__(self, current, parent):
        super().__init__(parent)
        self.setWindowTitle("Open source directory")
        self.policy = parent.policy
        self.show_names = parent.named_display()
        self.worker = None
        self.pending_close = None
        form = W.QVBoxLayout(self)
        self.path = W.QLineEdit(current)
        if not self.show_names:
            self.path.setEchoMode(W.QLineEdit.EchoMode.Password)
        self.path.setPlaceholderText("Enter an authorized directory")
        form.addWidget(self.path)
        self.list_button = button("List subdirectories", self.browse)
        form.addWidget(self.list_button)
        self.list = W.QListWidget()
        self.list.itemDoubleClicked.connect(self.descend)
        form.addWidget(self.list)
        self.note = label("Lists up to 200 subdirectories on request.")
        form.addWidget(self.note)
        form.addWidget(button("Use this directory", self.accept, True))

    def browse(self):
        target = self.path.text()
        if not target or self.worker:
            return
        self.list.clear()
        self.list_button.setEnabled(False)
        self.note.setText("Reading immediate directories…")
        self.worker = Coordinator(
            ScanRequest(target, policy=self.policy, traversal_depth=1, max_nodes=201)
        )
        self.worker.completed.connect(self.show_rows)
        self.worker.failure.connect(self.note.setText)
        self.worker.finished.connect(self.finished_browse)
        self.worker.start()

    def show_rows(self, result):
        if source_path(self.path.text()) != result["root"]:
            return
        for node in sorted(result["nodes"], key=lambda r: r["path"]):
            if node["path"] != ".":
                item = W.QListWidgetItem(
                    literal(node["path"]) if self.show_names else f"Directory {self.list.count() + 1}"
                )
                item.setData(ROLE, node["path"])
                self.list.addItem(item)
        self.note.setText(
            f"{count_label(self.list.count(), 'directory', 'directories')} shown (limit 200) · {count_label(result['errors'], 'error')}"
        )

    def finished_browse(self):
        self.worker.deleteLater()
        self.worker = None
        self.list_button.setEnabled(True)
        if self.pending_close is not None:
            self.done(self.pending_close)

    def done(self, code):
        if self.worker:
            self.pending_close = code
            self.worker.commands.put("cancel")
            self.note.setText("Closing after worker cancellation…")
        else:
            super().done(code)

    def descend(self, item):
        self.path.setText(str(Path(source_path(self.path.text()), item.data(ROLE))))
        self.browse()


class GuideBrowser(W.QTextBrowser):
    def __init__(self, docs):
        super().__init__()
        self.docs = docs
        self.images = {}
        self.image_layout = None
        self.fit_timer = C.QTimer(self)
        self.fit_timer.setSingleShot(True)
        self.fit_timer.timeout.connect(self.fit_images)
        self.setOpenLinks(False)

    def local_path(self, url):
        base = self.document().baseUrl()
        target = base.resolved(url)
        if not target.isLocalFile() or target.host() != base.host():
            return None
        path = Path(os.path.abspath(target.toLocalFile()))
        policy_example = self.docs.parent / "diranalyser-policy.example.json"
        if path.is_relative_to(self.docs) or path == policy_example:
            resolved = path.resolve()
            if resolved.is_relative_to(self.docs) or resolved == policy_example:
                return resolved
        return None

    def loadResource(self, kind, url):
        if kind == G.QTextDocument.ResourceType.ImageResource:
            path = self.local_path(url)
            if path and path.is_file():
                return G.QImage(str(path))
        return C.QByteArray()

    def load_images(self):
        self.images.clear()
        self.image_layout = None
        block = self.document().begin()
        while block.isValid():
            fragments = block.begin()
            while not fragments.atEnd():
                fmt = fragments.fragment().charFormat()
                if fmt.isImageFormat():
                    url = C.QUrl(fmt.toImageFormat().name())
                    if url not in self.images:
                        image = self.loadResource(G.QTextDocument.ResourceType.ImageResource, url)
                        if isinstance(image, G.QImage) and not image.isNull():
                            self.images[url] = image
                fragments += 1
            block = block.next()
        self.fit_images()

    def fit_images(self):
        if not self.images:
            return
        doc = self.document()
        ratio = self.devicePixelRatioF()
        width = max(1, math.floor((self.viewport().width() - 2 * doc.documentMargin()) * ratio))
        if self.image_layout == (width, ratio):
            return
        self.image_layout = width, ratio
        for url, original in self.images.items():
            # Resize from the captured pixels once, at the display's pixel density.
            image = (
                original.scaledToWidth(width, Qt.TransformationMode.SmoothTransformation)
                if width < original.width()
                else G.QImage(original)
            )
            image.setDevicePixelRatio(ratio)
            doc.addResource(
                G.QTextDocument.ResourceType.ImageResource, doc.baseUrl().resolved(url), image
            )
        doc.markContentsDirty(0, doc.characterCount())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.fit_timer.start(0)


class GuideDialog(W.QDialog):
    def __init__(self, parent, docs):
        super().__init__(parent)
        self.setWindowTitle("Diranalyser Help")
        self.resize(800, 660)
        layout = W.QVBoxLayout(self)
        self.back = button("Operating guide", lambda: self.show_document(docs / "guide.md"))
        self.note = label()
        self.note.setWordWrap(True)
        self.browser = GuideBrowser(docs)
        self.browser.anchorClicked.connect(self.follow_link)
        layout.addWidget(self.back)
        layout.addWidget(self.browser, 1)
        layout.addWidget(self.note)
        self.show_document(docs / "guide.md")

    def event(self, event):
        if event.type() == getattr(C.QEvent.Type, "DevicePixelRatioChange", None) and hasattr(
            self, "browser"
        ):
            self.browser.fit_timer.start(0)
        return super().event(event)

    def showEvent(self, event):
        super().showEvent(event)
        if not self.windowHandle().property("guideScreenConnected"):
            self.windowHandle().screenChanged.connect(lambda *_: self.browser.fit_timer.start(0))
            self.windowHandle().setProperty("guideScreenConnected", True)

    def show_document(self, path):
        self.note.hide()
        self.browser.document().setBaseUrl(C.QUrl.fromLocalFile(str(path)))
        try:
            contents = path.read_text(encoding="utf-8")
            if path.suffix == ".md":
                self.browser.setMarkdown(contents)
            else:
                self.browser.setPlainText(contents)
        except OSError, UnicodeError:
            self.browser.setPlainText(f"Could not open the bundled help document: {path.name}")
        self.browser.load_images()
        self.browser.moveCursor(G.QTextCursor.MoveOperation.Start)
        self.back.setVisible(path.name != "guide.md")

    def follow_link(self, url):
        try:
            path = self.browser.local_path(url)
            if path is None:
                self.note.setText("This link is outside the offline guide.")
                self.note.show()
                return
            if path != Path(self.browser.document().baseUrl().toLocalFile()):
                if path.suffix.lower() in {".md", ".json"}:
                    self.show_document(path)
                else:
                    self.note.setText("Open this bundled artifact separately to view it.")
                    self.note.show()
            if url.hasFragment():
                self.scroll_to_heading(url.fragment())
        except OSError, RuntimeError, ValueError:
            self.note.setText("Could not open the bundled help link.")
            self.note.show()

    def scroll_to_heading(self, fragment):
        block = self.browser.document().begin()
        while block.isValid():
            if block.blockFormat().headingLevel():
                slug = re.sub(r"[^\w -]", "", block.text().lower()).replace(" ", "-")
                if slug == fragment:
                    self.browser.setTextCursor(G.QTextCursor(block))
                    self.browser.ensureCursorVisible()
                    return
            block = block.next()


class AboutDialog(W.QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("About Diranalyser")
        layout = W.QVBoxLayout(self)
        layout.addWidget(label("Diranalyser", "title"))
        layout.addWidget(label(f"Version {__version__} · {__release_status__}"))
        layout.addWidget(label("Read-only storage analysis and cleanup decision support."))
        try:
            license_lines = (APP_DIR / "LICENSE").read_text(encoding="utf-8").splitlines()
        except OSError, UnicodeError:
            license_lines = []
        layout.addWidget(
            label(
                next(
                    (line for line in license_lines if line.startswith("Copyright (c) ")),
                    "Copyright information unavailable.",
                )
            )
        )
        layout.addWidget(label("MIT License · See LICENSE in the distribution."))

        try:
            with (APP_DIR / "pyproject.toml").open("rb") as stream:
                urls = tomllib.load(stream)["project"].get("urls", {})
            repository = C.QUrl(urls.get("Repository", ""))
        except OSError, KeyError, ValueError, TypeError:
            repository = C.QUrl()
        if repository.scheme() == "https" and repository.host() == "github.com":
            link = W.QLabel(
                f'<a href="{html.escape(repository.toString(), quote=True)}">GitHub repository</a>'
            )
            link.setOpenExternalLinks(True)
            layout.addWidget(link)

        runtime = W.QFormLayout()
        runtime.addRow("Python", label(platform.python_version()))
        runtime.addRow("Qt binding", label(f"{BINDING} {BINDING_VERSION} (Qt {C.qVersion()})"))
        runtime.addRow("Operating system", label(C.QSysInfo.prettyProductName()))
        runtime.addRow("Architecture", label(platform.machine() or C.QSysInfo.currentCpuArchitecture()))
        layout.addLayout(runtime)
        close = W.QDialogButtonBox(W.QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.close)
        layout.addWidget(close)


STYLE = """
QMainWindow,QDialog { background:#f3f5f2; color:#172d29; }
QWidget { font-family:sans-serif; font-size:13px; }
QLabel#title { font-size:26px; font-weight:650; color:#163c34; }
QLabel#heading { font-size:16px; font-weight:600; color:#183c35; }
QLabel#number { font-size:25px; font-weight:600; color:#194c40; }
QFrame#card,QTableView,QPlainTextEdit { background:#ffffff; border:1px solid #d2dcd5; border-radius:4px; }
QLineEdit,QComboBox,QSpinBox { padding:5px; background:white; color:#182b25; border:1px solid #afc0b5; border-radius:4px; }
QPushButton { padding:6px 11px; color:#183d33; background:#f9fbfa; border:1px solid #aabcd0; border-radius:4px; }
QPushButton#primary { background:#176452; color:white; border-color:#176452; font-weight:600; }
QPushButton:disabled { color:#859189; background:#ebefec; border-color:#cdd6cf; }
QTableView { selection-background-color:#cee6de; selection-color:#172e29; gridline-color:#e6ece8; }
QHeaderView::section { padding:6px; background:#e3ece6; color:#26463a; border:0; }
QTabBar::tab { padding:7px 18px; }
"""


class FileDialog(W.QDialog):
    """Read-only, globally filtered pages with explicit local artifact actions."""

    def __init__(
        self,
        window,
        result,
        directory,
        immediate,
        live,
        predicate=None,
        title="File listing",
        inspection=False,
    ):
        super().__init__(window)
        from .fileview import immediate_rows, retained_rows

        self.window, self.result, self.directory = window, result, directory
        self.worker = self.cursor = None
        self.shown, self.cursors = [], []
        self.predicate = predicate
        self.setWindowTitle(title)
        self.resize(940, 540)
        layout = W.QVBoxLayout(self)
        self.heading = label(literal(directory), "title")
        self.provenance = label()
        self.listing_title = title
        layout.addWidget(self.heading)
        layout.addWidget(self.provenance)
        self.scope = combo(
            ["Current directory"]
            if live
            else ["Current directory", "Current directory and subdirectories", "Entire scanned tree"]
        )
        self.scope.setCurrentIndex(0 if immediate or live else 1)
        self.inspection = inspection
        self.origin = result
        self.live = live
        if inspection or predicate:
            self.scope.model().item(2).setEnabled(Path(result["root"]) == Path(window.session.base.root))
        self.query = W.QLineEdit()
        self.query.setPlaceholderText("Filter name or path")
        self.minimum = W.QLineEdit()
        self.minimum.setPlaceholderText("Min size")
        self.size_unit = combo(list(UNITS[3:]))
        self.since, self.until = W.QLineEdit(), W.QLineEdit()
        self.since.setPlaceholderText("From YYYY-MM-DD")
        self.until.setPlaceholderText("Through YYYY-MM-DD")
        self.sort = combo(["Path", "Size", "Modified", "Extension", "Name"])
        self.order = combo(["Ascending", "Descending"])
        row = W.QHBoxLayout()
        for w in (
            self.scope,
            self.query,
            self.minimum,
            self.size_unit,
            self.since,
            self.until,
            self.sort,
            self.order,
            button("Apply", self.first),
        ):
            row.addWidget(w)
        layout.addLayout(row)
        self.table = W.QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Name", "Path", "Bytes", "Size", "Modified (local)", "Extension"]
        )
        self.table.horizontalHeader().sectionClicked.connect(self.header_sort)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.context_menu)
        self.table.setSelectionBehavior(W.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)
        self.note = label()
        layout.addWidget(self.note)
        self.actions = W.QHBoxLayout()
        layout.addLayout(self.actions)
        self.previous = button("Previous page", self.prev)
        self.more = button("Next page", self.next_page)
        self.actions.addWidget(self.previous)
        self.actions.addWidget(self.more)
        receipt = result.get("listing_receipt") or {}
        if receipt and window.policy.file_listing:
            path = Path(receipt["path"])
            self.actions.addWidget(button("Open listing", lambda: window.open_local(path)))
            self.actions.addWidget(
                button("Open Output Directory", lambda: window.open_local(path.parent))
            )
        self.actions.addWidget(
            button("Open Source Directory", lambda: window.open_directory(self.source_directory()))
        )
        if not receipt and window.settings.values.get("output_directory"):
            self.actions.addWidget(
                button("Open Output Directory", lambda: window.open_directory(window.exp_path.text()))
            )
        if window.named_report() and window.policy.file_listing:
            self.actions.addWidget(button("Export selected", lambda: self.export(True)))
            full = button("Export filtered", lambda: self.export(False))
            full.setToolTip("Stream all matching rows in original listing or observation order.")
            self.actions.addWidget(full)
        self.actions.addWidget(button("Back", self.reject))
        if live:
            key = window.session.node(window.current)["object_key"]
            self.source = lambda: immediate_rows(directory, key)
        else:
            self.source = lambda: (
                iter(self.result["extensions"]["inspection"]["rows"])
                if self.inspection
                else retained_rows(self.result, window.policy)
            )
        self.scope.currentIndexChanged.connect(self.first)
        self.first()

    def source_directory(self):
        return Path(self.result["root"]) if self.scope.currentIndex() == 2 else self.directory

    def header_sort(self, column):
        idx = (4, 0, 1, 1, 2, 3)[column]
        if self.sort.currentIndex() == idx:
            self.order.setCurrentIndex(1 - self.order.currentIndex())
        else:
            self.sort.setCurrentIndex(idx)
            self.order.setCurrentIndex(0)
        self.first()

    def context_menu(self, pos):
        item = self.table.itemAt(pos)
        if item:
            path = Path(self.shown[item.row()][0])
            menu = W.QMenu(self)
            self.window.path_actions(menu, path, False, self.source_directory())
            menu.exec(self.table.viewport().mapToGlobal(pos))

    def first(self):
        if self.worker:
            return
        self.cursors = [None]
        try:
            from .findings import exact_bytes
            from datetime import date

            if not self.live:
                self.result = (
                    self.window.session.latest(".")
                    if self.scope.currentIndex() == 2
                    and self.directory != Path(self.window.session.base.root)
                    and not self.inspection
                    else self.origin
                )
            has_time = (
                self.inspection
                or self.live
                or self.result.get("listing_extended")
                or self.window.policy.inventory
                and self.result.get("inventory_receipt")
                or not self.result.get("listing_receipt")
            )
            for field in (self.since, self.until):
                field.setEnabled(bool(has_time))
                field.setToolTip(
                    "Local calendar date" if has_time else "Basic CSV contains only File and Size"
                )
            self.heading.setText(literal(self.source_directory()))
            self.provenance.setText(
                (
                    "Live non-recursive inspection"
                    if self.live
                    else "Observation " + self.result["result_id"]
                )
                + " · "
                + local_time(self.result["ended"])
                + " · "
                + self.listing_title
                + ("" if has_time else " · Modification times unavailable in this basic listing")
            )
            self.criteria = dict(
                directory=self.directory if self.scope.currentIndex() != 2 else None,
                recursive=self.scope.currentIndex() == 1,
                modified_since=date.fromisoformat(self.since.text())
                if has_time and self.since.text()
                else None,
                modified_until=date.fromisoformat(self.until.text())
                if has_time and self.until.text()
                else None,
                query=self.query.text(),
                minimum=exact_bytes(self.minimum.text() or "0", self.size_unit.currentText()),
                predicate=self.predicate,
            )
            if self.criteria["minimum"] < 0:
                raise ValueError
        except ValueError:
            self.note.setText("Check minimum size and local date limits (YYYY-MM-DD).")
            return
        self.sorting = self.sort.currentIndex(), bool(self.order.currentIndex())
        self.read()

    def read(self):
        from .fileview import filtered, page

        def fetch(check):
            rows = filtered(self.source(), **self.criteria, cancelled=check)
            return page(rows, *self.sorting, after=self.cursors[-1])

        self.start("Read file observations", fetch)

    def start(self, name, operation):
        self.worker = Export([(name, operation)])
        self.worker.done.connect(self.received)
        self.worker.finished.connect(self.finished_work)
        self.scope.setEnabled(False)
        self.previous.setEnabled(False)
        self.more.setEnabled(False)
        self.note.setText("Processing all matching observations…")
        self.worker.start()

    def received(self, data, message):
        if data is None:
            self.note.setText(message)
            self.cursor = None
            self.table.setRowCount(0)
            self.shown = []
            return
        if isinstance(data, Path):
            self.note.setText("Exported to " + literal(data))
            return
        self.shown, count, self.cursor = data
        self.table.setRowCount(len(self.shown))
        for index, (name, n, modified, ext) in enumerate(self.shown):
            for col, v in enumerate(
                (
                    os.path.basename(name),
                    name,
                    f"{n:,}",
                    size(n, self.window.unit.currentText()),
                    table_time(modified),
                    ext,
                )
            ):
                cell = W.QTableWidgetItem(literal(v))
                if col in (2, 3):
                    cell.setTextAlignment(RIGHT)
                cell.setToolTip("<p>" + html.escape(local_time(modified) if col == 4 else literal(name)) + "</p>")
                self.table.setItem(index, col, cell)
        self.table.resizeColumnsToContents()
        self.table.setColumnWidth(1, min(350, self.table.columnWidth(1)))
        total = self.result["summary"]["files"]
        self.note.setText(
            f"{self.scope.currentText()} · {count:,} matching retained · {len(self.shown)} shown · {count_label(total, 'regular file')} in the sealed observation · {self.result['coverage']} coverage"
        )
        if self.inspection:
            detail = self.result["extensions"]["inspection"]
            self.note.setText(
                self.note.text()
                + f" · Targeted collection: {detail['matches']} matched, {len(detail['rows'])} retained (1,000 rows / 1 MiB limit)"
            )

    def finished_work(self):
        self.worker.deleteLater()
        self.worker = None
        self.scope.setEnabled(True)
        self.previous.setEnabled(len(self.cursors) > 1)
        self.more.setEnabled(self.cursor is not None)
        if getattr(self, "closing", False):
            self.reject()

    def prev(self):
        if not self.worker and len(self.cursors) > 1:
            self.cursors.pop()
            self.read()

    def next_page(self):
        if not self.worker and self.cursor is not None:
            self.cursors.append(self.cursor)
            if len(self.cursors) > 64:
                del self.cursors[1]
            self.read()

    def export(self, selected):
        if self.worker:
            return
        from .fileview import export_rows, filtered
        from .policy import from_dict

        w = self.window
        policy = w.policy.intersect(from_dict(self.result["policy"]))
        if not (
            policy.identifiers and policy.identified_reports and policy.file_listing and w.named_report()
        ):
            self.note.setText("Export disabled by policy.")
            return
        selected_indices = sorted(index.row() for index in self.table.selectionModel().selectedRows())
        picked = [self.shown[i] for i in selected_indices]
        if selected and not picked:
            self.note.setText("Select one or more file rows.")
            return
        folder = w.destination(w.roots, True)
        if folder is None:
            return
        opts = w.settings.values.copy()
        suffix = ".tsv" if opts["delimiter"] == "\t" else ".csv"
        path = w.choose_name(
            folder, self.result["root"], "file-findings", suffix, True, datetime.now(timezone.utc)
        )
        if path:
            self.start(
                "File findings",
                lambda check: export_rows(
                    picked if selected else filtered(self.source(), **self.criteria, cancelled=check),
                    path,
                    opts,
                    policy,
                    self.result,
                    check,
                ),
            )

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Backspace and not isinstance(self.focusWidget(), W.QLineEdit):
            self.reject()
            return
        super().keyPressEvent(event)

    def done(self, code):
        if self.worker:
            self.closing = True
            self.worker.stop.set()
            return
        super().done(code)


from .gui_exports import ObservationActions


class Window(ObservationActions, W.QMainWindow):
    def __init__(self, policy, settings, path=None):
        super().__init__()
        self.policy, self.settings = policy, settings
        settings.policy = policy
        self.last_report = self.retained_inventory = self.retained_listing = None
        self.last_bundle = self.last_manifest = None
        self.output_approvals = set()
        self.scan_outputs = {}
        self.session, self.job, self.exporter = None, None, None
        self.previous_observation = self.alternate_view = None
        self.current, self.roots, self.last, self.options = ".", set(), None, {}
        self.closing = False
        self.pending_policy = self.pending_session = self.last_attempt = self.pending_inspection = (
            self.inspection_cache
        ) = None
        self.history, self.forward = [], []
        self.pending_navigation = None
        self.navigation_cancelled = False
        self.help_dialog = self.about_dialog = None
        self.setWindowTitle("Diranalyser")
        self.resize(1130, 740)
        container = W.QWidget()
        self.setCentralWidget(container)
        layout = W.QVBoxLayout(container)
        layout.setContentsMargins(20, 12, 20, 14)
        layout.setSpacing(10)
        top = W.QHBoxLayout()
        layout.addLayout(top)
        top.addWidget(label("Diranalyser", "title"))
        top.addStretch()
        top.addWidget(label("Profile"))
        self.profile = combo(["quick", "inactivity", "detailed", "lifecycle"])
        self.profile.setCurrentText(settings.values["profile"])
        top.addWidget(self.profile)
        top.addWidget(button("Options…", self.configure))
        self.help_button = button("Help", self.show_help)
        self.help_button.setToolTip("Open the operating guide (F1).")
        top.addWidget(self.help_button)
        source = W.QHBoxLayout()
        layout.addLayout(source)
        self.address = W.QLineEdit(path or "")
        self.address.setAccessibleName("Source directory")
        self.address.setPlaceholderText("Enter a directory to analyse")
        self.address.returnPressed.connect(self.start_root)
        source.addWidget(self.address)
        source.addWidget(button("Browse…", self.browse))
        self.start = button("Scan", self.start_root, True)
        source.addWidget(self.start)
        self.list_files = W.QCheckBox("List all files (CSV)")
        source.addWidget(self.list_files)
        self.timestamps = W.QCheckBox("Include modification times in CSV")
        self.timestamps.setToolTip(
            "Authorize complete interactive metadata and the four-column extended CSV for this listing."
        )
        self.timestamps.setChecked(settings.values["extended_listing"])
        self.timestamps.toggled.connect(lambda on: self.settings.values.update(extended_listing=on))
        self.timestamps.setVisible(False)
        source.addWidget(self.timestamps)
        self.list_files.toggled.connect(self.timestamps.setVisible)
        self.list_files.toggled.connect(self.listing_selected)
        self.pause = button("Pause", self.toggle_pause)
        self.cancel = button("Cancel", self.cancel_job)
        source.addWidget(self.pause)
        source.addWidget(self.cancel)
        self.metrics_box = W.QWidget()
        cards = W.QHBoxLayout(self.metrics_box)
        cards.setContentsMargins(0, 0, 0, 0)
        self.metrics = []
        for text in ("Observed logical size", "Regular files", "Descendant directories", "Size / Quota"):
            card = W.QFrame()
            card.setObjectName("card")
            box = W.QVBoxLayout(card)
            box.addWidget(label(text))
            val = label("—", "number")
            box.addWidget(val)
            self.metrics.append(val)
            cards.addWidget(card)
        layout.addWidget(self.metrics_box)
        self.evidence_box = W.QWidget()
        evidence_row = W.QHBoxLayout(self.evidence_box)
        evidence_row.setContentsMargins(0, 0, 0, 0)
        self.coverage_note = label()
        evidence_row.addWidget(self.coverage_note, 1)
        self.previous_button = button("Other observation…", self.show_previous)
        self.diagnostic_button = button("Error details…", self.error_details)
        evidence_row.addWidget(self.previous_button)
        evidence_row.addWidget(self.diagnostic_button)
        layout.addWidget(self.evidence_box)
        self.tabs = W.QTabWidget()
        layout.addWidget(self.tabs, 1)
        overview = W.QWidget()
        self.tabs.addTab(overview, "Storage")
        grid = W.QVBoxLayout(overview)
        bar = W.QHBoxLayout()
        grid.addLayout(bar)
        self.up = button("↑  Parent", self.go_up)
        self.refresh_btn = button("Refresh", self.refresh)
        bar.addWidget(self.up)
        bar.addWidget(self.refresh_btn)
        self.filter = W.QLineEdit()
        self.filter.setPlaceholderText("Filter directories")
        self.filter.setMaximumWidth(150)
        self.filter.textChanged.connect(self.redraw)
        bar.addWidget(self.filter)
        self.location = label("Select a source directory")
        self.location.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        bar.addWidget(self.location, 1)
        self.use_current = button("Use current directory", self.use_current_directory)
        self.use_current.setToolTip(
            "Use the currently displayed directory as the source for the next scan."
        )
        bar.addWidget(self.use_current)
        self.storage_observation = label()
        self.storage_observation.setWordWrap(True)
        self.storage_observation.hide()
        grid.addWidget(self.storage_observation)
        self.unit = combo(list(UNITS))
        self.unit.setCurrentText(
            settings.values["size_system"]
            if settings.values["size_unit"] == "auto"
            else settings.values["size_unit"]
        )
        for title, field in (("Units", self.unit),):
            bar.addWidget(label(title))
            bar.addWidget(field)
        split = W.QSplitter()
        grid.addWidget(split, 1)
        self.table = W.QTableView()
        self.table.setAccessibleName("Directories")
        self.model = TableModel()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(W.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(W.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self.table.verticalHeader().hide()
        self.table.setAlternatingRowColors(True)
        for column, width in enumerate((154, 84, 52, 76, 210, 156, 156, 156)):
            self.table.setColumnWidth(column, width)
        self.storage_widths = TableWidths(self.table)
        self.storage_widths.headings = self.model.headings
        self.table.doubleClicked.connect(lambda idx: self.navigate(idx.data(ROLE)))
        self.table.selectionModel().selectionChanged.connect(self.table_selection)
        self.table.installEventFilter(self)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.context)
        split.addWidget(self.table)
        pane = W.QWidget()
        chartbox = W.QVBoxLayout(pane)
        chartbox.setContentsMargins(6, 0, 2, 0)
        chartopts = W.QGridLayout()
        self.chart_metric = combo(
            [
                "Logical size",
                "Files",
                "Directories",
                "Size / Total %",
                "Size / Capacity %",
                "Used %",
                "Size / Quota %",
            ]
        )
        self.scale = combo(["Linear", "Log"])
        self.topn = W.QSpinBox()
        self.topn.setRange(1, 40)
        self.topn.setValue(10)
        self.topn.setPrefix("Top ")
        self.orient = combo(["Horizontal", "Vertical"])
        self.show_grid = W.QCheckBox("Show grid")
        self.show_grid.setChecked(settings.values["show_grid"])
        self.compact_layout = W.QCheckBox("Compact layout")
        self.compact_layout.setChecked(settings.values["compact_layout"])
        self.compact_layout.setToolTip("Place labels above full-width horizontal bars.")
        self.orient.currentTextChanged.connect(self.chart_options)
        for column, widget in enumerate((self.chart_metric, self.scale, self.orient)):
            chartopts.addWidget(widget, 0, column)
        display = W.QHBoxLayout()
        display.addWidget(self.show_grid)
        display.addWidget(self.compact_layout)
        display.addStretch()
        chartopts.addLayout(display, 1, 0, 1, 2)
        chartopts.addWidget(self.topn, 1, 2, Qt.AlignmentFlag.AlignRight)
        chartopts.setColumnStretch(0, 1)
        chartbox.addLayout(chartopts)
        self.chart = DirectoryChart()
        self.chart.show_grid = self.show_grid.isChecked()
        self.chart.compact_layout = self.compact_layout.isChecked()
        chartbox.addWidget(self.chart)
        split.addWidget(pane)
        split.setSizes([600, 450])
        self.chart.selected.connect(self.select_key)
        self.chart.opened.connect(self.navigate)
        self.chart.up.connect(self.go_up)
        self.unit.currentTextChanged.connect(self.redraw)
        self.chart_metric.currentTextChanged.connect(self.chart_options)
        self.scale.currentTextChanged.connect(self.chart_options)
        self.topn.valueChanged.connect(self.chart_options)
        self.show_grid.toggled.connect(self.chart_options)
        self.compact_layout.toggled.connect(self.chart_options)
        self.details = W.QPlainTextEdit()
        self.details.setReadOnly(True)
        findings = W.QWidget()
        findbox = W.QVBoxLayout(findings)
        scope_row = W.QHBoxLayout()
        scope_row.addWidget(label("Analysis scope"))
        self.analysis_scope = W.QComboBox()
        self.analysis_scope.addItem("First-level directories", "first-level")
        self.analysis_scope.addItem("Normal analysis", "normal")
        self.analysis_scope.setToolTip(
            "Group recursive observations under each immediate child directory."
        )
        scope_row.addWidget(self.analysis_scope)
        scope_row.addStretch()
        scope_row.addWidget(button("Export current analysis…", self.current_analysis_export))
        scope_row.addWidget(button("Export all first-level directories…", self.directory_export))
        findbox.addLayout(scope_row)
        findbar = W.QHBoxLayout()
        from .findings import DIRECTORY_MODES, FILE_MODES

        self.analysis_selection = set()
        self.directory_group = None
        self.find_view = combo(
            [
                "Observation",
                "Largest files",
                "Inactivity",
                "Compatibility",
                "Permissions and identity",
                "Size / Quota",
                "File listing",
                "Show all directories",
                "Storage distribution",
                "Coverage and exclusions",
                *[
                    name
                    for name in (*DIRECTORY_MODES, *FILE_MODES)
                    if name not in ("Largest files", "Inactivity")
                ],
                "Distributions",
                "Longest paths",
                "Technical JSON",
            ]
        )
        self.find_min = W.QLineEdit()
        self.find_min.setPlaceholderText("Minimum size")
        self.find_min.setValidator(
            G.QRegularExpressionValidator(C.QRegularExpression(r"[0-9]{0,20}(\.[0-9]{0,9})?"), self)
        )
        self.find_view.currentTextChanged.connect(self.show_findings)
        self.find_min.textChanged.connect(self.show_findings)
        findbar.addWidget(self.find_view)
        findbar.addWidget(self.find_min)
        self.min_unit = combo(list(UNITS[3:]))
        self.min_unit.currentTextChanged.connect(self.show_findings)
        findbar.addWidget(self.min_unit)
        self.rank_limit = W.QSpinBox()
        self.rank_limit.setRange(1, 1000)
        self.rank_limit.setValue(25)
        self.rank_limit.setPrefix("Top ")
        self.rank_limit.valueChanged.connect(self.show_findings)
        findbar.addWidget(self.rank_limit)
        findbar.addWidget(button("Select statistics…", self.select_analyses))
        findbar.addWidget(button("Analyse", self.analyse, True))
        findbar.addStretch()
        findbox.addLayout(findbar)
        parameters = W.QHBoxLayout()
        findbox.addLayout(parameters)
        from .compatibility import PROFILES

        self.compat_profile = combo(list(PROFILES))
        self.compat_profile.setCurrentText("windows-legacy")
        self.project_root = W.QLineEdit()
        self.project_root.setPlaceholderText("Projected destination root (optional)")
        self.age_value = W.QSpinBox()
        self.age_value.setRange(1, 999)
        self.age_value.setValue(5)
        self.age_object = combo(["Directory branches", "Regular files"])
        self.age_object.currentTextChanged.connect(self.show_findings)
        self.age_unit = combo(["Years", "Months", "Weeks", "Days", "Date"])
        self.cutoff_date = W.QDateEdit(C.QDate.currentDate())
        self.cutoff_date.setCalendarPopup(True)
        self.age_unit.currentTextChanged.connect(self.show_findings)
        self.quota_check = W.QCheckBox("Enable manual quota")
        self.quota_value = W.QLineEdit()
        self.quota_unit = combo(list(UNITS[3:]))
        self.quota_apply = button("Apply quota", self.apply_quota)
        self.acl_scope = combo(list(SCOPES))
        self.acl_scope.currentTextChanged.connect(self.show_findings)
        self.acl_scope.setToolTip(
            "Collection scope for the next analysis. All splits the row and byte limits between directories and files."
        )
        self.permission_filters = {}
        self.permission_page = 0
        self.permission_dataset = None
        self.permission_options_button = button(
            "Permission filters and limits…", self.configure_permissions
        )
        self.permission_kind = combo(["All", "Directories", "Files"])
        self.permission_kind.setAccessibleName("Displayed permission object types")
        self.permission_kind.setToolTip("Filter retained permission rows without collecting new data.")
        self.permission_kind.currentTextChanged.connect(lambda: self.change_permission_page(reset=True))
        self.permission_prev = button("Previous page", lambda: self.change_permission_page(-1))
        self.permission_next = button("Next page", lambda: self.change_permission_page(1))
        self.permission_root = button("Inspect scan root", lambda: self.finding_detail("."))
        self.permission_page_label = label()
        self.keep_acl = W.QCheckBox("Include permissions in combined scans")
        self.keep_acl.toggled.connect(self.permission_selection)
        self.keep_acl.setToolTip(
            "An explicit permission analysis enables this selection. Clear it to return to ordinary collection."
        )
        self.os_identity = W.QCheckBox("Resolve OS names")
        self.enrichment = W.QCheckBox("Directory-service lookup")
        self.min_length = W.QSpinBox()
        self.min_length.setRange(0, 100000)
        self.min_length.setPrefix("Minimum length ")
        self.path_unit = combo(
            ["Unicode code points", "UTF-8 bytes", "UTF-16 units", "Filesystem bytes"]
        )
        self.path_basis = combo(["Relative", "Absolute"])
        self.path_unit.setToolTip(
            "Count Unicode code points, UTF-8 encoded bytes, UTF-16 code units, or bytes in the native filesystem encoding."
        )
        self.path_unit.currentTextChanged.connect(self.show_findings)
        self.path_basis.currentTextChanged.connect(self.show_findings)
        self.min_length.setToolTip("Zero includes all measured lengths.")
        self.custom_edit = button("Edit custom rules…", self.edit_custom)
        self.compat_profile.currentTextChanged.connect(self.show_findings)
        self.dist_period = combo(["Month", "Year"])
        self.dist_metric = combo(["Object count", "Logical bytes"])
        self.dist_order = combo(["Analysis default", "Largest value first", "Category order"])
        self.dist_scale = combo(["Linear", "Log"])
        self.permission_view = combo(
            ["Permissions", "Summary", "Owners", "Groups", "Account status", "Unresolved identities"]
        )
        self.ldap_setup = button("Provider settings…", self.provider_settings)
        for control in (
            self.dist_period,
            self.dist_metric,
            self.dist_scale,
            self.permission_view,
        ):
            control.currentTextChanged.connect(self.show_findings)
        self.dist_order.currentIndexChanged.connect(self.sort_distribution)
        self.min_length.valueChanged.connect(self.show_findings)
        for widget in (
            self.compat_profile,
            self.project_root,
            self.age_object,
            self.age_value,
            self.age_unit,
            self.cutoff_date,
            self.quota_check,
            self.quota_value,
            self.quota_unit,
            self.quota_apply,
            self.acl_scope,
            self.keep_acl,
            self.os_identity,
            self.enrichment,
            self.min_length,
            self.path_unit,
            self.path_basis,
            self.custom_edit,
            self.dist_period,
            self.dist_metric,
            self.dist_order,
            self.dist_scale,
            self.permission_view,
            self.ldap_setup,
        ):
            parameters.addWidget(widget)
        perm_tools = W.QHBoxLayout()
        self.permission_filter = W.QLineEdit()
        self.permission_filter.setPlaceholderText("Filter by name or native identifier")
        self.permission_filter.textChanged.connect(self.show_findings)
        self.lifecycle_fields = None
        self.lifecycle_columns = button("Lifecycle columns…", self.select_lifecycle_columns)
        perm_tools.addWidget(self.lifecycle_columns)
        self.column_button = button("Select columns…", self.select_permission_columns)
        perm_tools.addWidget(self.permission_options_button)
        for control in (
            self.permission_kind,
            self.permission_prev,
            self.permission_page_label,
            self.permission_next,
            self.permission_root,
        ):
            perm_tools.addWidget(control)
        perm_tools.addWidget(self.permission_filter)
        perm_tools.addStretch()
        perm_tools.addWidget(self.column_button)
        findbox.addLayout(perm_tools)
        self.column_scope = None
        self.find_note = label()
        self.find_note.setWordWrap(True)
        findbox.addWidget(self.find_note)
        self.analysis_details_toggle = W.QToolButton()
        self.analysis_details_toggle.setText("Analysis details")
        self.analysis_details_toggle.setCheckable(True)
        self.analysis_details_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.analysis_details_toggle.setArrowType(Qt.ArrowType.RightArrow)
        self.analysis_details_toggle.hide()
        findbox.addWidget(self.analysis_details_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.analysis_details = W.QPlainTextEdit()
        self.analysis_details.setReadOnly(True)
        self.analysis_details.setMaximumHeight(132)
        self.analysis_details.hide()
        self.analysis_details_toggle.toggled.connect(self.toggle_analysis_details)
        findbox.addWidget(self.analysis_details)
        self.find_table = W.QTableWidget()
        self.find_context = self.find_order = self.effective_find_order = None
        self.find_evidence = []
        header = self.find_table.horizontalHeader()
        header.setSectionsClickable(True)
        header.sectionClicked.connect(self.sort_findings)
        self.find_table.horizontalHeader().setResizeContentsPrecision(-1)
        self.find_widths = TableWidths(self.find_table)
        self.find_table.setAlternatingRowColors(True)
        self.find_table.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.find_table.verticalHeader().hide()
        self.find_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.find_table.customContextMenuRequested.connect(self.finding_context)
        self.find_table.itemActivated.connect(lambda *_: self.finding_detail())
        findbox.addWidget(self.find_table)
        self.find_chart = DirectoryChart()
        self.chart_scroll = W.QScrollArea()
        self.chart_scroll.setWidgetResizable(True)
        self.chart_scroll.setMaximumHeight(225)
        self.chart_scroll.setWidget(self.find_chart)
        self.find_chart.preserve_order = True
        self.find_chart.opened.connect(self.finding_detail)
        findbox.addWidget(self.chart_scroll)
        self.compat_export = button("Export compatibility CSV", self.export_compatibility)
        findbar.addWidget(self.compat_export)
        findbox.addWidget(self.details)
        self.details.hide()
        self.compat_export.hide()
        self.tabs.addTab(findings, "Findings")
        exp = W.QScrollArea()
        exp.setWidgetResizable(True)
        export_page = W.QWidget()
        exp.setWidget(export_page)
        form = W.QFormLayout(export_page)
        form.setFormAlignment(Qt.AlignmentFlag.AlignTop)
        self.exp_profile = W.QComboBox()
        for code, title in (
            ("executive", "Executive Summary"),
            ("standard", "Standard Report"),
            ("technical", "Technical Report"),
            ("performance", "Performance Summary"),
        ):
            self.exp_profile.addItem(title, code)
        self.fmt = combo(["evidence", "pdf", "html", "json", "csv", "xlsx", "png", "svg", "chart-pdf"])
        self.preflight = label("Scan a source directory to select an observation.")
        self.preflight.setWordWrap(True)
        self.search_preflight = label()
        self.search_preflight.setWordWrap(True)
        self.search_preflight.hide()
        observations = W.QVBoxLayout()
        observations.setSpacing(0)
        observations.addWidget(self.preflight)
        observations.addWidget(self.search_preflight)
        form.addRow("Selected observation", observations)
        self.collect_report_statistics = button("Collect selected statistics together", self.collect_combined)
        form.addRow("", self.collect_report_statistics)
        self.report_content = W.QComboBox()
        for code, title in (
            ("overview", "General overview"),
            ("current", "Current analysis"),
            ("comparison", "Current comparison"),
            ("search", "Current search"),
            ("selected", "Selected analyses"),
            ("all", "All collected analyses"),
        ):
            self.report_content.addItem(title, code)
        self.report_sections = set()
        self.choose_sections = button("Choose analyses…", self.select_report_sections)
        content_bar = W.QHBoxLayout()
        content_bar.addWidget(self.report_content)
        content_bar.addWidget(self.choose_sections)
        form.addRow("Report content", content_bar)
        form.addRow("Report profile", self.exp_profile)
        self.profile_description = label()
        self.profile_description.setWordWrap(True)
        form.addRow("", self.profile_description)
        form.addRow("Output format", self.fmt)
        from .reports import CHARTS

        self.report_chart = W.QComboBox()
        for code in CHARTS:
            self.report_chart.addItem(
                {
                    "tree": "Share of tree",
                    "capacity": "Size / Capacity",
                    "quota": "Size / Quota",
                    "used": "Size / Used",
                    "size": "Logical size",
                }.get(code, code.replace("-", " ").capitalize()),
                code,
            )
        form.addRow("Chart series", self.report_chart)
        self.pseudonym = W.QCheckBox("Pseudonymise labels")
        self.pseudonym.toggled.connect(self.update_privacy)
        form.addRow("", self.pseudonym)
        self.policy_note = label()
        form.addRow("", self.policy_note)
        self.all_reports = W.QCheckBox("Export all report profiles")
        form.addRow("", self.all_reports)
        self.include_listing = W.QCheckBox("Include the separately authorized listing in this bundle")
        form.addRow("", self.include_listing)
        self.export_preview = W.QPlainTextEdit()
        self.export_preview.setReadOnly(True)
        self.export_preview.setMaximumHeight(150)
        form.addRow("Export preview", self.export_preview)
        self.preview_report_sections = button("Preview section details…", self.preview_sections)
        form.addRow("", self.preview_report_sections)
        self.exp_path = W.QLineEdit()
        self.exp_path.setReadOnly(True)
        dest = W.QHBoxLayout()
        dest.addWidget(self.exp_path)
        dest.addWidget(button("Browse…", self.browse_output))
        form.addRow("Output directory", dest)
        actions = W.QHBoxLayout()
        self.exp_button = button("Export", self.do_export, True)
        actions.addWidget(self.exp_button)
        actions.addWidget(button("Export As…", lambda: self.do_export(as_new=True)))
        actions.addWidget(
            button(
                "Open Output Directory",
                lambda: self.open_local(self.last_bundle or self.exp_path.text()),
            )
        )
        actions.addWidget(
            button(
                "Open Report Directory",
                lambda: self.open_directory(
                    self.last_bundle or (self.last_report.parent if self.last_report else None)
                ),
            )
        )
        actions.addWidget(button("Open Last Report", lambda: self.open_local(self.last_report)))
        form.addRow("", actions)
        self.artifacts = W.QComboBox()
        self.artifacts.setMinimumContentsLength(22)
        artifact_actions = W.QHBoxLayout()
        artifact_actions.addWidget(self.artifacts)
        artifact_actions.addWidget(
            button("Open artifact", lambda: self.open_local(self.artifacts.currentData()))
        )
        artifact_actions.addWidget(button("Verify evidence", self.verify_last))
        form.addRow("Generated artifacts", artifact_actions)
        self.report_ids = W.QLineEdit()
        self.report_ids.setReadOnly(True)
        form.addRow("Observation identifiers", self.report_ids)
        self.artifacts.currentIndexChanged.connect(self.display_ids)
        form.addRow(
            "",
            button(
                "Copy identifiers", lambda: W.QApplication.clipboard().setText(self.report_ids.text())
            ),
        )
        form.addRow("", button("Open / export retained listing", self.deferred_listing))
        form.addRow(label("Evidence includes a PDF, JSON summary and detached SHA-256 manifest."))
        self.state_text = label("Ready · Session only")
        self.state_text.setWordWrap(True)
        layout.addWidget(self.state_text)
        menu = self.menuBar().addMenu("Settings")
        menu.addAction("Output and Reporting…", self.output_settings)
        for text, func in (
            ("Load settings…", lambda: self.settings_action("load")),
            ("Reload settings", lambda: self.settings_action("reload")),
            ("Save settings…", lambda: self.settings_action("save")),
            ("Save settings as…", lambda: self.settings_action("save-as")),
            ("Restore factory defaults", lambda: self.settings_action("restore")),
            ("Active settings", lambda: self.notice(str(self.settings.target))),
        ):
            menu.addAction(text, func)
        menu.addSeparator()
        menu.addAction("Apply stricter policy…", self.choose_policy)
        help_menu = self.menuBar().addMenu("Help")
        guide_action = help_menu.addAction("User guide", self.show_help)
        guide_action.setShortcut(G.QKeySequence("F1"))
        help_menu.addSeparator()
        help_menu.addAction("About Diranalyser", self.show_about)
        self.shortcuts = []
        for key, fn in (
            ("F5", self.refresh),
            ("Esc", self.cancel_job),
            ("Alt+Left", self.back),
            ("Alt+Right", self.next),
        ):
            shortcut = Shortcut(G.QKeySequence(key), self)
            shortcut.activated.connect(fn)
            self.shortcuts.append(shortcut)
        self.analysis_scope.currentIndexChanged.connect(self.show_findings)
        for field in (self.report_content, self.exp_profile, self.fmt, self.report_chart):
            field.currentIndexChanged.connect(self.update_export_preview)
        for field in (self.all_reports, self.include_listing):
            field.toggled.connect(self.update_export_preview)
        from .comparison_gui import ComparisonTab
        from .comparison import TITLE
        from .search_gui import SearchTab

        self.search_tab = SearchTab(self)
        self.search_index = self.tabs.addTab(self.search_tab, "Search")
        self.comparison_tab = ComparisonTab(self)
        self.comparison_index = self.tabs.addTab(self.comparison_tab, TITLE.replace("&", "&&"))
        self.reports_index = self.tabs.addTab(exp, "Reports")
        self.tabs.currentChanged.connect(self.switch_tab)
        self.apply_preferences()
        self.controls()

    def switch_tab(self, tab):
        search = tab == self.search_index
        for control in (self.start, self.list_files, self.metrics_box, self.evidence_box):
            control.setVisible(not search)
        self.timestamps.setVisible(not search and self.list_files.isChecked())
        if tab == self.comparison_index:
            self.comparison_tab.refresh()
        elif tab == self.reports_index:
            self.update_export_preview()
        elif tab == self.search_index:
            self.search_tab.render()
        else:
            self.show_findings()

    def choose_policy(self):
        path, ok = W.QInputDialog.getText(self, "Session policy", "Existing policy JSON")
        if ok and path:
            try:
                self.restrict_policy(load_policy(path))
            except (ValueError, OSError) as exc:
                self.notice(exc)

    def restrict_policy(self, requested):
        self.pending_policy = self.policy.intersect(requested)
        if self.job or self.exporter:
            self.cancel_job()
            self.notice("Policy transition pending until active work stops")
        else:
            self.activate_pending()

    def activate_pending(self):
        if self.pending_policy is None or self.job or self.exporter:
            return
        self.search_tab.release(reset=True)
        if self.session:
            self.session.clear()
        self.session = self.last = self.pending_session = self.last_attempt = self.pending_inspection = (
            self.inspection_cache
        ) = None
        self.history.clear()
        self.forward.clear()
        self.pending_navigation = None
        self.previous_observation = self.alternate_view = None
        self.coverage_note.clear()
        self.export_preview.clear()
        self.storage_observation.clear()
        self.storage_observation.hide()
        self.options.clear()
        self.settings.auto = False
        self.roots.clear()
        self.current = "."
        self.address.clear()
        self.exp_path.clear()
        self.filter.clear()
        self.model.replace([])
        self.chart.rows, self.chart.hit, self.chart.key = [], [], None
        self.chart.update()
        self.location.setText("Select a source directory")
        self.details.clear()
        for value in self.metrics:
            value.setText("—")
        self.policy, self.pending_policy = self.pending_policy, None
        self.last_report = self.retained_inventory = self.retained_listing = None
        self.last_bundle = self.last_manifest = None
        self.artifacts.clear()
        self.report_ids.clear()
        self.output_approvals.clear()
        self.scan_outputs.clear()
        self.find_table.setRowCount(0)
        self.find_note.clear()
        self.preflight.clear()
        self.all_reports.setChecked(False)
        self.list_files.setChecked(False)
        self.settings.policy = self.policy
        self.apply_preferences()
        self.find_min.clear()
        self.find_chart.rows = []
        self.find_chart.update()
        self.analysis_selection.clear()
        self.project_root.clear()
        self.keep_acl.setChecked(False)
        self.permission_filters.clear()
        self.permission_dataset = None
        self.permission_page = 0
        self.permission_filter.clear()
        self.enrichment.setChecked(False)
        self.notice(
            "Policy active. Session observations cleared. Previously exported files remain in their chosen destinations."
        )
        self.controls()

    def notice(self, text):
        self.state_text.setText(
            friendly_error(text) if isinstance(text, Exception) else literal(str(text))
        )

    def eventFilter(self, watched, event):
        if watched is self.table and event.type() == C.QEvent.Type.KeyPress:
            if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self.navigate(self.table.currentIndex().data(ROLE))
                return True
            if event.key() == Qt.Key.Key_Backspace:
                self.go_up()
                return True
        return super().eventFilter(watched, event)

    def browse(self):
        picker = SourcePicker(self.address.text(), self)
        if picker.exec():
            self.address.setText(picker.path.text())

    def show_help(self):
        if self.help_dialog is None:
            self.help_dialog = GuideDialog(self, APP_DIR / "docs")
        self.help_dialog.show()
        self.help_dialog.raise_()
        self.help_dialog.activateWindow()

    def show_about(self):
        if self.about_dialog is None:
            self.about_dialog = AboutDialog(self)
        self.about_dialog.show()
        self.about_dialog.raise_()
        self.about_dialog.activateWindow()

    def toggle_analysis_details(self, expanded):
        self.analysis_details_toggle.setArrowType(
            Qt.ArrowType.DownArrow if expanded else Qt.ArrowType.RightArrow
        )
        self.analysis_details.setVisible(expanded and not self.analysis_details_toggle.isHidden())

    def controls(self):
        busy = bool(self.job or self.exporter)
        self.start.setEnabled(not busy)
        search_report = self.report_content.currentData() == "search"
        self.refresh_btn.setEnabled(not busy and self.session is not None)
        self.exp_button.setEnabled(
            not busy and (self.search_tab.store is not None if search_report else self.last is not None)
        )
        self.pause.setEnabled(self.job is not None)
        self.cancel.setEnabled(busy)
        self.previous_button.setEnabled(self.previous_observation is not None)
        self.diagnostic_button.setEnabled(bool(self.last_attempt or self.last))
        self.up.setEnabled(not busy and self.current != ".")
        self.use_current.setEnabled(self.session is not None)
        self.pseudonym.setEnabled(not busy and self.policy.identifiers)
        self.profile.setEnabled(not busy)
        self.timestamps.setEnabled(not busy and self.named_display() and self.policy.file_listing)
        listing_allowed = self.policy.file_listing and self.named_display()
        self.list_files.setEnabled(not busy and listing_allowed)
        self.list_files.setToolTip(
            "Stream absolute paths and sizes during this scan."
            if listing_allowed
            else "Identified file listing is restricted by policy or pseudonymisation."
        )
        self.comparison_tab.refresh()
        self.search_tab.update_controls()

    def configure(self):
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Scan options")
        form = W.QFormLayout(dialog)
        fields = {}

        def field(key, title, default=""):
            field = W.QLineEdit(str(self.options.get(key, default) or ""))
            fields[key] = field
            form.addRow(title, field)

        for key, title, default in (
            ("largest_files", "Largest file limit", self.settings.values["largest_files"]),
            ("inactive", "Activity cutoff (age or ISO date)", ""),
            ("departure", "Departure date", ""),
            ("waiting_months", "Waiting period (months)", 4),
            ("aggregation_depth", "Retained levels", self.settings.values["aggregation_depth"]),
            ("projected_root", "Projected destination root", ""),
            ("rate_limit", "Entry rate limit", ""),
            ("inventory", "Write SQLite inventory to", ""),
        ):
            field(key, title, default)
        from .compatibility import PROFILES

        compat = combo(["Off", *PROFILES])
        compat.setCurrentText(self.options.get("compatibility", "Off"))
        form.addRow("Compatibility profile", compat)

        def edit_from_options():
            self.edit_custom(root_field=fields["projected_root"])

        custom = button("Edit custom rules…", edit_from_options)
        form.addRow("Custom compatibility", custom)
        custom.setEnabled(compat.currentText() == "custom")
        compat.currentTextChanged.connect(lambda value: custom.setEnabled(value == "custom"))
        checks = {}
        for key, title in (
            ("file_only", "Use regular-file timestamps only"),
            ("distribution", "Collect size and type distributions"),
            ("acl", "Read ownership and ACLs"),
            ("identity", "Allow OS principal-name lookups (may contact network)"),
            ("directory_service", "Request directory-service enrichment"),
        ):
            checks[key] = W.QCheckBox(title)
            checks[key].setChecked(bool(self.options.get(key)))
            if key in ("acl", "identity", "directory_service"):
                control = {
                    "acl": self.keep_acl,
                    "identity": self.os_identity,
                    "directory_service": self.enrichment,
                }[key]
                checks[key].setChecked(control.isChecked())
                checks[key].setEnabled(control.isEnabled())
                checks[key].setToolTip(control.toolTip())
            form.addRow(checks[key])
        form.addRow(label("File listing and inventory require explicit policy permission."))
        form.addRow(button("Apply", dialog.accept, True))
        if dialog.exec():
            try:
                data = {k: w.text().strip() for k, w in fields.items() if w.text().strip()}
                for k in (
                    "largest_files",
                    "waiting_months",
                    "aggregation_depth",
                    "quota_bytes",
                    "rate_limit",
                ):
                    if k in data:
                        data[k] = int(data[k])
                if compat.currentText() != "Off":
                    from .compatibility import Compatibility

                    data["compatibility"] = compat.currentText()
                    if compat.currentText() == "custom":
                        data["options"] = dict(self.options.get("options", {}))
                    Compatibility(compat.currentText(), data.get("projected_root"), data.get("options"))
                data.update((k, True) for k, w in checks.items() if w.isChecked())
                data.setdefault("options", dict(self.options.get("options", {})))
                self.options = data
                self.keep_acl.setChecked(bool(data.get("acl") or data.get("directory_service")))
                self.os_identity.setChecked(bool(data.get("identity")))
                self.enrichment.setChecked(bool(data.get("directory_service")))
                if not self.keep_acl.isChecked():
                    self.permission_selection(False)
                if data.get("compatibility"):
                    self.compat_profile.setCurrentText(data["compatibility"])
                    self.project_root.setText(data.get("projected_root", ""))
                self.chart_options()
                self.notice("Options applied to the next scan. File output destinations are single-use.")
            except TypeError, ValueError:
                self.notice(
                    "Check numeric limits, custom rules and the destination root for the selected profile."
                )

    def permission_selection(self, selected):
        if not selected:
            for key in ("acl", "identity", "directory_service"):
                self.options.pop(key, None)

    def configure_permissions(self):
        from .findings import exact_bytes
        from .permission_selection import validate_filters

        dialog = W.QDialog(self)
        dialog.setWindowTitle("Permission filters and limits")
        form = W.QFormLayout(dialog)
        prefs = self.settings.values
        fields = {}
        for key, title in (
            ("owner", "Owning user, name / UID / SID"),
            ("group", "Owning group, name / GID / SID"),
            ("principal", "Native UID, GID or SID (ownership or ACL)"),
            ("acl_principal", "ACL reference, name / UID / GID / SID"),
        ):
            fields[key] = W.QLineEdit(self.permission_filters.get(key, ""))
            fields[key].setMaxLength(1024)
            fields[key].setEnabled(self.named_display())
            form.addRow(title, fields[key])
        status = combo(["", *ACCOUNT_STATES])
        status.setCurrentText(self.permission_filters.get("account_status", ""))
        status.setEnabled(self.policy.identity)
        form.addRow("Any referenced identity status", status)
        native = combo(["", *MODES])
        native.setEditable(True)
        native.setCurrentText(self.permission_filters.get("native", ""))
        form.addRow("Native ACL criterion or octal mode", native)
        minimum = W.QLineEdit(prefs["permission_minimum"])
        units = combo(list(UNITS[3:]))
        units.setCurrentText(prefs["permission_size_unit"])
        form.addRow("Minimum logical size", minimum)
        form.addRow("Minimum size unit", units)
        limits = {}
        for key, title in (
            ("permission_limit", "Maximum retained results (+ separate root)"),
            ("permission_page_size", "Results per page"),
            ("permission_detail_bytes", "Permission detail byte budget"),
        ):
            control = W.QSpinBox()
            control.setRange(*LIMITS[key][1:])
            control.setValue(prefs[key])
            form.addRow(title, control)
            limits[key] = control
        note = label("Collection applies the filters to the entire selected scope. Largest first.")
        note.setWordWrap(True)
        form.addRow(note)

        def clear():
            for field in fields.values():
                field.clear()
            status.setCurrentIndex(0)
            native.setCurrentIndex(0)
            minimum.setText("0")

        def apply():
            filters = {
                key: field.text().strip()
                for key, field in fields.items()
                if field.isEnabled() and field.text().strip()
            }
            filters.update(
                (key, field.currentText().strip())
                for key, field in (("account_status", status), ("native", native))
                if field.isEnabled() and field.currentText().strip()
            )
            try:
                exact_bytes(minimum.text(), units.currentText())
                validate_filters(filters)
                if status.currentText() in ("disabled", "expired") and not self.policy.enrichment:
                    raise PermissionError("Account status filters are restricted by policy")
            except (OSError, ValueError) as exc:
                note.setText(str(exc))
                return
            self.permission_filters = filters
            prefs.update(
                permission_minimum=minimum.text() or "0",
                permission_size_unit=units.currentText(),
                **{key: control.value() for key, control in limits.items()},
            )
            self.permission_page = 0
            self.show_findings()
            dialog.accept()

        form.addRow(button("All objects", clear), button("Apply", apply, True))
        dialog.exec()

    def change_permission_page(self, step=0, *, reset=False):
        self.permission_page = 0 if reset else max(0, self.permission_page + step)
        self.show_findings()

    def sort_findings(self, column):
        heading = self.find_table.horizontalHeaderItem(column)
        if heading is None:
            return
        name = heading.text()
        current, descending = self.effective_find_order or (None, False)
        self.find_order = (name, not descending if name == current else False)
        self.permission_page = 0
        self.show_findings()
        self.update_export_preview()

    def provider_settings(self):
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Directory-service provider")
        form = W.QFormLayout(dialog)
        opts = self.options.get("options", {})
        host, base = W.QLineEdit(opts.get("ldap_host", "")), W.QLineEdit(opts.get("ldap_base", ""))
        groups = W.QSpinBox()
        groups.setRange(0, 32)
        groups.setValue(opts.get("nested_groups", 0))
        form.addRow("Verified LDAPS host", host)
        form.addRow("Scoped search base", base)
        form.addRow("Nested group budget (0 disables)", groups)
        form.addRow(label("Uses existing Kerberos credentials. Settings apply to this session."))
        form.addRow(button("Apply", dialog.accept))
        if dialog.exec():
            self.options.setdefault("options", {}).update(
                ldap_host=host.text().strip(),
                ldap_base=base.text().strip(),
                nested_groups=groups.value(),
            )
            self.show_findings()

    def edit_custom(self, checked=False, *, root_field=None):
        from .compatibility import Compatibility, lengths
        from .findings import exact_bytes

        dialog = W.QDialog(self)
        dialog.setWindowTitle("Custom compatibility rules")
        form = W.QFormLayout(dialog)
        saved = self.options.get("options", {}).get("custom_profile", {})
        unit = combo(list(lengths("")))
        unit.setCurrentText(saved.get("unit", "utf8_bytes"))
        form.addRow("Path measurement unit", unit)
        fields = {}
        for key, title in (
            ("max_component", "Maximum component length"),
            ("max_path", "Maximum projected path length"),
            ("max_bytes", "Maximum regular-file size"),
        ):
            field = W.QLineEdit(str(saved.get(key, "")))
            field.setPlaceholderText("Optional")
            fields[key] = field
            form.addRow(title, field)
        size_unit = combo(list(UNITS[3:]))
        form.addRow("File size unit", size_unit)
        case = combo(["Unspecified", "Case sensitive", "Case insensitive"])
        if "case_sensitive" in saved:
            case.setCurrentIndex(1 if saved["case_sensitive"] else 2)
        form.addRow("Name comparison", case)
        root = W.QLineEdit((root_field or self.project_root).text())
        form.addRow("Projected absolute destination root", root)
        error = label()
        form.addRow(error)

        def apply():
            try:
                spec = {"unit": unit.currentText()}
                for key, field in fields.items():
                    if value := field.text().strip():
                        spec[key] = (
                            exact_bytes(value, size_unit.currentText())
                            if key == "max_bytes"
                            else int(value)
                        )
                if case.currentIndex():
                    spec["case_sensitive"] = case.currentIndex() == 1
                Compatibility("custom", root.text().strip() or None, {"custom_profile": spec})
            except ValueError as exc:
                error.setText(str(exc))
                return
            (root_field or self.project_root).setText(root.text().strip())
            self.options.setdefault("options", {})["custom_profile"] = spec
            dialog.accept()

        form.addRow(button("Cancel", dialog.reject), button("Apply rules", apply, True))
        dialog.exec()

    def collection_options(self, mode=None, advanced=False):
        from .findings import DISTRIBUTIONS, exact_bytes

        modes = self.analysis_selection | ({mode} if mode else set())
        opts = {k: v for k, v in self.options.items() if k not in ("listing", "inventory")}
        opts["profile"] = self.profile.currentText()
        extra = dict(opts.get("options", {}))
        if modes.intersection((*DISTRIBUTIONS, "Distributions")) - {"Storage distribution"}:
            opts["distribution"] = True
        if "Largest files" in modes:
            opts["largest_files"] = self.rank_limit.value()
        if any(name.startswith("Longest") for name in modes):
            extra["path_statistics"] = dict(
                limit=self.rank_limit.value(),
                basis=self.path_basis.currentText().lower(),
                unit=("codepoints", "utf8_bytes", "utf16_units", "filesystem_bytes")[
                    self.path_unit.currentIndex()
                ],
            )
        if any("compatibility" in name.lower() for name in modes):
            opts.update(
                compatibility=self.compat_profile.currentText(),
                projected_root=self.project_root.text().strip() or None,
            )
        if "Inactivity" in modes:
            unit = self.age_unit.currentText()
            opts["inactive"] = (
                datetime.fromisoformat(self.cutoff_date.date().toString("yyyy-MM-dd"))
                .astimezone()
                .isoformat()
                if unit == "Date"
                else str(self.age_value.value())
                + {"Years": "y", "Months": "m", "Weeks": "w", "Days": "d"}[unit]
            )
        if (
            "Inactivity" in modes
            and self.age_object.currentText() == "Regular files"
            and self.named_display()
            and self.policy.file_findings
        ):
            extra["inspect_files"] = {"inactive_files": True}
        if self.keep_acl.isChecked() or advanced and mode == "Permissions and identity":
            opts.update(
                acl=True,
                identity=self.policy.identity and self.os_identity.isChecked(),
                directory_service=self.enrichment.isChecked(),
            )
            prefs = self.settings.values
            filters = {
                key: value
                for key, value in self.permission_filters.items()
                if self.named_display() or key not in SELECTORS
            }
            filters["minimum_bytes"] = exact_bytes(
                prefs["permission_minimum"], prefs["permission_size_unit"]
            )
            extra.update(
                acl_scope=self.acl_scope.currentText(),
                permission_filters=filters,
                permission_limit=prefs["permission_limit"],
                permission_detail_bytes=prefs["permission_detail_bytes"],
            )
        if opts.get("compatibility") != "custom":
            extra.pop("custom_profile", None)
        if not opts.get("directory_service"):
            for key in ("ldap_host", "ldap_base", "nested_groups"):
                extra.pop(key, None)
        opts["options"] = extra
        return opts

    @staticmethod
    def missing(result, options):
        collected = (result or {}).get("collection", {})
        missing = []
        for key, value in options.items():
            if key == "options":
                for k, v in value.items():
                    previous = collected.get(key, {}).get(k)
                    if (
                        k == "path_statistics"
                        and previous
                        and all(previous.get(field) == v[field] for field in ("unit", "basis"))
                        and previous["limit"] >= v["limit"]
                    ):
                        continue
                    if previous != v:
                        missing.append(k)
            elif key in ("profile", "aggregation_depth", "file_only", "departure", "waiting_months"):
                if collected.get(key) != value:
                    missing.append(key)
            elif key == "largest_files":
                if collected.get(key, 0) < value:
                    missing.append(key)
            elif key in ("identity", "directory_service") and "permission_filters" in options.get(
                "options", {}
            ):
                if bool(collected.get(key)) != value:
                    missing.append(key)
            elif (
                key
                in (
                    "distribution",
                    "inactive",
                    "compatibility",
                    "projected_root",
                    "identity",
                    "directory_service",
                    "acl",
                )
                and value
                and collected.get(key) != value
            ):
                missing.append(key)
        return missing

    def collect_combined(self):
        if self.session:
            self.refresh(**self.collection_options())

    def start_root(self, checked=False, *, comparison=None):
        if comparison is None and self.tabs.currentIndex() == self.search_index:
            self.search_tab.start()
            return
        if self.job or self.exporter or not self.address.text().strip():
            return
        try:
            mode = self.find_view.currentText() if self.tabs.currentIndex() == 1 else None
            from .findings import DIRECTORY_MODES, FILE_MODES

            if mode in (
                *DIRECTORY_MODES,
                *FILE_MODES,
                "Compatibility",
                "Longest paths",
                "Distributions",
            ):
                self.analysis_selection.add(mode)
            if mode == "Permissions and identity" and self.policy.acl:
                self.keep_acl.setChecked(True)
            data = {**self.options, **self.collection_options(mode, advanced=True)}
            if comparison is not None:
                data["options"] = {**data["options"], "comparison": comparison}
            sink = {k: data.pop(k) for k in ("listing", "inventory") if k in data}
            data["quota_bytes"] = self.settings.values["manual_quota"] or None
            data.setdefault("aggregation_depth", self.settings.values["aggregation_depth"])
            data.setdefault("largest_files", self.settings.values["largest_files"])
            data.setdefault("rate_limit", self.settings.values["rate_limit"])
            if data.get("identity") or data.get("directory_service"):
                data["acl"] = True
            req = ScanRequest(root=self.address.text(), policy=self.policy, **data)
            if self.list_files.isChecked():
                directory = self.destination([req.root], True)
                if directory is None:
                    return
                path = self.listing_path(directory, req.root)
                if path is None:
                    return
                sink.update(self.list_options(), listing=str(path))
            if "inventory" in sink:
                parent = Path(sink["inventory"]).absolute().parent
                validate_directory(parent, [req.root], self.policy)
                if not self.approve_folder(parent, True):
                    return
            if sink:
                self.policy.authorize_sink(sink)
            self.scan_outputs = {
                k: Path(sink[k]).resolve() for k in ("listing", "inventory") if k in sink
            }
            self.roots.add(req.root)
            self.pending_session = Session(req)
            self.run(self.pending_session.request_for(".", sink=sink or None))
            for k in sink:
                self.options.pop(k, None)
        except (ValueError, OSError) as exc:
            self.attempt_failed(exc)

    def run(self, req, replay=None):
        if not self.pending_inspection and replay is None:
            self.clear_scan_selection()
        self.job = Coordinator(req, replay=replay)
        self.job.completed.connect(self.completed)
        self.job.progress.connect(self.progress)
        self.job.failure.connect(self.attempt_failed)
        self.job.finished.connect(self.job_finished)
        self.pause.setText("Pause")
        self.controls()
        self.notice("Starting metadata scan…")
        self.job.start()

    def progress(self, state, progress):
        if not self.policy.aggregates:
            self.notice(state)
            return
        phase = progress.get("comparison_phase")
        if phase:
            from .comparison_hash import progress_text

            self.notice(f"{state} · {progress_text(progress)}")
        else:
            self.notice(
                f"{state} · {count_label(progress.get('files', 0), 'file')} · "
                f"{count_label(progress.get('directories', 0), 'directory', 'directories')}"
            )
        if state in {"paused", "pause_requested"}:
            self.pause.setText("Resume")

    def attempt_failed(self, message, result=None):
        if isinstance(message, Exception) and not self.named_display():
            message = friendly_error(message)
        self.last_attempt = (
            result
            if result is not None
            else {
                "status": "failed",
                "coverage": "unknown",
                "failure": str(message),
                "root": self.job.request.root if self.job else self.address.text(),
            }
        )
        self.controls()
        previous = self.session.view(self.current)[0] if self.session else None
        scope = literal(previous["root"]) if previous and self.named_display() else "selected scope"
        self.notice(
            str(message)
            + (
                f" · Showing prior observation of {scope} at {local_time(previous['ended'])}"
                if previous
                else " · No usable observation"
            )
        )
        self.pending_session = self.pending_inspection = self.pending_navigation = None
        self.scan_outputs.clear()

    def completed(self, result):
        if self.pending_policy is not None:
            return
        if not self.policy.aggregates:
            self.notice(f"Scan {result['status']}. Aggregate display restricted by policy.")
            return
        self.last_attempt = result
        target = self.pending_session or self.session
        if not Session.usable(result):
            from .output import scan_issue

            state = "Source unavailable" if result["status"] == "completed" else result["status"].title()
            self.attempt_failed(state + " · " + scan_issue(result.get("reasons", {})), result)
            return
        if result["status"] == "cancelled" and self.last and target and target.accepts(result):
            # Cancellation keeps the visible assessment in place. The interrupted
            # attempt remains independently selectable with its own scope and clock.
            alternate = self.snapshot_session(target)
            if alternate.integrate(result):
                self.alternate_view = (alternate, target.expected[2], result)
                self.previous_observation = result
            self.attempt_failed("Cancelled · partial results available under Other observation.", result)
            return
        if result.get("comparison_replay") and target and target.accepts(result):
            previous = self.snapshot_session(target), self.current, self.last
            if target.integrate(result):
                self.alternate_view, self.previous_observation = previous, self.last
                self.last = result
                self.comparison_tab.refresh()
                self.update_export_preview()
                self.notice("Comparison updated from the selected observation.")
            return
        if self.pending_navigation:
            key, move = self.pending_navigation
            self.pending_navigation = None
            if target and target.integrate(result):
                if not self.closing:
                    self.clear_scan_selection()
                    self.finish_navigation(key, move)
                    self.notice(
                        f"Branch detail collected · {result['coverage']} coverage · "
                        f"{count_label(result['errors'], 'error')} · {local_time(result['ended'])}"
                    )
            else:
                self.attempt_failed("Branch detail did not replace the current navigation view.")
            return
        permission_result = result.get("extensions", {}).get("permissions", {})
        if (
            self.last
            and permission_result.get("directory_service_requested")
            and permission_result.get("accounts")
            and all(
                account.get("enrichment") == "PROVIDER_UNAVAILABLE"
                for account in permission_result["accounts"]
            )
        ):
            if target and target.accepts(result):
                alternate = self.snapshot_session(target)
                if alternate.integrate(result):
                    self.alternate_view = (alternate, target.expected[2], result)
                    self.previous_observation = result
            self.attempt_failed(
                "Directory-service provider unavailable · review this attempt under Other observation.",
                result,
            )
            return
        if (
            self.pending_inspection
            and target
            and target.accepts(result)
            and "inspection" in result.get("extensions", {})
        ):
            origin_id, directory, title = self.pending_inspection
            self.inspection_cache = (origin_id, directory, result)
            self.notice(
                "Matching file metadata collected separately. Reports use the selected storage observation."
            )
            return
        previous = (
            (self.snapshot_session(self.session), self.current, self.last)
            if self.last and self.session
            else None
        )
        if target and target.integrate(result):
            self.alternate_view = previous
            self.inspection_cache = None
            if self.pending_session:
                self.session, self.pending_session = target, None
                self.current, self.history, self.forward = ".", [], []

            self.previous_observation = self.last
            self.last = result
            outputs = {Path(p) for p in result.get("outputs", [])}
            self.retained_inventory = (
                self.scan_outputs.get("inventory")
                if self.scan_outputs.get("inventory") in outputs
                else None
            )
            self.retained_listing = (
                self.scan_outputs.get("listing") if self.scan_outputs.get("listing") in outputs else None
            )
            self.scan_outputs.clear()
            self.clear_scan_selection()
            self.redraw()
            omitted = result["detail"]["first_level_omitted"]
            self.notice(
                f"{result['status'].title()} · {result['coverage']} coverage · {result['elapsed_seconds']:.2f} s · "
                f"{count_label(result['errors'], 'error')} · {count_label(omitted, 'first-level row')} omitted · Session only"
                if not result.get("outputs")
                else f"{result['status'].title()} · {result['coverage']} coverage · {len(result['outputs'])} explicit outputs"
            )
            reasons = result.get("reasons", {})
            if result.get("output_error"):
                self.notice(result["output_error"])
            elif reasons and result["status"] != "cancelled":
                from .output import scan_issue

                self.notice(f"{result['coverage'].title()} coverage. " + scan_issue(reasons))
            elif self.retained_listing:
                self.notice("File listing written to " + literal(self.retained_listing))
        else:
            self.attempt_failed("Observation did not replace the current generation.")

    def job_finished(self):
        self.job.deleteLater()
        self.job = None
        self.pending_navigation = None
        self.activate_pending()
        self.controls()
        if self.pending_inspection and self.last and not self.closing:
            _, directory, title = self.pending_inspection
            self.pending_inspection = None
            if self.inspection_cache:
                FileDialog(
                    self,
                    self.inspection_cache[2],
                    Path(directory),
                    False,
                    False,
                    title=title,
                    inspection=True,
                ).exec()
        if self.closing:
            self.close()

    def toggle_pause(self):
        if self.job:
            pause = self.pause.text() == "Pause"
            self.job.commands.put("pause" if pause else "resume")
            self.pause.setText("Resume" if pause else "Pause")
            self.notice("Pause requested" if pause else "Resume requested")

    def cancel_job(self):
        if self.job:
            if self.pending_navigation:
                self.navigation_cancelled = True
            self.job.commands.put("cancel")
            self.notice("Cancellation requested")
        if self.exporter:
            self.exporter.stop.set()
            self.notice("Export cancellation requested")

    def refresh(self, **changes):
        if not changes and self.tabs.currentIndex() == self.search_index:
            self.search_tab.start()
            return
        if not changes and self.tabs.currentIndex() == self.comparison_index:
            self.comparison_tab.start(fresh=True)
            return
        if self.session and not self.job and not self.exporter:
            try:
                if self.list_files.isChecked() and "sink" not in changes:
                    root = Path(self.session.base.root, self.current)
                    directory = self.destination(self.roots, True)
                    if directory is None:
                        return
                    path = self.listing_path(directory, root)
                    if path is None:
                        return
                    changes["sink"] = dict(self.list_options(), listing=str(path))
                    self.scan_outputs = {"listing": path}
                changes["quota_bytes"] = self.settings.values["manual_quota"] or None
                ordinary = self.collection_options()
                for key, default in (
                    ("compatibility", None),
                    ("inactive", None),
                    ("largest_files", self.settings.values["largest_files"]),
                    ("distribution", False),
                    ("acl", False),
                    ("directory_service", False),
                    ("identity", False),
                    ("options", {}),
                ):
                    ordinary.setdefault(key, default)
                self.run(self.session.request_for(self.current, **{**ordinary, **changes}))
            except (ValueError, OSError) as exc:
                self.attempt_failed(exc)

    def use_current_directory(self):
        if self.session and self.session.node(self.current):
            self.address.setText(str(Path(self.session.base.root, self.current)))

    def navigate(self, key, move="open"):
        if key is None or not self.session or self.job or self.exporter or key == self.current:
            return
        if key == "\0files":
            self.open_files(immediate=True)
            return
        if self.session.needs_navigation(key):
            mount = self.session.mount_boundary(key)
            scope = (
                literal(Path(self.session.base.root, key))
                if self.named_display()
                else "the selected directory"
            )
            answer = W.QMessageBox.question(
                self,
                "Scan mounted filesystem" if mount else "Collect directory detail",
                (
                    f"{scope} is a mount boundary. Scan the mounted filesystem as a separate observation?"
                    if mount
                    else f"The child directories of {scope} are missing from the session cache. "
                    "Scan this branch to collect its details?"
                )
                + " This may take time. You can cancel while the scan runs.",
                W.QMessageBox.StandardButton.Yes | W.QMessageBox.StandardButton.No,
                W.QMessageBox.StandardButton.No,
            )
            if answer != W.QMessageBox.StandardButton.Yes:
                return
            try:
                request = (
                    self.session.navigation_request(key, self.current, enter_mount=True)
                    if mount
                    else self.session.navigation_request(key, self.current)
                )
                self.pending_navigation = key, move
                self.navigation_cancelled = False
                self.run(request)
                self.notice("Collecting directory detail for this branch…")
            except (OSError, ValueError) as exc:
                self.attempt_failed(exc)
            return
        self.finish_navigation(key, move)

    def finish_navigation(self, key, move):
        if move == "back":
            self.history.pop()
            self.forward.append(self.current)
        elif move == "forward":
            self.forward.pop()
            self.history.append(self.current)
        else:
            self.history.append(self.current)
            self.forward.clear()
        del self.history[:-256]
        self.session.visit(self.current)
        self.current = key
        self.session.visit(key)
        self.redraw()

    def back(self):
        if self.history:
            self.navigate(self.history[-1], "back")

    def next(self):
        if self.forward:
            self.navigate(self.forward[-1], "forward")

    def go_up(self):
        self.navigate(str(PurePosixPath(self.current).parent))

    def redraw(self, *_):
        if not self.session:
            return
        self.comparison_tab.refresh()
        selected = self.chart.key
        self.model.system = self.unit.currentText()
        observation, node, children = self.session.view(self.current)
        all_rows = storage_rows(node, children) if node else []
        if not self.named_display():
            for index, row in enumerate(all_rows, 1):
                if row["key"] and row["key"] != "\0files":
                    row["label"] = f"Directory {index}"
        query = self.filter.text().casefold()
        self.model.replace([row for row in all_rows if query in row["label"].casefold()])
        metrics = self.table.fontMetrics()
        coverage = {row["coverage"] for row in all_rows}
        widths = {
            0: max(154, metrics.horizontalAdvance("Files in current directory") + 20),
            4: max(90, max((metrics.horizontalAdvance(text) for text in coverage), default=0) + 20),
        }
        for column, minimum in ((1, 84), (2, 52), (3, 76)):
            field = self.model.fields[column]
            maximum = max((row[field] for row in all_rows if row.get(field) is not None), default=0)
            displayed = size(maximum, self.model.system) if column == 1 else f"{maximum:,}"
            widths[column] = max(minimum, metrics.horizontalAdvance(displayed) + 28)
        self.storage_widths.apply(self.model.headings, widths)
        self.location.setText(
            literal(Path(self.session.base.root, self.current))
            if self.named_display()
            else "Selected directory"
        )
        self.chart.rows = self.model.rows
        self.chart.key = None
        if selected:
            self.select_key(selected)
        self.chart_options()
        if node:
            interval = f"{local_time(observation['started'])} – {local_time(observation['ended'])}"
            freshness = (
                "Mixed counts after explicit branch refresh"
                if node["mixed_counts"]
                else node["freshness"]
            )
            self.storage_observation.setText(
                f"Storage observation · {interval} · {node['coverage']} · {freshness}"
            )
            self.storage_observation.show()
            self.coverage_note.setText(
                f"{observation['status'].title()} · {node['coverage'].title()} coverage · "
                f"{count_label(observation['errors'], 'error')} · {observation['result_id']}"
                + (
                    " · Counts and sizes are observed lower bounds where available."
                    if node["coverage"] != "complete"
                    else ""
                )
                + (" · Provisional worker checkpoint" if observation.get("recovered_checkpoint") else "")
            )
            for widget, val in zip(
                self.metrics,
                (
                    size(node["logical_bytes"], self.unit.currentText()),
                    f"{node['files']:,}" if node["files"] is not None else "N/A",
                    f"{node['directories']:,}" if node["directories"] is not None else "N/A",
                    self.quota_text(node["logical_bytes"]),
                ),
            ):
                widget.setText(val)
            if node.get("stale") or node.get("freshness") == "stale":
                self.notice(
                    "Ancestor observation is stale after branch refresh. Refresh this scope for current metrics."
                )
        self.show_findings()
        self.controls()

    def select_analyses(self):
        from .findings import DIRECTORY_MODES, FILE_MODES

        dialog = W.QDialog(self)
        dialog.setWindowTitle("Select ordinary statistics")
        box = W.QGridLayout(dialog)
        checks = {}
        for col, modes in enumerate(
            (DIRECTORY_MODES + ("Compatibility",), FILE_MODES + ("Distributions", "Longest paths"))
        ):
            for r, name in enumerate(modes):
                check = W.QCheckBox(name)
                check.setChecked(name in self.analysis_selection)
                checks[name] = check
                box.addWidget(check, r, col)

        def choose(modes):
            for name, widget in checks.items():
                widget.setChecked(name in modes)

        actions = W.QHBoxLayout()
        for name, modes in (
            ("All directory statistics", DIRECTORY_MODES),
            ("All file statistics", FILE_MODES),
            ("All statistics", tuple(checks)),
            ("Clear selection", ()),
        ):
            actions.addWidget(button(name, lambda _, m=modes: choose(m)))
        box.addLayout(actions, max(len(DIRECTORY_MODES), len(FILE_MODES)) + 3, 0, 1, 2)
        box.addWidget(
            button("Apply selection", dialog.accept, True),
            max(len(DIRECTORY_MODES), len(FILE_MODES)) + 4,
            1,
        )
        if dialog.exec():
            self.analysis_selection = {k for k, c in checks.items() if c.isChecked()}
            self.show_findings()

    def analyse(self):
        if self.job or self.exporter:
            return
        if not self.session or source_path(self.address.text()) != self.session.base.root:
            self.start_root()
            return
        mode = self.find_view.currentText()
        if mode == "Permissions and identity" and self.policy.acl:
            self.keep_acl.setChecked(True)
        if mode == "File listing":
            self.open_files()
            return
        if mode == "Size / Quota":
            self.apply_quota()
            return
        from .findings import DIRECTORY_MODES, FILE_MODES

        if mode in (*DIRECTORY_MODES, *FILE_MODES, "Compatibility", "Distributions", "Longest paths"):
            self.analysis_selection.add(mode)
        opts = self.collection_options(mode, advanced=True)
        if (
            mode == "Inactivity"
            and self.age_object.currentText() == "Regular files"
            and self.named_display()
        ):
            from .model import date_value, cutoff, timestamp_ns
            from .findings import exact_bytes

            result = self.session.report_result(self.current)
            if (
                result
                and result["collection"].get("options", {}).get("inspect_files")
                == {"inactive_files": True}
                and not self.missing(result, opts)
            ):
                self.show_findings()
                return
            if result:
                try:
                    limit = cutoff(opts["inactive"], date_value(result["started"]))
                    minimum = exact_bytes(self.find_min.text() or "0", self.min_unit.currentText())
                except OverflowError, ValueError:
                    self.notice("Check the cutoff and minimum size.")
                    return
                self.open_files(
                    predicate=lambda r: r[1] >= minimum and bool(r[2]) and date_value(r[2]) < limit,
                    target={"before_ns": timestamp_ns(limit), "minimum": minimum},
                    needs_time=True,
                    title="Regular files modified before " + local_time(limit),
                )
                return
        result = self.session.report_result(self.current)
        if result and "stale" not in result["freshness"] and not self.missing(result, opts):
            self.show_findings()
            self.notice("Displaying the existing observation. No new scan was needed.")
            return
        opts.setdefault("acl", False)
        opts.setdefault("identity", False)
        opts.setdefault("directory_service", False)
        self.refresh(**opts)

    def apply_quota(self):
        from .findings import exact_bytes

        try:
            value = (
                exact_bytes(self.quota_value.text(), self.quota_unit.currentText())
                if self.quota_check.isChecked()
                else 0
            )
            if self.quota_check.isChecked() and value <= 0:
                raise ValueError
        except ValueError:
            self.notice("Enter a positive quota equivalent to a whole number of bytes.")
            return
        self.settings.values["manual_quota"] = value
        self.redraw()
        self.notice("Analytical quota applied. Use Save Settings to retain it.")

    def open_files(
        self, immediate=False, predicate=None, title="File listing", needs_time=False, target=None
    ):
        from .inventory import complete_file_rows

        if not self.session or self.job or self.exporter:
            return
        result = self.session.latest(self.current)
        if not result or not self.named_display() or not self.policy.file_findings:
            self.notice("Identified file inspection is disabled by policy or display preference.")
            return
        directory = Path(self.session.base.root, self.current)
        receipt = result.get("listing_receipt")
        complete = complete_file_rows(result)
        inventory = self.policy.inventory and result.get("inventory_receipt")
        live = not (complete or inventory or (receipt and self.policy.file_listing))
        if receipt and not inventory and not result.get("listing_extended") and (needs_time or complete):
            if complete:
                result = {**result, "listing_receipt": None}
            else:
                live = True
        if live and self.inspection_cache:
            origin_id, scope, focused = self.inspection_cache
            if (
                origin_id == result["result_id"]
                and scope == str(directory)
                and focused["collection"]["options"]["inspect_files"] == (target or {})
            ):
                FileDialog(
                    self, focused, directory, immediate, False, predicate, title, inspection=True
                ).exec()
                return
        if live:
            if not immediate:
                if (
                    W.QMessageBox.question(
                        self,
                        "Collect matching file metadata",
                        "Scan this directory tree for the selected filter? Up to 1,000 matching rows and 1 MiB are retained in this session. No file listing will be written.",
                    )
                    != W.QMessageBox.StandardButton.Yes
                ):
                    return
                opts = self.collection_options()
                opts["options"] = {**opts.get("options", {}), "inspect_files": target or {}}
                self.pending_inspection = (result["result_id"], str(directory), title)
                self.refresh(sink=None, **opts)
                return
            if (
                W.QMessageBox.question(
                    self,
                    "Inspect immediate files",
                    "Read regular-file metadata in this directory now? This non-recursive inspection is separate from the sealed observation.",
                )
                != W.QMessageBox.StandardButton.Yes
            ):
                return
        FileDialog(self, result, directory, immediate, live, predicate, title).exec()

    def finding_detail(self, group=None):
        from .findings import DISTRIBUTIONS, group_filter

        mode = self.find_view.currentText()
        result = self.selected_result()
        item = self.find_table.item(self.find_table.currentRow(), 0)
        key = group if isinstance(group, str) else item.data(ROLE) if item else None
        if not result or key is None:
            return
        if mode == "Permissions and identity" and self.named_display() and self.policy.acl:
            perm = result.get("extensions", {}).get("permissions", {})
            view = self.permission_view.currentText()
            focus = None
            if view == "Permissions":
                found = [row for row in perm.get("details", []) if row["path"] == key]
            elif view in ("Owners", "Groups"):
                branch = None
                if isinstance(key, (list, tuple)):
                    branch, key = key
                role = "owner" if view == "Owners" else "group"
                focus = (role, str(key))
                found = [
                    row
                    for row in perm.get("details", [])
                    if row["descriptor"].get(role) == key
                    and (branch is None or pd.record_branch(row) == branch)
                ]
            elif view in ("Unresolved identities", "Account status"):
                entry = perm["accounts"][key]
                target = entry["id"]
                selector = (
                    f"{'UID' if entry['type'] == 'user' else 'GID'} {target}"
                    if isinstance(target, int)
                    else target
                )
                focus = ("principal", selector)
                found = [entry] + [
                    row
                    for row in perm.get("details", [])
                    if any(p["id"] == target and p["type"] == entry["type"] for p in row["identities"])
                ]
            else:
                return
            dialog = W.QDialog(self)
            dialog.setWindowTitle("Observed native permission detail")
            dialog.resize(900, min(680, self.screen().availableGeometry().height() - 70))
            layout = W.QVBoxLayout(dialog)
            layout.addWidget(label(literal(result["root"]) + " · " + view))
            objects = W.QListWidget()
            for row in found:
                objects.addItem(
                    literal(Path(result["root"], row["path"]))
                    if "path" in row
                    else "Account observation"
                )
            objects.setMaximumHeight(45 if len(found) <= 1 else 100)
            layout.addWidget(objects)
            summary = label()
            summary.setWordWrap(True)
            summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            layout.addWidget(summary)
            tabs = W.QTabWidget()
            layout.addWidget(tabs)

            def show(i):
                while tabs.count():
                    page = tabs.widget(0)
                    tabs.removeTab(0)
                    page.deleteLater()
                if not 0 <= i < len(found):
                    return
                record = found[i]
                desc = record.get("descriptor", {})
                entries = record.get("identities", [record] if "type" in record else [])
                index = pd.identity_index(entries)
                lines = []
                if desc:
                    lines.append(
                        f"{record['kind'].title()} · {literal(Path(result['root'], record['path']))}"
                    )
                    for role, kind in (("Owner", "user"), ("Group", "group")):
                        identifier = desc.get(role.lower())
                        lines.append(
                            f"{role}: {literal(pd.observed_name(kind, identifier, index))}   ·   Native ID: {literal(identifier) if identifier is not None else 'Unavailable'}"
                        )
                    lines.append(
                        f"Logical size: {size(record.get('logical_bytes'), self.unit.currentText())}"
                        + (" (partial)" if record.get("size_complete") is False else "")
                    )
                    if "mode" in desc:
                        lines.append(
                            f"POSIX permissions: {pd.mode_text(desc['mode'])} ({pd.mode_octal(desc['mode'])})"
                        )
                    if "dacl" in desc:
                        lines.append(
                            "Observed Windows security descriptor · DACL: " + pd.dacl_text(desc)
                        )
                        lines.append(
                            "Over SMB, the server may translate underlying filesystem permissions."
                        )
                    if "descriptor_control" in desc:
                        control = desc["descriptor_control"]
                        lines.append(
                            f"DACL protected: {'Yes' if control & 0x1000 else 'No'} · Descriptor control: 0x{control:04X}"
                        )
                    lines.append(
                        f"Native status: {pd.status_text(desc.get('status'))} · Provider: {desc.get('provider', 'Unknown')} · Effective access: Unknown"
                    )
                else:
                    lines.append(literal(pd.principal(record["type"], record["id"], record)))
                summary.setText("\n".join(lines))
                for title, columns, rows in pd.native_tables(desc, index):
                    table = W.QTableWidget(len(rows), len(columns))
                    table.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
                    table.verticalHeader().hide()
                    table.setHorizontalHeaderLabels(columns)
                    for r, values in enumerate(rows):
                        for c, value in enumerate(values):
                            table.setItem(
                                r, c, W.QTableWidgetItem(literal(value) if value is not None else "—")
                            )
                    table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

                    def copy_menu(pos, t=table):
                        cell = t.itemAt(pos)
                        if cell:
                            menu = W.QMenu(t)
                            menu.addAction(
                                "Copy cell", lambda: W.QApplication.clipboard().setText(cell.text())
                            )
                            menu.exec(t.viewport().mapToGlobal(pos))

                    table.customContextMenuRequested.connect(copy_menu)
                    table.resizeColumnsToContents()
                    page = W.QWidget()
                    page_box = W.QVBoxLayout(page)
                    if "aces" in desc:
                        self.apply_permission_columns(table, ("windows", "ACE"))
                        page_box.addWidget(
                            button(
                                "Select columns…",
                                lambda _, t=table: self.select_permission_columns(
                                    table=t, scope=("windows", "ACE")
                                ),
                            )
                        )
                    page_box.addWidget(table)
                    tabs.addTab(page, title)
                facts = W.QPlainTextEdit()
                facts.setReadOnly(True)
                facts.setPlainText(
                    "\n\n".join(
                        literal(pd.principal(entry["type"], entry["id"], entry))
                        + f" · {entry['type']} {entry['id']}\n"
                        + literal(
                            lookup_description(
                                json.dumps(
                                    {k: v for k, v in entry.items() if k not in ("id", "type", "name")}
                                )
                            )
                        )
                        for entry in entries
                    )
                    or "No identity observations retained."
                )
                tabs.addTab(facts, "Identity lookup")

            objects.currentRowChanged.connect(show)
            objects.setCurrentRow(0)

            def copy_json():
                i = objects.currentRow()
                if 0 <= i < len(found):
                    W.QApplication.clipboard().setText(json.dumps(found[i], indent=2, ensure_ascii=True))

            layout.addWidget(button("Copy technical JSON", copy_json))

            def associated_menu(pos):
                item = objects.itemAt(pos)
                row = found[objects.row(item)] if item else {}
                if "path" in row:
                    menu = W.QMenu(dialog)
                    self.path_actions(
                        menu, Path(result["root"], row["path"]), row.get("kind") == "directory"
                    )
                    menu.exec(objects.viewport().mapToGlobal(pos))

            objects.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            objects.customContextMenuRequested.connect(associated_menu)
            if focus:
                layout.addWidget(button("Scan this scope for matching principal detail", dialog.accept))
            layout.addWidget(button("Close", dialog.reject))
            if dialog.exec() and focus:
                self.permission_filters = dict([focus])
                self.permission_view.setCurrentText("Permissions")
                opts = self.collection_options(mode, advanced=True)
                opts["options"]["permission_filters"]["minimum_bytes"] = 0
                self.refresh(**opts)
            return
        if getattr(self, "branch_group_table", False):
            if key == "\0files":
                self.open_files(immediate=True)
            elif key and key != ".":
                self.tabs.setCurrentIndex(0)
                self.navigate(str(PurePosixPath(self.current, key)))
            return
        if mode == "Distributions":
            mode = "Modification month"
        if mode == "Modification month" and self.dist_period.currentText() == "Year":
            mode = "Modification year"
        if mode in (*DISTRIBUTIONS, "Modification year") and mode != "Storage distribution":
            if mode.startswith("Directory"):
                self.directory_group = (mode, key)
                self.find_view.setCurrentText("Show all directories")
            else:
                self.open_files(
                    predicate=group_filter(result, mode, key),
                    title=mode + " · " + key,
                    target={
                        "mode": mode,
                        "group": key,
                        "criteria": result["criteria"],
                        "histogram": result["histogram"],
                    },
                    needs_time=mode in ("File age", "Modification month", "Modification year"),
                )
        elif (
            mode == "Inactivity"
            and self.age_object.currentText() == "Regular files"
            and self.named_display()
        ):
            self.notice(literal(Path(result["root"], key)))
        elif mode in (
            "Largest directories",
            "Directory modification times",
            "Directory creation times",
            "Regular file count",
            "Descendant directory count",
            "Show all directories",
            "Inactivity",
            "Storage distribution",
        ):
            if key == "\0files":
                self.open_files(immediate=True)
            elif key:
                self.tabs.setCurrentIndex(0)
                self.navigate(str(PurePosixPath(self.current, key)))
        elif mode in (
            "Largest files",
            "Longest components",
            "Compatibility",
            "File compatibility",
            "Directory compatibility",
            "Longest paths",
            "Longest directory paths",
            "Longest file paths",
        ):
            if not self.named_display():
                self.notice("Named object details are restricted.")
                return
            values = [
                self.find_table.item(item.row(), i).text() for i in range(self.find_table.columnCount())
            ]
            dialog = W.QMessageBox(self)
            dialog.setWindowTitle("Observed object metadata")
            dialog.setTextFormat(PLAIN)
            dialog.setText("\n".join(values))
            dialog.exec()

    def distribution_order(self, field, descending, by_bytes):
        choice = self.dist_order.currentIndex()
        if choice == 1:
            return ("logical_bytes" if by_bytes else "count"), True
        if choice == 2:
            return "category", False
        return field, descending

    def sort_distribution(self, *_):
        self.find_order = None
        self.show_findings()

    def finding_column(self, headings, field, descending):
        if self.find_order is not None and self.find_order[0] in headings:
            return headings.index(self.find_order[0]), self.find_order[1]
        if field == "category":
            return headings.index("Category") if "Category" in headings else 0, descending
        if field == "count":
            return next((
                j for j, title in enumerate(headings) if j and title in ("Count", "Files", "Directories")
            ), None), descending
        return analysis_column(headings, field), descending

    def show_findings(self, *_):
        from .findings import DISTRIBUTIONS, PATH_MODES, categories, exact_bytes, group_filter

        from .findings import LIFECYCLE_FIELDS, LIFECYCLE_DEFAULT, LIFECYCLE_MODES, lifecycle_nodes
        from .findings import branch_categories, branch_inactivity, timestamp_status
        from .fileview import instant_ns, stamp
        from .ordering import category_order

        first_level = self.analysis_scope.currentData() == "first-level"
        mode = self.find_view.currentText()
        permission_view = self.permission_view.currentText() if mode == "Permissions and identity" else None
        activity_object = self.age_object.currentIndex() if mode == "Inactivity" else None
        context = (mode, first_level, permission_view, activity_object)
        if context != self.find_context:
            self.find_context, self.find_order, self.permission_page = context, None, 0
            with C.QSignalBlocker(self.dist_order):
                self.dist_order.setCurrentIndex(0)
        self.effective_find_order = None
        self.find_evidence = []
        self.analysis_note = ""
        variant = "branches" if first_level and mode == "Compatibility" else permission_view
        field, descending = analysis_order(mode, variant)
        lifecycle = (
            mode in LIFECYCLE_MODES
            or mode == "Inactivity"
            and first_level
            and self.age_object.currentIndex() == 0
        )
        self.lifecycle_columns.setVisible(lifecycle and mode != "Storage distribution")
        self.analysis_details_toggle.hide()
        self.analysis_details.hide()
        permission_mode = mode == "Permissions and identity" and self.named_display() and self.policy.acl
        self.permission_filter.setVisible(
            permission_mode and self.permission_view.currentText() in ("Owners", "Groups")
        )
        self.column_button.setVisible(
            permission_mode and self.permission_view.currentText() != "Summary"
        )
        self.permission_options_button.setVisible(mode == "Permissions and identity" and self.policy.acl)
        for control in (
            self.permission_kind,
            self.permission_prev,
            self.permission_next,
            self.permission_page_label,
            self.permission_root,
        ):
            control.hide()
        self.column_scope = None
        rank_mode = mode.startswith(("Largest", "Longest"))
        size_mode = mode in ("Largest directories", "Largest files", "Inactivity")
        for w, on in (
            (self.find_min, size_mode),
            (self.min_unit, size_mode),
            (self.rank_limit, rank_mode),
            (self.min_length, mode.startswith("Longest")),
            (self.compat_profile, "compatibility" in mode.lower()),
            (self.project_root, "compatibility" in mode.lower()),
            (
                self.custom_edit,
                "compatibility" in mode.lower() and self.compat_profile.currentText() == "custom",
            ),
            (self.path_unit, mode.startswith("Longest")),
            (self.path_basis, mode.startswith("Longest")),
            (self.dist_period, mode in ("Distributions", "Modification month")),
            (
                self.dist_order,
                mode in (*DISTRIBUTIONS, "Distributions") and mode != "Storage distribution",
            ),
            (self.dist_scale, mode in (*DISTRIBUTIONS, "Distributions")),
            (
                self.dist_metric,
                mode in (*DISTRIBUTIONS, "Distributions") and mode != "Storage distribution",
            ),
            (self.permission_view, mode == "Permissions and identity"),
            (self.ldap_setup, mode == "Permissions and identity"),
            (self.age_object, mode == "Inactivity"),
            (self.age_unit, mode == "Inactivity"),
            (self.age_value, mode == "Inactivity" and self.age_unit.currentText() != "Date"),
            (self.cutoff_date, mode == "Inactivity" and self.age_unit.currentText() == "Date"),
            (self.acl_scope, mode == "Permissions and identity"),
            (self.keep_acl, mode == "Permissions and identity"),
            (self.os_identity, mode == "Permissions and identity"),
            (self.enrichment, mode == "Permissions and identity"),
        ):
            w.setVisible(on)
        for w in (self.quota_check, self.quota_value, self.quota_unit, self.quota_apply):
            w.setVisible(mode == "Size / Quota")
        self.keep_acl.setEnabled(self.policy.acl)
        self.os_identity.setEnabled(self.policy.identity and self.policy.acl)
        from importlib.util import find_spec

        ldap = self.options.get("options", {})
        reason = (
            "Policy restricts directory-service lookup"
            if not self.policy.identity or not self.policy.enrichment
            else "Optional ldap3 and GSSAPI dependencies required"
            if not find_spec("ldap3") or not find_spec("gssapi")
            else "Configure a scoped LDAPS host and search base"
            if not ldap.get("ldap_host") or not ldap.get("ldap_base")
            else ""
        )
        self.enrichment.setEnabled(not reason)
        if reason:
            self.enrichment.setChecked(False)
        self.enrichment.setToolTip(reason or "Explicit lookup with existing Kerberos credentials")
        self.os_identity.setToolTip(
            "When ownership or ACL analysis is selected, OS name resolution may contact network directory services."
            if self.policy.identity and self.policy.acl
            else "Identity lookup restricted by policy"
        )
        self.chart_scroll.hide()
        self.find_chart.hide()
        self.find_chart.system = self.unit.currentText()
        self.branch_group_table = False
        if mode != "Show all directories":
            self.directory_group = None
        if not self.last or not self.session:
            self.find_note.setText("Select Scan or Analyse to collect this view.")
            return
        result = self.selected_result()
        if not result:
            self.find_table.setRowCount(0)
            self.preflight.setText(
                "No sealed observation for this directory. Select Collect selected statistics together to collect it."
            )
            self.details.clear()
            self.compat_export.hide()
            self.find_note.setText(
                "Not collected for this directory. Select Analyse to collect this scope."
            )
            return
        mode = self.find_view.currentText()
        ext = result.get("extensions", {})
        from .findings import COMPAT_HEADINGS, compatibility_rows, metric_rows

        named = self.named_display()
        comp = ext.get("compatibility")
        technical = mode == "Technical JSON"
        self.details.setVisible(technical)
        self.find_table.setVisible(not technical)
        self.compat_export.setVisible(mode == "Compatibility" and comp is not None)
        self.find_note.setText(
            f"{result['coverage'].title()} coverage · {result['elapsed_seconds']:.2f} seconds"
        )
        scope = result["root"] if named else "Selected scope"
        requested = self.collection_options()
        absent = self.missing(result, requested)
        available = ", ".join(
            [k for k, v in result.get("features", {}).items() if v]
            + [k for k in ("path_statistics", "permissions", "inspection") if k in ext]
        )
        advanced_requested = [k for k in ("acl", "identity", "directory_service") if requested.get(k)]
        if self.list_files.isChecked():
            advanced_requested.append("file listing")
            if not result.get("listing_receipt"):
                absent.append("file listing")
        if "comparison" in ext:
            from .comparison import TITLE

            available = ", ".join(filter(None, (available, TITLE)))
        self.preflight.setText(
            f"{literal(scope)} · {local_time(result['started'])} – {local_time(result['ended'])} · {result['coverage']} · {result['result_id']}\nRequested: {', '.join(sorted(self.analysis_selection) + advanced_requested) or 'Core storage'} · Available: {available or 'Core storage'} · Missing: {', '.join(absent) or 'none'}"
        )
        if technical:
            from .reports import report_view

            view = report_view(
                result, policy=self.policy, profile="technical", identified=self.named_report()
            )
            self.details.setPlainText(json.dumps(view, ensure_ascii=True, indent=2))
            return
        self.details.clear()
        raw_keys = {}
        timestamp_details = {}
        hidden_values = []
        distribution_rows = {}
        page_permissions = False
        table_limit = None
        grouped_branches = False
        headings = ("Metric", "Value")
        rows = []
        keys = []
        try:
            minimum = (
                exact_bytes(self.find_min.text() or "0", self.min_unit.currentText()) if size_mode else 0
            )
        except ValueError:
            self.find_table.setRowCount(0)
            self.find_note.setText("Enter a valid minimum size.")
            return
        if first_level and mode in (*DISTRIBUTIONS, "Distributions") and mode != "Storage distribution":
            grouped_branches = True
            headings = ("Directory", "Category", "Count", "Logical size", "Branch coverage")
            supports_bins = mode in ("File size", "File age", "File type")
            missing = False
            nodes = lifecycle_nodes(result)
            summary = result["summary"]
            by_bytes = bool(self.dist_metric.currentIndex()) and mode != "Directory age"
            field, descending = self.distribution_order(field, descending, by_bytes)
            category_keys = category_order(mode, categories(result, mode, True))
            table_limit = 2000
            if summary["direct_files"]:
                nodes.insert(
                    0,
                    {
                        "path": "\0files",
                        "files": summary["direct_files"],
                        "coverage": direct_file_coverage(summary),
                        **{
                            field: summary.get("direct_" + field)
                            for field in ("size_bins", "age_oldest_first", "type_counts", "type_bytes")
                        },
                    },
                )
            from heapq import nsmallest
            from .ordering import sort_key

            col, resolved_descending = self.finding_column(headings, field, descending)
            population = 0

            def branch_rows():
                nonlocal missing, population
                for i, n in enumerate(nodes, 1):
                    path = n["path"]
                    name = (
                        "Files in current directory" if path == "\0files"
                        else path if named else f"Directory {i}"
                    )
                    bins = (
                        branch_categories(result, mode, n)
                        if supports_bins and (mode != "File type" or named and self.policy.file_findings)
                        else []
                    )
                    if not bins:
                        missing |= n.get({
                            "File size": "size_bins",
                            "File age": "age_oldest_first",
                            "File type": "type_counts",
                        }.get(mode)) is None
                        bins = [(
                            "No observed files" if n["files"] == 0 and n["coverage"] == "complete"
                            else "Detailed view available within branch" if not supports_bins else "N/A",
                            None, None,
                        )]
                    for category, count, amount in bins:
                        population += 1
                        category_key = category_keys.get(category, category) if count is not None else None
                        raw = path, category_key, count, amount, n["coverage"]
                        yield raw, name, category

            candidates = nsmallest(
                table_limit, branch_rows(),
                key=lambda row: sort_key(row[0][col], resolved_descending, (row[0][0], row[2])),
            )
            for i, (raw, name, category) in enumerate(candidates):
                path, category_key, count, amount, coverage = raw
                keys.append(path)
                rows.append((name, category, count, size(amount, self.unit.currentText()), coverage))
                raw_keys[i, 0] = path
                raw_keys[i, 1] = category_key
                raw_keys[i, 3] = amount
            self.find_note.setText(
                "Retained recursive branch distributions · double-click a branch for directory detail."
                + (
                    " · One or more category distributions not collected for this branch."
                    if missing
                    else ""
                )
                + (" · Display limited to 2,000 category rows." if population > table_limit else "")
                + (
                    f" · {count_label(result['summary']['direct_files'], 'root-level regular file')} shown separately."
                    if result["summary"]["direct_files"]
                    else ""
                )
            )
        elif mode in (*DISTRIBUTIONS, "Distributions") and mode != "Storage distribution":
            distribution = "Modification month" if mode == "Distributions" else mode
            if distribution == "Modification month" and self.dist_period.currentText() == "Year":
                distribution = "Modification year"
            data = categories(result, distribution, named and self.policy.file_findings)
            available_bytes = bool(data) and all(r[2] is not None for r in data)
            self.dist_metric.setEnabled(available_bytes)
            by_bytes = self.dist_metric.currentIndex() == 1 and available_bytes
            field, descending = self.distribution_order(field, descending, by_bytes)
            category_keys = category_order(distribution, data)
            headings = (
                distribution
                + (
                    " (local calendar)"
                    if distribution in ("Modification month", "Modification year")
                    and result.get("histogram", {})
                    and "local_periods" in result["histogram"]
                    else " (UTC calendar)"
                    if distribution in ("Modification month", "Modification year")
                    else ""
                ),
                "Directories" if mode.startswith("Directory") else "Files",
                "Logical size",
            )
            rows = [(key, count, size(amount, self.unit.currentText())) for key, count, amount in data]
            keys = [key for key, *_ in data]
            for i, (key, _, amount) in enumerate(data):
                raw_keys[i, 0] = category_keys[key]
                raw_keys[i, 2] = amount
            self.find_chart.rows = [
                dict(key=key, label=key, files=count, bytes=amount, coverage=result["coverage"])
                for key, count, amount in data
            ]
            distribution_rows = {row["key"]: row for row in self.find_chart.rows}
            self.find_chart.chart_metric = "Files"
            if mode.startswith("Directory"):
                self.find_chart.chart_metric = "Directories"
                for row in self.find_chart.rows:
                    row["directories"] = row["files"]
            if by_bytes:
                self.find_chart.chart_metric = "Logical size"
            self.find_chart.scale = self.dist_scale.currentText()
            self.find_chart.setMinimumHeight(max(190, len(data) * 25))
            self.chart_scroll.setVisible(bool(data))
            self.find_chart.setVisible(bool(data))
            self.find_chart.update()
            self.find_note.setText(
                "Available · full observed population"
                if data
                else "Disabled by policy"
                if mode == "File type" and not named
                else "Not collected. Select Analyse to collect distributions."
            )
        elif lifecycle:
            fields = self.lifecycle_fields or LIFECYCLE_DEFAULT
            if mode == "Oldest modification" and field not in fields:
                fields = tuple(field if f == "newest_mtime_ns" else f for f in fields)
                if field not in fields:
                    fields = (*fields, field)
            if mode == "Inactivity" and result.get("criteria", {}).get("rule") == "file_only":
                field = "newest_file_mtime_ns"
                if field not in fields:
                    fields = (*fields, field)
            headings = tuple(LIFECYCLE_FIELDS[f] for f in fields)
            table_limit = 2000
            nodes = lifecycle_nodes(
                result,
                mode,
                first_level=first_level or mode == "Storage distribution",
                minimum=minimum,
            )
            if self.directory_group:
                m, k = self.directory_group
                test = group_filter(result, m, k) if m == "Directory age" else None
                nodes = [
                    n
                    for n in nodes
                    if (
                        test(("", 0, n["directory_mtime_ns"], ""))
                        if test
                        else len(PurePosixPath(n["path"]).parts) == int(k)
                    )
                ]
            if mode == "Inactivity":
                headings += ("Lifecycle assessment",)
            for i, n in enumerate(nodes):
                keys.append(n["path"])
                hidden_values.append(n.get(field))
                values = []
                for j, column_field in enumerate(fields):
                    value = n.get(column_field)
                    if column_field == "path":
                        raw_keys[i, j] = value
                        value = value if named else f"Directory {i + 1}"
                    elif column_field.endswith("_ns"):
                        raw_keys[i, j] = value
                        timestamp_details[i, j] = timestamp_status(n, column_field)
                        value = table_time(value)
                    elif column_field == "logical_bytes":
                        raw_keys[i, j] = value
                        value = size(value, self.unit.currentText())
                    values.append(value)
                if mode == "Inactivity":
                    values.append(branch_inactivity(n, result.get("criteria", {})))
                rows.append(tuple(values))
            if mode == "Storage distribution":
                buckets = storage_rows(
                    result["summary"],
                    [n for n in result["nodes"] if n["path"] != "." and "/" not in n["path"]],
                )
                if not named:
                    for i, bucket in enumerate(buckets, 1):
                        if bucket["key"] not in (None, "\0files"):
                            bucket["label"] = f"Directory {i}"
                self.find_chart.rows = ordered(
                    buckets, lambda row: row["bytes"], descending, lambda row: row["key"] or ""
                )[:100]
                self.find_chart.setMinimumHeight(max(190, len(self.find_chart.rows) * 25))
                rows = [
                    (
                        b["label"],
                        size(b["bytes"], self.unit.currentText()),
                        b["files"],
                        table_time(b.get("directory_mtime_ns")),
                        b["coverage"],
                    )
                    for b in buckets
                ]
                headings = (
                    "Directory",
                    "Logical size",
                    "Regular files",
                    "Own modification time (local)",
                    "Coverage",
                )
                raw_keys = {
                    (i, j): b.get(k)
                    for i, b in enumerate(buckets)
                    for j, k in ((1, "bytes"), (3, "directory_mtime_ns"))
                }
                keys = [b["key"] for b in buckets]
                self.find_chart.chart_metric = "Logical size"
                self.find_chart.scale = self.dist_scale.currentText()
                self.chart_scroll.show()
                self.find_chart.setVisible(True)
                self.find_chart.update()
            self.find_note.setText(
                f"{count_label(len(nodes), 'eligible retained directory', 'eligible retained directories')} · "
                + (
                    "Observed ranking · "
                    if result["coverage"] != "complete" or result["detail"].get("first_level_omitted")
                    else ""
                )
                + (
                    f"{result['summary']['directories']:,} observed"
                    if result["summary"]["directories"] is not None
                    else "Descendant count N/A"
                )
                + (
                    " · Display limited to 2,000 rows. Export all first-level directories for a complete listing."
                    if len(nodes) > 2000
                    else ""
                )
                + (
                    " · Chart limited to 100 largest observed values"
                    if mode == "Storage distribution" and len(rows) > 100
                    else ""
                )
                + (" · Partial retained detail" if result["detail"]["nodes_omitted"] else "")
            )
        elif mode == "Permissions and identity":
            perm = ext.get("permissions", {})
            view = self.permission_view.currentText()
            named = named and self.policy.acl
            if not perm:
                self.find_note.setText(
                    "Not collected. Select the scope and press Analyse to inspect native permissions."
                )
            elif view == "Summary":
                public = {
                    k: v
                    for k, v in perm.items()
                    if k
                    not in (
                        "ownership",
                        "details",
                        "examples",
                        "descriptors",
                        "principal_observation_counts",
                        "accounts",
                        "selection",
                    )
                }
                rows = list(metric_rows(public))
            elif not named:
                self.find_note.setText(
                    "Identifying permission details disabled by policy or pseudonymisation."
                )
            else:
                platform = pd.platform_of(perm, "windows" if os.name == "nt" else "posix")
                self.column_scope = (platform, view)
                headings, _ = pd.layout(platform, view)
                displayed = list(
                    pd.permission_rows(
                        perm,
                        platform,
                        view,
                        self.permission_filter.text().casefold(),
                        lambda n: size(n, self.unit.currentText()),
                        table_time,
                    )
                )
                if first_level and view in ("Owners", "Groups"):
                    self.column_scope = None
                    self.column_button.hide()
                    role = "owner" if view == "Owners" else "group"
                    headings = (
                        "Directory",
                        role.title(),
                        "Retained directories",
                        "Retained files",
                        "Observed file bytes",
                        "Native ID",
                    )
                    displayed = pd.branch_ownership_rows(perm, role, self.permission_filter.text())
                if view == "Permissions":
                    scope = perm["scope"]
                    dataset = result["result_id"]
                    if self.permission_dataset != dataset:
                        self.permission_dataset, self.permission_page = dataset, 0
                        with C.QSignalBlocker(self.permission_kind):
                            self.permission_kind.setCurrentText("All")
                    kind = (
                        {"Directories": "directory", "Files": "file"}.get(
                            self.permission_kind.currentText()
                        )
                        if scope == "all"
                        else ("directory" if scope == "directories" else "file")
                    )
                    self.permission_kind.setVisible(scope == "all")
                    self.permission_root.setVisible(any(path == "." for path, _, _ in displayed))
                    page_permissions = True
                    displayed = [
                        row
                        for row in displayed
                        if (not first_level or "/" not in row[0] and row[1][1].lower() == "directory")
                        and row[0] != "."
                        and (kind is None or row[1][1].lower() == kind)
                    ]
                for key, cells, raw in displayed:
                    i = len(rows)
                    keys.append(key)
                    rows.append(cells)
                    for heading, value in raw.items():
                        raw_keys[i, headings.index(heading)] = (
                            instant_ns(value) if heading.endswith(" (local)") else value
                        )
            if perm and "selection" in perm:
                selection = perm["selection"]
                notes = selection_lines(selection, named=named)
                totals = {
                    key: sum(stats[key] for stats in selection["objects"].values())
                    for key in (
                        "checked",
                        "matching",
                        "retained",
                        "omitted_limit",
                        "omitted_bytes",
                        "omitted_policy",
                        "unknown",
                        "acl_unavailable",
                        "partial_sizes",
                    )
                }
                summary = [
                    f"Collected scope: {perm['scope'].title()} · {totals['checked']:,} checked · "
                    f"{count_label(totals['matching'], 'confirmed match', 'confirmed matches')} · {totals['retained']:,} retained",
                    notes[0] + " · " + notes[1],
                ]
                omitted = totals["omitted_limit"] + totals["omitted_bytes"] + totals["omitted_policy"]
                if omitted:
                    summary.append(
                        f"{count_label(omitted, 'confirmed match', 'confirmed matches')} omitted from retained detail."
                    )
                limitations = [
                    count_label(totals[key], singular, plural) + suffix
                    for key, singular, plural, suffix in (
                        ("unknown", "unknown match", "unknown matches", ""),
                        ("acl_unavailable", "ACL", "ACLs", " unavailable"),
                        ("partial_sizes", "partial size", None, ""),
                    )
                    if totals[key]
                ]
                if limitations:
                    summary.append("Evidence limits: " + " · ".join(limitations))
                if any(
                    totals[key]
                    for key in ("omitted_bytes", "omitted_policy", "unknown", "partial_sizes")
                ):
                    summary.append("Exact Top N for the full scope cannot be established.")
                if result["errors"]:
                    summary.append(f"{count_label(result['errors'], 'filesystem error')} recorded.")
                notes.append("Subtree sizes overlap. Do not sum ancestor and descendant sizes.")
                if view == "Permissions":
                    if perm["scope"] == "all":
                        notes.append(
                            "All shows the retained directory and file rows together. "
                            "Each type has its own collection limit and byte budget."
                        )
                    if selection["objects"].get("root", {}).get("retained"):
                        notes.append(
                            "The retained scan root contributes to the totals and is inspected separately."
                        )
                    notes.append("Double-click a row to inspect retained permission details.")
                if view in ("Owners", "Groups", "Account status", "Unresolved identities"):
                    notes.append(
                        "This view uses bounded identity summaries for the scan scope. Use a pre-scan permission filter for object matching."
                    )
                    unattributed = perm["unattributed_objects"]
                    if any(unattributed.values()) or perm["principal_details_omitted"]:
                        summary.append("Identity summaries contain omitted or unknown observations.")
                    notes.append(
                        f"Ownership omitted or unknown: {unattributed.get('owner', 0):,} owner observations, "
                        f"{unattributed.get('group', 0):,} group observations. "
                        f"Principal references outside the summary limit: {perm['principal_details_omitted']:,}."
                    )
                if any(perm.get("lookup_status_counts", {}).values()):
                    lookup_limits = sorted(
                        {
                            key.lower().replace("_", " ")
                            for counts in perm["lookup_status_counts"].values()
                            for key, value in counts.items()
                            if value
                            and key in {"BUDGET_LIMIT", "PROVIDER_UNAVAILABLE", "ERROR", "TIMEOUT"}
                        }
                    )
                    if lookup_limits:
                        summary.append("Identity lookup limits: " + ", ".join(lookup_limits) + ".")
                    notes.append(
                        "Identity observations: "
                        + " · ".join(
                            channel
                            + " "
                            + ", ".join(
                                f"{k.lower().replace('_', ' ')} {v:,}" for k, v in sorted(counts.items())
                            )
                            for channel, counts in perm["lookup_status_counts"].items()
                        )
                    )
                if result["coverage"] != "complete":
                    summary.append(
                        "Traversal did not cover the entire scope. Ranking covers the observed data."
                    )
                if not named and view != "Summary":
                    summary.append(
                        "Identifying permission details disabled by policy or pseudonymisation."
                    )
                if (
                    named
                    and (pending := self.collection_options(mode, advanced=True)["options"])
                    and any(
                        result["collection"]["options"].get(key, expected) != expected
                        for key in (
                            "acl_scope",
                            "permission_filters",
                            "permission_limit",
                            "permission_detail_bytes",
                        )
                        for expected in (pending[key],)
                    )
                ):
                    summary.append("Selection changed. Analyse applies the new criteria and limits.")
                self.find_note.setText("\n".join(summary))
                self.analysis_details.setPlainText("\n".join(notes))
                self.analysis_details_toggle.show()
                self.toggle_analysis_details(self.analysis_details_toggle.isChecked())
            elif perm and named:
                self.find_note.setText(
                    f"Scope: {perm['scope']} · {perm['objects_checked']} checked · {count_label(len(perm['details']), 'native row')} retained"
                )
        elif mode == "File listing":
            from .inventory import complete_file_rows

            receipt = result.get("listing_receipt")
            if not named or not self.policy.file_findings:
                self.find_note.setText(
                    "Identified file inspection disabled by policy or pseudonymisation."
                )
            elif (
                complete_file_rows(result)
                or (receipt and self.policy.file_listing)
                or (result.get("inventory_receipt") and self.policy.inventory)
            ):
                self.find_note.setText(
                    "File metadata available. Select Analyse to open the file listing."
                )
                rows = (
                    [("Listing rows", receipt["rows"])]
                    if receipt and self.policy.file_listing
                    else [("Observed regular files", result["summary"]["files"])]
                )
            else:
                self.find_note.setText(
                    "File detail not retained. Select Analyse to request a separate collection."
                )
        elif mode.startswith("Longest"):
            stats = ext.get("path_statistics")
            if not stats:
                self.find_note.setText(
                    "Path statistics not collected. Select Analyse to collect the required data."
                )
            else:
                headings = ("Path or component", "Object type", "Measured length", "Unit")
                selected_kind = {
                    "Longest file paths": "file",
                    "Longest directory paths": "directory",
                    "Longest components": "component",
                }.get(mode)
                for kind, entries in stats["groups"].items():
                    if selected_kind and kind != selected_kind:
                        continue
                    for entry in entries:
                        if entry["length"] < self.min_length.value():
                            continue
                        key = entry["path"]
                        path = (
                            key.rsplit("/", 1)[-1]
                            if kind == "component"
                            else str(Path(result["root"], key))
                            if stats["basis"] == "absolute"
                            else key
                        )
                        keys.append(key if named and key else None)
                        raw_keys[len(rows), 0] = path if key else None
                        rows.append(
                            (
                                path if named and key else "Restricted item",
                                kind,
                                entry["length"],
                                stats["unit"],
                            )
                        )
                requested_ranking = self.collection_options(mode)["options"]["path_statistics"]
                changed_measurement = any(
                    requested_ranking[key] != stats[key] for key in ("unit", "basis")
                )
                next_step = ""
                if changed_measurement:
                    next_step = " · Select Analyse to collect the requested path unit or basis"
                elif requested_ranking["limit"] > stats["limit"]:
                    next_step = " · Select Analyse to collect a larger ranking"
                self.find_note.setText(
                    f"Collected Top {stats['limit']} per kind · {stats['basis']} · {stats['unit']}"
                    + (" · Byte budget reached" if any(stats["byte_capped"].values()) else "")
                    + next_step
                )
        elif mode in PATH_MODES:
            if comp is None:
                self.find_note.setText(
                    "Compatibility not collected. Select a target here and press Analyse."
                )
            elif "compatibility" in mode.lower():
                headings = COMPAT_HEADINGS
                rows = list(compatibility_rows(comp, named and self.policy.file_findings))
                retained = len(rows)
                if mode != "Compatibility":
                    rows = [r for r in rows if r[1] == mode.split()[0].lower()]
                self.find_note.setText(
                    f"Collected scope: {comp['objects_checked']:,} checked · {comp['affected_objects']:,} affected · "
                    f"{len(rows):,} of {count_label(retained, 'retained rule finding')} shown · {comp['profile']} · "
                    + f"next target {self.compat_profile.currentText()} · "
                    + " ".join(comp["notes"])
                )
        elif mode == "Inactivity" and self.age_object.currentText() == "Regular files":
            inspected = ext.get("inspection")
            if (
                inspected
                and result["collection"]["options"].get("inspect_files", {}).get("inactive_files")
                and named
                and self.policy.file_findings
            ):
                headings = ("Observed file", "Logical bytes", "Size", "Modified (local)")
                for path, amount, modified, _ in inspected["rows"]:
                    if amount >= minimum:
                        keys.append(str(Path(path).relative_to(result["root"])))
                        raw_keys[len(rows), 2] = amount
                        raw_keys[len(rows), 3] = instant_ns(modified)
                        rows.append(
                            (path, amount, size(amount, self.unit.currentText()), table_time(modified))
                        )
                self.find_note.setText(
                    f"{count_label(len(rows), 'matching retained file')} · {inspected['matches']} before size filtering · cutoff {local_time(result['criteria']['cutoff'])} · retention 1,000 rows / 1 MiB"
                )
            else:
                self.find_note.setText(
                    "Select Analyse to inspect files matching the chosen cutoff and minimum size. Scan collects bounded matching metadata in this traversal when permitted."
                )
        elif mode in ("Largest files", "Inactivity") and not (first_level and mode == "Largest files"):
            largest = mode == "Largest files"
            key = "largest_files" if largest else "candidates"
            headings = ("Relative path", "Logical bytes", "Size", "Latest modification (local)")
            if result["features"]["largest_files" if largest else "inactivity"]:
                for idx, row in enumerate(result[key], 1):
                    amount = row["logical_bytes"]
                    if amount < minimum:
                        continue
                    modified = row.get("mtime_ns", row.get("newest_mtime_ns"))
                    raw_keys[len(rows), 2] = amount
                    raw_keys[len(rows), 3] = modified
                    raw_keys[len(rows), 0] = row["path"]
                    keys.append(row["path"])
                    rows.append((
                        row["path"] if named else f"Item {idx}", amount,
                        size(amount, self.unit.currentText()), table_time(modified),
                    ))
                self.find_note.setText(
                    f"{count_label(len(rows), 'matching retained observation')} · minimum {count_label(minimum, 'byte')} · "
                    + (
                        f"Top {self.rank_limit.value()} requested; {len(result[key])} retained"
                        if largest
                        else f"{result['candidate_count']} matching branches before size filter · cutoff {local_time(result['criteria']['cutoff'])}"
                    )
                )
            else:
                self.find_note.setText(
                    "Not collected. Select Analyse to collect this statistic for the current scope."
                )
        else:
            data = {
                "Observation": {
                    k: result.get(k)
                    for k in (
                        "status",
                        "coverage",
                        "elapsed_seconds",
                        "exclusions",
                        "errors",
                        "features",
                    )
                },
                "Size / Quota": {
                    "Analytical size / quota": self.quota_text(result["summary"]["logical_bytes"]),
                    "Manual quota bytes": self.settings.values["manual_quota"] or "Disabled",
                    **{k: ext[k] for k in ("filesystem_quota",) if k in ext},
                },
                "Coverage and exclusions": {
                    "Coverage": result["coverage"],
                    "Errors": result["errors"],
                    "Exclusions": result["exclusions"],
                    "Reasons": result["reasons"],
                },
                "Distributions": result.get("histogram") or {},
            }.get(mode, {})
            if mode == "Distributions" and not named:
                data = {key: val for key, val in data.items() if key != "types"}
            rows = list(metric_rows(data))
            if not rows:
                self.find_note.setText("No observations were collected for this capability.")
        # Path-based detailed findings retain the measured object and additionally
        # group it under the immediate branch. Paths come only from this observation.
        if first_level and mode == "Largest files" and result["features"].get("largest_files"):
            headings = (
                "Directory",
                "Largest observed regular file",
                "Logical size",
                "Modified (local)",
                "Coverage",
            )
            records = [row for row in lifecycle_nodes(result) if row.get("largest_file")]
            direct = result["summary"]
            if direct.get("largest_direct_file"):
                records.append({**direct, "largest_file": direct["largest_direct_file"]})
            rows, keys, raw_keys = [], [], {}
            for i, record in enumerate(records, 1):
                file = record["largest_file"]
                if file["logical_bytes"] < minimum:
                    continue
                branch = record["path"]
                name = "Root-level files" if branch == "." else branch if named else f"Branch {i}"
                show_file = named and self.policy.file_findings and file["path"]
                keys.append(file["path"] if show_file else None)
                raw_keys[len(rows), 0] = branch
                raw_keys[len(rows), 1] = file["path"]
                raw_keys[len(rows), 2] = file["logical_bytes"]
                raw_keys[len(rows), 3] = file.get("mtime_ns")
                rows.append(
                    (
                        name,
                        file["path"] if show_file else "Restricted file",
                        size(file["logical_bytes"], self.unit.currentText()),
                        table_time(file.get("mtime_ns")),
                        record["coverage"],
                    )
                )
            self.find_note.setText(
                "Largest observed file per retained branch · Top " + str(self.rank_limit.value())
            )
        if (
            first_level
            and (
                mode.startswith("Longest") or "compatibility" in mode.lower() and mode != "Compatibility"
            )
            and rows
        ):
            grouped = []
            node_names = {r["path"] for r in result["nodes"] if "/" not in r["path"]}
            for index, row in enumerate(rows):
                key = keys[index] if index < len(keys) else None
                if not key and named and self.policy.file_findings and "compatibility" in mode.lower():
                    key = row[0]
                branch = (
                    key.split("/", 1)[0]
                    if isinstance(key, str) and ("/" in key or key in node_names)
                    else "."
                )
                group_name = (
                    ("Root-level objects" if branch == "." else branch)
                    if named and key
                    else "Restricted branch"
                )
                grouped.append((group_name, row, key))
            rows = [(*row, branch) for branch, row, _ in grouped]
            keys = [key for _, _, key in grouped]
            headings = (*headings, "First-level branch")
        if first_level and mode == "Compatibility" and comp:
            grouped_branches = True
            headings = ("Directory", "Observed affected objects", "Affected logical size", "Coverage")
            rows, keys = [], []
            table_limit = 2000
            for i, node in enumerate(lifecycle_nodes(result), 1):
                branch = node["path"]
                affected = comp["affected_branches"].get(branch, {})
                count = node.get("compatibility_affected_objects", affected.get("objects"))
                amount = node.get("compatibility_affected_bytes", affected.get("bytes"))
                keys.append(branch)
                raw_keys[len(rows), 2] = amount
                rows.append(
                    (
                        branch if named else f"Branch {i}",
                        count,
                        size(amount, self.unit.currentText()),
                        node["coverage"],
                    )
                )
            root_files = comp["affected_branches"].get(".")
            if root_files:
                keys.append(None)
                raw_keys[len(rows), 2] = root_files["bytes"]
                rows.append(
                    (
                        "Root-level files",
                        root_files["objects"],
                        size(root_files["bytes"], self.unit.currentText()),
                        direct_file_coverage(result["summary"]),
                    )
                )
            self.find_note.setText(
                "Affected objects by observed branch · up to 2,000 retained branch summaries."
            )
        col, descending = self.finding_column(headings, field, descending)
        heading = headings[col] if col is not None else LIFECYCLE_FIELDS.get(field)
        self.effective_find_order = (heading, descending) if heading else None
        indices = list(range(len(rows)))
        if col is not None or hidden_values:
            def sort_value(i):
                if col is None:
                    return hidden_values[i]
                return raw_keys.get((i, col), rows[i][col])

            indices = ordered(
                indices, sort_value, descending,
                lambda i: (str(keys[i]) if i < len(keys) and keys[i] is not None else "", i),
            )
        if rank_mode:
            limit = self.rank_limit.value()
            if mode == "Longest paths":
                counts = {}
                def within_kind(i):
                    kind = rows[i][1]
                    counts[kind] = counts.get(kind, 0) + 1
                    return counts[kind] <= limit
                indices = [i for i in indices if within_kind(i)]
            else:
                indices = indices[:limit]
            self.find_note.setText(f"{len(indices):,} shown · " + self.find_note.text())
        if table_limit is not None:
            indices = indices[:table_limit]
        if distribution_rows:
            self.find_chart.rows = [distribution_rows[keys[i]] for i in indices]
        if page_permissions:
            total = len(indices)
            count = self.settings.values["permission_page_size"]
            self.permission_page = min(self.permission_page, max(0, (total - 1) // count))
            offset = self.permission_page * count
            indices = indices[offset : offset + count]
            self.permission_page_label.setText(
                f"Showing {offset + 1:,}–{offset + len(indices):,} of {count_label(total, 'eligible row')}"
                if indices else "0 eligible rows shown"
            )
            self.permission_prev.setEnabled(offset > 0)
            self.permission_next.setEnabled(offset + count < total)
            for control in (self.permission_prev, self.permission_next, self.permission_page_label):
                control.show()
        self.branch_group_table = grouped_branches
        scope = result["root"] if named else "Selected scope"
        note = self.find_note.text()
        if (
            not rows
            and mode != "Permissions and identity"
            and not any(
                w in note.lower() for w in ("not collected", "not requested", "disabled", "not retained")
            )
        ):
            note = "No matches · " + note
        self.analysis_note = (
            note
            + (
                " · Immediate branch-root descriptors; effective access unknown."
                if first_level
                and mode == "Permissions and identity"
                and self.permission_view.currentText() == "Permissions"
                else ""
            )
            + (
                " · Recursive ownership summaries use retained objects only. File bytes exclude directory subtrees."
                if first_level
                and mode == "Permissions and identity"
                and self.permission_view.currentText() in ("Owners", "Groups")
                else ""
            )
            + (
                " · Account and descriptor summaries cover the full observed scope."
                if first_level
                and mode == "Permissions and identity"
                and self.permission_view.currentText() not in ("Owners", "Groups", "Permissions")
                else ""
            )
            + (" · Observed ranking" if result["coverage"] != "complete" and rank_mode else "")
        )
        self.find_note.setText(
            f"{literal(scope)} · {local_time(result['ended'])} · {result['coverage']} · {result['freshness']} · "
            + self.analysis_scope.currentText()
            + " · "
            + self.analysis_note
            + (
                f" · {count_label(len(self.analysis_selection), 'additional analysis', 'additional analyses')} selected"
                if self.analysis_selection
                else ""
            )
        )
        table = self.find_table
        self.find_widths.headings = ()
        table.clear()
        table.setColumnCount(len(headings))
        table.setHorizontalHeaderLabels(headings)
        table.setRowCount(len(indices))
        numeric = {
            j for j in range(len(headings))
            if not headings[j].endswith(" (local)")
            and any(type(raw_keys.get((i, j), rows[i][j])) in (int, float) for i in indices)
            and all(raw_keys.get((i, j), rows[i][j]) is None
                    or type(raw_keys.get((i, j), rows[i][j])) in (int, float) for i in indices)
        }
        for r, i in enumerate(indices):
            evidence = []
            for j, value in enumerate(rows[i]):
                raw = raw_keys.get((i, j), value)
                timed = headings[j].endswith(" (local)")
                text = "N/A" if value is None else formatted(value) if type(value) in (int, float) else literal(value)
                item = W.QTableWidgetItem(text)
                if j == 0:
                    item.setData(ROLE, keys[i] if i < len(keys) else str(value))
                if j in numeric or type(raw) in (int, float) and not timed:
                    item.setTextAlignment(RIGHT)
                detail = text
                if timed and (i, j) in raw_keys:
                    detail = local_time(raw)
                    if status := timestamp_details.get((i, j)):
                        detail += " · " + status
                if timed or j == 0 or self.column_scope or (i, j) in raw_keys:
                    item.setToolTip("<p>" + html.escape(detail) + "</p>")
                table.setItem(r, j, item)
                evidence.append(
                    (stamp(raw) or None) if timed and (i, j) in raw_keys
                    else raw if type(raw) in (int, float, bool) or raw is None else text
                )
            self.find_evidence.append(evidence)
        for j in range(len(headings)):
            table.setColumnHidden(j, False)
            table.horizontalHeaderItem(j).setToolTip(headings[j])
        if self.column_scope:
            self.apply_permission_columns(table, self.column_scope)
        self.find_widths.apply(headings)
        header = table.horizontalHeader()
        header.setSortIndicator(
            -1 if col is None else col,
            Qt.SortOrder.DescendingOrder if descending else Qt.SortOrder.AscendingOrder,
        )
        header.setSortIndicatorShown(col is not None)

    def apply_permission_columns(self, table, scope):
        columns, defaults = pd.layout(*scope)
        visible = self.settings.values["permission_columns"].get("/".join(scope), defaults)
        for j, name in enumerate(columns):
            mandatory_size = scope[1] == "Permissions" and name == "Logical size"
            table.setColumnHidden(j, name not in visible and not mandatory_size)

    def select_permission_columns(self, checked=False, *, table=None, scope=None):
        table = self.find_table if table is None else table
        scope = scope or self.column_scope
        if not scope or not self.named_display() or not self.policy.acl:
            return
        dialog = W.QDialog(table)
        dialog.setWindowTitle("Select columns")
        box = W.QVBoxLayout(dialog)
        columns, defaults = pd.layout(*scope)
        checks = []
        for i, name in enumerate(columns):
            check = W.QCheckBox(name)
            check.setChecked(not table.isColumnHidden(i))
            check.setEnabled(i != 0 and not (scope[1] == "Permissions" and name == "Logical size"))
            box.addWidget(check)
            checks.append(check)
        box.addWidget(button("Apply", dialog.accept))
        if dialog.exec():
            visible = [c.text() for c in checks if c.isChecked()]
            choices = self.settings.values["permission_columns"].copy()
            choices["/".join(scope)] = visible
            self.settings.values["permission_columns"] = choices
            self.apply_permission_columns(table, scope)

    def quota_text(self, amount):
        limit = self.settings.values["manual_quota"]
        return (
            f"{amount / limit:.1%} of {size(limit, self.unit.currentText())}"
            if limit and amount is not None
            else "N/A"
        )

    def chart_options(self, *_):
        self.chart.chart_metric, self.chart.scale, self.chart.system = (
            self.chart_metric.currentText(),
            self.scale.currentText(),
            self.unit.currentText(),
        )
        self.chart.vertical = self.orient.currentText() == "Vertical"
        self.chart.show_grid = self.show_grid.isChecked()
        self.chart.compact_layout = self.compact_layout.isChecked()
        self.compact_layout.setEnabled(not self.chart.vertical)
        self.chart.limit = self.topn.value()
        observation, node, _ = self.session.view(self.current) if self.session else (None, None, [])
        capacity = (observation or self.last or {}).get("capacity") or {}
        quota = self.settings.values["manual_quota"]
        denom = {
            "Size / Capacity %": capacity.get("total"),
            "Used %": capacity.get("used"),
            "Size / Quota %": quota,
        }
        if self.chart.chart_metric == "Size / Total %" and self.session:
            self.chart.denominator = node["logical_bytes"] if node else 0
        else:
            self.chart.denominator = (
                denom[self.chart.chart_metric] or 0 if self.chart.chart_metric in denom else None
            )
        self.chart.update()

    def clear_scan_selection(self):
        self.table.selectionModel().clear()
        self.find_table.selectionModel().clear()
        self.chart.key = self.chart.compact_selection = None
        self.chart.update()

    def table_selection(self, *_):
        # A current index may be assigned by focus alone.
        selected = self.table.selectionModel().selectedRows()
        self.chart.key = selected[0].data(ROLE) if selected else None
        self.chart.update()

    def select_key(self, key):
        for i, row in enumerate(self.model.rows):
            if row["key"] == key:
                self.table.selectRow(i)
                break

    def open_directory(self, path):
        if path and Path(path).is_dir():
            self.open_local(path)
        else:
            self.notice("Directory unavailable.")

    def path_actions(self, menu, path, directory, source=None):
        if not self.named_display():
            return
        if not directory:
            menu.addAction("Copy File Path", lambda: W.QApplication.clipboard().setText(str(path)))
        parent = path if directory else path.parent
        menu.addAction("Copy Directory Path", lambda: W.QApplication.clipboard().setText(str(parent)))
        menu.addAction("Open Containing Directory", lambda: self.open_directory(path.parent))
        menu.addAction(
            "Open Source Directory",
            lambda: self.open_directory(source or Path(self.session.base.root, self.current)),
        )
        if directory:
            menu.addAction("Open Selected Directory", lambda: self.open_directory(path))

    def finding_context(self, pos):
        item = self.find_table.itemAt(pos)
        if not item or not self.session or not self.named_display():
            return
        mode = self.find_view.currentText()
        if (
            mode in ("Compatibility", "Directory compatibility", "File compatibility")
            and not self.policy.file_findings
        ):
            return
        if mode == "Permissions and identity" and self.policy.acl:
            if self.permission_view.currentText() != "Permissions":
                menu = W.QMenu(self)
                menu.addAction("Copy cell", lambda: W.QApplication.clipboard().setText(item.text()))
                menu.exec(self.find_table.viewport().mapToGlobal(pos))
                return
        if not (
            mode.startswith(("Largest", "Longest"))
            or "compatibility" in mode.lower()
            or mode
            in (
                "Inactivity",
                "Show all directories",
                "Directory modification times",
                "Permissions and identity",
            )
        ):
            return
        key = self.find_table.item(item.row(), 0).data(ROLE)
        if not key:
            return
        result = self.session.report_result(self.current)
        if not result:
            return
        path = Path(result["root"], key)
        menu = W.QMenu(self)
        if mode == "Permissions and identity":
            menu.addAction("Copy cell", lambda: W.QApplication.clipboard().setText(item.text()))
            directory = self.find_table.item(item.row(), 1).text().lower() == "directory"
        elif mode.startswith("Longest"):
            stats = result.get("extensions", {}).get("path_statistics", {})
            directory = any(
                row["path"] == key and row["kind"] == "directory"
                for entries in stats.get("groups", {}).values()
                for row in entries
            )
        elif "compatibility" in mode.lower():
            directory = self.find_table.item(item.row(), 1).text() == "directory"
        else:
            directory = mode != "Largest files" and not (
                mode == "Inactivity" and self.age_object.currentText() == "Regular files"
            )
        self.path_actions(menu, path, directory)
        menu.exec(self.find_table.viewport().mapToGlobal(pos))

    def context(self, pos):
        index = self.table.indexAt(pos)
        key = index.data(ROLE)
        if not key or self.job or self.exporter:
            return
        menu = W.QMenu(self)
        menu.addAction("Open", lambda: self.navigate(key))

        if key == "\0files" or self.model.rows[index.row()].get("mount_boundary"):
            menu.exec(self.table.viewport().mapToGlobal(pos))
            return

        if self.named_display():
            self.path_actions(menu, Path(self.session.base.root, key), True)

        def investigate(**opts):
            if self.current != key:
                self.history.append(self.current)
                self.current = key
            self.refresh(**opts)

        for title, opts in (
            ("Refresh selected directory", {}),
            ("Find largest files", {"largest_files": 25}),
            ("Review inactivity", {"inactive": "5y"}),
            ("Inspect permissions", self.collection_options("Permissions and identity", advanced=True)),
            ("Check compatibility", {"compatibility": "windows-legacy"}),
        ):
            menu.addAction(title, lambda checked=False, opts=opts: investigate(**opts))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def named_display(self):
        return (
            self.policy.identifiers
            and not self.pseudonym.isChecked()
            and not getattr(self, "_export_pseudonymise", False)
        )

    def named_report(self):
        return self.named_display() and self.policy.identified_reports

    def apply_preferences(self):
        self.os_identity.setChecked(
            self.settings.values["resolve_os_names"] and self.policy.identity and self.policy.acl
        )
        self.acl_scope.setCurrentText(self.settings.values["permission_scope"])
        self.timestamps.setChecked(self.settings.values["extended_listing"])
        values = self.settings.values
        self.analysis_scope.setCurrentIndex(self.analysis_scope.findData(values["analysis_scope"]))
        self.search_tab.apply_preferences()
        self.show_grid.setChecked(values["show_grid"])
        self.compact_layout.setChecked(values["compact_layout"])
        self.exp_profile.setCurrentIndex(self.exp_profile.findData(values["report_profile"]))
        self.fmt.setCurrentText(values["output_format"])
        self.pseudonym.setEnabled(self.policy.identifiers)
        self.pseudonym.setChecked(values["pseudonymise"] or not self.policy.identifiers)
        self.policy_note.setVisible(not (self.policy.identifiers and self.policy.identified_reports))
        self.policy_note.setText(
            ""
            if self.policy.identifiers and self.policy.identified_reports
            else "Active policy requires pseudonymous report labels."
        )
        self.exp_path.setText(str(output_directory(self.settings)))
        self.quota_check.setChecked(bool(values["manual_quota"]))
        self.quota_value.setText(str(values["manual_quota"] or ""))
        self.quota_unit.setCurrentText("B")
        self.update_privacy()
        self.show_findings()

    def update_privacy(self, *_):
        self.address.setEchoMode(
            W.QLineEdit.EchoMode.Normal if self.named_display() else W.QLineEdit.EchoMode.Password
        )
        if not self.named_display():
            for key in SELECTORS:
                self.permission_filters.pop(key, None)
            self.list_files.setChecked(False)
            self.notice("Identifying labels are hidden.")
        self.controls()
        self.redraw()
        self.update_export_preview()

    def choose_folder(self, initial):
        dialog = SourcePicker(str(initial), self)
        dialog.setWindowTitle("Choose output directory")
        dialog.list_button.setText("Browse subdirectories")
        return (
            Path(dialog.path.text()).absolute() if dialog.exec() and dialog.path.text().strip() else None
        )

    def approve_folder(self, directory, identified):
        directory = Path(directory).resolve()
        if not identified or directory in self.output_approvals or not publication_risk(directory):
            return True
        if (
            W.QMessageBox.question(
                self,
                "Identifiable output",
                "This directory may be published or synchronised. Allow identifiable exports here for this session?",
            )
            == W.QMessageBox.StandardButton.Yes
        ):
            self.output_approvals.add(directory)
            return True
        self.notice("Choose another output directory to continue.")
        return False

    def destination(self, roots, named, override=None):
        directory = output_directory(self.settings, override)
        replaced = False
        while True:
            try:
                directory = validate_directory(directory, roots, self.policy)
                if not self.approve_folder(directory, named):
                    return None
                if replaced and override is None:
                    self.settings.values["output_directory"] = str(directory)
                    self.exp_path.setText(str(directory))
                return directory
            except (ValueError, OSError) as exc:
                self.notice(exc)
                if (
                    W.QMessageBox.question(
                        self, "Output directory", friendly_error(exc) + " Browse for another directory?"
                    )
                    != W.QMessageBox.StandardButton.Yes
                ):
                    return None
                replaced = True
                directory = self.choose_folder(directory.parent)
                if directory is None:
                    return None

    def browse_output(self):
        selected = self.choose_folder(output_directory(self.settings))
        if selected is not None:
            try:
                validate_directory(selected, self.roots, self.policy)
                self.settings.values["output_directory"] = str(selected)
                self.exp_path.setText(str(selected))
                self.notice(
                    "Output directory selected for this session. Use Save Settings to retain it."
                )
            except (OSError, ValueError) as exc:
                self.notice(exc)

    def open_local(self, path):
        if not path or not Path(path).exists():
            self.notice("No local artifact is available to open.")
            return
        if not G.QDesktopServices.openUrl(C.QUrl.fromLocalFile(str(path))):
            self.notice("The system could not open this location. Check the default application.")

    def list_options(self):
        values = self.settings.values
        return dict(
            basic=True,
            extended=self.timestamps.isChecked(),
            absolute_paths=True,
            delimiter=values["delimiter"],
            bom=values["encoding"] == "utf-8-sig",
            exact_csv=values["exact_csv"] and self.policy.exact_csv,
        )

    def listing_path(self, directory, root):
        suffix = listing_extension(self.settings.values)
        return self.choose_name(directory, root, "filelist", suffix, True, datetime.now(timezone.utc))

    def listing_selected(self, on):
        if not on or not self.last:
            return
        from .inventory import complete_file_rows

        if self.retained_listing:
            self.notice("The listing already exists. Use Open / export retained listing in Reports.")
        elif self.retained_inventory or complete_file_rows(self.last):
            self.notice(
                "Complete observations are available. Export the listing from Reports without scanning again."
            )
        else:
            self.notice(
                "File rows were not retained. Press Scan to collect a listing for the next scan."
            )

    def deferred_listing(self):
        if self.job or self.exporter or not self.named_display() or not self.policy.file_listing:
            self.notice("Listing is unavailable under the current policy or operation.")
            return
        result = self.session.report_result(self.current) if self.session else None
        if result is None:
            self.notice("Select a sealed observation for its file listing.")
            return
        receipt = result.get("listing_receipt")
        if receipt and Path(receipt["path"]).is_file():
            self.open_local(receipt["path"])
            return
        from .inventory import complete_file_rows, list_inventory, list_observation

        inventory = self.retained_inventory if result["result_id"] == self.last["result_id"] else None
        if not inventory and not complete_file_rows(result):
            self.notice("File rows were not retained. Select List all files (CSV) and press Scan.")
            return
        directory = self.destination(self.roots, True)
        if directory is None:
            return
        try:
            path = self.listing_path(directory, result["root"])
        except (OSError, ValueError) as exc:
            self.notice(exc)
            return
        if path is None:
            return
        options = self.list_options()
        policy = self.policy

        def write_listing(_):
            if inventory:
                artifact = Path(list_inventory(inventory, path, policy, options)[0])
            else:
                artifact = list_observation(result, path, policy, options)
            from .reports import _digest

            receipt = dict(
                path=str(artifact),
                result_id=result["result_id"],
                revision=result["revision"],
                rows=result["summary"]["files"],
                sha256=_digest(artifact),
            )
            return ("listing", artifact, receipt, result, options)

        self.begin_export([("File listing", write_listing)])

    def choose_name(
        self, directory, root, profile, extension, identified, moment, reserved=(), manual=False
    ):
        path = filename(
            directory, root, profile, extension, self.settings.values, identified, moment, reserved
        )
        if (manual or not self.settings.values["automatic_filename"]) and identified:
            from .output import component

            value, ok = W.QInputDialog.getText(
                self, "Export filename", "New filename in selected directory", text=path.name
            )
            if not ok:
                return None
            if (
                not value
                or component(value) != value
                or not value.endswith(extension)
                or len(value.encode("utf-8")) > 240
            ):
                raise ValueError("Invalid output name")
            path = directory / value
            if os.path.lexists(path) or path in reserved:
                raise FileExistsError
        return path

    def export_compatibility(self):
        from .findings import compatibility_csv

        if not self.session or self.job or self.exporter:
            return
        result = self.session.report_result(self.current)
        if not result or "compatibility" not in result["extensions"]:
            self.notice("Compatibility was not collected for this scope.")
            return
        named = self.named_report() and self.policy.file_findings
        try:
            directory = self.destination(self.roots, named)
            if directory is None:
                return
            path = self.choose_name(
                directory,
                result["root"],
                "compatibility",
                ".tsv" if self.settings.values["delimiter"] == "\t" else ".csv",
                named,
                datetime.now(timezone.utc),
            )
            if path is not None:
                self.begin_export(
                    [
                        (
                            "Compatibility",
                            lambda _: compatibility_csv(
                                result, path, self.policy, named, self.settings.values["delimiter"]
                            ),
                        )
                    ]
                )
        except (OSError, ValueError) as exc:
            self.notice(exc)

    def do_export(self, checked=False, as_new=False):
        if self.report_content.currentData() == "search":
            self.search_tab.publish(
                self.fmt.currentText(),
                self.search_tab.report_settings or self.search_tab.default_report_options(),
                profile=self.exp_profile.currentData(), all_profiles=self.all_reports.isChecked(),
                as_new=as_new,
            )
            return
        if self.job or self.exporter or not self.last:
            return
        result = self.selected_result()
        if not result:
            self.notice("Refresh this directory to obtain a sealed observation for its report.")
            return
        from functools import partial
        from .reports import export_report

        profile = self.exp_profile.currentData()
        all_reports = self.all_reports.isChecked()
        fmt = self.fmt.currentText()
        if self.report_content.currentData() != "overview" and fmt in ("png", "svg", "chart-pdf"):
            self.notice(
                "Standalone charts require General overview. Choose a report or table format for the selected analyses."
            )
            return
        if result.get("scope_projection") and self.report_content.currentData() != "current":
            self.notice(
                "A retained branch supports Current analysis. Select Analyse to collect an independent observation for other report content."
            )
            return
        try:
            selection = self.report_selection_spec(result)
        except ValueError as exc:
            self.notice(str(exc))
            return
        override = self.choose_folder(self.exp_path.text()) if as_new else None
        if as_new and override is None:
            return
        directory = self.destination(
            self.roots, self.named_report() and (all_reports or profile != "performance"), override
        )
        if directory is None:
            return
        moment = datetime.now(timezone.utc)
        preferences = self.settings.values.copy()
        preferences["bundle_listing"] = (
            self.include_listing.isChecked() and self.include_listing.isEnabled()
        )
        chart = self.report_chart.currentData()
        fmt = self.fmt.currentText()
        quota = preferences["manual_quota"] or None
        result = {**result, "quota_bytes": quota}
        if all_reports or (profile == "executive" and fmt == "evidence"):
            from .bundle import export_bundle

            op = partial(
                export_bundle,
                result,
                directory,
                policy=self.policy,
                preferences=preferences,
                identified=self.named_report(),
                moment=moment,
                all_reports=all_reports,
                fmt=fmt,
                chart=chart,
                selection=selection,
                quota_bytes=quota,
            )

            def bundle(check):
                manifest = op(cancelled=check)
                return ("bundle", manifest, json.loads(manifest.read_bytes()))

            self.begin_export([("Report bundle", bundle)])
            return
        if fmt == "evidence":
            self.notice("Evidence requires the Executive profile. Choose PDF for this profile.")
            return
        named = self.named_report() and profile != "performance"
        extension = report_extension(fmt, preferences["delimiter"])
        try:
            path = self.choose_name(
                directory, result["root"], profile, extension, named, moment, manual=as_new
            )
            if path is None:
                return
            operation = partial(
                export_report,
                result,
                path,
                policy=self.policy,
                format=fmt,
                profile=profile,
                identified=named,
                chart=chart,
                selection=selection,
                quota_bytes=quota,
                receipt=True,
                csv_options=preferences,
            )
            self.begin_export([(profile.title(), lambda check: operation(cancelled=check))])
        except (OSError, ValueError) as exc:
            self.notice(exc)

    def begin_export(self, tasks):
        self.exporter = Export(tasks)
        self.exporter.done.connect(self.export_done)
        self.exporter.finished.connect(self.export_finished)
        self.controls()
        self.notice("Export in progress…")
        self.exporter.start()

    def export_done(self, path, message):
        if self.pending_policy is not None:
            return
        if isinstance(path, tuple) and path[0] == "verified":
            self.notice("Evidence verified · " + literal(path[1]))
            return
        if isinstance(path, tuple) and path[0] == "listing":
            _, artifact, receipt, result, options = path
            result.update(
                listing_receipt=receipt,
                listing_delimiter=options["delimiter"],
                listing_extended=options.get("extended", False),
            )
            self.retained_listing = artifact
            self.notice("File listing exported to " + literal(artifact))
            return
        if path is None:
            self.notice("Export incomplete · " + message)
            return
        if isinstance(path, tuple):
            kind, artifact, data = path
            self.artifacts.clear()
            self.artifact_ids = {}
            if kind == "bundle":
                self.last_bundle = artifact.parent
                self.last_manifest = artifact
                self.last_report = artifact.parent / data["artifacts"][0]["filename"]
                for entry in [
                    *data["artifacts"],
                    dict(filename=artifact.name, report_id=data["report_id"]),
                ]:
                    item = artifact.parent / entry["filename"]
                    self.artifact_ids[str(item)] = (
                        entry.get("report_id"),
                        data["result_id"],
                        data["revision"],
                    )
                    self.artifacts.addItem(item.name, str(item))
                self.display_ids()
                self.notice("Report bundle exported to " + literal(artifact.parent))
                if self.settings.values["open_bundle"]:
                    self.open_local(artifact.parent)
                return
            self.last_report = artifact
            self.artifact_ids[str(artifact)] = (data["report_id"], data["result_id"], data["revision"])
            self.artifacts.addItem(artifact.name, str(artifact))
        else:
            self.last_report = path
        self.notice(message)

    def display_ids(self, *_):
        ids = getattr(self, "artifact_ids", {}).get(self.artifacts.currentData())
        self.report_ids.setText(
            f"Report ID {ids[0] or 'N/A'}   ·   Scan Result ID {ids[1]}   ·   Revision {ids[2]}"
            if ids
            else ""
        )

    def verify_last(self):
        if not self.last_manifest or self.exporter or self.job:
            self.notice("Export an evidence bundle to verify its manifest.")
            return
        from .reports import verify_evidence

        manifest = self.last_manifest

        def verify(_):
            if not verify_evidence(manifest):
                raise ValueError("Evidence verification failed")
            return "verified", manifest

        self.begin_export([("Evidence verification", verify)])

    def export_finished(self):
        self.exporter.deleteLater()
        self.exporter = None
        self.activate_pending()
        self.controls()
        if self.closing:
            self.close()

    def persist_display(self):
        self.settings.values["analysis_scope"] = self.analysis_scope.currentData()
        self.settings.values["show_grid"] = self.show_grid.isChecked()
        self.settings.values["compact_layout"] = self.compact_layout.isChecked()
        self.settings.values["permission_scope"] = self.acl_scope.currentText()
        if self.policy.acl and self.policy.identity:
            self.settings.values["resolve_os_names"] = self.os_identity.isChecked()
        for key in ("aggregation_depth", "largest_files", "rate_limit"):
            if key in self.options:
                self.settings.values[key] = self.options[key]
        self.settings.values.update(
            report_profile=self.exp_profile.currentData(),
            output_format=self.fmt.currentText(),
            pseudonymise=self.pseudonym.isChecked()
            if self.policy.identifiers
            else self.settings.values["pseudonymise"],
        )
        self.settings.values["profile"] = self.profile.currentText()
        self.settings.values["size_unit"] = (
            "auto"
            if self.unit.currentText() in {"SI", "IEC"}
            else ("B" if self.unit.currentText() == "bytes" else self.unit.currentText())
        )
        if self.unit.currentText() in {"SI", "IEC"}:
            self.settings.values["size_system"] = self.unit.currentText()

    def output_settings(self):
        if self.job or self.exporter:
            self.notice("Finish the active operation before changing preferences.")
            return
        from .settings import OPTIONS, validate

        self.persist_display()
        values = self.settings.values
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Output and Reporting")
        dialog.resize(610, min(720, self.screen().availableGeometry().height() - 80))
        layout = W.QVBoxLayout(dialog)
        scroll = W.QScrollArea()
        scroll.setWidgetResizable(True)
        panel = W.QWidget()
        form = W.QFormLayout(panel)
        scroll.setWidget(panel)
        layout.addWidget(scroll)
        path = W.QLineEdit(values["output_directory"])
        path.setPlaceholderText("Startup working directory")
        pathrow = W.QHBoxLayout()
        pathrow.addWidget(path)

        def browse():
            selected = self.choose_folder(path.text() or self.settings.startup_cwd)
            if selected is not None:
                path.setText(str(selected))

        pathrow.addWidget(button("Browse…", browse))
        form.addRow("Default output directory", pathrow)
        widgets = {}
        for key, title in (
            ("report_profile", "Report profile"),
            ("output_format", "Output format"),
            ("automatic_filename", "Automatic filename"),
            ("include_program", "Include program name"),
            ("include_source", "Include source directory name"),
            ("include_type", "Include report type"),
            ("include_datetime", "Include datetime (local)"),
            ("datetime_format", "Datetime format"),
            ("custom_stem", "Custom stem"),
            ("pseudonymise", "Pseudonymise labels"),
            ("bundle_subfolder", "Create timestamped subdirectory for report bundles"),
            ("bundle_source", "Include source directory name in directory name"),
            ("bundle_listing", "Include available file listing in report bundle"),
            ("open_bundle", "Open bundle directory after export"),
            ("extended_listing", "Include modification time and extension in listing"),
            ("delimiter", "File list delimiter"),
            ("encoding", "File list encoding"),
            ("compression", "Compress file list (gzip)"),
            ("exact_csv", "Lossless CSV for machine processing"),
        ):
            if type(values[key]) is bool:
                widget = W.QCheckBox()
                widget.setChecked(values[key])
            elif key == "delimiter":
                widget = combo(["Comma", "Semicolon", "Tab", "Pipe"])
                widget.setEditable(True)
                widget.setCurrentText(
                    {",": "Comma", ";": "Semicolon", "\t": "Tab", "|": "Pipe"}.get(
                        values[key], values[key]
                    )
                )
                widget.setToolTip("Select a delimiter or type one custom character.")
            elif key in OPTIONS:
                widget = combo(sorted(OPTIONS[key]))
                widget.setCurrentText(values[key])
            else:
                widget = W.QLineEdit(values[key])
            widgets[key] = widget
            form.addRow(title, widget)
        widgets["pseudonymise"].setEnabled(self.policy.identifiers)
        if not self.policy.identifiers:
            widgets["pseudonymise"].setChecked(True)
        widgets["exact_csv"].setEnabled(self.policy.exact_csv)
        if not self.policy.exact_csv:
            widgets["exact_csv"].setChecked(False)
        units = combo(list(UNITS))
        units.setCurrentText(self.unit.currentText())
        form.addRow("Display units", units)
        preview = label()
        form.addRow("Filename preview", preview)
        if not self.policy.persistent_paths:
            form.addRow(label("Policy permits the output directory for this session only."))

        def selected_values():
            result = dict(values)
            for k, widget in widgets.items():
                if isinstance(widget, W.QCheckBox):
                    result[k] = widget.isChecked()
                elif isinstance(widget, W.QComboBox):
                    value = widget.currentText()
                    result[k] = (
                        {"Comma": ",", "Semicolon": ";", "Tab": "\t", "Pipe": "|"}.get(value, value)
                        if k == "delimiter"
                        else value
                    )
                else:
                    result[k] = widget.text()
            result["output_directory"] = path.text()
            return validate(result)

        def update(*_):
            try:
                prefs = selected_values()
                fmt = prefs["output_format"]
                extension = report_extension(fmt, prefs["delimiter"])
                preview.setText(
                    filename(
                        self.settings.startup_cwd,
                        self.address.text() or "Projects",
                        prefs["report_profile"],
                        extension,
                        prefs,
                        self.policy.identifiers
                        and self.policy.identified_reports
                        and not prefs["pseudonymise"],
                        datetime.now(timezone.utc),
                    ).name
                )
            except ValueError:
                preview.setText("Check preference values")

        for widget in widgets.values():
            if isinstance(widget, W.QCheckBox):
                widget.toggled.connect(update)
            elif isinstance(widget, W.QComboBox):
                widget.currentTextChanged.connect(update)
            else:
                widget.textChanged.connect(update)
        update()

        def apply(save):
            try:
                chosen = selected_values()
                # An existing report destination can be temporarily unavailable.
                # Validate changes here and check the destination again at export.
                if not save or chosen["output_directory"] != values["output_directory"]:
                    validate_directory(path.text() or self.settings.startup_cwd, self.roots, self.policy)
                self.settings.values = chosen
                self.unit.setCurrentText(units.currentText())
                self.apply_preferences()
                if save and not self.settings_action("save", on_error=preview.setText):
                    return
                dialog.accept()
            except (OSError, ValueError) as exc:
                preview.setText(friendly_error(exc))

        actions = W.QHBoxLayout()
        actions.addWidget(button("Apply to session", lambda: apply(False)))
        actions.addWidget(button("Save Settings", lambda: apply(True), True))
        actions.addWidget(button("Cancel", dialog.reject))
        layout.addLayout(actions)
        dialog.exec()

    def settings_action(self, action, *, on_error=None):
        if self.job or self.exporter:
            self.notice("Finish the active operation before changing settings.")
            return
        try:
            target = self.settings.target
            if action in {"load", "save-as"}:
                path, ok = W.QInputDialog.getText(self, "Settings", "Settings filename")
                if not ok or not path:
                    return
                target = Path(path)
            if action.startswith("save"):
                self.persist_display()
                overwrite = target.exists()
                if (
                    overwrite
                    and W.QMessageBox.question(self, "Save settings", "Replace existing preferences?")
                    != W.QMessageBox.StandardButton.Yes
                ):
                    return
                self.settings.save(target, overwrite=overwrite, roots=self.roots)
            elif action == "load":
                self.settings.load(target)
            else:
                getattr(self.settings, action)()
            if not action.startswith("save"):
                for key in ("aggregation_depth", "largest_files", "rate_limit"):
                    self.options.pop(key, None)
            self.unit.setCurrentText(
                self.settings.values["size_system"]
                if self.settings.values["size_unit"] == "auto"
                else self.settings.values["size_unit"]
            )
            self.profile.setCurrentText(self.settings.values["profile"])
            self.apply_preferences()
            self.notice(f"Settings · {self.settings.target}")
            return True
        except (ValueError, OSError) as exc:
            self.notice(exc)
            if on_error is not None:
                on_error(friendly_error(exc))

    def closeEvent(self, event):
        if self.job or self.exporter:
            self.closing = True
            self.cancel_job()
            event.ignore()
            return
        self.search_tab.release()
        try:
            self.persist_display()
            warning = self.settings.close(roots=self.roots)
            if warning:
                print(literal(warning))
        except (ValueError, OSError) as exc:
            print("Settings: " + literal(str(exc)))
        event.accept()


def launch(policy, settings, path=None):
    app = W.QApplication.instance() or W.QApplication(["Diranalyser"])
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    win = Window(policy, settings, path)
    win.show()
    return app.exec()
