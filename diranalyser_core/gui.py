"""Qt desktop client. Filesystem jobs and report exports run off the UI thread."""

import html
import json
import math
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from queue import Empty, SimpleQueue

from .cli import qt_binding

if qt_binding() == "PySide6":
    from PySide6 import QtCore as C
    from PySide6 import QtGui as G
    from PySide6 import QtWidgets as W

    Signal, Shortcut = C.Signal, G.QShortcut
else:
    from PyQt5 import QtCore as C
    from PyQt5 import QtGui as G
    from PyQt5 import QtWidgets as W

    Signal, Shortcut = C.pyqtSignal, W.QShortcut

from .output import filename, friendly_error, output_directory, publication_risk, validate_directory
from .report_renderer import local_time
from .cli import UNITS, size
from .model import ScanRequest
from .policy import literal, load_policy
from .presentation import directory_rows
from .output import report_extension
from .settings import listing_extension
from .session import Session
from .supervisor import ScanJob

Qt = C.Qt
READ = Qt.ItemDataRole.DisplayRole
ROLE = Qt.ItemDataRole.UserRole
PLAIN = Qt.TextFormat.PlainText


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
    failure = Signal(str)

    def __init__(self, request):
        super().__init__()
        self.request = request
        self.commands = SimpleQueue()

    def run(self):
        try:
            job = ScanJob(self.request)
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
        "Latest combined (local)",
        "Directory mtime (local)",
        "Latest file (local)",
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
        if role == Qt.ItemDataRole.ToolTipRole:
            return "<p>" + html.escape(row["label"] + f" · {row['bytes']:,} bytes") + "</p>"
        if role == READ:
            val = row.get(self.fields[index.column()])
            if index.column() >= 5:
                if row["key"] == "\0files" and index.column() == 6:
                    return "N/A"
                stamp = local_time(val)
                return (
                    stamp + " (partial)" if val is not None and row["coverage"] != "complete" else stamp
                )
            if index.column() == 1:
                return size(val, self.system)
            return f"{val:,}" if isinstance(val, int) else val
        return None

    def headerData(self, section, orientation, role=READ):
        if role == READ and orientation == Qt.Orientation.Horizontal:
            return self.headings[section]
        return None

    def replace(self, rows):
        self.beginResetModel()
        self.rows = sorted(
            rows,
            key=lambda r: (r.get(self.fields[self.column]) is not None, r.get(self.fields[self.column])),
            reverse=self.descending,
        )
        self.endResetModel()

    def sort(self, column, order):
        if column >= 0:
            self.column, self.descending = column, order == Qt.SortOrder.DescendingOrder
            self.layoutAboutToBeChanged.emit()
            before = self.persistentIndexList()
            identities = [(self.rows[i.row()], i.column()) for i in before]
            self.rows.sort(
                key=lambda row: (row.get(self.fields[column]) is not None, row.get(self.fields[column])),
                reverse=self.descending,
            )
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
        self.vertical = False

    def amount(self, row):
        if self.chart_metric in {"Files", "Directories"}:
            return row[self.chart_metric.lower()]
        return row["bytes"]

    def paintEvent(self, _):
        p = G.QPainter(self)
        p.setRenderHint(G.QPainter.RenderHint.Antialiasing)
        self.hit = []
        p.fillRect(self.rect(), G.QColor("#fbfcfa"))
        ranked = sorted(self.rows, key=self.amount, reverse=True)[: self.limit]
        if not ranked:
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No directory bars")
            return
        total = (
            self.denominator if self.denominator is not None else sum(self.amount(r) for r in self.rows)
        )
        pct = self.chart_metric.endswith("%")
        if pct and not total:
            p.drawText(
                self.rect(),
                Qt.AlignmentFlag.AlignCenter,
                "Percentage unavailable · denominator unknown or zero",
            )
            p.end()
            return
        maximum = max(1, max(self.amount(r) for r in ranked), (total or 0) if pct else 0)
        h = min(54, max(1, (self.height() - 16) // len(ranked)))
        if self.vertical:
            bar_width = max(1, (self.width() - 12) // len(ranked))
            baseline = self.height() - 30
            for i, row in enumerate(ranked):
                amount = self.amount(row)
                ratio = (
                    math.log1p(amount) / math.log1p(maximum) if self.scale == "Log" else amount / maximum
                )
                left = 6 + i * bar_width
                rect = C.QRect(left, 8, bar_width, baseline + 16)
                if row["key"] and row["key"] == self.key:
                    p.fillRect(rect, G.QColor("#d9eee8"))
                height = int(max(1, baseline - 24) * ratio)
                p.fillRect(
                    left + 3,
                    baseline - height,
                    max(1, bar_width - 6),
                    height,
                    G.QColor("#24776c" if row["key"] else "#899994"),
                )
                p.drawText(
                    C.QRect(left, baseline + 2, bar_width, 24),
                    Qt.AlignmentFlag.AlignCenter,
                    p.fontMetrics().elidedText(row["label"], Qt.TextElideMode.ElideRight, bar_width),
                )
                self.hit.append((rect, row))
            p.end()
            return
        for i, row in enumerate(ranked):
            y = 8 + i * h
            rect = C.QRect(4, y, self.width() - 8, h)
            val = self.amount(row)
            fraction = math.log1p(val) / math.log1p(maximum) if self.scale == "Log" else val / maximum
            if row["key"] and row["key"] == self.key:
                p.fillRect(rect, G.QColor("#d9eee8"))
            p.setPen(G.QColor("#213a36"))
            suffix = (
                (f"{val / total:.1%}" if total else "N/A")
                if pct
                else (size(val, self.system) if self.chart_metric == "Logical size" else f"{val:,}")
            )
            if h >= 19:
                labelbox = C.QRect(12, y, max(1, self.width() - 115), min(h, 22))
                p.drawText(
                    labelbox,
                    Qt.AlignmentFlag.AlignVCenter,
                    p.fontMetrics().elidedText(
                        row["label"], Qt.TextElideMode.ElideRight, labelbox.width()
                    ),
                )
                p.drawText(
                    C.QRect(self.width() - 102, y, 90, min(h, 22)),
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                    suffix,
                )
            bar_y = y + min(23, h // 2)
            p.fillRect(
                12,
                bar_y,
                int((self.width() - 24) * fraction),
                max(1, min(10, h // 3)),
                G.QColor("#24776c" if row["key"] else "#899994"),
            )
            self.hit.append((rect, row))
        p.end()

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
            total = sum(r["bytes"] for r in self.rows)
            share = f"{row['bytes'] / total:.2%}" if total else "N/A"
            text = f"{row['label']}\n{row['bytes']:,} bytes · {share} of view · {row['coverage']}"
            W.QToolTip.showText(
                (
                    event.globalPosition().toPoint()
                    if hasattr(event, "globalPosition")
                    else event.globalPos()
                ),
                "<p>" + html.escape(text).replace("\n", "<br>") + "</p>",
                self,
            )

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Backspace:
            self.up.emit()
        elif event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.key:
            self.opened.emit(self.key)
        else:
            super().keyPressEvent(event)


class SourcePicker(W.QDialog):
    """User-directed, bounded folder browser with no persisted recent locations."""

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
        if os.path.abspath(self.path.text()) != result["root"]:
            return
        for node in sorted(result["nodes"], key=lambda r: r["path"]):
            if node["path"] != ".":
                item = W.QListWidgetItem(
                    literal(node["path"]) if self.show_names else f"Directory {self.list.count() + 1}"
                )
                item.setData(ROLE, node["path"])
                self.list.addItem(item)
        self.note.setText(
            f"{self.list.count()} directories shown (limit 200) · {result['errors']} errors"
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
        self.path.setText(str(Path(self.path.text(), item.data(ROLE))))
        self.browse()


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

    def __init__(self, window, result, directory, immediate, live, predicate=None, title="File listing"):
        super().__init__(window)
        from .fileview import immediate_rows, retained_rows

        self.window, self.result, self.directory = window, result, directory
        self.worker = self.cursor = None
        self.shown, self.cursors = [], []
        self.predicate = predicate
        self.setWindowTitle(title)
        self.resize(940, 540)
        layout = W.QVBoxLayout(self)
        layout.addWidget(
            label(
                ("Live non-recursive inspection · " if live else f"Observation {result['result_id']} · ")
                + literal(directory)
            )
        )
        self.scope = combo(
            ["Current directory"] if live else ["Current directory", "Complete scanned tree"]
        )
        self.scope.setCurrentIndex(0 if immediate or live else 1)
        self.query = W.QLineEdit()
        self.query.setPlaceholderText("Filter name or path")
        self.minimum = W.QLineEdit()
        self.minimum.setPlaceholderText("Minimum bytes")
        self.sort = combo(["Path", "Size", "Modified", "Extension", "Name"])
        self.order = combo(["Ascending", "Descending"])
        row = W.QHBoxLayout()
        for w in (
            self.scope,
            self.query,
            self.minimum,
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
            self.actions.addWidget(button("Open listing folder", lambda: window.open_local(path.parent)))
        if window.named_report() and window.policy.file_listing:
            self.actions.addWidget(button("Export selected", lambda: self.export(True)))
            self.actions.addWidget(button("Export filtered", lambda: self.export(False)))
        self.actions.addWidget(button("Back", self.reject))
        if live:
            key = window.session.node(window.current)["object_key"]
            self.source = lambda: immediate_rows(directory, key)
        else:
            self.source = lambda: retained_rows(result, window.policy)
        self.first()

    def first(self):
        if self.worker:
            return
        self.cursors = [None]
        try:
            self.criteria = dict(
                directory=self.directory if self.scope.currentIndex() == 0 else None,
                query=self.query.text(),
                minimum=int(self.minimum.text() or 0),
                predicate=self.predicate,
            )
            if self.criteria["minimum"] < 0:
                raise ValueError
        except ValueError:
            self.note.setText("Enter a nonnegative minimum size in bytes.")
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
                    str(n),
                    size(n, self.window.unit.currentText()),
                    local_time(modified),
                    ext,
                )
            ):
                self.table.setItem(index, col, W.QTableWidgetItem(literal(v)))
        self.table.resizeColumnsToContents()
        self.table.setColumnWidth(1, min(350, self.table.columnWidth(1)))
        total = self.result["summary"]["files"]
        self.note.setText(
            f"{count:,} matching · {len(self.shown)} shown · {total:,} regular files in the sealed observation · {self.result['coverage']} coverage"
        )

    def finished_work(self):
        self.worker.deleteLater()
        self.worker = None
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
        picked = [self.shown[i.row()] for i in self.table.selectionModel().selectedRows()]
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


class Window(W.QMainWindow):
    def __init__(self, policy, settings, path=None):
        super().__init__()
        self.policy, self.settings = policy, settings
        settings.policy = policy
        self.last_report = self.retained_inventory = self.retained_listing = None
        self.last_bundle = self.last_manifest = None
        self.output_approvals = set()
        self.scan_outputs = {}
        self.session, self.job, self.exporter = None, None, None
        self.current, self.roots, self.last, self.options = ".", set(), None, {}
        self.closing = False
        self.pending_policy = None
        self.history, self.forward = [], []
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
        self.list_files.toggled.connect(self.listing_selected)
        self.pause = button("Pause", self.toggle_pause)
        self.cancel = button("Cancel", self.cancel_job)
        source.addWidget(self.pause)
        source.addWidget(self.cancel)
        cards = W.QHBoxLayout()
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
        layout.addLayout(cards)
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
        for column, width in enumerate((154, 84, 52, 76, 80, 156, 156, 156)):
            self.table.setColumnWidth(column, width)
        self.table.doubleClicked.connect(lambda idx: self.navigate(idx.data(ROLE)))
        self.table.selectionModel().currentChanged.connect(self.table_selection)
        self.table.installEventFilter(self)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.context)
        split.addWidget(self.table)
        pane = W.QWidget()
        chartbox = W.QVBoxLayout(pane)
        chartbox.setContentsMargins(6, 0, 2, 0)
        chartopts = W.QHBoxLayout()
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
        self.orient.currentTextChanged.connect(self.chart_options)
        for w in (self.chart_metric, self.scale, self.orient, self.topn):
            chartopts.addWidget(w)
        chartbox.addLayout(chartopts)
        self.chart = DirectoryChart()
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
        self.details = W.QPlainTextEdit()
        self.details.setReadOnly(True)
        findings = W.QWidget()
        findbox = W.QVBoxLayout(findings)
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
            G.QRegularExpressionValidator(C.QRegularExpression("[0-9]{0,30}"), self)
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
        self.acl_scope = combo(["directories", "all"])
        self.os_identity = W.QCheckBox("Resolve OS names")
        self.enrichment = W.QCheckBox("Directory-service lookup")
        self.min_length = W.QSpinBox()
        self.min_length.setRange(0, 100000)
        self.min_length.setPrefix("Min. code points ")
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
            self.os_identity,
            self.enrichment,
            self.min_length,
        ):
            parameters.addWidget(widget)
        self.find_note = label()
        self.find_note.setWordWrap(True)
        findbox.addWidget(self.find_note)
        self.find_table = W.QTableWidget()
        self.find_table.setAlternatingRowColors(True)
        self.find_table.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.find_table.verticalHeader().hide()
        self.find_table.itemActivated.connect(lambda *_: self.finding_detail())
        findbox.addWidget(self.find_table)
        self.find_chart = DirectoryChart()
        self.find_chart.setMaximumHeight(220)
        self.find_chart.opened.connect(self.finding_detail)
        findbox.addWidget(self.find_chart)
        self.compat_export = button("Export compatibility CSV", self.export_compatibility)
        findbar.addWidget(self.compat_export)
        findbox.addWidget(self.details)
        self.details.hide()
        self.compat_export.hide()
        self.tabs.addTab(findings, "Findings")
        exp = W.QWidget()
        form = W.QFormLayout(exp)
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
        form.addRow("Report profile", self.exp_profile)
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
        self.all_reports = W.QCheckBox("Export all reports")
        form.addRow("", self.all_reports)
        self.exp_path = W.QLineEdit()
        self.exp_path.setReadOnly(True)
        dest = W.QHBoxLayout()
        dest.addWidget(self.exp_path)
        dest.addWidget(button("Browse…", self.browse_output))
        form.addRow("Output folder", dest)
        actions = W.QHBoxLayout()
        self.exp_button = button("Export", self.do_export, True)
        actions.addWidget(self.exp_button)
        actions.addWidget(button("Export As…", lambda: self.do_export(as_new=True)))
        actions.addWidget(
            button(
                "Open Output Folder", lambda: self.open_local(self.last_bundle or self.exp_path.text())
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
        self.tabs.addTab(exp, "Reports")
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
        self.apply_preferences()
        self.controls()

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
        if self.session:
            self.session.clear()
        self.session = self.last = None
        self.history.clear()
        self.forward.clear()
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
        self.all_reports.setChecked(False)
        self.list_files.setChecked(False)
        self.settings.policy = self.policy
        self.apply_preferences()
        self.find_min.clear()
        self.find_chart.rows = []
        self.find_chart.update()
        self.analysis_selection.clear()
        self.project_root.clear()
        self.os_identity.setChecked(False)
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

    def controls(self):
        busy = bool(self.job or self.exporter)
        self.start.setEnabled(not busy)
        self.refresh_btn.setEnabled(not busy and self.session is not None)
        self.exp_button.setEnabled(not busy and self.last is not None)
        self.pause.setEnabled(self.job is not None)
        self.cancel.setEnabled(busy)
        self.up.setEnabled(self.current != ".")
        self.pseudonym.setEnabled(not busy and self.policy.identifiers)
        self.profile.setEnabled(not busy)
        listing_allowed = self.policy.file_listing and self.named_display()
        self.list_files.setEnabled(not busy and listing_allowed)
        self.list_files.setToolTip(
            "Stream absolute paths and sizes during this scan."
            if listing_allowed
            else "Identified file listing is restricted by policy or pseudonymisation."
        )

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
        custom = W.QLineEdit()
        custom.setText(
            json.dumps(
                self.options.get("options", {}).get(
                    "custom_profile", {"max_component": 255, "unit": "utf8_bytes"}
                )
            )
        )
        form.addRow("Custom profile limits (JSON)", custom)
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
                        data["options"] = {"custom_profile": json.loads(custom.text())}
                    Compatibility(compat.currentText(), data.get("projected_root"), data.get("options"))
                data.update((k, True) for k, w in checks.items() if w.isChecked())
                self.options = data
                self.chart_options()
                self.notice("Options applied to the next scan. File output destinations are single-use.")
            except TypeError, ValueError:
                self.notice(
                    "Check numeric limits, custom rules and the destination root for the selected profile."
                )

    def start_root(self):
        if self.job or self.exporter or not self.address.text().strip():
            return
        try:
            data = self.options.copy()
            sink = {k: data.pop(k) for k in ("listing", "inventory") if k in data}
            data["quota_bytes"] = self.settings.values["manual_quota"] or None
            data.setdefault("aggregation_depth", self.settings.values["aggregation_depth"])
            data.setdefault("largest_files", self.settings.values["largest_files"])
            data.setdefault("rate_limit", self.settings.values["rate_limit"])
            if data.get("identity") or data.get("directory_service"):
                data["acl"] = True
            req = ScanRequest(
                root=self.address.text(), policy=self.policy, profile=self.profile.currentText(), **data
            )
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
                k: Path(sink[k]).absolute() for k in ("listing", "inventory") if k in sink
            }
            self.retained_inventory = self.retained_listing = None
            self.roots.add(req.root)
            self.session = Session(req)
            self.current, self.history, self.forward, self.last = ".", [], [], None
            self.model.replace([])
            self.chart.rows = []
            self.chart.update()
            self.details.clear()
            for val in self.metrics:
                val.setText("—")
            self.run(self.session.request_for(".", sink=sink or None))
            for k in sink:
                self.options.pop(k, None)
        except (ValueError, OSError) as exc:
            self.notice(exc)

    def run(self, req):
        self.job = Coordinator(req)
        self.job.completed.connect(self.completed)
        self.job.progress.connect(self.progress)
        self.job.failure.connect(self.notice)
        self.job.finished.connect(self.job_finished)
        self.pause.setText("Pause")
        self.controls()
        self.notice("Starting metadata scan…")
        self.job.start()

    def progress(self, state, progress):
        if not self.policy.aggregates:
            self.notice(state)
            return
        self.notice(
            f"{state} · {progress.get('files', 0):,} files · {progress.get('directories', 0):,} directories"
        )
        if state in {"paused", "pause_requested"}:
            self.pause.setText("Resume")

    def completed(self, result):
        if self.pending_policy is not None:
            return
        if not self.policy.aggregates:
            self.notice(f"Scan {result['status']}. Aggregate display restricted by policy.")
            return
        if self.session.integrate(result):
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
            self.redraw()
            omitted = result["detail"]["first_level_omitted"]
            self.notice(
                f"{result['status'].title()} · {result['coverage']} coverage · {result['elapsed_seconds']:.2f} s · "
                f"{result['errors']} errors · {omitted} first-level rows omitted · Session only"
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
            self.notice("Observation did not replace the current generation.")

    def job_finished(self):
        self.job.deleteLater()
        self.job = None
        self.activate_pending()
        self.controls()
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
            self.job.commands.put("cancel")
            self.notice("Cancellation requested")
        if self.exporter:
            self.exporter.stop.set()
            self.notice("Export cancellation requested")

    def refresh(self, **changes):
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
                self.run(self.session.request_for(self.current, **changes))
            except (ValueError, OSError) as exc:
                self.notice(exc)

    def navigate(self, key, record=True):
        if key is None or not self.session or self.job or self.exporter or key == self.current:
            return
        if key == "\0files":
            self.open_files(immediate=True)
            return
        if record:
            self.history.append(self.current)
            del self.history[:-256]
            self.forward.clear()
        self.current = key
        self.redraw()
        if self.session.children(key) is None:
            self.notice("Child detail was not retained. Select Refresh to scan this directory.")

    def back(self):
        if self.history and not self.job and not self.exporter:
            self.forward.append(self.current)
            self.navigate(self.history.pop(), False)

    def next(self):
        if self.forward and not self.job and not self.exporter:
            self.history.append(self.current)
            self.navigate(self.forward.pop(), False)

    def go_up(self):
        self.navigate(str(PurePosixPath(self.current).parent))

    def redraw(self, *_):
        if not self.session:
            return
        selected = self.chart.key
        self.model.system = self.unit.currentText()
        all_rows = directory_rows(self.session, self.current)
        if not self.named_display():
            for index, row in enumerate(all_rows, 1):
                if row["key"] and row["key"] != "\0files":
                    row["label"] = f"Directory {index}"
        query = self.filter.text().casefold()
        self.model.replace([row for row in all_rows if query in row["label"].casefold()])
        self.location.setText(literal(self.current) if self.named_display() else "Selected directory")
        self.chart.rows = self.model.rows
        self.chart.key = None
        if selected:
            self.select_key(selected)
        self.chart_options()
        node = self.session.node(self.current)
        if node:
            for widget, val in zip(
                self.metrics,
                (
                    size(node["logical_bytes"], self.unit.currentText()),
                    f"{node['files']:,}",
                    f"{node['directories']:,}",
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
        for col, modes in enumerate((DIRECTORY_MODES, FILE_MODES)):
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
        box.addLayout(actions, 8, 0, 1, 2)
        box.addWidget(button("Apply selection", dialog.accept, True), 9, 1)
        if dialog.exec():
            self.analysis_selection = {k for k, c in checks.items() if c.isChecked()}
            self.show_findings()

    def analyse(self):
        from .findings import DISTRIBUTIONS, PATH_MODES

        if not self.session or self.job or self.exporter:
            return
        mode = self.find_view.currentText()
        if mode == "File listing":
            self.open_files()
            return
        if mode == "Size / Quota":
            self.apply_quota()
            return
        modes = self.analysis_selection | {mode}
        opts = {}
        if modes.intersection((*DISTRIBUTIONS, "Distributions")) - {"Storage distribution"}:
            opts["distribution"] = True
        if "Largest files" in modes:
            opts["largest_files"] = self.rank_limit.value()
        if modes.intersection(PATH_MODES):
            opts["compatibility"] = self.compat_profile.currentText()
            opts["projected_root"] = self.project_root.text().strip() or None
            if opts["compatibility"] == "custom":
                opts["options"] = dict(self.options.get("options", {}))
        if "Inactivity" in modes:
            unit = self.age_unit.currentText()
            opts["inactive"] = (
                self.cutoff_date.date().toString("yyyy-MM-dd") + "T00:00:00"
                if unit == "Date"
                else str(self.age_value.value())
                + {"Years": "y", "Months": "m", "Weeks": "w", "Days": "d"}[unit]
            )
            if unit == "Date":
                opts["inactive"] = datetime.fromisoformat(opts["inactive"]).astimezone().isoformat()
        if mode == "Inactivity" and self.age_object.currentText() == "Regular files":
            from .model import date_value, cutoff
            from .findings import exact_bytes

            result = self.session.report_result(self.current)
            if result:
                try:
                    limit = cutoff(opts["inactive"], date_value(result["started"]))
                    minimum = exact_bytes(self.find_min.text() or "0", self.min_unit.currentText())
                except OverflowError, ValueError:
                    self.notice("Check the cutoff and minimum size.")
                    return
                self.open_files(
                    predicate=lambda r: r[1] >= minimum and bool(r[2]) and date_value(r[2]) < limit,
                    needs_time=True,
                    title="Regular files modified before " + local_time(limit),
                )
                return
        if mode == "Permissions and identity":
            opts.update(
                acl=True,
                identity=self.os_identity.isChecked(),
                directory_service=self.enrichment.isChecked(),
            )
            opts["options"] = {**opts.get("options", {}), "acl_scope": self.acl_scope.currentText()}
        result = self.session.report_result(self.current)
        selected = (result or {}).get("collection", {})
        if (
            result
            and "stale" not in result["freshness"]
            and all(
                (selected.get(k, 0) >= v if k == "largest_files" else selected.get(k) == v)
                for k, v in opts.items()
            )
        ):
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

    def open_files(self, immediate=False, predicate=None, title="File listing", needs_time=False):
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
        live = not (complete or (receipt and self.policy.file_listing))
        if needs_time and receipt and not result.get("listing_extended"):
            if complete:
                result = {**result, "listing_receipt": None}
            else:
                live = True
        if live:
            if not immediate:
                if not self.policy.file_listing:
                    self.notice(
                        "File metadata was not retained. Complete listing is disabled by policy."
                    )
                    return
                if (
                    W.QMessageBox.question(
                        self,
                        "Collect file metadata",
                        "No suitable complete file metadata is available. Scan this scope and write an extended file listing?",
                    )
                    != W.QMessageBox.StandardButton.Yes
                ):
                    return
                folder = self.destination(self.roots, True)
                if folder is None:
                    return
                path = self.listing_path(folder, directory)
                if path:
                    self.scan_outputs = {"listing": path}
                    self.refresh(sink=dict(self.list_options(), listing=str(path), extended=True))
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
        result = self.session.report_result(self.current) if self.session else None
        item = self.find_table.item(self.find_table.currentRow(), 0)
        key = group if isinstance(group, str) else item.data(ROLE) if item else None
        if not result or key is None:
            return
        if mode == "Distributions":
            mode = "Modification month"
        if mode in DISTRIBUTIONS and mode != "Storage distribution":
            if mode.startswith("Directory"):
                self.directory_group = (mode, key)
                self.find_view.setCurrentText("Show all directories")
            else:
                self.open_files(
                    predicate=group_filter(result, mode, key),
                    title=mode + " · " + key,
                    needs_time=mode in ("File age", "Modification month"),
                )
        elif mode in (
            "Largest directories",
            "Directory modification times",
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
            W.QMessageBox.information(self, "Observed object metadata", "\n".join(values))

    def show_findings(self, *_):
        from .findings import DISTRIBUTIONS, PATH_MODES, categories, exact_bytes, group_filter

        mode = self.find_view.currentText()
        rank_mode = mode.startswith(("Largest", "Longest"))
        size_mode = mode in ("Largest directories", "Largest files", "Inactivity")
        for w, on in (
            (self.find_min, size_mode),
            (self.min_unit, size_mode),
            (self.rank_limit, rank_mode),
            (self.min_length, mode.startswith("Longest")),
            (self.compat_profile, mode in PATH_MODES),
            (self.project_root, mode in PATH_MODES),
            (self.age_object, mode == "Inactivity"),
            (self.age_unit, mode == "Inactivity"),
            (self.age_value, mode == "Inactivity" and self.age_unit.currentText() != "Date"),
            (self.cutoff_date, mode == "Inactivity" and self.age_unit.currentText() == "Date"),
            (self.acl_scope, mode == "Permissions and identity"),
            (self.os_identity, mode == "Permissions and identity"),
            (self.enrichment, mode == "Permissions and identity"),
        ):
            w.setVisible(on)
        for w in (self.quota_check, self.quota_value, self.quota_unit, self.quota_apply):
            w.setVisible(mode == "Size / Quota")
        self.os_identity.setEnabled(self.policy.identity)
        self.enrichment.setEnabled(self.policy.identity and self.policy.enrichment)
        self.find_chart.hide()
        if mode != "Show all directories":
            self.directory_group = None
        if not self.last or not self.session:
            return
        result = self.session.report_result(self.current)
        if not result:
            self.find_table.setRowCount(0)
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
        if technical:
            from .reports import report_view

            view = report_view(
                result, policy=self.policy, profile="technical", identified=self.named_report()
            )
            self.details.setPlainText(json.dumps(view, ensure_ascii=True, indent=2))
            return
        self.details.clear()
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
        if mode in (*DISTRIBUTIONS, "Distributions") and mode != "Storage distribution":
            distribution = "Modification month" if mode == "Distributions" else mode
            data = categories(result, distribution, named and self.policy.file_findings)
            headings = (
                distribution
                + (
                    " (local calendar)"
                    if distribution == "Modification month"
                    and result.get("histogram", {})
                    and "local_periods" in result["histogram"]
                    else " (UTC calendar)"
                    if distribution == "Modification month"
                    else ""
                ),
                "Directories" if mode.startswith("Directory") else "Files",
                "Logical size",
            )
            rows = [(key, count, size(amount, self.unit.currentText())) for key, count, amount in data]
            keys = [key for key, *_ in data]
            self.find_chart.rows = [
                dict(key=key, label=key, files=count, bytes=amount or 0, coverage=result["coverage"])
                for key, count, amount in data
            ]
            self.find_chart.chart_metric = "Files"
            if mode.startswith("Directory"):
                self.find_chart.chart_metric = "Directories"
                for row in self.find_chart.rows:
                    row["directories"] = row["files"]
            self.find_chart.setVisible(bool(data))
            self.find_chart.update()
            self.find_note.setText(
                "Available · full observed population"
                if data
                else "Disabled by policy"
                if mode == "File type" and not named
                else "Not collected. Select Analyse to collect distributions."
            )
        elif mode in (
            "Largest directories",
            "Directory modification times",
            "Show all directories",
            "Storage distribution",
        ):
            headings = ("Directory", "Logical size", "Regular files", "Own modification time (local)")
            nodes = [n for n in result["nodes"] if n["path"] != "." and n["logical_bytes"] >= minimum]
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
            nodes.sort(key=lambda n: -n["logical_bytes"])
            if mode == "Largest directories":
                nodes = nodes[: self.rank_limit.value()]
            if mode == "Storage distribution":
                nodes = [n for n in nodes if "/" not in n["path"]]
            for i, n in enumerate(nodes, 1):
                keys.append(n["path"])
                rows.append(
                    (
                        n["path"] if named else f"Directory {i}",
                        size(n["logical_bytes"], self.unit.currentText()),
                        n["files"],
                        local_time(n["directory_mtime_ns"]),
                    )
                )
            if mode == "Storage distribution":
                self.find_chart.rows = directory_rows(self.session, self.current)
                if not named:
                    for i, row in enumerate(self.find_chart.rows, 1):
                        row["label"] = f"Group {i}"
                self.find_chart.chart_metric = "Logical size"
                self.find_chart.setVisible(True)
                self.find_chart.update()
            self.find_note.setText(
                f"{len(rows):,} shown · {len(result['nodes']) - 1:,} retained directories · {result['summary']['directories']:,} observed"
                + (" · Partial retained detail" if result["detail"]["nodes_omitted"] else "")
            )
        elif mode == "File listing":
            receipt = result.get("listing_receipt")
            self.find_note.setText("Select Analyse to inspect or explicitly collect the file listing.")
            rows = [("Listing rows", receipt["rows"] if receipt else "Not collected")]
        elif mode in PATH_MODES:
            if comp is None:
                self.find_note.setText(
                    "Compatibility was not collected. Choose a profile in Options and scan."
                )
            elif "compatibility" in mode.lower():
                headings = COMPAT_HEADINGS
                rows = list(compatibility_rows(comp, named and self.policy.file_findings))
                if mode != "Compatibility":
                    rows = [r for r in rows if r[1] == mode.split()[0].lower()]
                self.find_note.setText(
                    f"{comp['objects_checked']:,} checked · {comp['affected_objects']:,} affected · "
                    f"{len(rows)} retained rule findings · {comp['profile']} · "
                    + " ".join(comp["notes"])
                )
            else:
                headings = ("Relative path or component", "Object type", "Length", "Unit")
                groups = {**comp["longest_by_kind"], "component": comp["longest_components"]}
                for kind, values in groups.items():
                    if mode != "Longest paths" and kind != mode.split()[1]:
                        continue
                    rows.extend(
                        (path if named else f"Item {n}", kind, length, "codepoints")
                        for n, (length, path) in enumerate(values[: self.rank_limit.value()], 1)
                        if length >= self.min_length.value()
                    )
                if not rows:
                    self.find_note.setText("No named longest paths were retained under the scan policy.")
        elif mode == "Inactivity" and self.age_object.currentText() == "Regular files":
            self.find_note.setText(
                "Select Analyse to inspect regular files matching the chosen cutoff and minimum size. Modification times are required."
            )
        elif mode in ("Largest files", "Inactivity"):
            largest = mode == "Largest files"
            key = "largest_files" if largest else "candidates"
            headings = ("Relative path", "Logical bytes", "Size", "Latest modification (local)")
            if result["features"]["largest_files" if largest else "inactivity"]:
                rows = [
                    (
                        row["path"] if named else f"Item {i}",
                        row["logical_bytes"],
                        size(row["logical_bytes"], self.unit.currentText()),
                        local_time(row.get("mtime_ns", row.get("newest_mtime_ns"))),
                    )
                    for i, row in enumerate(
                        result[key][: self.rank_limit.value()] if largest else result[key], 1
                    )
                    if row["logical_bytes"] >= minimum
                ]
                keys = [
                    row["path"]
                    for row in (result[key][: self.rank_limit.value()] if largest else result[key])
                    if row["logical_bytes"] >= minimum
                ]
                self.find_note.setText(
                    f"{len(rows)} matching retained observations · minimum {minimum:,} bytes · "
                    + (
                        f"Top {self.rank_limit.value()} requested; {len(result[key])} retained"
                        if largest
                        else f"{result['candidate_count']} matching branches before size filter · cutoff {local_time(result['criteria']['cutoff'])}"
                    )
                )
            else:
                self.find_note.setText("This analysis was not requested. Enable it in scan options.")
        else:
            permissions = ext.get("permissions", {})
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
                "Permissions and identity": {
                    k: v
                    for k, v in permissions.items()
                    if k not in ("details", "examples", "descriptors", "principal_observation_counts")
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
        scope = result["root"] if named else "Selected scope"
        note = self.find_note.text()
        if not rows and not any(
            w in note.lower() for w in ("not collected", "not requested", "disabled", "not retained")
        ):
            note = "No matches · " + note
        self.find_note.setText(
            f"{literal(scope)} · {local_time(result['ended'])} · {result['coverage']} · {result['freshness']} · "
            + note
            + (
                f" · {len(self.analysis_selection)} additional statistics selected"
                if self.analysis_selection
                else ""
            )
        )
        table = self.find_table
        table.setSortingEnabled(False)
        table.clear()
        table.setColumnCount(len(headings))
        table.setHorizontalHeaderLabels(headings)
        table.setRowCount(len(rows))
        for i, values in enumerate(rows):
            for j, value in enumerate(values):
                item = W.QTableWidgetItem()
                item.setData(
                    READ,
                    value
                    if type(value) in (int, float) and abs(value) < 2**63
                    else literal(value)
                    if value is not None
                    else "—",
                )
                if j == 0:
                    item.setData(ROLE, keys[i] if i < len(keys) else str(value))
                table.setItem(i, j, item)
        table.resizeColumnsToContents()
        table.horizontalHeader().setSectionResizeMode(0, W.QHeaderView.ResizeMode.Stretch)
        table.setSortingEnabled(True)

    def quota_text(self, amount):
        limit = self.settings.values["manual_quota"]
        return f"{amount / limit:.1%} of {size(limit, self.unit.currentText())}" if limit else "N/A"

    def chart_options(self, *_):
        self.chart.chart_metric, self.chart.scale, self.chart.system = (
            self.chart_metric.currentText(),
            self.scale.currentText(),
            self.unit.currentText(),
        )
        self.chart.vertical = self.orient.currentText() == "Vertical"
        self.chart.limit = self.topn.value()
        capacity = (self.last or {}).get("capacity") or {}
        quota = self.settings.values["manual_quota"]
        denom = {
            "Size / Capacity %": capacity.get("total"),
            "Used %": capacity.get("used"),
            "Size / Quota %": quota,
        }
        if self.chart.chart_metric == "Size / Total %" and self.session:
            node = self.session.node(self.current)
            self.chart.denominator = node["logical_bytes"] if node else 0
        else:
            self.chart.denominator = (
                denom[self.chart.chart_metric] or 0 if self.chart.chart_metric in denom else None
            )
        self.chart.update()

    def table_selection(self, index, *_):
        self.chart.key = index.data(ROLE)
        self.chart.update()

    def select_key(self, key):
        for i, row in enumerate(self.model.rows):
            if row["key"] == key:
                self.table.selectRow(i)
                self.chart.key = key
                self.chart.update()
                break

    def context(self, pos):
        index = self.table.indexAt(pos)
        key = index.data(ROLE)
        if not key or self.job or self.exporter:
            return
        menu = W.QMenu(self)
        menu.addAction("Open", lambda: self.navigate(key))

        if key == "\0files":
            menu.exec(self.table.viewport().mapToGlobal(pos))
            return

        def investigate(**opts):
            if self.current != key:
                self.history.append(self.current)
                self.current = key
            self.refresh(**opts)

        for title, opts in (
            ("Refresh selected directory", {}),
            ("Find largest files", {"largest_files": 25}),
            ("Review inactivity", {"inactive": "5y"}),
            ("Inspect permissions", {"acl": True}),
            ("Check compatibility", {"compatibility": "windows-legacy"}),
        ):
            menu.addAction(title, lambda checked=False, opts=opts: investigate(**opts))
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def named_display(self):
        return self.policy.identifiers and not self.pseudonym.isChecked()

    def named_report(self):
        return self.named_display() and self.policy.identified_reports

    def apply_preferences(self):
        values = self.settings.values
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
            self.list_files.setChecked(False)
            self.notice("Identifying labels are hidden.")
        self.controls()
        self.redraw()

    def choose_folder(self, initial):
        dialog = SourcePicker(str(initial), self)
        dialog.setWindowTitle("Choose output folder")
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
                "This folder may be published or synchronised. Allow identifiable exports here for this session?",
            )
            == W.QMessageBox.StandardButton.Yes
        ):
            self.output_approvals.add(directory)
            return True
        self.notice("Choose another output folder to continue.")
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
                        self, "Output folder", friendly_error(exc) + " Browse for another folder?"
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
                self.notice("Output folder selected for this session. Use Save Settings to retain it.")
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
            extended=values["extended_listing"],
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
                self, "Export filename", "New filename in selected folder", text=path.name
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
        if self.job or self.exporter or not self.last:
            return
        result = self.session.report_result(self.current)
        if not result:
            self.notice("Refresh this directory to obtain a sealed observation for its report.")
            return
        from functools import partial
        from .reports import export_report

        profile = self.exp_profile.currentData()
        all_reports = self.all_reports.isChecked()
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
            ("bundle_subfolder", "Create timestamped subfolder for report bundles"),
            ("bundle_source", "Include source directory name in folder name"),
            ("bundle_listing", "Include available file listing in report bundle"),
            ("open_bundle", "Open bundle folder after export"),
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
            form.addRow(label("Policy permits the output folder for this session only."))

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
                validate_directory(path.text() or self.settings.startup_cwd, self.roots, self.policy)
                self.settings.values = chosen
                self.unit.setCurrentText(units.currentText())
                self.apply_preferences()
                if save:
                    self.settings_action("save")
                dialog.accept()
            except (OSError, ValueError) as exc:
                preview.setText(friendly_error(exc))

        actions = W.QHBoxLayout()
        actions.addWidget(button("Apply to session", lambda: apply(False)))
        actions.addWidget(button("Save Settings", lambda: apply(True), True))
        actions.addWidget(button("Cancel", dialog.reject))
        layout.addLayout(actions)
        dialog.exec()

    def settings_action(self, action):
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
        except (ValueError, OSError) as exc:
            self.notice(exc)

    def closeEvent(self, event):
        if self.job or self.exporter:
            self.closing = True
            self.cancel_job()
            event.ignore()
            return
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
