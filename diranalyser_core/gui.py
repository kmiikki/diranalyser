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
from .report_renderer import utc_time
from .cli import UNITS, size
from .model import ScanRequest
from .policy import literal, load_policy
from .presentation import directory_rows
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
        "Latest combined (UTC)",
        "Directory mtime (UTC)",
        "Latest file (UTC)",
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
                stamp = utc_time(val)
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


class Window(W.QMainWindow):
    def __init__(self, policy, settings, path=None):
        super().__init__()
        self.policy, self.settings = policy, settings
        settings.policy = policy
        self.last_report = self.retained_inventory = self.retained_listing = None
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
        for text in ("Observed logical size", "Regular files", "Descendant directories"):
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
            ["Logical size", "Files", "Directories", "Tree %", "Capacity %", "Used %", "Quota %"]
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
        self.find_view = combo(
            [
                "Observation",
                "Largest files",
                "Inactivity",
                "Compatibility",
                "Permissions and identity",
                "Quota",
                "Distributions",
                "Longest paths",
                "Technical JSON",
            ]
        )
        self.find_min = W.QLineEdit()
        self.find_min.setPlaceholderText("Minimum logical bytes")
        self.find_min.setValidator(
            G.QRegularExpressionValidator(C.QRegularExpression("[0-9]{0,30}"), self)
        )
        self.find_view.currentTextChanged.connect(self.show_findings)
        self.find_min.textChanged.connect(self.show_findings)
        findbar.addWidget(self.find_view)
        findbar.addWidget(self.find_min)
        findbar.addStretch()
        findbox.addLayout(findbar)
        self.find_note = label()
        self.find_note.setWordWrap(True)
        findbox.addWidget(self.find_note)
        self.find_table = W.QTableWidget()
        self.find_table.setAlternatingRowColors(True)
        self.find_table.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.find_table.verticalHeader().hide()
        findbox.addWidget(self.find_table)
        self.compat_export = button("Export compatibility CSV", self.export_compatibility)
        findbar.addWidget(self.compat_export)
        findbox.addWidget(self.details)
        self.details.hide()
        self.compat_export.hide()
        self.tabs.addTab(findings, "Findings")
        exp = W.QWidget()
        form = W.QFormLayout(exp)
        form.setFormAlignment(Qt.AlignmentFlag.AlignTop)
        self.exp_profile = combo(["executive", "standard", "technical", "performance"])
        self.fmt = combo(["evidence", "pdf", "html", "json", "csv", "xlsx", "png", "svg", "chart-pdf"])
        form.addRow("Report profile", self.exp_profile)
        form.addRow("Output format", self.fmt)
        from .reports import CHARTS

        self.report_chart = combo(list(CHARTS))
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
        actions.addWidget(button("Open Output Folder", lambda: self.open_local(self.exp_path.text())))
        actions.addWidget(button("Open Last Report", lambda: self.open_local(self.last_report)))
        form.addRow("", actions)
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
        self.output_approvals.clear()
        self.scan_outputs.clear()
        self.find_table.setRowCount(0)
        self.find_note.clear()
        self.all_reports.setChecked(False)
        self.list_files.setChecked(False)
        self.settings.policy = self.policy
        self.apply_preferences()
        self.find_min.clear()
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
            ("quota_bytes", "Manual target (bytes)", ""),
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
            self.list_files.setChecked(False)
            self.all_reports.setChecked(False)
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
                self.run(self.session.request_for(self.current, **changes))
            except (ValueError, OSError) as exc:
                self.notice(exc)

    def navigate(self, key, record=True):
        if key is None or not self.session or self.job or self.exporter or key == self.current:
            return
        if record:
            self.history.append(self.current)
            del self.history[:-256]
            self.forward.clear()
        self.current = key
        self.redraw()
        if self.session.children(key) is None:
            self.refresh()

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
                if row["key"]:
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
                ),
            ):
                widget.setText(val)
            if node.get("stale") or node.get("freshness") == "stale":
                self.notice(
                    "Ancestor observation is stale after branch refresh. Refresh this scope for current metrics."
                )
        self.show_findings()
        self.controls()

    def show_findings(self, *_):
        if not self.last or not self.session:
            return
        result = self.session.latest(self.current)
        if not result:
            return
        mode = self.find_view.currentText()
        ext = result.get("extensions", {})
        from .findings import COMPAT_HEADINGS, compatibility_rows, metric_rows

        named = self.named_display()
        comp = ext.get("compatibility")
        technical = mode == "Technical JSON"
        self.details.setVisible(technical)
        self.find_table.setVisible(not technical)
        self.find_min.setVisible(mode in ("Largest files", "Inactivity"))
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
        if mode in ("Compatibility", "Longest paths"):
            if comp is None:
                self.find_note.setText(
                    "Compatibility was not collected. Choose a profile in Options and scan."
                )
            elif mode == "Compatibility":
                headings = COMPAT_HEADINGS
                rows = list(compatibility_rows(comp, named and self.policy.file_findings))
                self.find_note.setText(
                    f"{comp['objects_checked']:,} checked · {comp['affected_objects']:,} affected · "
                    f"{len(rows)} retained rule findings · {comp['profile']} · "
                    + " ".join(comp["notes"])
                )
            else:
                headings = ("Relative path or component", "Object type", "Length", "Unit")
                groups = {**comp["longest_by_kind"], "component": comp["longest_components"]}
                for kind, values in groups.items():
                    rows.extend(
                        (path if named else f"Item {n}", kind, length, "codepoints")
                        for n, (length, path) in enumerate(values, 1)
                    )
                if not rows:
                    self.find_note.setText("No named longest paths were retained under the scan policy.")
        elif mode in ("Largest files", "Inactivity"):
            largest = mode == "Largest files"
            key = "largest_files" if largest else "candidates"
            headings = ("Relative path", "Logical bytes", "Size", "Latest modification (UTC)")
            if result["features"]["largest_files" if largest else "inactivity"]:
                minimum = int(self.find_min.text() or 0)
                rows = [
                    (
                        row["path"] if named else f"Item {i}",
                        row["logical_bytes"],
                        size(row["logical_bytes"], self.unit.currentText()),
                        utc_time(row.get("mtime_ns", row.get("newest_mtime_ns"))),
                    )
                    for i, row in enumerate(result[key], 1)
                    if row["logical_bytes"] >= minimum
                ]
                self.find_note.setText(f"{len(rows)} matching retained observations")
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
                "Quota": {k: ext[k] for k in ("quota", "filesystem_quota") if k in ext},
                "Distributions": result.get("histogram") or {},
            }.get(mode, {})
            if mode == "Distributions" and not named:
                data = {key: val for key, val in data.items() if key != "types"}
            rows = list(metric_rows(data))
            if not rows:
                self.find_note.setText("No observations were collected for this capability.")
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
                table.setItem(i, j, item)
        table.resizeColumnsToContents()
        table.horizontalHeader().setSectionResizeMode(0, W.QHeaderView.ResizeMode.Stretch)
        table.setSortingEnabled(True)

    def chart_options(self, *_):
        self.chart.chart_metric, self.chart.scale, self.chart.system = (
            self.chart_metric.currentText(),
            self.scale.currentText(),
            self.unit.currentText(),
        )
        self.chart.vertical = self.orient.currentText() == "Vertical"
        self.chart.limit = self.topn.value()
        capacity = (self.last or {}).get("capacity") or {}
        quota = self.options.get("quota_bytes")
        denom = {"Capacity %": capacity.get("total"), "Used %": capacity.get("used"), "Quota %": quota}
        if self.chart.chart_metric == "Tree %" and self.session:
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
        self.exp_profile.setCurrentText(values["report_profile"])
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
        self.update_privacy()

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
            absolute_paths=True,
            delimiter=values["delimiter"],
            bom=values["encoding"] == "utf-8-sig",
            exact_csv=values["exact_csv"] and self.policy.exact_csv,
        )

    def listing_path(self, directory, root):
        suffix = ".csv.gz" if self.settings.values["compression"] else ".csv"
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
        if self.retained_listing and self.retained_listing.is_file():
            self.open_local(self.retained_listing)
            return
        from .inventory import complete_file_rows, list_inventory, list_observation

        if not self.retained_inventory and not complete_file_rows(self.last):
            self.notice("File rows were not retained. Select List all files (CSV) and press Scan.")
            return
        directory = self.destination(self.roots, True)
        if directory is None:
            return
        try:
            path = self.listing_path(directory, self.last["root"])
        except (OSError, ValueError) as exc:
            self.notice(exc)
            return
        if path is None:
            return
        options = self.list_options()
        inventory, policy = self.retained_inventory, self.policy
        result = self.last

        def write_listing(_):
            if inventory:
                return Path(list_inventory(inventory, path, policy, options)[0])
            return list_observation(result, path, policy, options)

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
        result = self.session.latest(self.current)
        named = self.named_report() and self.policy.file_findings
        try:
            directory = self.destination(self.roots, named)
            if directory is None:
                return
            path = self.choose_name(
                directory, result["root"], "compatibility", ".csv", named, datetime.now(timezone.utc)
            )
            if path is not None:
                self.begin_export(
                    [("Compatibility", lambda _: compatibility_csv(result, path, self.policy, named))]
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

        profiles = (
            ["executive", "standard", "technical", "performance"]
            if self.all_reports.isChecked()
            else [self.exp_profile.currentText()]
        )
        override = self.choose_folder(self.exp_path.text()) if as_new else None
        if as_new and override is None:
            return
        directory = self.destination(
            self.roots, self.named_report() and profiles != ["performance"], override
        )
        if directory is None:
            return
        moment = datetime.now(timezone.utc)
        tasks, reserved = [], set()
        try:
            for profile in profiles:
                fmt = self.fmt.currentText()
                if fmt == "evidence" and profile != "executive":
                    if len(profiles) == 1:
                        self.notice(
                            "Evidence requires the Executive profile. Choose PDF for this profile."
                        )
                        return
                    fmt = "pdf"
                named = self.named_report() and profile != "performance"
                ext = "" if fmt == "evidence" else ".pdf" if fmt == "chart-pdf" else "." + fmt
                path = self.choose_name(
                    directory,
                    result["root"],
                    profile,
                    ext,
                    named,
                    moment,
                    reserved,
                    manual=as_new and len(profiles) == 1,
                )
                if path is None:
                    return
                reserved.add(path)
                operation = partial(
                    export_report,
                    result,
                    path,
                    policy=self.policy,
                    format=fmt,
                    profile=profile,
                    identified=named,
                    chart=self.report_chart.currentText(),
                    quota_bytes=self.options.get("quota_bytes"),
                    named_bundle=fmt == "evidence",
                )
                tasks.append((profile.title(), lambda check, op=operation: op(cancelled=check)))
        except (OSError, ValueError) as exc:
            self.notice(exc)
            return
        self.all_reports.setChecked(False)
        self.begin_export(tasks)

    def begin_export(self, tasks):
        self.exporter = Export(tasks)
        self.exporter.done.connect(self.export_done)
        self.exporter.finished.connect(self.export_finished)
        self.controls()
        self.notice("Export in progress…")
        self.exporter.start()

    def export_done(self, path, message):
        if path is not None:
            self.last_report = path / "executive.pdf" if path.is_dir() else path
        self.notice(message)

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
            report_profile=self.exp_profile.currentText(),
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
        form = W.QFormLayout(dialog)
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
            ("include_datetime", "Include datetime (UTC)"),
            ("datetime_format", "Datetime format"),
            ("custom_stem", "Custom stem"),
            ("pseudonymise", "Pseudonymise labels"),
            ("delimiter", "File list delimiter"),
            ("encoding", "File list encoding"),
            ("compression", "Compress file list (gzip)"),
            ("exact_csv", "Lossless CSV for machine processing"),
        ):
            if type(values[key]) is bool:
                widget = W.QCheckBox()
                widget.setChecked(values[key])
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
                    result[k] = widget.currentText()
                else:
                    result[k] = widget.text()
            result["output_directory"] = path.text()
            return validate(result)

        def update(*_):
            try:
                prefs = selected_values()
                fmt = prefs["output_format"]
                extension = "" if fmt == "evidence" else ".pdf" if fmt == "chart-pdf" else "." + fmt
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
        form.addRow(actions)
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
