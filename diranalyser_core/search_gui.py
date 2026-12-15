"""The Search workspace and its session-only observation."""

import csv
import io
import json
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from .gui import C, G, Qt, W, Coordinator, button, label, size, table_time
from .model import ScanRequest
from .output import friendly_error
from .policy import literal
from .search import ANOMALIES, SearchCriteria, SearchStore


PAGE = 100
CONDITIONS = {
    "all": "All",
    "newest": "Newest",
    "oldest": "Oldest",
    "before": "Before date",
    "after": "After date",
    "between": "Between dates",
    "on": "On date",
    "within": "Within last",
    "older": "Older than",
}
COLUMNS = {
    "path": "Path",
    "name": "Name",
    "kind": "Object type",
    "size": "Logical size",
    "created": "Created (local)",
    "modified": "Modified (local)",
    "accessed": "Accessed (local)",
    "changed": "Metadata changed (local)",
    "age": "Age",
    "match": "Match status",
    "inclusion": "Inclusion reason",
    "coverage": "Coverage",
}
SUMMARY_COLUMNS = {
    "path": "Directory",
    "subtree": "Tree match",
    "files": "Files",
    "directories": "Directories",
    "matching_files": "Matching files",
    "matching_directories": "Matching directories",
    "non_matching": "Non-matching",
    "unknown": "Unknown",
    "logical_bytes": "Observed logical size",
    "matching_bytes": "Matching logical size",
    "file_percentage": "Matching files (%)",
    "byte_percentage": "Matching bytes (%)",
    "coverage": "Coverage",
    "errors": "Errors",
    "excluded": "Exclusions",
}
ANOMALY_COLUMNS = {
    "path": "Path",
    "kind": "Object type",
    "anomaly": "Anomaly type",
    "severity": "Severity",
    "details": "Details",
    "errno": "POSIX errno",
    "winerror": "Windows error",
    "operation": "Native operation",
    "outcome": "Retry outcome",
    "observed": "Observed (UTC)",
    "attempt": "Attempt",
    "match": "Match status",
    "inclusion": "Inclusion reason",
    "coverage": "Coverage",
}
CONTENT = {
    "summary-and-results": "Summary and results",
    "summary": "Summary only",
    "results": "Results only",
    "directory-summary": "Directory summary",
    "hierarchical": "Hierarchical results",
    "anomalies": "Anomalies and diagnostics",
    "exceptions": "Exceptions and incomplete observations",
}
SCOPES = {
    "mode": "Current search mode",
    "matches": "All matching results (Strict matches only)",
    "included": "All included results (Normal results)",
    "top": "Top N",
    "selected": "Selected rows",
    "page": "Current page",
}
FORMATS = {
    "pdf": "PDF",
    "html": "HTML",
    "xlsx": "XLSX",
    "csv": "CSV",
    "tsv": "TSV",
    "json": "JSON",
    "csv.gz": "CSV (gzip)",
    "tsv.gz": "TSV (gzip)",
    "evidence": "Evidence bundle",
}


def choices(items):
    widget = W.QComboBox()
    for key, title in items.items():
        widget.addItem(title, key)
    return widget


def horizontal(*widgets):
    row = W.QHBoxLayout()
    for widget in widgets:
        row.addWidget(widget)
    return row


def field(title):
    edit = W.QLineEdit()
    edit.setAccessibleName(title)
    edit.setMaxLength(1024)
    return edit


def number(low, high, value):
    spin = W.QSpinBox()
    spin.setRange(low, high)
    spin.setValue(value)
    return spin


class IsoDateEdit(W.QDateEdit):
    """Keep track of an invalid ISO edit even if Qt restores the old displayed date."""

    def __init__(self, title):
        super().__init__(C.QDate.currentDate())
        self.setAccessibleName(title)
        self.setDisplayFormat("yyyy-MM-dd")
        self.setDateRange(C.QDate(1, 1, 1), C.QDate(9999, 12, 31))
        self.setCalendarPopup(True)
        self.setKeyboardTracking(False)
        self._invalid = None
        self.lineEdit().textEdited.connect(self.edited)
        self.calendarWidget().clicked.connect(self.reset_error)
        self.calendarWidget().activated.connect(self.reset_error)

    def edited(self, text):
        parsed = C.QDate.fromString(text, "yyyy-MM-dd")
        self._invalid = None if parsed.isValid() and parsed.toString("yyyy-MM-dd") == text else text

    def validate(self, text, cursor):
        state = G.QValidator.State
        parsed = C.QDate.fromString(text, "yyyy-MM-dd")
        status = (
            state.Acceptable if parsed.isValid() and parsed.toString("yyyy-MM-dd") == text
            else state.Intermediate
        )
        return status, text, cursor

    def fixup(self, text):
        return text

    def focusOutEvent(self, event):
        super().focusOutEvent(event)
        if self._invalid is not None:
            self.lineEdit().setText(self._invalid)

    def reset_error(self, *_):
        self._invalid = None

    def checked_text(self):
        if self._invalid is not None:
            raise ValueError(f"{self.accessibleName()}: enter a valid date in yyyy-MM-dd format.")
        return self.date().toString("yyyy-MM-dd")


class DateBoundary(W.QWidget):
    def __init__(self, title):
        super().__init__()
        self.caption = label(title)
        self.date = IsoDateEdit(title)
        self.time = W.QTimeEdit(C.QTime(0, 0))
        self.time.setDisplayFormat("HH:mm:ss")
        self.time.setAccessibleName(title + " time")
        line = horizontal(self.caption, self.date, self.time)
        line.setContentsMargins(0, 0, 0, 0)
        self.setLayout(line)


class SearchTab(W.QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        self.result = self.store = None
        self.mode = "normal"
        self.criteria = None
        self.offset = 0
        self.sort = "path"
        self.descending = False
        self.extra = {}
        self.anomalies = {}
        self.workspace = None
        self.report_settings = None
        self.visible_rows = []
        self._counts, self._totals = {}, {}
        self._named = None
        self.columns = {
            "flat": ("path", "kind", "size", "modified", "match", "inclusion", "coverage"),
            "summary": (
                "path", "subtree", "files", "matching_files", "directories", "matching_directories",
                "file_percentage", "coverage",
            ),
            "anomalies": ("path", "kind", "anomaly", "severity", "details"),
        }

        layout = W.QVBoxLayout(self)
        self.search_type = choices({"search": "Search", "anomalies": "Anomalies & Diagnostics"})
        self.search_type.setAccessibleName("Search type")
        self.object_type = choices({"all": "All objects", "files": "Files", "directories": "Directories"})
        self.object_type.setAccessibleName("Object type")
        self.name = field("Name")
        self.name.setPlaceholderText("Name")
        self.name_mode = choices({"text": "Text", "wildcard": "Wildcard", "regex": "Regex"})
        self.name_mode.setAccessibleName("Name match")
        self.strict = W.QCheckBox("Strict search")
        self.strict.setToolTip("Show only independent matches. Normal search includes matching directory trees.")
        self.start_button = button("Search", self.start, True)
        layout.addLayout(horizontal(
            self.search_type, self.object_type, self.name, self.name_mode, self.strict, self.start_button
        ))

        self.timestamp = choices({
            "modified": "Modified", "created": "Created", "accessed": "Accessed",
            "changed": "Metadata changed",
        })
        self.timestamp.setAccessibleName("Timestamp")
        self.condition = choices(CONDITIONS)
        self.condition.setAccessibleName("Time condition")
        self.more = button("Filters…", self.edit_filters)
        self.workspace_button = button("Workspace…", self.edit_workspace)
        self.diagnostics = button("Anomaly criteria…", self.edit_anomalies)
        options = horizontal(
            label("Timestamp"), self.timestamp, self.condition, self.more,
            self.workspace_button, self.diagnostics,
        )
        options.addStretch()
        layout.addLayout(options)

        self.boundaries = W.QWidget()
        self.with_time = W.QCheckBox("Time of day")
        self.with_time.setToolTip("Interpret entry dates and times in the system time zone.")
        self.from_date = DateBoundary("Date")
        self.to_date = DateBoundary("To")
        self.age = number(1, 9999, 1)
        self.age.setAccessibleName("Age amount")
        self.age_unit = choices({"days": "Days", "weeks": "Weeks", "months": "Months", "years": "Years"})
        self.age_unit.setAccessibleName("Age unit")
        self.all_matches = W.QCheckBox("All matches")
        self.top = number(1, 1_000_000, 25)
        self.top.setPrefix("Top ")
        self.top.setAccessibleName("Top N")
        boundary_line = horizontal(
            self.from_date, self.to_date, self.with_time, self.age, self.age_unit, self.top, self.all_matches
        )
        boundary_line.setContentsMargins(0, 0, 0, 0)
        boundary_line.addStretch()
        self.boundaries.setLayout(boundary_line)
        layout.addWidget(self.boundaries)

        self.active = label()
        layout.addWidget(self.active)
        self.note = label("Select a source directory and start a search.")
        self.note.setWordWrap(True)
        layout.addWidget(self.note)

        self.view = choices({
            "flat": "Flat list", "tree": "Directory tree", "summary": "Directory summary",
            "anomalies": "Anomalies",
        })
        self.apply_preferences()
        self.view.setAccessibleName("Result view")
        self.filter = W.QComboBox()
        self.filter.setAccessibleName("Result filter")
        self.percent = number(0, 100, 50)
        self.percent.setSuffix("%")
        self.percent.setAccessibleName("Minimum matching file percentage")
        self.column_button = button("Columns…", self.edit_columns)
        view_bar = horizontal(self.view, self.filter, self.percent, self.column_button)
        view_bar.addStretch()
        layout.addLayout(view_bar)

        self.tree = W.QTreeWidget()
        self.tree.setAccessibleName("Search results")
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setSelectionMode(W.QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setSelectionBehavior(W.QAbstractItemView.SelectionBehavior.SelectRows)
        self.tree.setEditTriggers(W.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.header().setSectionsClickable(True)
        self.tree.header().setSectionsMovable(True)
        self.tree.header().sectionClicked.connect(self.change_order)
        self.tree.itemSelectionChanged.connect(self.update_controls)
        layout.addWidget(self.tree, 1)

        self.previous = button("Previous page", lambda: self.change_page(-PAGE))
        self.next = button("Next page", lambda: self.change_page(PAGE))
        self.page_label = label()
        self.copy_button = button("Copy selected", self.copy_selected)
        self.export_button = button("Export results…", self.export)
        self.report_button = button("Use in Reports", self.use_in_reports)
        pages = horizontal(self.previous, self.next, self.page_label)
        pages.addStretch()
        for item in (self.copy_button, self.export_button, self.report_button):
            pages.addWidget(item)
        layout.addLayout(pages)

        self.condition.currentIndexChanged.connect(self.update_inputs)
        self.search_type.currentIndexChanged.connect(self.update_inputs)
        self.object_type.currentIndexChanged.connect(self.update_inputs)
        self.with_time.toggled.connect(self.update_inputs)
        self.all_matches.toggled.connect(self.update_inputs)
        self.name.returnPressed.connect(self.start)
        self.strict.toggled.connect(self.change_mode)
        self.view.currentIndexChanged.connect(self.change_view)
        self.filter.currentIndexChanged.connect(self.reset_page)
        self.percent.valueChanged.connect(self.reset_page)
        self.update_inputs()
        self.change_view()

    def update_inputs(self, *_):
        condition = self.condition.currentData()
        absolute = condition in ("before", "after", "between", "on")
        relative = condition in ("within", "older")
        ranked = condition in ("newest", "oldest")
        diagnostic = self.search_type.currentData() == "anomalies"
        self.diagnostics.setVisible(diagnostic)
        self.boundaries.setVisible(absolute or relative or ranked)
        self.from_date.setVisible(absolute)
        self.from_date.caption.setText("From" if condition == "between" else "Date")
        self.from_date.date.setAccessibleName(self.from_date.caption.text())
        self.from_date.time.setVisible(self.with_time.isChecked())
        self.to_date.setVisible(condition == "between")
        self.to_date.time.setVisible(self.with_time.isChecked())
        self.with_time.setVisible(absolute)
        self.age.setVisible(relative)
        self.age_unit.setVisible(relative)
        self.top.setVisible(ranked)
        self.all_matches.setVisible(ranked)
        self.top.setEnabled(not self.all_matches.isChecked())
        extras = []
        for key, title in (
            ("relative_path", "Path"), ("extensions", "Extensions"),
            ("min_size", "Minimum bytes"), ("max_size", "Maximum bytes"),
            ("min_depth", "Minimum depth"), ("max_depth", "Maximum depth"),
        ):
            value = self.extra.get(key)
            if value is not None and value != "" and value != ():
                text = ', '.join(value) if isinstance(value, tuple) else value
                if key == "relative_path" and not self.window.named_display():
                    text = "hidden"
                extras.append(f"{title} {text}")
        if self.extra.get("case_sensitive"):
            extras.append("Case sensitive")
        if self.extra.get("empty_directories"):
            extras.append("Empty directories")
        if diagnostic:
            terms = self.anomalies.get("anomalies", ())
            extras.append(
                f"{len(terms)} anomaly criteria · {self.anomalies.get('anomaly_logic', 'any').title()}"
                if terms else "Choose at least one anomaly criterion"
            )
        if self.workspace:
            extras.append("Temporary local disk workspace")
        description = literal(" · ".join(extras))
        self.active.setText(description if len(description) < 110 else description[:107] + "…")
        self.active.setToolTip(description)
        self.active.setVisible(bool(extras))

    def edit_filters(self):
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Search filters")
        form = W.QFormLayout(dialog)
        fields = {}
        for key, title in (
            ("relative_path", "Relative path"), ("extensions", "Extensions (comma-separated)"),
            ("min_size", "Minimum size (bytes)"), ("max_size", "Maximum size (bytes)"),
            ("min_depth", "Minimum depth"), ("max_depth", "Maximum depth"),
        ):
            widget = field(title)
            if key == "relative_path" and not self.window.named_display():
                widget.setEchoMode(W.QLineEdit.EchoMode.Password)
            value = self.extra.get(key)
            widget.setText(", ".join(value) if isinstance(value, tuple) else str(value) if value is not None else "")
            form.addRow(title, widget)
            fields[key] = widget
        case = W.QCheckBox("Case sensitive")
        empty = W.QCheckBox("Empty directories")
        case.setChecked(bool(self.extra.get("case_sensitive")))
        empty.setChecked(bool(self.extra.get("empty_directories")))
        form.addRow(case)
        form.addRow(empty)
        form.addRow(label("Blank fields are inactive. Extensions apply to files. Sizes are logical bytes."))
        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if dialog.exec():
            self.extra = {key: w.text().strip() for key, w in fields.items() if w.text().strip()}
            if "extensions" in self.extra:
                self.extra["extensions"] = tuple(
                    term.strip() for term in self.extra["extensions"].split(",") if term.strip()
                )
            self.extra.update(case_sensitive=case.isChecked(), empty_directories=empty.isChecked())
            self.update_inputs()

    def edit_workspace(self):
        w = self.window
        dialog = W.QDialog(w)
        dialog.setWindowTitle("Search workspace")
        form = W.QFormLayout(dialog)
        memory = label("Memory workspace · up to 256 MiB")
        directory = field("Temporary local disk directory")
        directory.setReadOnly(True)
        limits = number(1, 1024, 1024)
        limits.setSuffix(" MiB")
        if self.workspace:
            directory.setText(self.workspace[0])
            limits.setValue(self.workspace[1])

        def browse():
            path = w.choose_folder(directory.text() or w.exp_path.text())
            if path is not None:
                directory.setText(str(path))

        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(memory)
        form.addRow("Temporary local directory", horizontal(directory, button("Browse…", browse)))
        form.addRow("Disk budget", limits)
        form.addRow(button("Use memory workspace", directory.clear))
        form.addRow(label("Choose a local directory outside the source and published locations."))
        form.addRow(buttons)
        if dialog.exec():
            self.workspace = (directory.text(), limits.value()) if directory.text() else None
            self.update_inputs()

    def edit_anomalies(self):
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Anomaly criteria")
        dialog.resize(705, 575)
        box = W.QVBoxLayout(dialog)
        logic = choices({"any": "Any criterion", "all": "All criteria"})
        logic.setCurrentIndex(logic.findData(self.anomalies.get("anomaly_logic", "any")))
        box.addLayout(horizontal(label("Match"), logic))
        scroll = W.QScrollArea()
        scroll.setWidgetResizable(True)
        content = W.QWidget()
        grid = W.QGridLayout(content)
        checks = {}
        for index, (code, title) in enumerate(ANOMALIES.items()):
            check = W.QCheckBox(title)
            check.setChecked(code in self.anomalies.get("anomalies", ()))
            grid.addWidget(check, index // 2, index % 2)
            checks[code] = check
        scroll.setWidget(content)
        box.addWidget(scroll, 1)
        tolerance = number(0, 1_000_000, self.anomalies.get("future_tolerance", 60))
        tolerance.setSuffix(" s")
        box.addLayout(horizontal(label("Future timestamp tolerance"), tolerance))
        expected = {}
        for key, title in (("expected_from", "Expected date from"), ("expected_to", "Expected date to")):
            expected[key] = field(title)
            expected[key].setPlaceholderText("yyyy-MM-dd")
            expected[key].setText(self.anomalies.get(key) or "")
            box.addLayout(horizontal(label(title), expected[key]))
        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        box.addWidget(buttons)
        if dialog.exec():
            self.anomalies = {
                "anomalies": tuple(code for code, check in checks.items() if check.isChecked()),
                "anomaly_logic": logic.currentData(),
                "future_tolerance": tolerance.value(),
                **{key: edit.text().strip() for key, edit in expected.items() if edit.text().strip()},
            }
            self.update_inputs()

    def search_criteria(self):
        condition = self.condition.currentData()
        values = {
            "object_type": self.object_type.currentData(), "name": self.name.text(),
            "name_mode": self.name_mode.currentData(), "timestamp": self.timestamp.currentData(),
            "condition": condition, **self.extra,
        }
        for key in ("min_size", "max_size", "min_depth", "max_depth"):
            if key in values:
                try:
                    values[key] = int(values[key])
                except ValueError:
                    raise ValueError(f"{key.replace('_', ' ').capitalize()} requires a nonnegative integer.") from None
        if condition in ("before", "after", "between", "on"):
            values["date_from"] = self.from_date.date.checked_text()
            if self.with_time.isChecked():
                values["time_from"] = self.from_date.time.time().toString("HH:mm:ss")
            if condition == "between":
                values["date_to"] = self.to_date.date.checked_text()
                if self.with_time.isChecked():
                    values["time_to"] = self.to_date.time.time().toString("HH:mm:ss")
        elif condition in ("within", "older"):
            values.update(age=self.age.value(), age_unit=self.age_unit.currentData())
        elif condition in ("newest", "oldest"):
            values["top"] = None if self.all_matches.isChecked() else self.top.value()
        if self.search_type.currentData() == "anomalies":
            if not self.anomalies.get("anomalies"):
                raise ValueError("Choose at least one anomaly criterion.")
            values.update(self.anomalies)
        return SearchCriteria.parse(values)

    def start(self):
        w = self.window
        if w.job or w.exporter:
            return
        try:
            criteria = self.search_criteria()
            if not w.address.text().strip():
                raise ValueError("Select a source directory.")
            if not (w.policy.aggregates and w.policy.identifiers and w.policy.file_findings):
                raise PermissionError("Search is restricted by the active policy.")
            permissions = set(criteria.anomalies) & {
                "unknown_owner", "unresolved_user_or_group", "missing_permission_information"
            }
            acl = bool(permissions and w.policy.acl)
            identity = bool(
                acl and "unresolved_user_or_group" in permissions and w.policy.identity
                and w.os_identity.isChecked() and w.settings.values["resolve_os_names"]
            )
            traversal = {
                key: value for key, value in w.options.items()
                if key in {"traversal_depth", "excludes", "max_frames", "rate_limit"}
            }
            traversal.setdefault("rate_limit", w.settings.values["rate_limit"])
            options = {}
            if self.workspace:
                path, budget = self.workspace
                options = {"search_disk_directory": path, "search_max_bytes": budget * (1 << 20)}
            request = ScanRequest(
                w.address.text(), policy=w.policy, acl=acl, identity=identity, options=options,
                source_scopes=tuple(w.roots), **traversal
            )
            criteria.authorize(request)
            SearchStore.authorize(request)
        except (ValueError, PermissionError) as exc:
            w.notice(str(exc))
            return
        except OSError as exc:
            w.notice(friendly_error(exc))
            return
        w.roots.add(request.root)
        w.job = Coordinator(request, search=criteria)
        w.job.search_completed.connect(self.receive)
        w.job.failure.connect(self.failure)
        w.job.progress.connect(w.progress)
        w.job.finished.connect(w.job_finished)
        w.pause.setText("Pause")
        w.controls()
        w.notice("Starting metadata search…")
        w.job.start()

    def failure(self, message):
        suffix = " Prior search observation retained." if self.store else ""
        self.window.notice(message + suffix)

    def receive(self, result, store):
        w = self.window
        if w.pending_policy is not None or w.closing:
            if store is not None:
                store.close()
            return
        if store is None or result["status"] != "completed" or (store.limited and self.store):
            if store is not None:
                store.close()
            state = result.get("search_error") or (
                result["status"].capitalize() if result["status"] != "completed" else "Search workspace incomplete"
            )
            self.failure(state + ".")
            return
        self.release()
        self.result, self.store, self.criteria = result, store, w.job.search
        ranked = self.criteria.condition in ("newest", "oldest")
        self.offset = 0
        if self.criteria.condition != "all" and self.columns["flat"] == (
            "path", "kind", "size", "modified", "match", "inclusion", "coverage"
        ):
            self.columns["flat"] = tuple(
                self.criteria.timestamp if key == "modified" else key for key in self.columns["flat"]
            )
        self.sort, self.descending = "path", False
        if ranked and self.view_category() == "flat":
            self.sort = self.criteria.timestamp
            self.descending = self.criteria.condition == "newest"
        self.render()
        w.update_export_preview()
        w.notice(
            f"Search completed · {result['coverage']} coverage · "
            f"{result['elapsed_seconds']:.2f} s · Session only"
        )

    def release(self, *, reset=False):
        if self.store is not None:
            self.store.close()
        self.result = self.store = self.criteria = self.report_settings = None
        self.visible_rows = []
        self._counts.clear()
        self._totals.clear()
        if reset:
            self.extra = {}
            self.anomalies = {}
            self.workspace = None
            self.name.clear()
            self.offset = 0
            self.update_inputs()
            self.render()

    def apply_preferences(self):
        self.view.setCurrentIndex(self.view.findData(self.window.settings.values["search_view"]))

    def change_mode(self, strict):
        self.mode = "strict" if strict else "normal"
        self.reset_page()

    def change_view(self, *_):
        self.window.settings.values["search_view"] = self.view.currentData()
        views = (
            {
                None: "All summaries", "any_match": "Any match", "full": "All match",
                "partial": "Partial match", "no_match": "No match",
                "indeterminate": "Indeterminate", "incomplete": "Incomplete observations",
                "min_percent": "Minimum matching files",
            } if self.view.currentData() == "summary" else {
                None: "All rows", "matching": "Matching objects", "included": "Included objects",
                "unknown": "Unknown objects", "incomplete": "Incomplete observations",
            }
        )
        with C.QSignalBlocker(self.filter):
            self.filter.clear()
            for key, title in views.items():
                self.filter.addItem(title, key)
        self.sort, self.descending = "path", False
        self.reset_page()

    def reset_page(self, *_):
        self.percent.setVisible(self.filter.currentData() == "min_percent")
        self.offset = 0
        self.render()

    def change_page(self, delta):
        self.offset = max(0, self.offset + delta)
        self.render()

    def view_category(self):
        return "flat" if self.view.currentData() == "tree" else self.view.currentData()

    def column_names(self):
        return {"flat": COLUMNS, "summary": SUMMARY_COLUMNS, "anomalies": ANOMALY_COLUMNS}[self.view_category()]

    def edit_columns(self):
        category = self.view_category()
        selected = self.window.checkbox_choices(
            "Search result columns", self.column_names(), self.columns[category], required={"path"}
        )
        if selected:
            self.columns[category] = tuple(selected)
            if self.sort not in selected:
                self.sort, self.descending = "path", False
            self.render()

    def ordered_columns(self):
        current = self.columns[self.view_category()]
        header = self.tree.header()
        return tuple(sorted(current, key=lambda key: header.visualIndex(current.index(key))))

    def change_order(self, index):
        key = self.columns[self.view_category()][index]
        self.descending = not self.descending if self.sort == key else False
        self.sort = key
        self.reset_page()

    def shown_path(self, path, *, short=False):
        if self.window.named_display():
            return literal(path.rsplit("/", 1)[-1] if short else path)
        digest = sha256((self.result["result_id"] + path).encode("utf-8", "surrogatepass"))
        return "Object " + digest.hexdigest()[:10]

    def shown(self, row, key, *, tree=False):
        path, value = row["path"], row.get(key)
        if key in ("path", "name"):
            return self.shown_path(path, short=tree or key == "name")
        if key in ("size", "logical_bytes", "matching_bytes"):
            if value is None:
                if key == "size" and row.get("observed_size") is not None:
                    return size(row["observed_size"], self.window.unit.currentText()) + " observed"
                return "Unknown"
            shown = size(value, self.window.unit.currentText())
            if key == "size" and row.get("kind") == "directory" and row.get("coverage") != "complete":
                shown += " observed"
            return shown
        if key in ("modified", "created", "accessed", "changed"):
            if value is None:
                availability = row.get("availability") or {}
                return availability.get(key, "unknown").capitalize()
            return table_time(value)
        if key == "age" and value is not None:
            return f"{value / (86_400 * 10**9):,.2f} days"
        if key == "match":
            return {"true": "Match", "false": "Non-match", "unknown": "Unknown"}.get(value, "—")
        if key == "inclusion":
            return value.capitalize() if value else "—"
        if key == "anomaly":
            return ANOMALIES.get(value, value or "—")
        if key == "details":
            if self.window.named_display():
                return self.details_text(row)
            return self.details_text(row, private=True)
        if key == "excluded" and isinstance(value, dict):
            return f"{sum(value.values()):,}"
        if key in ("file_percentage", "byte_percentage") and value is not None:
            return f"{value:.1f}%" + (" observed" if row.get("coverage") != "complete" else "")
        if value is None:
            return "—"
        return f"{value:,}" if type(value) is int else literal(value).capitalize()

    @staticmethod
    def details_text(row, *, private=False):
        fields = []
        for key in ("operation", "errno", "winerror", "outcome", "observed"):
            if row.get(key) is not None:
                fields.append(f"{key} {literal(row[key])}")
        details = row.get("details")
        if details and not private:
            if details in ("created", "modified", "accessed", "changed") and row.get(details) is not None:
                fields.append(f"{details.capitalize()} {table_time(row[details])} (local)")
            else:
                fields.append(literal(details))
        return " · ".join(fields) or "—"

    def selected_rows(self):
        rows = []
        for item in self.tree.selectedItems():
            index = item.data(0, Qt.ItemDataRole.UserRole)
            if index is not None and 0 <= index < len(self.visible_rows):
                rows.append(self.visible_rows[index])
        return rows

    def update_controls(self):
        w = self.window
        busy = bool(w.job or w.exporter)
        allowed = w.policy.aggregates and w.policy.identifiers and w.policy.file_findings
        self.start_button.setEnabled(not busy and allowed)
        self.workspace_button.setVisible(w.policy.inventory)
        for control in (self.view, self.filter, self.percent, self.strict, self.column_button):
            control.setDisabled(w.exporter is not None)
        self.previous.setEnabled(w.exporter is None and self.offset > 0)
        total = self._counts.get((self.mode, self.view.currentData(), self.predicate()), 0)
        self.next.setEnabled(w.exporter is None and self.offset + PAGE < total)
        self.tree.header().setSectionsClickable(w.exporter is None)
        self.start_button.setToolTip(
            "Search the source using metadata only." if allowed else "Search is restricted by the active policy."
        )
        named = w.named_display()
        self.name.setEchoMode(W.QLineEdit.EchoMode.Normal if named else W.QLineEdit.EchoMode.Password)
        if self._named is not None and self._named != named:
            self._named = named
            self.update_inputs()
            self.render()
        self._named = named
        self.export_button.setEnabled(bool(self.store and allowed and not busy))
        self.report_button.setEnabled(bool(self.store and allowed and not busy))
        self.copy_button.setEnabled(bool(
            self.store and allowed and self.selected_rows() and (not named or w.named_report())
        ))

    def render(self):
        if self.window.exporter is not None:
            return
        view = self.view.currentData()
        fields = self.columns[self.view_category()]
        names = self.column_names()
        predicate = self.predicate()
        rows = []
        count = 0
        if self.store:
            cache_key = self.mode, view, predicate
            if cache_key not in self._counts:
                self._counts[cache_key] = self.store.count(mode=self.mode, view=view, filter=predicate)
            count = self._counts[cache_key]
            rows = list(self.store.rows(
                mode=self.mode, view=view, sort=self.sort, descending=self.descending,
                offset=self.offset, limit=PAGE, filter=predicate,
            ))
        self.visible_rows = rows
        with C.QSignalBlocker(self.tree):
            self.tree.clear()
            self.tree.setColumnCount(len(fields))
            self.tree.setHeaderLabels([names[key] for key in fields])
            self.tree.setRootIsDecorated(view == "tree")
            header = self.tree.header()
            header.setSortIndicatorShown(self.sort in fields)
            if self.sort in fields:
                header.setSortIndicator(
                    fields.index(self.sort),
                    Qt.SortOrder.DescendingOrder if self.descending else Qt.SortOrder.AscendingOrder,
                )
            self.render_rows(rows, fields, view == "tree")
            for column, key in enumerate(fields):
                self.tree.resizeColumnToContents(column)
                width = self.tree.columnWidth(column)
                self.tree.setColumnWidth(column, max(260, min(width + 14, 415)) if not column else min(width + 12, 210))
        self.previous.setEnabled(self.offset > 0)
        self.next.setEnabled(self.offset + PAGE < count)
        self.page_label.setText(
            f"Page {self.offset // PAGE + 1} of {(count + PAGE - 1) // PAGE} · "
            f"{self.offset + 1:,}–{min(self.offset + PAGE, count):,} of {count:,}"
            if count else "0 rows"
        )
        if self.store:
            if self.mode not in self._totals:
                self._totals[self.mode] = self.store.totals(mode=self.mode)
            totals = self._totals[self.mode]
            mode = "Strict Search" if self.mode == "strict" else "Normal Search"
            resource = " · Resource limit reached" if self.store.limited else ""
            anomalies = f" · {totals['anomaly_count']:,} findings" if self.criteria.anomalies else ""
            self.note.setText(
                f"{mode} · {totals['match_count']:,} matches · {totals['listed_count']:,} listed · "
                f"{totals['unknown_count']:,} unknown · {self.result['coverage'].capitalize()} coverage"
                f"{anomalies}{resource}"
            )
            scope = literal(self.result["root"]) if self.window.named_display() else "Selected source"
            criteria = self.criteria.document()
            if not self.window.named_display():
                for key in ("name", "relative_path", "extensions"):
                    if criteria[key]:
                        criteria[key] = "Hidden"
            self.note.setToolTip(
                f"{scope} · {self.result['result_id']} · {self.result['ended']}\n"
                + literal(json.dumps(criteria, ensure_ascii=False))
            )
        else:
            self.note.setText("Select a source directory and start a search.")
            self.note.setToolTip("")
        self.update_controls()

    def predicate(self):
        value = self.filter.currentData()
        return self.percent.value() if value == "min_percent" else value

    def render_rows(self, rows, fields, tree):
        items = {}

        def place(path, item):
            if tree and path != ".":
                parent_path = path.rpartition("/")[0] or "."
                if parent_path not in items:
                    parent = W.QTreeWidgetItem([self.shown_path(parent_path, short=True)])
                    if "inclusion" in fields:
                        parent.setText(fields.index("inclusion"), "Path context")
                    parent.setFlags(parent.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                    place(parent_path, parent)
                    items[parent_path] = parent
                    if parent_path == ".":
                        parent.setExpanded(True)
                items[parent_path].addChild(item)
            else:
                self.tree.addTopLevelItem(item)

        for index, row in enumerate(rows):
            path = row["path"]
            item = items.get(path) if tree else None
            placeholder = item is not None
            if not placeholder:
                item = W.QTreeWidgetItem()
                place(path, item)
            for column, key in enumerate(fields):
                value = self.shown(row, key, tree=tree)
                item.setText(column, value)
                raw = row.get(key)
                if key == "path":
                    tip = self.shown_path(path)
                elif key in ("modified", "created", "accessed", "changed") and raw is not None:
                    tip = f"{value} · {raw:,} ns since Unix epoch (UTC)"
                else:
                    tip = value
                item.setToolTip(column, tip)
            if row.get("inclusion") != "path context":
                item.setData(0, Qt.ItemDataRole.UserRole, index)
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsSelectable)
            else:
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            if tree:
                items[path] = item
                if path == ".":
                    item.setExpanded(True)

    def copy_selected(self):
        if not self.copy_button.isEnabled():
            return
        keys = self.ordered_columns()
        names = self.column_names()
        output = io.StringIO()
        writer = csv.writer(output, delimiter="\t")
        writer.writerow([names[key] for key in keys])
        for row in self.selected_rows():
            writer.writerow(
                ["'" + value if value.startswith(("=", "+", "-", "@")) else value
                 for value in (self.shown(row, key) for key in keys)]
            )
        W.QApplication.clipboard().setText(output.getvalue())

    def report_options(self, *, direct=False, current=None):
        dialog = W.QDialog(self.window)
        dialog.setWindowTitle("Export search results" if direct else "Search report options")
        dialog.resize(500, 485)
        form = W.QFormLayout(dialog)
        content = choices(CONTENT)
        scope = choices(SCOPES)
        limit = number(1, 1_000_000, 25)
        descending = W.QCheckBox("Descending")
        sort = W.QComboBox()
        sort.setAccessibleName("Export order")
        columns = W.QListWidget()
        columns.setAccessibleName("Export columns")
        columns.setDragDropMode(W.QAbstractItemView.DragDropMode.InternalMove)
        columns.setDefaultDropAction(Qt.DropAction.MoveAction)
        options = current or {}
        content.setCurrentIndex(content.findData(options.get("content", "summary-and-results")))
        scope.setCurrentIndex(scope.findData(options.get("scope", "mode")))
        descending.setChecked(options.get("descending", self.descending))
        limit.setValue(options.get("limit") or 25)
        fmt = choices(FORMATS)
        fmt.setCurrentIndex(fmt.findData("csv"))
        if direct:
            form.addRow("Format", fmt)
        form.addRow("Content", content)
        form.addRow("Result scope", scope)
        form.addRow("Top N", limit)
        form.addRow("Sort by", horizontal(sort, descending))
        form.addRow("Columns (drag to reorder)", columns)
        detail = label()
        detail.setWordWrap(True)
        form.addRow(detail)

        def display_columns(*_):
            selection = content.currentData()
            keys = (
                COLUMNS if selection in ("summary-and-results", "results", "hierarchical")
                else SUMMARY_COLUMNS if selection == "directory-summary"
                else ANOMALY_COLUMNS if selection == "anomalies"
                else {**COLUMNS, "errors": "Errors", "excluded": "Exclusions"} if selection == "exceptions"
                else {}
            )
            chosen = options.get("columns")
            if not chosen or not all(key in keys for key in chosen):
                chosen = [key for key in self.ordered_columns() if key in keys]
            if not chosen or any(key not in keys for key in chosen):
                chosen = list(keys)
            columns.clear()
            sort.clear()
            for key, title in keys.items():
                if selection != "exceptions" or key in COLUMNS:
                    sort.addItem(title, key)
            preferred = sort.findData(options.get("sort", self.sort))
            sort.setCurrentIndex(max(0, preferred))
            for key in dict.fromkeys((*chosen, *keys)):
                item = W.QListWidgetItem(keys[key])
                item.setData(Qt.ItemDataRole.UserRole, key)
                item.setCheckState(Qt.CheckState.Checked if key in chosen else Qt.CheckState.Unchecked)
                columns.addItem(item)
            columns.setEnabled(bool(keys))
            sort.setEnabled(bool(keys))
            descending.setEnabled(bool(keys))

        def display_scope(*_):
            top = scope.currentData() == "top"
            form.labelForField(limit).setVisible(top)
            limit.setVisible(top)
            detail.setText(
                "Human-readable profiles apply their documented row limits."
                if not direct or fmt.currentData() in ("pdf", "evidence")
                else "Current page and selection refer to the displayed Search rows."
                if scope.currentData() in ("page", "selected") else ""
            )
            detail.setVisible(bool(detail.text()))

        content.currentIndexChanged.connect(display_columns)
        scope.currentIndexChanged.connect(display_scope)
        fmt.currentIndexChanged.connect(display_scope)
        display_scope()
        display_columns()
        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if not dialog.exec():
            return None
        checked = tuple(
            columns.item(index).data(Qt.ItemDataRole.UserRole)
            for index in range(columns.count())
            if columns.item(index).checkState() == Qt.CheckState.Checked
        )
        selection = scope.currentData()
        selected = self.selected_rows() if selection == "selected" else self.visible_rows
        paths = tuple(dict.fromkeys(
            row["path"] for row in selected if row.get("inclusion") != "path context"
        )) if selection in ("selected", "page") else ()
        if selection in ("selected", "page") and not paths:
            self.window.notice("Select result rows for the chosen report scope.")
            return None
        return fmt.currentData(), {
            "mode": self.mode, "content": content.currentData(), "scope": selection,
            "columns": checked or None,
            "sort": sort.currentData() or "path", "descending": descending.isChecked(),
            "limit": limit.value() if selection == "top" else None,
            "selected": paths,
            "page": self.offset // PAGE if selection == "page" else 0,
            "page_size": PAGE,
            "selected_findings": tuple(
                row["finding_id"] for row in selected if row.get("finding_id") is not None
            ) if paths and content.currentData() == "anomalies" and self.view.currentData() == "anomalies" else (),
        }

    def default_report_options(self):
        return {
            "mode": self.mode, "content": "summary-and-results", "scope": "mode",
            "sort": self.sort if self.sort in COLUMNS else "path",
            "descending": self.descending,
        }

    def use_in_reports(self):
        w = self.window
        if not self.store or w.job or w.exporter:
            return
        self.report_settings = self.default_report_options()
        w.report_content.setCurrentIndex(w.report_content.findData("search"))
        w.tabs.setCurrentIndex(w.reports_index)
        if w.fmt.currentText() not in FORMATS:
            w.fmt.setCurrentText("pdf")
        w.update_export_preview()

    def configure_report(self):
        if self.store:
            selection = self.report_options(current=self.report_settings)
            if selection:
                self.report_settings = selection[1]
                self.window.update_export_preview()

    def report_preview(self):
        if not self.store:
            return "Run a search to select a search observation."
        options = self.report_settings or self.default_report_options()
        return "\n".join((
            self.note.text(),
            f"{CONTENT[options['content']]} · {SCOPES[options['scope']]}",
            f"Observation {self.result['result_id']} · {self.result['coverage']} coverage",
            f"Identifying labels: {'yes' if self.window.named_report() else 'no'}",
        ))

    def export(self):
        if not self.store or self.window.job or self.window.exporter:
            return
        selection = self.report_options(direct=True)
        if selection:
            fmt, options = selection
            self.publish(fmt, options)

    def publish(self, fmt, options, *, profile=None, all_profiles=False, as_new=False):
        from .search_export import export_search, search_report_selection

        w = self.window
        if not self.store or w.job or w.exporter:
            return
        if fmt not in FORMATS:
            w.notice("Choose a report or table format for Search.")
            return
        if all_profiles and fmt in ("csv.gz", "tsv.gz", "tsv"):
            w.notice("Choose Evidence bundle, PDF, HTML, JSON, CSV or XLSX for all profiles.")
            return
        result, store, policy = self.result, self.store, w.policy
        identified = w.named_report() and (all_profiles or profile != "performance")
        override = w.choose_folder(w.exp_path.text()) if as_new else None
        if as_new and override is None:
            return
        destination = w.destination(w.roots, identified, override)
        if destination is None:
            return
        preferences = w.settings.values.copy()
        try:
            if fmt != "evidence" and not all_profiles:
                destination = w.choose_name(
                    destination, result["root"],
                    "performance" if profile == "performance" else f"search-{profile}" if profile else "search",
                    "." + fmt, identified, datetime.now(timezone.utc), manual=as_new,
                )
                if destination is None:
                    return
        except (OSError, ValueError) as exc:
            w.notice(friendly_error(exc))
            return
        def operation(cancelled):
            if all_profiles:
                from .bundle import export_bundle

                selection = search_report_selection(result, store, policy, identified=identified, **options)
                path = export_bundle(
                    result, destination, policy=policy, preferences=preferences, identified=identified,
                    moment=datetime.now(timezone.utc), all_reports=True, fmt=fmt,
                    selection=selection, cancelled=cancelled,
                )
            else:
                path = export_search(
                    result, store, destination, policy, identified=identified, format=fmt,
                    profile=profile, preferences=preferences, cancelled=cancelled, **options,
                )
            if all_profiles or fmt == "evidence":
                return "bundle", path, json.loads(Path(path).read_bytes())
            return path

        w.begin_export([("Search results", operation)])
