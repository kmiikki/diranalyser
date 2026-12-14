"""Desktop controls and paged grouped display for Duplicates & Similarity."""

from dataclasses import asdict, replace
from datetime import datetime, timezone
from functools import partial
from itertools import islice
from pathlib import Path

from .comparison import Criteria, INDICATORS, MAX_RECORDS, MAX_SELECTION, TITLE, difference_rows
from .comparison_export import TYPES, export_comparison, summary
from .gui import C, Qt, W, button, combo, label
from .model import source_path
from .output import filename, report_extension
from .policy import literal

PAGE = 50
DETAIL_PAGE = 100
HEADINGS = ("Group / path", "Members", "Similarity", "Differing files", "Verification")
DISPLAY = Qt.ItemDataRole.DisplayRole


class GroupModel(C.QAbstractItemModel):
    def __init__(self):
        super().__init__()
        self.groups = []
        self.aliases = {}
        self.offset = 0
        self.root = None
        self.basis = "count"
        self.kind = "files"

    def update(self, observation, comparison, named, offset):
        self.beginResetModel()
        self.groups = comparison["matches"][offset:offset + PAGE] if comparison else []
        self.offset = offset
        self.aliases = {}
        self.root = observation["root"] if named and observation else None
        if comparison:
            self.basis = comparison["criteria"]["basis"]
            self.kind = comparison["criteria"]["kind"]
            if not named:
                for item in comparison["matches"]:
                    for member in item["members"]:
                        self.aliases.setdefault(member, len(self.aliases) + 1)
        self.endResetModel()

    def index(self, row, column, parent=C.QModelIndex()):
        if not self.hasIndex(row, column, parent):
            return C.QModelIndex()
        return self.createIndex(row, column, parent.row() + 1 if parent.isValid() else 0)

    def parent(self, index):
        return self.createIndex(index.internalId() - 1, 0, 0) if index.internalId() else C.QModelIndex()

    def rowCount(self, parent=C.QModelIndex()):
        if not parent.isValid():
            return len(self.groups)
        if parent.column() == 0 and not parent.internalId():
            return len(self.groups[parent.row()]["members"])
        return 0

    def columnCount(self, parent=C.QModelIndex()):
        return len(HEADINGS)

    def headerData(self, section, orientation, role=DISPLAY):
        if role == DISPLAY and orientation == Qt.Orientation.Horizontal:
            return HEADINGS[section]
        return None

    def path(self, member):
        if self.root is not None:
            return literal(Path(self.root, member))
        kind = "File" if self.kind == "files" else "Directory"
        return f"{kind} {self.aliases[member]}"

    def data(self, index, role=DISPLAY):
        if role not in (DISPLAY, Qt.ItemDataRole.ToolTipRole) or not index.isValid():
            return None
        column = index.column()
        if index.internalId():
            if column == 0:
                return self.path(self.groups[index.internalId() - 1]["members"][index.row()])
            return None
        item = self.groups[index.row()]
        score = item.get(self.basis)
        values = (
            f"{self.offset + index.row() + 1}  {TYPES[item['type']]}",
            str(len(item["members"])),
            f"{100 * score[0] / score[1]:.2f}%" if score else
            "100%" if item["type"] == "exact" and self.kind == "directories" else "",
            str(item["differences"]) if "differences" in item else "",
            item["verification"],
        )
        return values[column]


class ComparisonTab(W.QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.observation = self.comparison = None
        self.offset = 0
        self.branch_root = None
        self.branches = ()
        self.detail_offset = 0
        layout = W.QVBoxLayout(self)
        top = W.QHBoxLayout()
        self.kind = combo(["Files", "Directories"])
        self.scope = W.QComboBox()
        for title, key in (("Normal analysis", "normal"), ("First-level directories", "first-level"),
                           ("Selected branches", "selected")):
            self.scope.addItem(title, key)
        top.addWidget(label("Compare"))
        top.addWidget(self.kind)
        top.addWidget(label("Scope"))
        top.addWidget(self.scope)
        self.branch_button = button("Branches…", self.choose_branches)
        top.addWidget(self.branch_button)
        self.branch_count = label("")
        top.addWidget(self.branch_count)
        top.addStretch()
        self.analyse_button = button("Analyse comparison", lambda: self.start(), True)
        top.addWidget(self.analyse_button)
        layout.addLayout(top)
        controls = W.QHBoxLayout()
        self.indicators = {}
        for key, title in INDICATORS.items():
            check = W.QCheckBox(title)
            self.indicators[key] = check
            controls.addWidget(check)
        self.strict = W.QCheckBox("Strict")
        controls.addWidget(self.strict)
        self.mode = label("")
        controls.addWidget(self.mode)
        controls.addStretch()
        layout.addLayout(controls)
        self.directory_controls = W.QWidget()
        directory = W.QGridLayout(self.directory_controls)
        directory.setContentsMargins(0, 0, 0, 0)
        self.minimum_on = W.QCheckBox("Minimum similarity")
        self.minimum_on.setChecked(True)
        self.minimum = self.number(1, 100, 90, "%")
        self.basis = combo(["File count", "Logical bytes"])
        self.maximum_on = W.QCheckBox("Limit differing files")
        self.maximum = self.number(0, MAX_RECORDS, 1)
        self.minimum_files = self.number(1, MAX_RECORDS, 1)
        self.empty = W.QCheckBox("Include empty directories")
        self.thresholds = (self.minimum_on, self.minimum, self.basis, self.maximum_on, self.maximum)
        for column, widget in enumerate(self.thresholds):
            directory.addWidget(widget, 0, column)
        directory.addWidget(label("Minimum files per directory"), 1, 0)
        directory.addWidget(self.minimum_files, 1, 1)
        directory.addWidget(self.empty, 1, 2, 1, 2)
        directory.setColumnStretch(5, 1)
        layout.addWidget(self.directory_controls)
        self.note = label("Select Analyse comparison to collect comparison evidence.")
        self.note.setWordWrap(True)
        layout.addWidget(self.note)
        self.tree = W.QTreeView()
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.model = GroupModel()
        self.tree.setModel(self.model)
        self.tree.header().setSectionResizeMode(0, W.QHeaderView.ResizeMode.Stretch)
        for column in range(1, len(HEADINGS)):
            self.tree.header().setSectionResizeMode(column, W.QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.tree, 1)
        actions = W.QHBoxLayout()
        self.prev = button("Previous", lambda: self.page(-PAGE))
        self.next = button("Next", lambda: self.page(PAGE))
        self.page_label = label("")
        self.verify_button = button("Verify selected match", self.verify)
        self.export_kind = combo(["CSV", "PDF"])
        self.export_details = W.QCheckBox("Include differences")
        self.export_button = button("Export results…", self.export)
        self.report_button = button("Use in Reports", self.use_in_reports)
        for widget in (self.prev, self.next, self.page_label, self.verify_button):
            actions.addWidget(widget)
        actions.addStretch()
        for widget in (self.export_kind, self.export_details, self.export_button, self.report_button):
            actions.addWidget(widget)
        layout.addLayout(actions)
        self.detail_toggle = W.QToolButton()
        self.detail_toggle.setText("Difference details")
        self.detail_toggle.setCheckable(True)
        self.detail_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        layout.addWidget(self.detail_toggle, 0, Qt.AlignmentFlag.AlignLeft)
        self.detail_panel = W.QWidget()
        detail = W.QVBoxLayout(self.detail_panel)
        detail.setContentsMargins(0, 0, 0, 0)
        detail_actions = W.QHBoxLayout()
        self.detail_member = self.number(2, 2, 2)
        self.detail_member.setPrefix("Compare with member ")
        self.detail_prev = button("Previous differences", lambda: self.detail_page(-DETAIL_PAGE))
        self.detail_next = button("Next differences", lambda: self.detail_page(DETAIL_PAGE))
        for widget in (self.detail_member, self.detail_prev, self.detail_next):
            detail_actions.addWidget(widget)
        detail_actions.addStretch()
        detail.addLayout(detail_actions)
        self.details = W.QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumHeight(105)
        detail.addWidget(self.details)
        layout.addWidget(self.detail_panel)
        self.detail_panel.hide()
        self.detail_toggle.setArrowType(Qt.ArrowType.RightArrow)
        self.detail_toggle.toggled.connect(self.toggle_details)
        self.detail_member.valueChanged.connect(self.member_changed)
        self.tree.selectionModel().currentChanged.connect(self.selection_changed)
        self.kind.currentIndexChanged.connect(self.defaults)
        self.scope.currentIndexChanged.connect(self.update_controls)
        for field in (self.minimum_on, self.maximum_on, self.strict, self.indicators["sha256"]):
            field.toggled.connect(self.update_controls)
        self.defaults()

    @staticmethod
    def number(low, high, value, suffix=""):
        spin = W.QSpinBox()
        spin.setRange(low, high)
        spin.setValue(value)
        spin.setSuffix(suffix)
        return spin

    def defaults(self, *_):
        keys = ("size", "path") if self.kind.currentIndex() else ("name", "size")
        for key, check in self.indicators.items():
            if key != "sha256":
                check.setChecked(key in keys)
        self.update_controls()

    def update_controls(self, *_):
        w = self.window
        busy = bool(w.job or w.exporter)
        directories = bool(self.kind.currentIndex())
        self.directory_controls.setVisible(directories)
        threshold, maximum = not self.strict.isChecked(), self.maximum_on.isChecked()
        for widget in self.thresholds:
            widget.setEnabled(threshold)
        self.minimum.setEnabled(threshold and self.minimum_on.isChecked())
        self.maximum.setEnabled(threshold and maximum)
        chosen = self.scope.currentData() == "selected"
        self.branch_button.setVisible(chosen)
        self.branch_count.setVisible(chosen)
        self.branch_button.setEnabled(not busy and w.session is not None and w.named_display())
        self.branch_count.setText(f"{len(self.branches)} selected")
        from .comparison_hash import supported

        policy = w.policy
        hash_allowed = policy.content_reads and supported()
        self.indicators["sha256"].setEnabled(hash_allowed)
        hash_tip = "Request candidate content reads. The worker checks source capabilities before reading."
        if not hash_allowed:
            self.indicators["sha256"].setChecked(False)
            hash_tip = ("Content verification is restricted by policy." if not policy.content_reads else
                        "Content verification is unavailable on this platform.")
        elif self.comparison and self.comparison.get("hash_supported") is False:
            hash_tip = self.comparison.get("hash_limitation") or hash_tip
        self.indicators["sha256"].setToolTip(hash_tip)
        mode = "Content verification" if self.indicators["sha256"].isChecked() else "Fast mode · metadata only"
        if not hash_allowed:
            mode += " · SHA-256 restricted by policy" if not policy.content_reads else " · SHA-256 unavailable"
        self.mode.setText(mode)
        self.analyse_button.setEnabled(not busy and policy.aggregates and policy.identifiers
                                       and policy.file_findings)
        total = len(self.comparison["matches"]) if self.comparison else 0
        self.prev.setEnabled(self.offset > 0)
        self.next.setEnabled(self.offset + PAGE < total)
        self.page_label.setText(
            f"{self.offset + 1}–{min(self.offset + PAGE, total)} of {total}" if total else "0 results"
        )
        item = self.selected()
        self.verify_button.setEnabled(bool(
            not busy and hash_allowed and item and self.observation["status"] == "completed"
            and not self.comparison["verification_interval"] and w.named_display()
            and item["type"] in ("exact", "similar")
        ))
        self.export_button.setEnabled(not busy and self.comparison is not None)
        self.export_button.setText("Export partial results…" if
                                   self.comparison and not self.comparison["coverage"]["complete"]
                                   else "Export results…")
        self.export_details.setEnabled(bool(self.comparison and self.model.kind == "directories"))
        self.report_button.setEnabled(not busy and self.comparison is not None)

    def choose_branches(self):
        w = self.window
        if not w.session:
            return
        observation = w.session.report_result(w.current)
        if not observation:
            w.notice("Collect the active directory before selecting observed branches.")
            return
        choices = {row["path"]: literal(row["path"]) for row in observation["nodes"] if row["path"] != "."}
        selected = w.checkbox_choices("Observed directory branches", choices,
                                      self.branches)
        if selected is None or not w.named_display():
            return
        paths = tuple(selected)
        try:
            if len(paths) > MAX_SELECTION:
                raise ValueError(f"Select up to {MAX_SELECTION} directory branches")
            Criteria.parse({"scope": "selected", "branches": paths})
        except ValueError as exc:
            w.notice(exc)
            return
        self.branch_root, self.branches = observation["root"], paths
        self.update_controls()

    def criteria(self):
        scope = self.scope.currentData()
        return Criteria.parse(dict(
            kind="directories" if self.kind.currentIndex() else "files", scope=scope,
            indicators=tuple(k for k, check in self.indicators.items() if check.isChecked()),
            strict=self.strict.isChecked(),
            minimum=self.minimum.value() if self.minimum_on.isChecked() else None,
            maximum=self.maximum.value() if self.maximum_on.isChecked() else None,
            basis="bytes" if self.basis.currentIndex() else "count",
            minimum_files=self.minimum_files.value(), empty=self.empty.isChecked(),
            branches=self.branches if scope == "selected" else (),
        ))

    def start(self, selection=None, *, fresh=False):
        w = self.window
        if w.job or w.exporter:
            return
        try:
            if selection is None:
                criteria = self.criteria()
            else:
                criteria = Criteria.parse(self.comparison["criteria"])
                criteria = replace(criteria, indicators=(*criteria.indicators, "sha256"))
            criteria.authorize(w.policy)
            if not w.address.text().strip():
                raise ValueError("Select a source directory")
            if not w.session or source_path(w.address.text()) != w.session.base.root:
                if criteria.scope == "selected":
                    raise ValueError("Select branches in the active source first")
                w.start_root(comparison=asdict(criteria))
                return
            current = w.session.report_result(w.current)
            if criteria.scope == "selected" and (current is None or self.branch_root != current["root"]):
                raise ValueError("Select branches in the active source first")
            options = w.collection_options()["options"]
            opts = {**options, "comparison": asdict(criteria)}
            if (not fresh and current and "comparison" in current["extensions"] and current["status"] == "completed"
                    and "stale" not in current.get("freshness", ())
                    and not current["extensions"]["comparison"]["evidence"]["limited"]):
                request = w.session.request_for(w.current, options=opts, sink=None)
                w.run(request, replay=(current, selection))
            elif selection is None:
                w.refresh(options=opts)
            else:
                raise ValueError("The selected evidence is unavailable")
        except (ValueError, OSError) as exc:
            w.attempt_failed(exc)

    def refresh(self):
        w = self.window
        observation = w.session.report_result(w.current) if w.session and w.policy.identifiers else None
        comparison = observation["extensions"].get("comparison") if observation else None
        named = w.named_display()
        if observation is self.observation and comparison is self.comparison and (
            bool(self.model.root) == named or not comparison
        ):
            self.update_controls()
            return
        self.observation, self.comparison = observation, comparison
        if self.branch_root and (observation is None or self.branch_root != observation["root"]):
            self.branch_root, self.branches = None, ()
        self.offset = 0
        self.render()

    def render(self):
        self.model.update(self.observation, self.comparison, self.window.named_display(), self.offset)
        if self.comparison:
            text = summary(self.comparison)
            settings = Criteria.parse(self.comparison["criteria"]).description()
            scope = literal(self.observation["root"]) if self.window.named_display() else "Selected scope"
            exclusions = sum(self.observation.get("exclusions", {}).values())
            errors = self.observation["errors"]
            self.note.setText(settings + "\n" + text + f" · {errors:,} errors · {exclusions:,} exclusions\n" + scope)
        else:
            self.note.setText("Select Analyse comparison to collect comparison evidence.")
        self.update_controls()
        self.render_details()

    def selected(self):
        index = self.tree.currentIndex()
        if not index.isValid():
            return None
        row = index.internalId() - 1 if index.internalId() else index.row()
        return self.model.groups[row] if row < len(self.model.groups) else None

    def selection_changed(self, current, previous):
        self.detail_offset = 0
        item = self.selected()
        with C.QSignalBlocker(self.detail_member):
            self.detail_member.setMaximum(max(2, len(item["members"])) if item else 2)
            self.detail_member.setValue(2)
            if current.isValid() and current.internalId():
                self.detail_member.setValue(max(2, current.row() + 1))
        self.update_controls()
        self.render_details()

    def toggle_details(self, on):
        self.detail_panel.setVisible(on)
        self.detail_toggle.setArrowType(Qt.ArrowType.DownArrow if on else Qt.ArrowType.RightArrow)
        self.render_details()

    def member_changed(self, *_):
        self.detail_offset = 0
        self.render_details()

    def render_details(self):
        if not self.detail_toggle.isChecked():
            return
        item = self.selected()
        self.detail_member.setVisible(bool(item and self.model.kind == "directories"
                                           and len(item["members"]) > 2))
        self.detail_prev.setEnabled(False)
        self.detail_next.setEnabled(False)
        if not item:
            self.details.setPlainText("Select a group or pair.")
            return
        if self.model.kind == "files":
            variants = ", ".join(INDICATORS[key] for key in item.get("variants", ()))
            text = item["verification"]
            if variants:
                text += "\nDiffering observed metadata: " + variants
            if item.get("known_aliases"):
                text += f"\nKnown alias occurrences: {item['known_aliases']}"
            self.details.setPlainText(text)
            return
        members = item["members"]
        pair = dict(item, members=[members[0], members[self.detail_member.value() - 1]])
        start = self.detail_offset
        rows = list(islice(difference_rows(self.comparison, pair), start, start + DETAIL_PAGE + 1))
        self.detail_prev.setEnabled(start > 0)
        self.detail_next.setEnabled(len(rows) > DETAIL_PAGE)
        named = self.window.named_display()
        lines = [" ↔ ".join(self.model.path(path) for path in pair["members"])]
        for kind, a, b, fields in rows[:DETAIL_PAGE]:
            if named:
                text = " → ".join(literal(path) if path is not None else "—" for path in (a, b))
            else:
                text = "Redacted path"
            lines.append(f"{kind} · {text}" + (f" · {fields}" if fields else ""))
        self.details.setPlainText("\n".join(lines if rows else [*lines, "No differences under the selected criteria."]))

    def detail_page(self, delta):
        self.detail_offset = max(0, self.detail_offset + delta)
        self.render_details()

    def page(self, delta):
        self.offset = max(0, self.offset + delta)
        self.render()

    def verify(self, *_):
        item = self.selected()
        if item and self.verify_button.isEnabled():
            self.start(item["members"])

    def export(self, *_):
        w = self.window
        result, comparison = self.observation, self.comparison
        if comparison is None or w.job or w.exporter:
            return
        policy, named = w.policy, w.named_report()
        directory = w.destination(w.roots, named)
        if directory is None:
            return
        fmt = self.export_kind.currentText().lower()
        complete = comparison["coverage"]["complete"]
        path = filename(directory, result["root"], "comparison" if complete else "comparison-partial",
                        report_extension(fmt), w.settings.values, named, datetime.now(timezone.utc))
        operation = partial(export_comparison, result, path, policy, identified=named, format=fmt,
                            complete=complete, include_details=self.export_details.isChecked())
        w.begin_export([(TITLE, lambda cancelled: operation(cancelled=cancelled))])

    def use_in_reports(self, *_):
        w = self.window
        w.report_content.setCurrentIndex(w.report_content.findData("comparison"))
        w.tabs.setCurrentIndex(w.reports_index)
        w.update_export_preview()
