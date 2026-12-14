"""Desktop controls for explicit export and observation diagnostics."""

from datetime import datetime, timezone
from pathlib import Path
import json

from .findings import LIFECYCLE_DEFAULT, LIFECYCLE_FIELDS, LIFECYCLE_MODES, scoped_storage
from .output import filename, report_extension
from .policy import literal
from .report_renderer import count_label, local_time


class ObservationActions:
    def selected_result(self):
        if not self.session:
            return None
        result = self.session.report_result(self.current)
        if result is None and self.find_view.currentText() in LIFECYCLE_MODES:
            return scoped_storage(self.session, self.current)
        return result

    @staticmethod
    def snapshot_session(session):
        from copy import copy

        # Observations are immutable. Copy only bounded cache indexes and UI navigation state.
        snapshot = copy(session)
        for key, value in vars(session).items():
            if isinstance(value, (dict, set)):
                setattr(snapshot, key, value.copy())
        return snapshot

    def show_previous(self):
        from .gui import W

        result = self.previous_observation
        if result is None:
            return
        scope = literal(result["root"]) if self.named_display() else "Selected scope"
        summary = result["summary"]
        from .cli import size

        decision = W.QMessageBox.question(
            self,
            "Other observation",
            f"{scope}\n{result['result_id']} · revision {result['revision']}\n"
            f"{local_time(result['started'])} – {local_time(result['ended'])}\n"
            f"{result['status']} · {result['coverage']} · {count_label(result['errors'], 'error')}\n"
            f"Observed logical size: {size(summary['logical_bytes'], self.unit.currentText())}\n"
            f"Regular files: {summary['files'] if summary['files'] is not None else 'N/A'}\n"
            f"Descendant directories: {summary['directories'] if summary['directories'] is not None else 'N/A'}\n\nDisplay this observation?",
            W.QMessageBox.StandardButton.Yes | W.QMessageBox.StandardButton.No,
            W.QMessageBox.StandardButton.No,
        )
        if (
            decision == W.QMessageBox.StandardButton.Yes
            and self.alternate_view
            and not self.job
            and not self.exporter
        ):
            current_view = (self.session, self.current, self.last)
            self.session, self.current, self.last = self.alternate_view
            self.alternate_view = current_view
            self.previous_observation = current_view[-1]
            self.history.clear()
            self.forward.clear()
            self.inspection_cache = None
            self.retained_listing = self.retained_inventory = None
            self.address.setText(self.session.base.root)
            self.redraw()
            self.notice("Displaying the selected observation · " + self.last["result_id"])

    def error_details(self):
        from .gui import W, button

        dialog = W.QDialog(self)
        dialog.setWindowTitle("Error details")
        dialog.resize(780, 475)
        layout = W.QVBoxLayout(dialog)
        observations = W.QComboBox()
        records = []
        selected = self.selected_result()
        for title, record in (("Latest attempt", self.last_attempt), ("Selected observation", selected)):
            if record and not any(existing is record for existing in records):
                records.append(record)
                observations.addItem(title)
        layout.addWidget(observations)
        detail = W.QPlainTextEdit()
        detail.setReadOnly(True)
        layout.addWidget(detail)

        def render(index):
            if index < 0:
                return
            record = records[index]
            names = self.named_display() and self.policy.file_findings
            scope = literal(record.get("root", "")) if self.named_display() else "Selected scope"
            lines = [
                scope,
                f"{record.get('result_id', 'No observation ID')} · {record['status']} · {record['coverage']}",
                f"{count_label(record.get('errors'), 'error')} · {count_label(record.get('diagnostics_omitted', 0), 'sample')} omitted",
            ]
            if record.get("failure"):
                lines.append(literal(record["failure"]) if names else "Worker or request failure.")
            if record.get("reasons"):
                lines.append("Reason counts: " + json.dumps(record["reasons"], sort_keys=True))
            for event in record.get("diagnostics", []):
                fields = (
                    "object_type",
                    "operation",
                    "exception",
                    "errno",
                    "winerror",
                    "classification",
                    "timestamp",
                    "elapsed_seconds",
                    "files",
                    "directories",
                    "logical_bytes",
                    "attempt",
                    "outcome",
                )
                if names:
                    fields = ("name", "relative_path", "source", *fields, "message")
                lines.append(
                    "\n"
                    + "\n".join(
                        f"{key}: {literal(event[key])}" for key in fields if event.get(key) is not None
                    )
                )
            detail.setPlainText("\n".join(lines))

        observations.currentIndexChanged.connect(render)
        render(0 if records else -1)
        copy = button("Copy details", lambda: W.QApplication.clipboard().setText(detail.toPlainText()))
        copy.setEnabled(not self.named_display() or self.policy.identified_reports)
        layout.addWidget(copy)
        layout.addWidget(button("Close", dialog.accept))
        dialog.exec()

    def select_lifecycle_columns(self):
        columns = self.checkbox_choices(
            "Lifecycle columns",
            LIFECYCLE_FIELDS,
            self.lifecycle_fields or LIFECYCLE_DEFAULT,
            required={"path"},
        )
        if columns:
            self.lifecycle_fields = tuple(columns)
            self.show_findings()

    def checkbox_choices(self, title, labels, selected, required=()):
        from .gui import W

        dialog = W.QDialog(self)
        dialog.setWindowTitle(title)
        layout = W.QVBoxLayout(dialog)
        scroll = W.QScrollArea()
        scroll.setWidgetResizable(True)
        widget = W.QWidget()
        grid = W.QGridLayout(widget)
        checks = {}
        for i, (key, text) in enumerate(labels.items()):
            check = W.QCheckBox(text)
            check.setChecked(key in selected or key in required)
            check.setEnabled(key not in required)
            grid.addWidget(check, i // 2, i % 2)
            checks[key] = check
        scroll.setWidget(widget)
        layout.addWidget(scroll)
        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.resize(570, min(520, 160 + 24 * ((len(labels) + 1) // 2)))
        return [k for k, check in checks.items() if check.isChecked()] if dialog.exec() else None

    def reportable_modes(self, result=None):
        from .comparison import TITLE
        from .findings import DISTRIBUTIONS

        modes = [self.find_view.itemText(i) for i in range(self.find_view.count())]
        modes = [
            m
            for m in modes
            if m not in ("Technical JSON", "File listing", "Distributions", "Show all directories")
        ]
        if result is None:
            return [*modes, TITLE]
        ext = result.get("extensions", {})
        if "comparison" in ext:
            modes.append(TITLE)

        def available(mode):
            if mode == "Largest files":
                return result.get("features", {}).get("largest_files")
            if mode == "Inactivity":
                return result.get("features", {}).get("inactivity")
            if mode == "Permissions and identity":
                return bool(ext.get("permissions"))
            if mode.startswith("Longest"):
                return bool(ext.get("path_statistics"))
            if "compatibility" in mode.lower():
                return bool(ext.get("compatibility"))
            if mode in DISTRIBUTIONS and mode != "Storage distribution":
                return bool(result.get("histogram"))
            return True

        return [m for m in modes if available(m)]

    def select_report_sections(self):
        if self.report_content.currentData() == "search":
            self.search_tab.configure_report()
            return
        selected = self.checkbox_choices(
            "Report analyses", {n: n for n in self.reportable_modes()}, self.report_sections
        )
        if selected is not None:
            self.report_sections = set(selected)
            self.update_export_preview()

    def current_analysis_export(self):
        self.report_content.setCurrentIndex(self.report_content.findData("current"))
        self.tabs.setCurrentIndex(self.reports_index)
        self.update_export_preview()

    def report_names(self, result):
        mode = self.report_content.currentData()
        if mode == "comparison":
            from .comparison import TITLE

            return [TITLE]
        if mode == "current":
            return [self.find_view.currentText()]
        if mode == "selected":
            return [name for name in self.reportable_modes() if name in self.report_sections]
        return self.reportable_modes(result) if mode == "all" else []

    def finding_settings(self):
        mode = self.find_view.currentText()
        parts = [f"Size units: {self.unit.currentText()}"]
        if self.effective_find_order:
            heading, descending = self.effective_find_order
            parts.append(f"Sort: {heading} {'descending' if descending else 'ascending'}")
        if mode.startswith(("Largest", "Longest")):
            parts.append(f"Top {self.rank_limit.value()}")
        if not self.find_min.isHidden() and self.find_min.text():
            parts.append(f"Minimum: {self.find_min.text()} {self.min_unit.currentText()}")
        if mode.startswith("Longest"):
            parts.append(
                f"Minimum length {self.min_length.value()}, {self.path_basis.currentText()}, {self.path_unit.currentText()}"
            )
        if mode == "Permissions and identity":
            parts.extend(
                (
                    self.permission_view.currentText(),
                    self.permission_kind.currentText(),
                    self.permission_page_label.text(),
                )
            )
            if self.permission_filter.text():
                parts.append(
                    "Identity filter: " + literal(self.permission_filter.text())
                    if self.named_report()
                    else "Identity filter applied"
                )
        if not self.chart_scroll.isHidden():
            parts.append(f"Chart: {self.find_chart.chart_metric}, {self.find_chart.scale}")
        return " · ".join(parts)

    def report_selection_spec(self, result):
        """Freeze only the displayed, policy-authorized cells. Rendering never starts a scan."""
        from .gui import C
        from .reports import ROW_LIMIT
        from .comparison import TITLE
        from .comparison_export import report_section

        mode = self.report_content.currentData()
        spec = {"mode": mode, "scope": self.analysis_scope.currentData(), "sections": []}
        if mode == "comparison":
            compared = result.get("extensions", {}).get("comparison")
            scope = "first-level" if compared and compared["criteria"]["scope"] == "first-level" else "normal"
            spec.update(mode="current", scope=scope)
        if mode == "overview":
            return spec
        profile_limit = (
            max(ROW_LIMIT.values())
            if self.all_reports.isChecked()
            else ROW_LIMIT.get(self.exp_profile.currentData(), 0)
        )
        current = self.find_view.currentText()
        names = self.report_names(result)
        if not names:
            raise ValueError("Select at least one report analysis")
        if "Technical JSON" in names or "File listing" in names:
            raise ValueError(
                "Choose General overview for technical JSON or the separate file listing export"
            )
        old_context, old_order = self.find_context, self.find_order
        old_page, old_group, old_distribution = (
            self.permission_page, self.directory_group, self.dist_order.currentIndex(),
        )
        rerender = self.named_display() and not self.named_report()
        if rerender:
            self._export_pseudonymise = True
        changed = False
        with C.QSignalBlocker(self.find_view):
            try:
                # Only Current analysis carries the user's explicit sort and page.
                for name in names:
                    if name == TITLE:
                        if "comparison" in result.get("extensions", {}):
                            spec["sections"].append(report_section(
                                result, self.policy, self.named_report(), profile_limit
                            ))
                        elif mode == "comparison":
                            raise ValueError("Analyse this source in Duplicates & Similarity first")
                        continue
                    if mode != "current" or rerender:
                        self.find_view.setCurrentText(name)
                        if mode != "current":
                            self.find_context = None
                        self.show_findings()
                        changed = True
                    table = self.find_table
                    columns = [i for i in range(table.columnCount()) if not table.isColumnHidden(i)]
                    required = []
                    if name == "Permissions and identity":
                        gates = ("acl", "inventory", "file_findings")
                        if self.named_report() and not all(
                            getattr(self.policy, k) and result["policy"].get(k) for k in gates
                        ):
                            spec["sections"].append(
                                {
                                    "name": name,
                                    "columns": [],
                                    "rows": [],
                                    "available_rows": table.rowCount(),
                                    "note": "The export policy restricts identified native permission and principal details.",
                                    "settings": "",
                                    "result_id": result["result_id"],
                                    "revision": result["revision"],
                                    "identified": False,
                                    "requires": [],
                                }
                            )
                            continue
                        required = (
                            list(gates) if self.named_report() else ["acl"] if self.policy.acl else []
                        )
                        if self.policy.identity and self.named_report():
                            required.append("identity")
                        if self.named_report() and result.get("collection", {}).get("directory_service"):
                            required.append("enrichment")
                    if (
                        self.named_report()
                        and self.policy.file_findings
                        and (
                            name in ("Largest files", "File type")
                            or name.startswith("Longest")
                            or "compatibility" in name.lower()
                        )
                    ):
                        required.append("file_findings")
                    headings = [table.horizontalHeaderItem(i).text() for i in columns]
                    settings = self.finding_settings()
                    settings = settings.replace(" (local) ascending", " (UTC) ascending").replace(
                        " (local) descending", " (UTC) descending"
                    )
                    spec["sections"].append(
                        {
                            "name": name,
                            "columns": [title.replace(" (local)", " (UTC)") for title in headings],
                            "available_rows": len(self.find_evidence),
                            "rows": [
                                [row[i] for i in columns]
                                for row in self.find_evidence[:profile_limit]
                            ],
                            "note": self.analysis_note,
                            "settings": settings,
                            "result_id": result["result_id"],
                            "revision": result["revision"],
                            "identified": self.named_report(),
                            "requires": required,
                        }
                    )
                    if not self.chart_scroll.isHidden():
                        displayed = self.find_chart.measured_rows()
                        metric = self.find_chart.chart_metric
                        total = self.find_chart.chart_total(displayed) if metric.endswith("%") else None
                        points = []
                        for row in displayed[:profile_limit]:
                            value = self.find_chart.amount(row)
                            if metric.endswith("%"):
                                if not total:
                                    continue
                                value = 100 * value / total
                            points.append([row["label"], value])
                        spec["sections"][-1]["chart"] = {
                            "title": name,
                            "unit": "logical bytes" if metric == "Logical size" else metric,
                            "scale": self.find_chart.scale,
                            "size_system": self.unit.currentText(),
                            "available_points": len(displayed)
                            if total or not metric.endswith("%")
                            else 0,
                            "points": points,
                        }
            finally:
                self._export_pseudonymise = False
                if changed:
                    self.find_view.setCurrentText(current)
                    self.find_context, self.find_order = old_context, old_order
                    self.permission_page, self.directory_group = old_page, old_group
                    with C.QSignalBlocker(self.dist_order):
                        self.dist_order.setCurrentIndex(old_distribution)
                    self.show_findings()
        return spec

    def preview_sections(self):
        from .gui import W, button
        from .report_content import selection_preview

        result = self.selected_result()
        if not result:
            return
        try:
            selection = self.report_selection_spec(result)
        except ValueError as exc:
            self.notice(str(exc))
            return
        profiles = (
            ("executive", "standard", "technical", "performance")
            if self.all_reports.isChecked()
            else (self.exp_profile.currentData(),)
        )
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Report section preview")
        dialog.resize(780, 480)
        box = W.QVBoxLayout(dialog)
        details = W.QPlainTextEdit()
        details.setReadOnly(True)
        details.setPlainText(
            "\n\n".join(
                profile.title() + "\n" + selection_preview(result, selection, profile)
                for profile in profiles
            )
        )
        box.addWidget(details)
        box.addWidget(button("Close", dialog.accept))
        dialog.exec()

    def update_export_preview(self, *_):
        if not hasattr(self, "search_tab"):
            return
        mode, fmt, profile = (
            self.report_content.currentData(),
            self.fmt.currentText(),
            self.exp_profile.currentData(),
        )
        from .reports import PROFILE_DESCRIPTIONS
        from .gui import C

        self.profile_description.setText(PROFILE_DESCRIPTIONS[profile])
        self.choose_sections.setText("Search report options…" if mode == "search" else "Choose analyses…")
        self.choose_sections.setEnabled(mode == "selected" or mode == "search" and self.search_tab.store is not None)
        self.preflight.setVisible(mode != "search")
        self.search_preflight.setVisible(mode == "search")
        self.collect_report_statistics.setVisible(mode != "search")
        self.preview_report_sections.setVisible(mode != "search")
        extra_formats = ("tsv", "csv.gz", "tsv.gz")
        with C.QSignalBlocker(self.fmt):
            for kind in extra_formats:
                index = self.fmt.findText(kind)
                if mode == "search" and index < 0:
                    self.fmt.addItem(kind)
                elif mode != "search" and index >= 0:
                    self.fmt.removeItem(index)
            if mode != "search" and fmt in extra_formats:
                fmt = "pdf"
                self.fmt.setCurrentText(fmt)
        self.exp_button.setEnabled(
            not (self.job or self.exporter) and (
                self.search_tab.store is not None if mode == "search" else self.last is not None
            )
        )
        if mode == "search":
            self.report_chart.setEnabled(False)
            self.include_listing.setEnabled(False)
            result = self.search_tab.result
            if result:
                scope = literal(result["root"]) if self.named_report() else "Selected source"
                self.search_preflight.setText(
                    f"{scope} · {local_time(result['started'])} – {local_time(result['ended'])}"
                )
            else:
                self.search_preflight.setText("Run a search to select an observation.")
            self.export_preview.setPlainText(self.search_tab.report_preview())
            return

        result = self.selected_result()
        bundle = self.all_reports.isChecked() or fmt == "evidence"
        listing = bool(
            self.all_reports.isChecked()
            and result
            and result.get("listing_receipt")
            and self.policy.file_listing
            and self.named_report()
        )
        self.include_listing.setEnabled(listing)
        self.report_chart.setEnabled(fmt in ("chart-pdf", "png", "svg") and mode == "overview")
        if not result:
            self.export_preview.setPlainText("Select a sealed observation to preview this export.")
            return
        names = self.report_names(result)
        prefs = self.settings.values
        nested = bundle and prefs["bundle_subfolder"]
        planned = []
        now = datetime.now(timezone.utc)

        def planned_name(role, extension):
            if nested:
                return role + extension
            return filename(
                self.exp_path.text() or ".",
                result["root"],
                role,
                extension,
                prefs,
                self.named_report(),
                now,
                planned=True,
            ).name

        profiles = (
            ("executive", "standard", "technical", "performance")
            if self.all_reports.isChecked()
            else (profile,)
        )
        for code in profiles:
            formats = (["pdf", "json"] if code == "executive" else ["pdf"]) if bundle else []
            if fmt not in ("evidence", *formats):
                formats.append(fmt)
            for form in formats:
                role = "summary" if bundle and code == "executive" and form == "json" else code
                planned.append(
                    planned_name(
                        role + ("-chart" if bundle and form == "chart-pdf" else ""),
                        report_extension(form, prefs["delimiter"]),
                    )
                )
        if bundle:
            planned.append(planned_name("manifest", ".json"))
        if listing and self.include_listing.isChecked():
            receipt = Path(result["listing_receipt"]["path"])
            planned.append(
                planned_name(
                    "filelist",
                    "".join(receipt.suffixes[-2:]) if receipt.suffix == ".gz" else receipt.suffix,
                )
            )
        from .reports import ROW_LIMIT

        limits = ", ".join(f"{code}: {ROW_LIMIT.get(code, 'execution metrics')}" for code in profiles)
        scope = self.analysis_scope.currentText()
        if mode == "comparison":
            scope = "Comparison scope"
        lines = [
            f"{self.report_content.currentText()} · {scope} · {', '.join(names) or ('No analyses selected' if mode == 'selected' else 'Storage and coverage overview')}",
            f"{result['status']} · {result['coverage']} · revision {result['revision']} · {result['finality']}",
            f"Profiles: {', '.join(profiles)} · {fmt} · profile limits: {limits}",
            "Planned filenames (destination collisions may change names): " + ", ".join(planned),
            f"Identifying labels: {'yes' if self.named_report() and profiles != ('performance',) else 'no'} · "
            f"Full listing: {'yes' if listing and self.include_listing.isChecked() else 'no'} · Manifest: {'yes' if bundle else 'no'}",
        ]
        if mode == "current":
            count = self.find_table.rowCount()
            lines.append(
                "Rows per profile: "
                + ", ".join(
                    f"{p} {min(ROW_LIMIT[p], count)}/{count}" for p in profiles if p in ROW_LIMIT
                )
            )
            lines.append(self.finding_settings() + " · " + self.find_note.text())
        if mode == "comparison":
            from .comparison import Criteria
            from .comparison_export import summary

            compared = result.get("extensions", {}).get("comparison")
            if compared:
                lines.extend((Criteria.parse(compared["criteria"]).description(), summary(compared)))
            else:
                lines.append("Analyse this source in Duplicates & Similarity first.")
        if (
            "Permissions and identity" in names
            and self.named_report()
            and not all(
                getattr(self.policy, gate) and result["policy"].get(gate)
                for gate in ("acl", "inventory", "file_findings")
            )
        ):
            lines.append(
                "Identified native permission and principal details are restricted by the export policy."
            )
        if mode == "selected":
            missing = set(names) - set(self.reportable_modes(result))
            if missing:
                lines.append("Not collected: " + ", ".join(sorted(missing)))
        if result["detail"].get("nodes_omitted"):
            lines.append(f"{result['detail']['nodes_omitted']:,} directory summaries outside retention.")
        if mode != "overview" and (profile == "performance" or self.all_reports.isChecked()):
            lines.append(
                "Performance Summary covers execution metrics. Analytical sections apply to the other profiles."
            )
        if mode == "current" and self.find_view.currentText() in ("Technical JSON", "File listing"):
            lines.append(
                "This view has a separate export. Select General overview or another Findings analysis."
            )
        if fmt == "evidence" and profiles not in (
            ("executive",),
            ("executive", "standard", "technical", "performance"),
        ):
            lines.append("Evidence requires the Executive profile or all profiles.")
        if mode != "overview" and fmt in ("chart-pdf", "png", "svg"):
            lines.append(
                "Standalone charts require General overview. Choose a report or table format for these analyses."
            )
        self.export_preview.setPlainText("\n".join(lines))

    def directory_export(self):
        from .gui import W, button, combo, label
        from .ordering import analysis_order
        from .branch_export import (
            COLUMNS,
            DEFAULT_COLUMNS,
            DirectoryStage,
            export_directories,
            missing_directory_summaries,
        )

        if self.job or self.exporter or not self.session:
            return
        result = self.session.report_result(self.current) or scoped_storage(self.session, self.current)
        if not result:
            self.notice("Select an observed directory before exporting branch summaries.")
            return
        dialog = W.QDialog(self)
        dialog.setWindowTitle("Export all first-level directories")
        form = W.QFormLayout(dialog)
        source = literal(result["root"]) if self.named_display() else "Selected scope"
        form.addRow(label(f"{source} · {result['result_id']} · revision {result['revision']}"))
        mode = combo(["All first-level directories", "Filtered directories", "Top N directories"])
        form.addRow("Include", mode)
        fmt = combo(["csv", "pdf", "json", "xlsx"])
        form.addRow("Format", fmt)
        order = W.QComboBox()
        for key, title in COLUMNS.items():
            order.addItem(title, key)
        default, default_descending = analysis_order("Largest directories")
        if self.effective_find_order and self.analysis_scope.currentData() == "first-level":
            heading, descending_first = self.effective_find_order
            choices = {title: key for key, title in COLUMNS.items()}
            choices.update({"Directory": "name", "Logical size": "logical_bytes"})
            if heading in choices:
                default, default_descending = choices[heading], descending_first
        order.setCurrentIndex(order.findData(default))
        form.addRow("Sort by", order)
        descending = W.QCheckBox("Descending")
        descending.setChecked(default_descending)
        form.addRow("", descending)
        limit = W.QSpinBox()
        limit.setRange(1, 1000000)
        limit.setValue(self.rank_limit.value())
        form.addRow("Top N", limit)
        filters = {}
        for key, title in (
            ("minimum_bytes", "Minimum logical bytes"),
            ("maximum_bytes", "Maximum logical bytes"),
            ("min_age_days", "Minimum modification age (days)"),
            ("max_age_days", "Maximum modification age (days)"),
        ):
            field = W.QLineEdit()
            field.setPlaceholderText("Any")
            filters[key] = field
            form.addRow(title, field)

        def enable_filters():
            limit.setEnabled(mode.currentIndex() == 2)
            for field in filters.values():
                field.setEnabled(mode.currentIndex() > 0)

        mode.currentIndexChanged.connect(enable_filters)
        enable_filters()
        columns = list(DEFAULT_COLUMNS)

        def choose_columns():
            chosen = self.checkbox_choices(
                "Directory summary columns", COLUMNS, columns, required={"name"}
            )
            if chosen:
                columns[:] = chosen

        form.addRow("", button("Choose columns…", choose_columns))
        missing = missing_directory_summaries(result)
        note = label(
            f"This observation's retention limit omitted {count_label(missing, 'observed directory row')}. "
            "Export requires a separate scan with temporary local directory-summary staging."
            if missing
            else "One row per selected directory. This export uses the retained observation."
        )
        note.setWordWrap(True)
        form.addRow(note)
        if not result["summary"].get(
            "root_enumeration_complete", result["summary"].get("direct_complete", True)
        ):
            form.addRow(label("Root enumeration was incomplete. Additional directories may exist."))
        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(W.QDialogButtonBox.StandardButton.Ok).setText(
            "Collect and export…" if missing else "Export…"
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if not dialog.exec():
            return
        try:
            options = {}
            for key, field in filters.items():
                if field.isEnabled() and field.text().strip():
                    value = int(field.text()) if key.endswith("bytes") else float(field.text())
                    if not 0 <= value <= 2**63 - 1:
                        raise ValueError("Invalid filter")
                    options[key] = value
            named = self.named_report()
            directory = self.destination(self.roots, named)
            if directory is None:
                return
            extension = report_extension(fmt.currentText(), self.settings.values["delimiter"])
            path = self.choose_name(
                directory,
                result["root"],
                "first-level-directories",
                extension,
                named,
                datetime.now(timezone.utc),
            )
            if not path:
                return
            options.update(
                policy=self.policy,
                identified=named,
                columns=columns,
                format=fmt.currentText(),
                sort=order.currentData(),
                descending=descending.isChecked(),
                limit=limit.value(),
                mode=("all", "filtered", "top")[mode.currentIndex()],
                csv_options=self.settings.values.copy(),
            )
            if missing:
                # The dialog explicitly authorizes this separate traversal. Preserve its own
                # observation identity and never replace the user's selected assessment.
                request = self.snapshot_session(self.session).request_for(
                    self.current,
                    distribution=False,
                    acl=bool(
                        self.policy.acl
                        and named
                        and {"owner", "group"}.intersection({*columns, order.currentData()})
                    ),
                    identity=False,
                    directory_service=False,
                    options={},
                    sink=None,
                    traversal_depth=result["scope"]["traversal_depth"],
                    excludes=tuple(result["scope"]["excludes"]),
                )

                def write(check):
                    from .supervisor import ScanJob
                    import time

                    with DirectoryStage(
                        request,
                        path,
                        policy=self.policy,
                        identified=named,
                        columns=columns,
                        sort=options["sort"],
                        descending=options["descending"],
                    ) as stage:
                        job = ScanJob(request, branch_consumer=stage.add).start()
                        while (fresh := job.poll()) is None:
                            if check():
                                job.cancel()
                            time.sleep(0.03)
                        if check() or fresh["status"] != "completed":
                            raise InterruptedError()
                        return export_directories(fresh, path, staged=stage, cancelled=check, **options)
            else:
                write = lambda check: export_directories(result, path, cancelled=check, **options)
            self.begin_export([("Directory summary", write)])
        except (OSError, ValueError) as exc:
            self.notice(str(exc))
