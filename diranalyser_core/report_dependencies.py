"""Safe diagnostics for optional renderer imports."""

import re


OPERATIONS = {
    "pdf": ("PDF export", "reportlab"),
    "chart-pdf": ("PDF chart export", "matplotlib"),
    "png": ("PNG chart export", "matplotlib"),
    "svg": ("SVG chart export", "matplotlib"),
    "html": ("HTML report export", "jinja2"),
    "xlsx": ("Excel export", "openpyxl"),
}
LABELS = {"reportlab": "ReportLab", "pil": "Pillow", "jinja2": "Jinja2"}


def import_issue(error, fmt):
    module = getattr(error, "name", None) or OPERATIONS[fmt][1]
    if not re.fullmatch(r"[a-zA-Z0-9_.]+", module):
        module = OPERATIONS[fmt][1]
    state = "missing" if isinstance(error, ModuleNotFoundError) and "." not in module else "import"
    return state, module


class ReportDependencyError(RuntimeError):
    def __init__(self, fmt, state, module):
        operation = OPERATIONS[fmt][0]
        package = LABELS.get(module.lower(), module)
        reason = (
            f"{package} is not installed in the active Python environment."
            if state == "missing" else f"Importing {package} failed in the active Python environment."
        )
        super().__init__(f"{operation} is unavailable. {reason} Run python diranalyser.py doctor or export CSV or JSON.")
