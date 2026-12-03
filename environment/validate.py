"""Check the environment's desktop and report capabilities independently of the application."""

import importlib
import io
import os
import sys
import sysconfig
import tempfile


def main():
    print(f"Python {sys.version.split()[0]} at {sys.executable}")
    if sys.version_info[:2] != (3, 14) or sysconfig.get_config_var("Py_GIL_DISABLED"):
        print("FAIL  Expected standard Python 3.14.")
        return 1
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    modules = {}
    with tempfile.TemporaryDirectory(prefix="diranalyser-validation-") as work:
        os.environ["MPLCONFIGDIR"] = work
        os.environ["MPLBACKEND"] = "Agg"
        for name in (
            "PySide6.QtWidgets", "matplotlib.figure", "plotly.offline",
            "reportlab.pdfgen.canvas", "jinja2", "openpyxl",
        ):
            try:
                modules[name] = importlib.import_module(name)
            except ModuleNotFoundError as exc:
                print(f"FAIL  {name}: missing {exc.name}")
            except (ImportError, OSError) as exc:
                print(f"FAIL  {name}: {type(exc).__name__}: {exc}")
            else:
                print(f"PASS  {name}")
        if len(modules) != 6:
            return 1
        app = modules["PySide6.QtWidgets"].QApplication([])
        window = modules["PySide6.QtWidgets"].QLabel("Diranalyser environment validation")
        window.show()
        app.processEvents()
        window.close()
        pdf = io.BytesIO()
        canvas = modules["reportlab.pdfgen.canvas"].Canvas(pdf)
        canvas.drawString(36, 36, "Diranalyser environment validation")
        canvas.save()
        png = io.BytesIO()
        figure = modules["matplotlib.figure"].Figure(figsize=(2, 1))
        figure.add_subplot().bar(["Synthetic"], [1])
        figure.savefig(png, format="png")
        workbook = modules["openpyxl"].Workbook()
        workbook.active.append(["Synthetic", 1])
        xlsx = io.BytesIO()
        workbook.save(xlsx)
        if not (pdf.getvalue().startswith(b"%PDF-") and png.getvalue().startswith(b"\x89PNG")
                and xlsx.getvalue().startswith(b"PK")):
            print("FAIL  Output signature mismatch.")
            return 1
    print("PASS  Offscreen Qt, PDF, PNG and XLSX")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
