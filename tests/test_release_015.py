"""Exercise the GUI's OS-name preference across independent portable launches."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


DRIVER = """
import errno
import os
import runpy
import sys
import time
import traceback
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, sys.argv[1])
from diranalyser_core import gui

app = gui.W.QApplication([])
install, mode, source = sys.argv[1:]
errors = []

def guard(action):
    def run():
        try:
            action()
        except Exception:
            errors.append(traceback.format_exc())
            modal = app.activeModalWidget()
            if modal is not None:
                modal.reject()
            else:
                app.exit(1)
    return run

def button(dialog, title):
    return next(b for b in dialog.findChildren(gui.W.QPushButton) if b.text() == title)

def drive():
    window = next(w for w in app.topLevelWidgets() if isinstance(w, gui.Window))
    actions = {a.text(): a for menu in window.menuBar().actions() for a in menu.menu().actions()}

    def scan(click):
        click()
        deadline = time.monotonic() + 12
        while window.job is not None:
            assert time.monotonic() < deadline, window.state_text.text()
            app.processEvents()
            time.sleep(0.005)
        assert window.last is not None, window.state_text.text()
        return window.last

    initial = scan(window.start.click)
    assert "permissions" not in initial["extensions"]
    assert not initial["features"]["identity"]
    window.tabs.setCurrentIndex(1)
    window.find_view.setCurrentText("Permissions and identity")

    def confirm_save():
        confirm = app.activeModalWidget()
        assert isinstance(confirm, gui.W.QMessageBox)
        confirm.button(gui.W.QMessageBox.StandardButton.Yes).click()

    if mode.startswith("save-"):
        assert window.os_identity.isChecked()
        window.os_identity.click()
        assert not window.os_identity.isChecked()
        if mode == "save-dialog":
            def save():
                dialog = app.activeModalWidget()
                assert dialog.windowTitle() == "Output and Reporting"
                # Answer the actual nested overwrite confirmation.
                timer = gui.C.QTimer(dialog)
                timer.setSingleShot(True)
                timer.timeout.connect(guard(confirm_save))
                timer.start(0)
                button(dialog, "Save Settings").click()
                assert not dialog.isVisible(), "Save Settings did not complete"
            gui.C.QTimer.singleShot(0, guard(save))
            actions["Output and Reporting…"].trigger()
        else:
            # Model a portable volume that rejects hard links before reporting
            # the existing settings filename. Filesystem writes remain real.
            with patch("diranalyser_core.settings.os.link", side_effect=OSError(errno.EOPNOTSUPP, "fixture")):
                gui.C.QTimer.singleShot(0, guard(confirm_save))
                actions["Save settings…"].trigger()
        assert not errors, errors
        assert "Settings · " in window.state_text.text(), window.state_text.text()
    else:
        assert not window.os_identity.isChecked()
        assert window.os_identity.isEnabled() == (mode == "reload")
        if mode == "reload":
            window.os_identity.click()
            assert window.os_identity.isChecked()
            actions["Reload settings"].trigger()
            assert not window.os_identity.isChecked()

        observation = scan(button(window, "Analyse").click)
        assert observation["result_id"] != initial["result_id"]
        permissions = observation["extensions"]["permissions"]
        assert permissions["additional_principal_lookups"] == 0
        assert permissions["os_resolution_requested"] is False

    window.close()

gui.C.QTimer.singleShot(0, guard(drive))
sys.argv = [str(Path(install) / "diranalyser.py"), "gui", source]
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
finally:
    if errors:
        sys.stderr.write("".join(errors))
        sys.exit(1)
"""


@unittest.skipUnless(
    any(importlib.util.find_spec(name) for name in ("PySide6", "PyQt5")), "Qt binding required"
)
class PortableSettings(unittest.TestCase):
    def test_gui_save_and_restart(self):
        app = Path(__file__).resolve().parents[1]
        archive = os.environ.get("DIRANALYSER_TEST_ZIP")
        for save_mode in ("save-dialog", "save-menu-no-links"):
            with self.subTest(save_mode=save_mode), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                install = base / "Portable Å"
                install.mkdir()
                if archive:
                    with zipfile.ZipFile(archive) as bundle:
                        bundle.extractall(install)
                else:
                    shutil.copyfile(app / "diranalyser.py", install / "diranalyser.py")
                    shutil.copytree(
                        app / "diranalyser_core",
                        install / "diranalyser_core",
                        ignore=shutil.ignore_patterns("__pycache__"),
                    )
                source = base / "fixture"
                source.mkdir()
                (source / "file").touch()
                cwd = base / "working directory"
                cwd.mkdir()
                settings = install / "diranalyser.json"
                output = base / "unavailable reports" if save_mode == "save-dialog" else cwd
                # A legacy preference file starts with the factory name lookup setting.
                settings.write_text(
                    json.dumps({"schema_version": 1, "output_directory": str(output)}),
                    encoding="utf-8",
                )
                env = {
                    **os.environ,
                    "QT_QPA_PLATFORM": "offscreen",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "XDG_CACHE_HOME": str(base / "cache"),
                    "XDG_CONFIG_HOME": str(base / "config"),
                }
                env.pop("DIRANALYSER_POLICY", None)
                for mode in (save_mode, "reload", "policy"):
                    if mode == "policy":
                        # Even an explicitly saved ON value cannot override deployment policy.
                        cfg = json.loads(settings.read_bytes())
                        cfg["resolve_os_names"] = True
                        settings.write_text(json.dumps(cfg), encoding="utf-8")
                        policy = install / "diranalyser-policy.json"
                        policy.write_text('{"schema_version": 1, "identity": false}', encoding="utf-8")
                    result = subprocess.run(
                        [sys.executable, "-B", "-c", DRIVER, str(install), mode, str(source)],
                        cwd=cwd,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
                    saved = json.loads(settings.read_bytes())
                    self.assertIs(saved["resolve_os_names"], mode == "policy")
                    self.assertEqual(saved["output_directory"], str(output))
