"""Build a deterministic source-only distribution and exercise its normal entry point."""

import argparse
import hashlib
import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from diranalyser_core import __version__

LAUNCHER = "diranalyser.py"
TOP = (
    LAUNCHER,
    "diranalyser.cmd",
    "LICENSE",
    "CITATION.cff",
    "README.md",
    "CHANGELOG.md",
    "THIRD_PARTY_NOTICES.md",
    "SECURITY.md",
    "diranalyser.example.json",
    "diranalyser-policy.example.json",
    "pyproject.toml",
)
MODULES = (
    "__init__",
    "cli",
    "bundle",
    "branch_export",
    "chart_axis",
    "diagnostics",
    "directory_pdf",
    "fileview",
    "compatibility",
    "comparison",
    "comparison_export",
    "comparison_gui",
    "comparison_hash",
    "comparison_hash_linux",
    "comparison_hash_windows",
    "engine",
    "features",
    "findings",
    "output",
    "gui",
    "gui_exports",
    "identity",
    "inventory",
    "model",
    "ordering",
    "quota",
    "permissions",
    "permission_display",
    "permission_selection",
    "policy",
    "presentation",
    "report_renderer",
    "report_content",
    "report_dependencies",
    "reports",
    "search",
    "search_cli",
    "search_criteria",
    "search_export",
    "search_gui",
    "search_metadata",
    "search_store",
    "session",
    "settings",
    "shell",
    "supervisor",
    "windows_security",
)
DOCS = ("guide.md", "optional-capabilities.md", "architecture.md", "acceptance.md", "reports.md",
        "duplicate-and-similarity-design.md", "advanced-search-design.md")
FILES = (
    *TOP,
    *("diranalyser_core/" + name + ".py" for name in MODULES),
    *("docs/" + name for name in DOCS),
    *(
        "docs/examples/" + name
        for name in (
            "executive.pdf",
            "standard.pdf",
            "technical.pdf",
            "performance.pdf",
            "summary.json",
            "manifest.json",
            "storage.png",
            "lifecycle.png",
            "error-details.png",
            "findings.png",
            "reports.png",
            "listing.png",
            "paths.png",
            "custom.png",
            "distribution.png",
            "owners.png",
            "groups.png",
            "permissions.png",
            "permission-table.png",
            "permission-identifiers.png",
            "account-status.png",
            "comparison-files.png",
            "comparison-directories.png",
            "comparison-strict.png",
            "comparison-report.png",
            "search-normal.png",
            "search-strict.png",
            "search-calendar.png",
            "search-summary.png",
            "search-diagnostics.png",
            "search-anomalies.png",
            "search-report.png",
            "search-normal.pdf",
            "search-strict.pdf",
            "search-anomalies.pdf",
            "reports.sha256",
        )
    ),
    "scripts/smoke.py",
)
ARCHIVE = f"diranalyser-{__version__}.zip"


def build(dest):
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in sorted(FILES):
            path = ROOT / name
            if path.is_symlink() or path.resolve() != path or not path.is_file():
                raise ValueError("Expected a regular source file: " + name)
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            mode = 0o755 if name == LAUNCHER else 0o644
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.create_system = 3
            z.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def hashed(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_source(source):
    """Run the shipped code in a clean GitHub-style extraction, from an unrelated CWD."""
    with tempfile.TemporaryDirectory(prefix="diranalyser-source-") as temp:
        work = Path(temp)
        if source == "HEAD":
            archive = work / "source.zip"
            subprocess.run(
                [
                    "git",
                    "archive",
                    "--format=zip",
                    "--prefix=diranalyser-main/",
                    "-o",
                    str(archive),
                    "HEAD",
                ],
                cwd=ROOT,
                check=True,
            )
        else:
            archive = Path(source)
        folder = work / "Extracted Å source"
        with zipfile.ZipFile(archive) as bundle:
            names = bundle.namelist()
            roots = {PurePosixPath(n).parts[0] for n in names}
            if len(roots) != 1 or bundle.testzip() or len(set(names)) != len(names):
                raise ValueError("Invalid source archive root or checksum")
            for entry in bundle.infolist():
                p = PurePosixPath(entry.filename)
                if (
                    p.is_absolute()
                    or ".." in p.parts
                    or "\\" in entry.filename
                    or stat.S_ISLNK(entry.external_attr >> 16)
                ):
                    raise ValueError("Unsafe source archive path")
            prefix = roots.pop() + "/"
            for name in FILES:
                shipped, expected = bundle.read(prefix + name), (ROOT / name).read_bytes()
                if name.endswith((".py", ".cmd", ".md", ".toml", ".cff")) or name in ("LICENSE",):
                    shipped, expected = (data.replace(b"\r\n", b"\n") for data in (shipped, expected))
                if shipped != expected and not (
                    name.endswith(".json")
                    and not name.startswith("docs/examples/")
                    and shipped.replace(b"\r\n", b"\n") == expected.replace(b"\r\n", b"\n")
                ):
                    raise ValueError(f"Source archive differs from the verified runtime: {name}")
            bundle.extractall(folder)
        install = folder / prefix.rstrip("/")
        cwd = work / "Other working directory"
        cwd.mkdir()
        env = dict(
            os.environ,
            PYTHONDONTWRITEBYTECODE="1",
            QT_QPA_PLATFORM="offscreen",
            HOME=str(work),
            XDG_CACHE_HOME=str(work / "cache"),
            XDG_CONFIG_HOME=str(work / "config"),
        )
        for key in ("PYTHONPATH", "DIRANALYSER_POLICY"):
            env.pop(key, None)

        def run(*args):
            subprocess.run(args, cwd=cwd, env=env, check=True, timeout=90)

        run(sys.executable, "-B", str(install / "scripts" / "smoke.py"))
        run(sys.executable, "-B", str(install / "diranalyser.py"), "--help")
        fixture = work / "Synthetic tree"
        (fixture / "Example").mkdir(parents=True)
        if os.name == "nt":
            env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
            windows_source_smoke(install, fixture, cwd, env)
        pdf = work / "Summary.pdf"
        if all(importlib.util.find_spec(m) for m in ("reportlab", "matplotlib")):
            run(
                sys.executable,
                "-B",
                str(install / "diranalyser.py"),
                "scan",
                str(fixture),
                "--quiet",
                "--report",
                "standard",
                "--format",
                "pdf",
                "--output",
                str(pdf),
            )
            if not pdf.read_bytes().startswith(b"%PDF-"):
                raise ValueError("Source archive report smoke test failed")
        if any(importlib.util.find_spec(m) for m in ("PySide6", "PyQt5")):
            run(
                sys.executable,
                "-B",
                "-c",
                "import sys; sys.path.insert(0,sys.argv[1]); from diranalyser_core import gui;"
                "from diranalyser_core.settings import Settings; from diranalyser_core.policy import Policy;"
                "app=gui.W.QApplication([]); w=gui.Window(Policy.administration(),Settings(gui.APP_DIR),sys.argv[2]);"
                "w.show(); w.show_help(); app.processEvents(); assert w.help_dialog.isVisible();"
                "assert (gui.APP_DIR/'docs/guide.md').is_file()",
                str(install),
                str(fixture),
            )
        print(f"Verified {len(FILES)} runtime and documentation files in the clean source extraction.")


def windows_source_smoke(install, fixture, cwd, env):
    """Exercise cmd.exe and the real extracted entry point with and without arguments."""
    import json

    def command(*args, environment=env):
        argv = subprocess.list2cmdline([str(install / "diranalyser.cmd"), *args])
        return subprocess.run(
            f'"{env["COMSPEC"]}" /d /s /c "{argv}"',
            cwd=cwd,
            env=environment,
            check=True,
            capture_output=True,
            timeout=60,
            encoding="utf-8",
            errors="replace",
        ).stdout

    if "scan" not in command("--help"):
        raise ValueError("Windows launcher did not display CLI help")
    observation = json.loads(command("scan", str(fixture), "--quiet", "--json"))
    if observation["totals"]["directories"] != 1 or observation["coverage"] != "complete":
        raise ValueError("Windows launcher did not scan the supplied source")
    search = json.loads(command("search", str(fixture), "--strict", "--name", "Example", "--quiet", "--json"))
    if search["metadata"]["counts"]["match_count"] != 1 or search["coverage"] != "complete":
        raise ValueError("Windows launcher did not search the supplied source")
    verification_source = fixture.parent / "Windows SHA-256 fixture"
    for branch in ("First", "Second"):
        candidate = verification_source / branch / "sample"
        candidate.parent.mkdir(parents=True)
        candidate.write_bytes(b"Synthetic checksum fixture\n")
    verified = json.loads(command("scan", str(verification_source), "--duplicates", "files",
                                  "--sha256", "--strict", "--quiet", "--json"))
    (section,) = verified["sections"]
    if len(section["rows"]) != 2 or any(row[3] != "Checksum-verified match" for row in section["rows"]):
        raise ValueError("Windows launcher did not verify candidate checksums")
    if not any(importlib.util.find_spec(m) for m in ("PySide6", "PyQt5")):
        return
    with tempfile.TemporaryDirectory(dir=cwd, prefix="gui-smoke-") as hook:
        # A test-only startup hook schedules inspection of the real GUI event loop.
        # No executable or resource in the extracted application is replaced.
        Path(hook, "sitecustomize.py").write_text(
            "import sys\n"
            "if sys.argv[0].lower().endswith('diranalyser.py'):\n"
            "    from importlib.util import find_spec\n"
            "    if find_spec('PySide6'):\n"
            "        from PySide6 import QtCore, QtWidgets\n"
            "    else:\n"
            "        from PyQt5 import QtCore, QtWidgets\n"
            "    app = QtWidgets.QApplication([])\n"
            "    def check():\n"
            "        visible = any(w.isVisible() and 'Diranalyser' in w.windowTitle() for w in app.topLevelWidgets())\n"
            "        print('Portable desktop visible' if visible else 'Missing main window', flush=True)\n"
            "        app.exit(0 if visible else 1)\n"
            "    QtCore.QTimer.singleShot(0, check)\n",
            encoding="utf-8",
        )
        if "Portable desktop visible" not in command(environment={**env, "PYTHONPATH": hook}):
            raise ValueError("The default Windows command launcher did not open the desktop")


def verify(archive):
    with tempfile.TemporaryDirectory(prefix="diranalyser-package-") as td:
        scratch = Path(td)
        install = scratch / "Extracted Å space"
        with zipfile.ZipFile(archive) as z:
            if sorted(z.namelist()) != sorted(FILES) or z.testzip():
                raise ValueError("ZIP allowlist or CRC failure")
            for entry in z.infolist():
                path = PurePosixPath(entry.filename)
                if path.is_absolute() or ".." in path.parts or stat.S_ISLNK(entry.external_attr >> 16):
                    raise ValueError("Unsafe ZIP path")
                if z.read(entry) != (ROOT / entry.filename).read_bytes():
                    raise ValueError("Release source differs from archive")
            launcher = z.getinfo(LAUNCHER)
            script = z.read(launcher)
            if (
                launcher.create_system != 3
                or stat.S_IMODE(launcher.external_attr >> 16) != 0o755
                or not script.startswith(b"#!/usr/bin/env python3\n")
                or b"\r" in script
            ):
                raise ValueError("Unexpected portable launcher format or mode")
            z.extractall(install)
        cwd = scratch / "Other working directory"
        cwd.mkdir()
        env = os.environ.copy()
        env.pop("DIRANALYSER_POLICY", None)
        env.pop("PYTHONPATH", None)
        env.update(
            PYTHONDONTWRITEBYTECODE="1",
            HOME=str(cwd),
            XDG_CACHE_HOME=str(cwd / "cache"),
            XDG_CONFIG_HOME=str(cwd / "cfg"),
            QT_QPA_PLATFORM="offscreen",
        )
        if os.name == "posix":
            # zipfile does not restore Unix modes, unlike unzip.
            executable = install / LAUNCHER
            executable.chmod(stat.S_IMODE(launcher.external_attr >> 16))
            subprocess.run(
                [str(executable), "--help"],
                cwd=cwd,
                env=dict(env, PATH=str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")),
                check=True,
                stdout=subprocess.DEVNULL,
                timeout=30,
            )
        subprocess.run(
            [sys.executable, "-B", str(install / "scripts" / "smoke.py")],
            cwd=cwd,
            env=env,
            check=True,
            timeout=90,
        )
        after = sorted(p.relative_to(install).as_posix() for p in install.rglob("*") if p.is_file())
        if after != sorted(FILES) or any(cwd.iterdir()):
            raise ValueError("Unexpected startup, scan or cache write")
        with zipfile.ZipFile(archive) as z:
            if any((install / n).read_bytes() != z.read(n) for n in FILES):
                raise ValueError("Application tree mutated during smoke test")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify-only", action="store_true")
    cli.add_argument(
        "--verify-source",
        nargs="?",
        const="HEAD",
        metavar="SOURCE_ZIP",
        help="Verify a downloaded GitHub source ZIP, or generate and verify one from HEAD",
    )
    args = cli.parse_args()
    if args.verify_source:
        verify_source(args.verify_source)
        return
    out = ROOT / "dist"
    dest = out / ARCHIVE
    checksum = out / (ARCHIVE + ".sha256")
    if args.verify_only:
        digest = hashed(dest)
        if checksum.read_text("ascii") != f"{digest}  {ARCHIVE}\n":
            raise ValueError("Checksum mismatch")
        verify(dest)
    else:
        out.mkdir(exist_ok=True)
        if out.is_symlink() or dest.is_symlink() or checksum.is_symlink():
            raise ValueError("Refusing symlinked release destination")
        with tempfile.TemporaryDirectory(dir=out, prefix=".build-") as td:
            draft = Path(td, ARCHIVE)
            build(draft)
            digest = hashed(draft)
            verify(draft)
            record = Path(td, "checksum")
            record.write_bytes(f"{digest}  {ARCHIVE}\n".encode("ascii"))
            os.replace(draft, dest)
            os.replace(record, checksum)
    print(f"{digest}  {ARCHIVE}")


if __name__ == "__main__":
    main()
