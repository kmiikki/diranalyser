"""Build a deterministic source-only distribution and exercise its normal entry point."""

import argparse
import hashlib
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
    "chart_axis",
    "fileview",
    "compatibility",
    "engine",
    "features",
    "findings",
    "output",
    "gui",
    "identity",
    "inventory",
    "model",
    "quota",
    "permissions",
    "permission_display",
    "permission_selection",
    "policy",
    "presentation",
    "report_renderer",
    "reports",
    "session",
    "settings",
    "shell",
    "supervisor",
    "windows_security",
)
DOCS = ("guide.md", "optional-capabilities.md", "architecture.md", "acceptance.md", "reports.md")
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
            "unresolved.png",
            "account-status.png",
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
    args = cli.parse_args()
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
