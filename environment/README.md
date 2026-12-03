# Diranalyser Environment

This directory is a standalone installer for a named Python environment. Keep its files together. It can install, update, validate and remove the environment without the Diranalyser application. The application is portable and can run with any suitably provisioned Python 3.14+ environment, regardless of its name or installation method.

## Managed

Run `bash install.sh` on Ubuntu or Raspberry Pi OS, or `.\install.ps1` in Windows PowerShell. Choose **Install/update**. The menu shows the selected executable, root and exact target `<root>/envs/diranalyser`. It can add optional packages, list known Micromamba environments, validate the target and remove the environment after confirmation. The package source and target are shown before a transaction. Micromamba displays the solve, download and link steps in the terminal.

An explicit `--micromamba PATH` (Linux) or `-Micromamba PATH` (Windows) selects the executable. Otherwise the installer uses `MAMBA_EXE`, an executable on PATH or its previously installed executable. An explicit `--root PATH` or `-Root PATH` takes precedence over `MAMBA_ROOT_PREFIX`. With an existing Micromamba, its normal root is the fallback. This supports a root shared with `science`, `lab314` and other environments. Transactions address the exact Diranalyser prefix.

If Micromamba is absent, Managed can download the pinned executable from the [upstream Micromamba release](https://github.com/mamba-org/micromamba-releases/releases/tag/2.10.0-0) after confirmation. It checks the SHA-256 from `micromamba-assets.txt` before making the executable available. Linux x86-64, Linux ARM64 and Windows x64 bootstrap assets are listed. The default private store is under `${XDG_DATA_HOME:-~/.local/share}/diranalyser-mamba` on Linux and `%LOCALAPPDATA%\Diranalyser-Mamba` on Windows. The installer uses a `root` subdirectory when bootstrapping with no selected root. Use `DIRANALYSER_MAMBA_HOME` to choose another private store before bootstrapping.

Windows **Home** use is the default LocalAppData configuration. For a short **Safe** path, supply `-Root 'D:\da-mamba'` using a local location writable only by you and authorized administrators. To place the bootstrapped executable there as well, choose a private location through `DIRANALYSER_MAMBA_HOME`. Diagnostics reads the Windows long-path setting. If a local policy permits enabling long paths, an administrator can use the following command and reopen the affected processes. A shorter Safe path remains available without a registry change.

```powershell
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Value 1
```

The installer passes executable and root paths directly to Micromamba. Your shell profile and global PATH are independent. If the executable was bootstrapped, use the displayed path when invoking it directly. The managed executable can be removed from its store after the recorded root is empty of environments. Normal caches stay with the root.

## Minimal

Use an existing Micromamba with its existing root and package cache. Review the prefix printed by the command. Add the same explicit root option to each command if you use a custom root.

| Action | Linux | Windows PowerShell |
|---|---|---|
| Install | `bash install.sh install` | `.\install.ps1 install` |
| Update | `bash install.sh update` | `.\install.ps1 update` |
| Remove | `bash install.sh remove` | `.\install.ps1 remove` |
| Validate | `bash install.sh validate` | `.\install.ps1 validate` |

These call Micromamba's `create --file`, `env update --file` and `env remove` for the displayed prefix. A creation marker is written before the first transaction and cleared when creation succeeds. If the first transaction is interrupted, use **Remove environment** or `remove`, inspect any personal files first, and confirm the exact prefix. A pending marker tied to the prefix authorizes recovery of an incomplete directory. An unrecognized directory is left for its owner to inspect.

## Package selection

Both entry points use [environment.yml](environment.yml). The direct defaults are standard GIL Python 3.14, PySide6, Matplotlib Base, Plotly, ReportLab, Jinja2 and openpyxl from conda-forge. A headless core installation needs only compatible Python. Qt supplies the desktop, Matplotlib the static charts, Plotly and Jinja2 the interactive HTML overview, ReportLab the PDF renderer and openpyxl the Excel writer. Pillow is available through the resolved chart and reporting dependencies.

Managed **O** offers optional `psutil` for process-memory measurements and `ldap3` / `python-gssapi` for separately configured and authorized directory-service features. Optional packages have platform-specific availability. `pypdf` is used by report tests. Runtime evidence verification uses SHA-256 and does not require it.

The environment belongs to its operator. Normal Update uses Micromamba with pruning disabled by default. To add or remove a package yourself, use `micromamba install --prefix PREFIX -c conda-forge PACKAGE` or `micromamba remove --prefix PREFIX PACKAGE`. Use the same executable and root selected by the installer. If you also use pip, run it through the target Python. Pip may replace files or introduce dependencies untracked by Micromamba, so prefer a conda-forge package when both are available. Rerun validation after changing runtime components.

## Validate and launch

`validate` checks the Python build, imports the installed desktop and report components, creates an offscreen Qt widget and generates small PDF, PNG and XLSX outputs in memory. It uses no application files. The package definition targets Windows 11 x64, Ubuntu 24.04 and 26.04, and Raspberry Pi OS Trixie ARM64. Native desktop library and display checks remain part of platform acceptance.

When the portable application is available, choose either the separate environment or an existing `science`, `lab314` or otherwise compatible Python. Activate the chosen environment or run its Python explicitly. From a shell with access to the application, the following commands validate the active app capabilities and launch the desktop.

```text
python -B /path/to/diranalyser.py doctor
python -B /path/to/diranalyser.py
```

You can also use `micromamba run --root-prefix ROOT --prefix PREFIX python -B /path/to/diranalyser.py` with the paths printed by the installer. A local shortcut can point to that command or to an existing Python environment. Replacing or removing application files has no effect on the environment. Removing the environment does not remove any application files, saved evidence or application settings.
