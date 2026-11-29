# Diranalyser

**Directory analysis, storage management and evidence-based decision support**

[![Portable source validation on main](https://github.com/kmiikki/diranalyser/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/kmiikki/diranalyser/actions/workflows/verify.yml?query=branch%3Amain)

## Overview

Diranalyser helps administrators and data stewards understand what occupies a directory tree, investigate ownership and activity, and document storage decisions. The desktop application, interactive shell and batch CLI use the same read-only metadata scanner. **v0.9.6 is the latest public release.**

![Diranalyser Storage view with a usage summary, directory table and Compact bar chart](docs/examples/storage.png)

*Storage view with synthetic data. Compact bars show labels and values above each bar and use the full plot width.*

## Key features

- **Scalable directory and storage analysis.** Count files and directories, rank branches by logical size and compare usage with capacity or a manual quota.
- **Interactive directory navigation.** Explore retained observations or approve a focused branch scan. Inspect linear or logarithmic charts.
- **Ownership, permissions and native ACLs.** Review owners, groups, POSIX modes and ACLs with pre-scan filters and bounded results. Optionally enrich account status through scoped AD/LDAP.
- **Lifecycle and migration review.** Locate inactive branches using modification-time criteria and check names and paths against a target filesystem profile.
- **Verifiable evidence.** Generate four report profiles and check the detached SHA-256 manifest for an evidence bundle.
- **Portable offline workflows.** Use the source ZIP with an existing Python environment. Open the integrated guide offline from **Help** or with **F1**.

## Screenshots

![Permissions and identity view with a paged directory permissions table](docs/examples/permission-table.png)

*This permissions view uses a synthetic tree and simulated identities. The [example gallery](docs/examples/) includes additional GUI views and sample reports.*

## Reporting and decision support

| Report profile | Intended use |
| --- | --- |
| **Executive Summary** | Communicate the observed scope, key findings and review priorities to decision-makers. |
| **Standard Report** | Document storage, directory findings and operational context. |
| **Technical Report** | Review collection criteria, provenance and detailed evidence within policy limits. |
| **Performance Summary** | Review aggregate timing and metadata processing without identifying source labels. |

**Export all reports** generates four PDFs, Executive Summary JSON and a detached SHA-256 manifest from one observation. Verify the bundle before sharing it. The evidence describes the observed scope and coverage. Retention, deletion and verification of physical reclamation remain human decisions. [Report guide](docs/reports.md) · [Synthetic Executive Summary](docs/examples/executive.pdf)

## Getting started

1. Extract the [portable ZIP](#downloads) into a writable directory. On Linux, use an extractor such as `unzip` to preserve the launcher’s executable bit.
2. Activate an existing Python 3.14 or later environment. Run `python diranalyser.py doctor` to check installed capabilities.
3. Open the desktop with `python diranalyser.py`, or use the interactive or batch CLI below. Start with a small directory you are authorized to inspect.

## Graphical user interface

Choose a directory and select **Scan**. Use **Storage** for branch sizes, capacity and charts, **Findings** for selected analyses and **Reports** to export the current observation. Double-click a directory row or bar to open it. **Parent** moves up. Use **Help** or **F1** to open the [operating guide](docs/guide.md) offline.

## Command-line interface

From the extracted directory, use `cli` for the interactive shell or `scan` for batch processing. These examples assume a fixture named `Synthetic tree`.

```sh
python diranalyser.py cli
python diranalyser.py scan "./Synthetic tree" --quiet --json
python diranalyser.py scan "./Synthetic tree" --inactive 5y --largest-files 10
python diranalyser.py scan --help
```

For batch reports, listing formats and integrity verification, see [Batch CLI](docs/guide.md#batch-cli) and the [report guide](docs/reports.md).

## System requirements

| Workflow | Requirements |
| --- | --- |
| Core and CLI | Python 3.14 or later and operating-system read access to the source. |
| Desktop | PySide6 6.8 or later is the primary Qt binding. The desktop can also use an existing compatible PyQt5 installation. |
| Reports and optional providers | Optional Python libraries are listed in [pyproject.toml](pyproject.toml). Use `doctor` to check availability in the active environment. AD/LDAP enrichment requires approved connectivity and separately configured authentication. |

The source-only ZIP relies on the Python runtime and libraries in your environment.

## Platform support and testing status

| Platform or environment | Testing status |
| --- | --- |
| Linux x86-64 | Ubuntu CI recorded **130 PASS, 2 SKIPPED**. ZIP build and verification passed. The extracted v0.9.6 ZIP passed the Linux desktop smoke test for startup, Quick Scan, Help and About. |
| Windows and NTFS | Windows CI recorded **120 PASS, 12 SKIPPED**. ZIP build and verification passed, as did the native long-path and NTFS DACL test. Practical Windows user acceptance, including manual NTFS ACL and UNC validation, remains open. |
| Raspberry Pi OS (ARM64) | The portable architecture supports a compatible Python environment. Physical Raspberry Pi validation is open. |
| Institutional storage | Native SMB shares, real AD/LDAP environments and enforced server quotas require separate validation. |

Offline HTML reports were exercised locally on Linux in Chromium using synthetic data. The complete platform and provider evidence is in the [acceptance record](docs/acceptance.md#platform-acceptance).

**Known limits.** Partial coverage can leave file counts and sizes incomplete. A wholly unreadable directory may appear as zero. Check the coverage and error indicators before interpreting a zero as an empty directory. The original scan and a focused branch scan can have different observation intervals and coverage. Logical bytes do not establish how much physical space would be reclaimed.

## Privacy and safety

- Source inspection reads metadata and keeps ordinary results in the session. Deletion and file-content analysis are outside the scanner’s scope.
- Quick Scan does not perform identity lookups. OS name resolution starts enabled for explicit permissions analysis and may contact the operating system’s directory service. Optional AD/LDAP enrichment starts disabled.
- Symlinks and mount boundaries are excluded by default. Opening an unscanned mount requires approval for a separate observation.
- File listings, inventories and exports require explicit action. Reports can contain identifying metadata. Use an approved output location and select pseudonymisation where needed.

See [security notes](SECURITY.md) and [optional capabilities](docs/optional-capabilities.md) for policy and provider details.

## Documentation

- [Operating guide](docs/guide.md)
- [Optional capabilities](docs/optional-capabilities.md)
- [Report profiles and evidence](docs/reports.md)
- [Architecture and decisions](docs/architecture.md)
- [Acceptance and open tests](docs/acceptance.md)
- [Change history](CHANGELOG.md)

## Downloads

Download both files from the [v0.9.6 release](https://github.com/kmiikki/diranalyser/releases/tag/v0.9.6).

- [Portable ZIP](https://github.com/kmiikki/diranalyser/releases/download/v0.9.6/diranalyser-0.9.6.zip)
- [SHA-256 checksum](https://github.com/kmiikki/diranalyser/releases/download/v0.9.6/diranalyser-0.9.6.zip.sha256)

Verify the archive before extracting it. On Linux, run `sha256sum -c diranalyser-0.9.6.zip.sha256` from the download directory. On Windows, compare the output of `Get-FileHash .\diranalyser-0.9.6.zip -Algorithm SHA256` with the checksum file.

## How to cite

Kim Miikki. *Diranalyser*, version 0.9.6 [Computer software]. [Source repository](https://github.com/kmiikki/diranalyser)

See the [machine-readable citation](CITATION.cff). For earlier releases, use the citation bundled with the version you used.

## License

Diranalyser is released under the **MIT License** (SPDX `MIT`). Copyright © 2026 Kim Miikki. [LICENSE](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
