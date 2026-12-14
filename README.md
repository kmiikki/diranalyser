# Diranalyser

**Directory analysis, storage management and evidence-based decision support**

[![Portable source validation on main](https://github.com/kmiikki/diranalyser/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/kmiikki/diranalyser/actions/workflows/verify.yml?query=branch%3Amain)

## Overview

Diranalyser helps administrators and data stewards understand what occupies a directory tree, compare file and directory copies, investigate ownership and activity, and document storage decisions. The desktop application, interactive shell and batch CLI use the same read-only scanner. **Version 1.0.1 is a Beta development build. Stable release requires physical acceptance and maintainer authorization.**

![Diranalyser Storage view with a usage summary, directory table and Compact bar chart](docs/examples/storage.png)

*Storage view with synthetic data. The scan has partial coverage, while **Files in current directory** has complete coverage. Compact bars show labels and values above each bar.*

## Key features

- **Scalable directory and storage analysis.** Count files and directories, rank branches by logical size and compare usage with capacity or a manual quota.
- **Interactive directory navigation.** Explore retained observations or approve a focused branch scan. Inspect linear or logarithmic charts.
- **Ownership, permissions and native ACLs.** Review owners, groups, POSIX modes and ACLs with pre-scan filters and bounded results. Optionally enrich account status through scoped AD/LDAP.
- **Lifecycle and migration review.** Locate inactive branches using modification-time criteria and check names and paths against a target filesystem profile.
- **Advanced Search and diagnostics.** Find individual matches or explore their complete first-level directory trees. Filter by dates, names, extensions, sizes, depth, and selected metadata anomalies.
- **Verifiable evidence.** Generate four report profiles and check the detached SHA-256 manifest for an evidence bundle.
- **Portable offline workflows.** Use the source ZIP with an existing Python environment. Open the integrated guide offline from **Help** or with **F1**.

## Screenshots

![Permissions and identity view with a paged table of directories and files](docs/examples/permission-table.png)

*This permissions view uses a synthetic tree and simulated identities. The operating guide illustrates [first-level lifecycle analysis](docs/guide.md#branch-lifecycle-and-complete-directory-exports), [error details](docs/guide.md#scan-coverage-and-error-details) and [report configuration](docs/guide.md#file-listing-and-report-export).*

- **Findings and files** · [Statistics selection](docs/examples/findings.png), [longest file paths](docs/examples/paths.png), [custom compatibility rules](docs/examples/custom.png), [file listing](docs/examples/listing.png), [modification-month drill-down](docs/examples/distribution.png).
- **Search** · [Normal directory tree](docs/examples/search-normal.png), [Strict matches](docs/examples/search-strict.png), [calendar picker](docs/examples/search-calendar.png), [directory summaries](docs/examples/search-summary.png), [diagnostic criteria](docs/examples/search-diagnostics.png), [diagnostic results](docs/examples/search-anomalies.png), [report selection](docs/examples/search-report.png).
- **Duplicates & Similarity** · [Fast file groups](docs/examples/comparison-files.png), [recursive directory pairs and difference details](docs/examples/comparison-directories.png), [Strict SHA-256 verification](docs/examples/comparison-strict.png), [comparison report](docs/examples/comparison-report.png).
- **Permissions and identity** · [Owners](docs/examples/owners.png), [groups](docs/examples/groups.png), [native UID/GID columns](docs/examples/permission-identifiers.png), [POSIX ACL detail](docs/examples/permissions.png), [account status](docs/examples/account-status.png).

## Reporting and decision support

| Report profile | Intended use |
| --- | --- |
| **Executive Summary** | Communicate the observed scope, key findings and review priorities to decision-makers. |
| **Standard Report** | Document storage, directory findings and operational context. |
| **Technical Report** | Review collection criteria, provenance and detailed evidence within policy limits. |
| **Performance Summary** | Review aggregate timing and metadata processing without identifying source labels. |

**Export all report profiles** generates four PDFs, Executive Summary JSON and a detached SHA-256 manifest from one observation. Verify the bundle before sharing it. The evidence describes the observed scope and coverage. Retention, deletion and verification of physical reclamation remain human decisions. [Report guide](docs/reports.md) · [Synthetic Executive Summary](docs/examples/executive.pdf)

## Getting started

1. Clone the repository or extract the [source ZIP](#downloads) into a writable directory.
2. Activate an existing Python 3.14 or later environment such as `science` or `lab314`, or use the optional [standalone Diranalyser Environment installer](https://github.com/kmiikki/diranalyser/tree/main/environment). Run `python diranalyser.py doctor` to check installed and importable capabilities.
3. On Windows run `.\diranalyser.cmd` from PowerShell. On Linux run `./diranalyser.py`. You can also open the desktop with `python diranalyser.py`, or use the interactive or batch CLI below. Start with a small directory you are authorized to inspect.

## Graphical user interface

Choose a directory and select **Scan**. Use **Storage** for branch sizes, capacity and charts, **Findings** for selected analyses and **Reports** to export the current observation. In Findings, **First-level directories** groups recursive statistics by immediate child. Each analysis starts in its documented order. Select a column heading to change it. **Export current analysis…** keeps the displayed order and filters. **Export all first-level directories…** creates a directory-only summary. Double-click a directory row or bar to open it. **Parent** moves up. Use **Help** or **F1** to open the [operating guide](docs/guide.md) offline.

Open **Search** to find files and directories. Use **Normal** to expand the first-level trees containing results, or **Strict** to list only independent matches. Choose **Anomalies & Diagnostics** to query selected metadata and native errors. [Search workflow](docs/guide.md#advanced-search-and-metadata-diagnostics)

Open **Duplicates & Similarity** to group regular files or compare complete, non-overlapping directory branches across depths. Fast mode uses metadata by default. Change the comparison indicators, inspect differences and use **Export results…** for complete CSV or PDF. Use **Use in Reports** to include the analysis in an ordinary report. Explicit SHA-256 verification is available on supported local Linux and Windows filesystems and compatible SMB and NFS mounts. [Comparison controls and coverage](docs/guide.md#duplicates--similarity) · [Checksum provider requirements](docs/guide.md#checksum-provider-compatibility)

## Command-line interface

From the directory containing `diranalyser.py`, use `cli` for the interactive shell or `scan` and `search` for batch processing. These examples assume a fixture named `Synthetic tree`.

```sh
python diranalyser.py cli
python diranalyser.py scan "./Synthetic tree" --quiet --json
python diranalyser.py scan "./Synthetic tree" --inactive 5y --largest-files 10
python diranalyser.py scan "./Synthetic tree" --duplicates directories --comparison-output ../approved/comparison.csv
python diranalyser.py search "./Synthetic tree" --strict --object-type files --condition newest --top 25
python diranalyser.py scan --help
```

For batch reports, listing formats and integrity verification, see [Batch CLI](docs/guide.md#batch-cli) and the [report guide](docs/reports.md).

## System requirements

| Workflow | Requirements |
| --- | --- |
| Core and CLI | Python 3.14 or later and operating-system read access to the source. |
| Desktop | PySide6 6.8 or later is the primary Qt binding. The desktop can also use an existing compatible PyQt5 installation. |
| Reports and optional providers | Optional Python libraries are listed in [pyproject.toml](pyproject.toml). Use `doctor` to check availability in the active environment. AD/LDAP enrichment requires approved connectivity and separately configured authentication. |

The source-only ZIP relies on the Python runtime and libraries in your chosen environment. The optional installer and application are distributed independently. Updating or removing either leaves the other available.

## Platform support and testing status

| Platform or environment | Testing status |
| --- | --- |
| Linux x86-64 | Local SHA-256 uses descriptor-anchored file access. See the [v1.0.0 acceptance record](docs/acceptance.md#100-cross-platform-sha-256) for test evidence. |
| Windows and NTFS | Native handle-based SHA-256 supports local verification. Earlier physical Windows acceptance covered metadata and native ACL collection. Physical v1.0.0 verification remains open. |
| Raspberry Pi OS (ARM64) | The Linux verifier works through the same standard-library, kernel and filesystem interfaces. Physical Raspberry Pi validation is open. |
| Windows SMB/UNC, Linux SMB/CIFS and Linux NFS | SHA-256 is available when the provider exposes the required identity, namespace and change evidence. Physical v1.0.0 share verification remains open. [Provider requirements](docs/guide.md#checksum-provider-compatibility) |
| Institutional storage | Server-aware UNIX SID resolution, real LDAP enrichment and enforced quotas require separate site validation. |

Offline HTML reports were exercised locally on Linux in Chromium using synthetic data. The complete platform and provider evidence is in the [acceptance record](docs/acceptance.md#platform-acceptance).

**Known limits.** Partial coverage can leave file counts and sizes incomplete. A wholly unreadable directory has unavailable content totals. A partially read branch shows its observed subtotal and coverage. Open **Error details…** to inspect sampled native failures and retries. The original scan and a focused branch scan can have different observation intervals and coverage. Logical bytes do not establish how much physical space would be reclaimed.

## Privacy and safety

- Source inspection and Fast comparison use metadata. SHA-256 verification reads authorized candidate content only on explicit request. Findings and digests are kept in the session. There is no automatic deletion.
- Quick Scan does not perform identity lookups. OS name resolution starts enabled for explicit permissions analysis and may contact the operating system’s directory service. Optional AD/LDAP enrichment starts disabled.
- Symlinks and mount boundaries are excluded by default. Opening an unscanned mount requires approval for a separate observation.
- File listings, inventories and exports require explicit action. Reports can contain identifying metadata. Use an approved output location and select pseudonymisation where needed.

See [security notes](SECURITY.md) and [optional capabilities](docs/optional-capabilities.md) for policy and provider details.

## Documentation

- [Operating guide](docs/guide.md)
- [Optional capabilities](docs/optional-capabilities.md)
- [Report profiles and evidence](docs/reports.md)
- [Architecture and decisions](docs/architecture.md)
- [Duplicate and similarity design](docs/duplicate-and-similarity-design.md)
- [Acceptance and open tests](docs/acceptance.md)
- [Change history](CHANGELOG.md)

## Downloads

The Beta ZIP and its SHA-256 file are attached to the prerelease when the publication checks pass. [GitHub Releases](https://github.com/kmiikki/diranalyser/releases)

Get the current source from [main](https://github.com/kmiikki/diranalyser/tree/main) or [download the main source ZIP](https://github.com/kmiikki/diranalyser/archive/refs/heads/main.zip). To build the portable package and its SHA-256 file from source, run `python -B scripts/package.py`. Both files are written to `dist/`.

## How to cite

Kim Miikki. *Diranalyser*, development version 1.0.1 [Computer software]. [Source repository](https://github.com/kmiikki/diranalyser)

See the [machine-readable citation](CITATION.cff). Include the Git commit when citing a development build.

## License

Diranalyser is released under the **MIT License** (SPDX `MIT`). Copyright © 2026 Kim Miikki. [LICENSE](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
