# Diranalyser

Investigate where a directory tree consumes storage and which branches merit human review. A quick scan counts logical bytes, files and directories, with bounded directory detail. Optional analysis adds modification cutoffs, target compatibility, permissions, inventory and reports. Ordinary analysis reads metadata and keeps results in memory.

## Run

Extract the portable ZIP, activate your existing Python 3.14 environment and run the entry script. On Linux, an extractor that preserves Unix permissions (such as `unzip`) enables `./diranalyser.py`. On Windows, use `python .\diranalyser.py`. Use the path to the extracted script when working from another directory. Qt is optional for the CLI. The desktop client selects PySide6 first and can use an existing PyQt5 installation. Run the diagnostic to see local capabilities.

```sh
python diranalyser.py doctor
python diranalyser.py gui
python diranalyser.py cli
python diranalyser.py scan "./Synthetic tree" --inactive 5y --largest-files 10
python diranalyser.py scan "./Synthetic tree" --format evidence --output "./Approved outputs"
python diranalyser.py scan "./Synthetic tree" --report performance --format json --output "./Approved outputs/performance.json"
python diranalyser.py verify "./Approved outputs/diranalyser-YYYYMMDD-HHMMSS"
```

Create the approved output directory separately. Each evidence export gets its own directory and report ID. Scan only authorized sources. Administration is the default profile. Ordinary reports identify the source and its directories when policy permits. Select pseudonymisation for redacted output. Performance Summary always excludes identifying labels. The session listing selection applies to subsequent explicit scans until cleared. Refer to [the operator guide](docs/guide.md), [optional capabilities](docs/optional-capabilities.md) and [report evidence](docs/reports.md).

In the desktop window, select **List all files (CSV)** beside **Scan** for a streaming list of absolute paths and byte sizes. On the Reports tab, **Export** uses the displayed output directory. **Export all reports** builds four PDFs and their evidence in one timestamped directory from the current observation. GUI, PDF, HTML and automatic names use system-local time. JSON evidence and extended CSV timestamps use UTC. Set a preferred directory in **Settings → Output and Reporting** and use **Save Settings** to keep it.

Select **Permissions and identity** and press **Analyse** to inspect ownership. **Resolve OS names** starts enabled for this analysis. OS lookups may contact network directory services. Clear the checkbox for numeric IDs or SIDs, then use **Save Settings** to keep that choice. Ordinary Quick Scan performs no identity lookups. Directory-service enrichment and nested group resolution start disabled. Mandatory policy controls both lookup and export. See the [permission workflow](docs/guide.md#ownership-and-native-permissions).

For complete interactive timestamps, select **Include modification times in CSV** before scanning. Choose ordinary statistics in Findings, inspect the combined selection in Reports, and verify the generated manifest. The [historical synthetic examples](docs/examples) include the Custom editor, file listing, ranked paths, ownership summaries, native ACL details, synthetic account status and four report profiles. Their evidence retains its original application version and hashes.

## Acceptance and development

From the repository root, run the following with the same Python environment. The ZIP has its own smoke test. It contains neither a Python interpreter nor development dependencies.

```sh
python -B -m unittest discover -s tests -v
python -B tests/bench_stream.py
python -B tests/bench_filesystem.py
python -B scripts/package.py
python -B scripts/package.py --verify-only
```

The package command verifies the allowlist, builds the versioned ZIP and detached SHA-256 file under `dist/`, extracts to a temporary Unicode path and runs the application from another working directory. In an extracted distribution run `python -B scripts/smoke.py`. See [architecture and decisions](docs/architecture.md) and [requirements and platform acceptance](docs/acceptance.md) for the implementation boundary, synthetic evidence, open gates and handover procedure.

Version 0.9.0 is the first beta candidate. See the [acceptance record](docs/acceptance.md) for the current verification status. The application supports human decisions. Retention authority, execution, verification and the deletion record belong to an external process.

## License

SPDX-License-Identifier: `MIT`. See [LICENSE](LICENSE) and [Third-party notices](THIRD_PARTY_NOTICES.md).
