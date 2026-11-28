# Reports and decision evidence

Every report consumes a sealed scan result or a validated saved view. Export is explicit. Choose an approved local destination outside all source scopes. Report regeneration never enumerates the original tree. Profiles use bounded detail and different audiences. An Executive view includes up to five branches, Standard up to 50 and Technical up to 250. In a restricted view, labels such as Branch 1 are local to that report. They are unsuitable for matching identified branches across time.

## Evidence for review

Select the Executive profile and evidence format. The destination is an existing directory. Diranalyser creates a new decision-UUID subdirectory. It publishes the manifest after the final PDF and JSON are ready. Treat a bundle without a valid manifest as incomplete. A completed export can document partial or stale observations; the report records the corresponding coverage and finality.

| Artifact | Content |
|---|---|
| executive.pdf | Paginated A4 summary, chart, limitations, report and result references, observations and criteria |
| summary.json | Versioned minimized report view from the same observation and report ID |
| manifest.json | Detached integrity record with relative filenames, MIME types and SHA-256 of the final bytes |

The JSON fields `schema_version`, `application_version`, `report_id`, `result_id`, `revision`, `generated_at`, `started`, `ended`, `policy_id`, `metric_id`, `scope`, `criteria`, `features`, `coverage`, `freshness`, `finality`, `reasons` and `exclusions` identify the observation and its limits. The report-generation time is separate from the observation interval and activity cutoff. `totals.logical_bytes` counts observed regular-file entries. `physical_reclaimable_bytes` stays unknown. Unavailable numerical values use JSON null.

To verify locally, run `python diranalyser.py verify PATH-TO-BUNDLE`. Exit code 0 indicates matching artifact hashes and report identifiers. Retain the report ID and a separately trusted digest/reference under organizational controls. A party able to replace both files and the manifest could recompute their hashes. A separately managed decision record can refer to the report ID, digest, human authorizer, scope, decision time and outcome. Diranalyser never authorizes or executes source-data deletion.

## Other exports

A batch example is `python diranalyser.py scan ./fixture --report technical --format html --output ../approved/details.html`. HTML embeds its Plotly library and has a local order control. PNG, SVG and chart-pdf use headless Matplotlib. Choose a chart with `--chart`. Supported series include size, file/directory counts, tree/capacity/used/quota shares, candidates, largest files, file-size, age-count, age-bytes, cumulative-age, cumulative-bytes, monthly, yearly, branch-age and pareto. Select an appropriate profile and scan capabilities. File-level examples require explicit acquisition, sufficient policy and a Standard or Technical view. Capped reports chart their available subset. Standalone branch-age charts stack bytes in the age bins. No applicable observations produces an explicit empty chart.

CSV and XLSX export bounded summary fields and findings. The complete-file streaming listing is a separate authorized option. Spreadsheet strings remain literal. ReportLab uses Bitstream Vera from the installed package and chart rendering uses Matplotlib's installed DejaVu font. The font rendering layer emits visible escapes for unsupported glyphs and caps very long display labels. The permitted JSON retains the full label. PDF/A and digital signatures are outside this version.

Use `--report performance --format json` for a shareable aggregate performance view, or HTML/PDF for human reading. It reports monotonic elapsed time, enabled features, coverage and errors. Rates count entries per elapsed wall second including pauses. Logical bytes observed are distinct from actual physical I/O. This profile does not include root, host, account, filenames or result IDs. Counts can still be identifying in context.

The offline `report` command regenerates the profile retained in the saved Executive/Standard/Technical JSON and creates a new report ID. Permissions of the current and original views constrain the output. Identified saved views retain their labels when current policy and preferences permit. Use `--pseudonymise` for redacted regeneration. For redacted input declare the original source with `--source-root` so the application can protect the output boundary. To produce a Performance Summary, select that profile when the scan is explicitly requested.

## Local verification

The synthetic report suite generates and reads real PDF, HTML, XLSX, CSV, PNG, SVG and JSON. It verifies IDs, detached digests, immutable destinations, partial status, saved input restrictions, extension handling, literal strings and hidden identifiers. pypdf checks text, bookmarks and page counts. Representative Executive PDF pages were rasterized and visually inspected on Linux for header/footer alignment, labels, readable values and complete table rows. The source repository includes a synthetic Executive PDF and Storage, Findings and Reports screenshots under docs/examples. See acceptance.md for release gates and actual offline browser evidence.
