# Reports and decision evidence

Every report consumes a sealed scan result or a validated saved view. Export is explicit. Choose a policy-authorized destination. Report regeneration never enumerates the original tree. Profiles use bounded detail and different audiences. An Executive view includes up to five branches, Standard up to 50 and Technical up to 250. In a restricted view, labels such as Branch 1 are local to that report. They are unsuitable for matching identified branches across time.

## Evidence for review

Select the Executive profile and evidence format. The destination is an existing directory. By default Diranalyser creates a new timestamped subdirectory using the local export time. The GUI can also publish a complete four-report bundle. It publishes the manifest after the final PDF and JSON are ready. Treat a bundle without a valid manifest as incomplete. A completed export can document partial or stale observations; the report records the corresponding coverage and finality.

| Artifact | Content |
|---|---|
| executive.pdf | Paginated A4 summary, chart, limitations, report and result references, observations and criteria |
| summary.json | Versioned minimized report view from the same observation and report ID |
| manifest.json | Detached integrity record with relative filenames, MIME types and SHA-256 of the final bytes |

The JSON fields `schema_version`, `application_version`, `report_id`, `result_id`, `revision`, `generated_at`, `started`, `ended`, `policy_id`, `metric_id`, `scope`, `criteria`, `features`, `coverage`, `freshness`, `finality`, `reasons` and `exclusions` identify the observation and its limits. The report-generation time is separate from the observation interval and activity cutoff. `totals.logical_bytes` counts observed regular-file entries. `physical_reclaimable_bytes` stays unknown. Unavailable numerical values use JSON null.

To verify locally, run `python diranalyser.py verify PATH-TO-BUNDLE`. Exit code 0 indicates matching artifact hashes and report identifiers. Retain the report ID and a separately trusted digest/reference under organizational controls. A party able to replace both files and the manifest could recompute their hashes. A separately managed decision record can refer to the report ID, digest, human authorizer, scope, decision time and outcome. Diranalyser never authorizes or executes source-data deletion.

### Identifiers and time

The worker receives a request Job ID (UUID4) and seals each scan with a new Result ID (UUID4), revision 1. A refresh seals a different observation. Session navigation and display changes preserve its ID. Each independent report projection or regeneration creates a Report ID (UUID4). Within one event the PDF, JSON and other formats for the same profile share that Report ID. The profiles share the observation ID, revision and export instant. Identifiers live in session memory and explicitly written artifacts.

The policy identifier hashes UTF-8 JSON for the full observation policy, including schema version, permission booleans and output-root constraints. Serialization uses Python json.dumps with sort_keys=True, default separators and ASCII escaping. Output roots are resolved, sorted and deduplicated. Redundant descendants are removed. Profile labels and policy-file paths are separate from the digest. Reports distinguish permissions from acquired features.

The version-2 metric definition uses the same sorted-key JSON serialization and SHA-256. Inputs include scope, size/count and traversal conventions, profile, traversal and retention depths, exclusion patterns, age boundaries, applicable cutoff/reference criteria, top-file and resource limits, compatibility profile/version/projection, provider options and the selection of a streaming sink. Age-sensitive definitions include the calendar reference. Export timestamp, local display zone, manual quota, job/report IDs and CSV formatting are excluded. Artifact SHA-256 values hash finalized file bytes.

Human times use system-local time at each instant. Technical reports display the numeric UTC offset, and desktop table tooltips show it with the local zone abbreviation. JSON instants and extended CSV use aware UTC. Signed epoch nanoseconds retain the precision of observed filesystem mtimes. A bundle captures its export time once and resolves duplicate local names exclusively, including during a daylight-saving fold.

### Choosing a profile

| Profile | Contents |
|---|---|
| Executive Summary | Concentration and shares, direct files, quota ratio, significant findings, inactivity decision context and a separate provenance record |
| Standard Report | Operational directories, retained largest files, candidates, modification and age distributions, file types, path and compatibility findings |
| Technical Report | Operational results plus exact bytes, acquisition methods, effective limits, compatibility units, performance details and authorized native permission evidence |
| Performance Summary | Neutral counts, elapsed and active time, acknowledged pauses, files/s, directories/s, combined objects/s, elapsed time/object, average file size, scanner peak memory, limits and coverage |

All processing rates use elapsed monotonic wall seconds including pauses. Average time per object is elapsed time divided by the combined count. Active time subtracts acknowledged pauses. Empty or unavailable denominators produce unavailable metrics. The worker samples its process high-water RSS at completion where supported, or its Windows peak working set when available. Application-wide peak, storage transfer rates and cache temperature remain unmeasured.

Each manifest artifact has a relative filename, media type, role, finalized SHA-256 and applicable Report ID. Verification checks required profiles, digests, PDF provenance and JSON references. A copied listing retains its exact bytes and is linked by Result ID, revision and row count. A failed export preserves the observation and base directory. Use the GUI artifact selector or pass the manifest path to the verify command for flat output. The verifier also accepts legacy two-artifact evidence bundles.

## Other exports

A batch example is `python diranalyser.py scan ./fixture --report technical --format html --output ../approved/details.html`. HTML embeds its Plotly library and has a local order control. PNG, SVG and chart-pdf use headless Matplotlib. Choose a chart with `--chart`. Supported series include size, file/directory counts, tree/capacity/used/quota shares, candidates, largest files, file-size, age-count, age-bytes, cumulative-age, cumulative-bytes, monthly, yearly, branch-age and pareto. Select an appropriate profile and scan capabilities. File-level examples require explicit acquisition, sufficient policy and a Standard or Technical view. Capped reports chart their available subset. Standalone branch-age charts stack bytes in the age bins. No applicable observations produces an explicit empty chart.

CSV and XLSX export bounded summary fields and findings. The complete-file streaming listing is a separate authorized option. Spreadsheet strings remain literal. XLSX writes integers with more than 15 digits as text to preserve their precision. ReportLab uses Bitstream Vera from the installed package and chart rendering uses Matplotlib's installed DejaVu font. The font rendering layer emits visible escapes for unsupported glyphs and caps very long display labels. The permitted JSON retains the full label. PDF/A and digital signatures are outside this version.

Use `--report performance --format json` for a shareable aggregate performance view, or HTML/PDF for human reading. It reports monotonic elapsed time, enabled features, coverage and errors. Rates count entries per elapsed wall second including pauses. Logical bytes observed are distinct from actual physical I/O. This profile does not include root, host, account, filenames or machine identities. Report and Result IDs support correlation across authorized artifacts. Counts can still be identifying in context.

## Comparison results

From **Duplicates & Similarity**, choose **Use in Reports** for **Current comparison** or select the analysis under **Selected analyses**. These reports record comparison criteria, coverage and the ordered group/member table. The usual profile and saved-view detail limits apply and omissions are shown. Pseudonymised output uses local aliases. Saved evidence can be regenerated under stricter policy using the standard report commands.

![Reports tab with Current comparison selected and the comparison criteria and coverage in the export preview](examples/comparison-report.png)

For all retained matching groups, use **Export results…** in the comparison tab or `scan --duplicates files --comparison-output PATH.csv`. The output is independent of page size, Top N and ordinary report limits. It carries the method, observation reference, criteria, coverage, verification status and group order. CSV records both scores and UTC observation/verification intervals. PDF uses local time and repeats headings across pages. Add **Include differences** or `--comparison-details` to append directory difference rows by group. Partial evidence produces an explicitly partial export only when selected in the desktop or with `--partial-comparison` in the CLI.

Comparison reports record the verification provider family and separate counts for unavailable, failed, changed, cancelled, pending or resource-limited checks when applicable. Raw file IDs and digests stay in session memory. A report contains the verified results available from its declared interval. Producing or regenerating it performs no file-content reads.

The offline `report` command regenerates the profile retained in the saved Executive/Standard/Technical JSON and creates a new report ID. Permissions of the current and original views constrain the output. Identified saved views retain their labels when current policy and preferences permit. Use `--pseudonymise` for redacted regeneration. For redacted input declare the original source with `--source-root` so the application can protect the output boundary. To produce a Performance Summary, select that profile when the scan is explicitly requested.

## Search results and metadata diagnostics

**Export results…** and **Use in Reports** both use the sealed Search observation. Select a content type and a row scope separately. Strict results contain independent matches. A hierarchical Strict report can display additional ancestors with the **Path context** inclusion reason. Select **Strict matches only** to omit these rows. Normal results include the first-level listing and retained contents of every matching branch. Directory summaries and anomaly findings have their own columns and counts. Several findings can refer to one object. **Selected rows** uses exact retained relative paths. **Current page** uses the selected page or the rows currently visible in the desktop. **Top N** uses the selected export order. Hierarchical order follows parent and child paths.

The Executive, Standard and Technical profiles apply their regular 5, 50 and 250 row limits per table and report omitted rows. Direct PDF export uses the Technical profile. A Performance Summary includes aggregate execution and Search counts. It suppresses source, criteria and detail. For all retained rows use a direct CSV, TSV, JSON, XLSX or HTML export. An observation can be incomplete because of traversal exclusions, errors, cancellation or its retained evidence budget. Review its coverage and omission counts alongside the listing. Changing scope, pages, sort order, columns or report settings reuses the same observation.

| Format | Direct Search export |
|---|---|
| CSV, TSV, CSV.GZ, TSV.GZ | Stream the chosen columns as a table. The first data row carries an additional `Search observation (JSON)` provenance cell. An empty table includes that data in the provenance header and has zero data rows. A diagnostics export with a directory summary adds a `Table` column identifying its two kinds of records. A summary-only export uses `Field` and `Value`. |
| JSON | Stream a `diranalyser.search-export/1` metadata object and a `tables` map. Each table contains ordered columns, a row count and its rows. Null denotes an unavailable value. |
| XLSX | Stream data into observation, criteria, summary and applicable detail sheets. A sheet supports 1,048,575 data rows and a cell supports 32,767 characters. An export that exceeds either limit fails before publication. Use CSV, TSV or JSON for larger tables. Spreadsheet text remains literal. |
| HTML | Stream an offline document with escaped values and local presentation times. Use a delimited or JSON export for large machine-readable listings. |
| PDF or evidence | Use paginated profile tables. An evidence bundle includes Executive PDF and JSON with a verified SHA-256 manifest. **Export all report profiles** includes all four profiles under the same observation and export time. |

Profile JSON continues to use `diranalyser.analysis/1` and can be reopened through the existing saved-report workflow. Direct Search JSON is a complete data export. Machine-readable times are UTC and filesystem timestamps preserve nanoseconds where observed. Reports include the fixed Search reference, the local criterion zone and the computed inclusive/exclusive UTC boundaries. File byte totals count observed regular-file entries once. Recursive directory sizes have overlapping populations. The diagnostic summary records unsupported timestamp counts and distinguishes finding counts from distinct affected objects.

Search exports intersect observation and current policy. Pseudonymous exports use report-local path aliases and omit literal name, path and extension criteria. Native diagnostic codes, operations and retry status document the evidence available from the scan. Metadata fields and views are rechecked when regenerating profile evidence. Output uses the existing checked destination, temporary staging, create-only publication and cancellation contracts.

## Synthetic report examples

- General storage and permissions reporting. [Executive Summary](examples/executive.pdf), [Standard Report](examples/standard.pdf), [Technical Report](examples/technical.pdf), [Performance Summary](examples/performance.pdf)
- Search workflows. [Normal Search](examples/search-normal.pdf), [Strict Search](examples/search-strict.pdf), [Metadata Anomalies & Diagnostics](examples/search-anomalies.pdf)
- Evidence verification. [Executive JSON](examples/summary.json), [bundle manifest](examples/manifest.json), [SHA-256 checksums for all examples](examples/reports.sha256)

Regenerate the 1.0.1 examples on Linux with `QT_QPA_PLATFORM=offscreen python -B scripts/examples.py --reports-only EMPTY_STAGING_DIRECTORY`. The generator creates disposable local fixtures. It substitutes synthetic identifiers in the general profile reports and uses the same Search fixture as the desktop examples. Verify `manifest.json` with the Diranalyser `verify` command and check the whole example set with `sha256sum -c reports.sha256` from the generated directory.

## Local verification

The synthetic report suite generates and reads real PDF, HTML, XLSX, CSV, PNG, SVG and JSON. It verifies IDs, detached digests, immutable destinations, partial status, saved input restrictions, extension handling, literal strings and hidden identifiers. pypdf checks text, bookmarks and page counts. All four demonstration PDFs were rasterized and visually inspected on Linux for header/footer alignment, labels, readable values and complete table rows. The source repository includes four synthetic PDFs, Executive JSON, a detached manifest and Storage, Findings and Reports screenshots under docs/examples. See acceptance.md for release gates and actual offline browser evidence.

## Filesystem boundaries

Boundary exclusions are recorded as `FILESYSTEM_BOUNDARY` counts. PDF and HTML explain that the skipped contents are outside the totals. A separately approved mount scan has its own scope, observation interval and Result ID.

## Permission evidence and measurement scope

The Executive Summary gives observed object counts, retained owner/group cardinalities and applicable disabled, expired or unresolved ownership findings. These populations can overlap. The Standard Report adds bounded ownership and group summaries with representative affected objects. The Technical Report includes native descriptors and authorized lookup facts for retained principals. The original and current policies must both allow identifiers, identified reports, ACLs, file findings and inventory before identifiable principal detail can be exported. Interactive name resolution alone does not authorize persistence. The report states when detail export is restricted. Saved evidence is reprojected on import and when pseudonymised.

Authorized Standard PDF and HTML tables use the observed owner or group name and fall back to a typed native identifier. Technical tables also display the native identifier, lookup and account status, local lookup time, POSIX mode and separate ACL masks, or ordered Windows ACEs and their native access masks. Lookup records and representative descriptors are bounded. A capped native descriptor is labelled explicitly. GUI column selections have no effect on report evidence. Distinct disabled or expired accounts and unresolved principals in Executive evidence are counted in the observed lookup cache. Ownership impact counts and bytes describe objects owned by those principals. The same account can contribute to both disabled and expired findings.

Permission selection records include the applied criteria, largest confirmed sizes, counts for the root and each collected type, and omissions or unknown evidence. Executive output uses aggregate counts and suppresses identifying filter values. Standard and Technical can include authorized matching examples independently of the desktop page size. A report can further limit examples and descriptors. Recursive directory sizes overlap and are not additive. Account states outside the lookup budget remain unknown.

Performance reports show metadata processing rates, microseconds or milliseconds per object, SI file sizes and worker peak MiB. Exact machine fields retain seconds and bytes. Linux reads the scanner process's VmHWM before serializing its result. The fallback uses process resource accounting where available. The measurement excludes the desktop and renderer. Process startup, pause time, sampling and output transport are distinct from scan work. Permission scope, lookup budget, cache hits and provider failures are reported without identifiers.

## Report content and preview

The Reports tab has four content choices. **General overview** includes observed storage totals, recursive branch summaries and coverage. **Current analysis** captures the columns, displayed rows, ordering, filters, selected scope and chart values in Findings. **Selected analyses** combines explicitly chosen Findings sections. **All collected analyses** uses the applicable sections from the same observation. Each section shows available and omitted row counts. Use **Export current analysis…** in Findings to transfer the active selection. Changing the content or profile never starts a scan.

The Reports tab describes the selected profile and its row budget before export. Selected and all-collected sections start in their [default analysis order](guide.md#default-analysis-order). The current analysis carries the displayed sort and filters. [Report configuration in the operating guide](guide.md#file-listing-and-report-export)

Storage reports and analytical exports preserve the independent coverage of **Files in current directory**. The Executive overview ranks first-level directories by exact logical bytes before the profile cap, and shows root-level files separately. The JSON observation field `direct_file_coverage` carries direct coverage. Earlier partial reports without this field leave direct coverage unknown when regenerated. The complete first-level directory export lists directory rows.

First-level scope groups the authorized subtree beneath each immediate child. Modification and creation maxima use known native timestamps from the full subtree. Normal scope preserves detailed findings. A branch with incomplete access has observed aggregates. A wholly inaccessible branch has unavailable content measurements, even when its own timestamps are known. Check the observation identifier, interval, status, coverage and scope in the preview. The preview lists planned filenames, profiles, formats, selection, missing or limited sections and listing/manifest inclusion. Final names can acquire a collision suffix.

Executive, Standard and Technical profiles show up to 5, 50 and 250 rows respectively per requested section, subject to a combined 1 MiB table-content budget. A Performance Summary presents aggregate execution and resource measurements. Its content note explains why analytical tables do not apply. PDF and HTML display the chosen tables and applicable charts. CSV and XLSX contain the selected section tables, and JSON retains the bounded projection. Standalone PNG, SVG and chart PDF use the selected overview chart series. Use a table report for a current or combined Findings selection.

Executive and Standard visual reports use compact local timestamps and a shared time-zone note. Technical reports add the numeric UTC offset, collection parameters and evidence context. Performance time is local. Machine-readable analytical sections retain UTC instants and exact bytes. PDF uses the chosen SI or IEC scale for human-readable sizes and repeats headings across pages. If export identifies a missing dependency or failed import, run `python diranalyser.py doctor` in the active environment or select CSV or JSON.

**Export all report profiles** creates Executive, Standard, Technical and Performance PDFs, an Executive JSON and a SHA-256 manifest. An additional supported format adds artifacts by profile. Full file listings require their own authorized collection and explicit bundle inclusion. The manifest identifies each artifact and report, the shared observation and revision, and the optional listing receipt. Use the existing Verify action or CLI command on the finished bundle.

Explicit analytical JSON uses `diranalyser.analysis/1`. The reader continues to support earlier `diranalyser.report/1` summaries and bundles. Identification, native permission evidence, file-level evidence and enrichment are rechecked on reload. Regenerating a redacted report retains recognized anonymous measurements. It omits unverified labels, free-text settings, charts and sensitive permission detail from saved display tables. Wider access cannot reconstruct data omitted from the original projection. Regeneration creates a new report ID and uses the saved observation interval.

## Complete first-level directory export

**Export all first-level directories…** has a separate row limit only when Top N is explicitly chosen. All directories includes every observed immediate directory. Filtered applies the selected logical-byte or modification-age bounds. Top N uses the chosen sort field and direction, with unavailable values last. An observed immediate mount directory has its own row marked “excluded (filesystem boundary)”, with unavailable subtree sizes, counts and timestamps. Its contents are outside the observation. Root-level regular files contribute to observation totals. Ages use the observation's fixed reference instant. The default table includes both latest subtree timestamps, the corresponding ages in days, logical size, regular files, descendant directories, coverage and error counts. Optional columns include directory-root native owner/group when policy permits identifiable permission evidence, own timestamps, file and directory modification maxima, oldest modification, observed size share and timestamp completeness. Ownership columns describe the branch root.

CSV uses the selected separator, UTF-8/BOM preference and spreadsheet-safe text by default. Explicit lossless CSV requires policy permission. Empty cells represent unavailable values. Zero is a measured value. The final column records whether further root names may exist. Its header records this limitation even for an empty export. CSV timestamps are UTC ISO 8601 with nanoseconds. JSON uses `null`, timestamp keys ending in `_utc`, and an observation metadata envelope. XLSX includes an observation sheet and writes identifiers as text. PDF repeats table headings and page numbers and includes scope, interval, fixed age reference, row count, sorting and filters. Wide sets of columns continue in further column groups with a repeated directory identifier. PDF displays compact local timestamps.

The application first uses retained branch summaries. If it cannot account for every observed name, a complete export requires separate, explicit collection. This collects branch summaries during one traversal, independent of the ordinary retention and report limits. A private sorted SQLite file holds only branch-level export fields; it has a 2 MiB page cache and a 256 MiB file limit. It must reside in a policy-permitted local directory outside the source. When the destination is inside the source or on a network volume, the system's temporary directory is tried under the same staging restrictions. A failure or cancellation discards staging and preserves existing destination files. No persistent inventory or individual file listing is required. The branch-only collection produces its own observation ID.

For batch use, run `python diranalyser.py scan SOURCE --directory-summary branches.csv --identified`. Use `scan --help` for column selection, ascending/descending order, filters and formats.
