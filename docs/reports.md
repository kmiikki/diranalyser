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

Human times use system-local time at each instant, including the zone abbreviation and UTC offset. JSON instants and extended CSV use aware UTC. Signed epoch nanoseconds retain the precision of observed filesystem mtimes. A bundle captures its export time once and resolves duplicate local names exclusively, including during a daylight-saving fold.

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

CSV and XLSX export bounded summary fields and findings. The complete-file streaming listing is a separate authorized option. Spreadsheet strings remain literal. ReportLab uses Bitstream Vera from the installed package and chart rendering uses Matplotlib's installed DejaVu font. The font rendering layer emits visible escapes for unsupported glyphs and caps very long display labels. The permitted JSON retains the full label. PDF/A and digital signatures are outside this version.

Use `--report performance --format json` for a shareable aggregate performance view, or HTML/PDF for human reading. It reports monotonic elapsed time, enabled features, coverage and errors. Rates count entries per elapsed wall second including pauses. Logical bytes observed are distinct from actual physical I/O. This profile does not include root, host, account, filenames or machine identities. Report and Result IDs support correlation across authorized artifacts. Counts can still be identifying in context.

The offline `report` command regenerates the profile retained in the saved Executive/Standard/Technical JSON and creates a new report ID. Permissions of the current and original views constrain the output. Identified saved views retain their labels when current policy and preferences permit. Use `--pseudonymise` for redacted regeneration. For redacted input declare the original source with `--source-root` so the application can protect the output boundary. To produce a Performance Summary, select that profile when the scan is explicitly requested.

## Local verification

The synthetic report suite generates and reads real PDF, HTML, XLSX, CSV, PNG, SVG and JSON. It verifies IDs, detached digests, immutable destinations, partial status, saved input restrictions, extension handling, literal strings and hidden identifiers. pypdf checks text, bookmarks and page counts. All four demonstration PDFs were rasterized and visually inspected on Linux for header/footer alignment, labels, readable values and complete table rows. The source repository includes four synthetic PDFs, Executive JSON, a detached manifest and Storage, Findings and Reports screenshots under docs/examples. See acceptance.md for release gates and actual offline browser evidence.

## Filesystem boundaries

Boundary exclusions are recorded as `FILESYSTEM_BOUNDARY` counts. PDF and HTML explain that the skipped contents are outside the totals. A separately approved mount scan has its own scope, observation interval and Result ID.

## Permission evidence and measurement scope

The Executive Summary gives observed object counts, retained owner/group cardinalities and applicable disabled, expired or unresolved ownership findings. These populations can overlap. The Standard Report adds bounded ownership and group summaries with representative affected objects. The Technical Report includes native descriptors and authorized lookup facts for retained principals. The original and current policies must both allow identifiers, identified reports, ACLs, file findings and inventory before identifiable principal detail can be exported. Interactive name resolution alone does not authorize persistence. The report states when detail export is restricted. Saved evidence is reprojected on import and when pseudonymised.

Authorized Standard PDF and HTML tables use the observed owner or group name and fall back to a typed native identifier. Technical tables also display the native identifier, lookup and account status, local lookup time, POSIX mode and separate ACL masks, or ordered Windows ACEs and their native access masks. Lookup records and representative descriptors are bounded. A capped native descriptor is labelled explicitly. GUI column selections have no effect on report evidence. Distinct disabled or expired accounts and unresolved principals in Executive evidence are counted in the observed lookup cache. Ownership impact counts and bytes describe objects owned by those principals. The same account can contribute to both disabled and expired findings.

Permission selection records include the applied criteria, largest confirmed sizes, counts for the root and each collected type, and omissions or unknown evidence. Executive output uses aggregate counts and suppresses identifying filter values. Standard and Technical can include authorized matching examples independently of the desktop page size. A report can further limit examples and descriptors. Recursive directory sizes overlap and are not additive. Account states outside the lookup budget remain unknown.

Performance reports show metadata processing rates, microseconds or milliseconds per object, SI file sizes and worker peak MiB. Exact machine fields retain seconds and bytes. Linux reads the scanner process's VmHWM before serializing its result. The fallback uses process resource accounting where available. The measurement excludes the desktop and renderer. Process startup, pause time, sampling and output transport are distinct from scan work. Permission scope, lookup budget, cache hits and provider failures are reported without identifiers.
