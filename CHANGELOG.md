# Release notes

## 1.0.1 Beta — Advanced Search & Metadata Diagnostics — 2026-12-15

- Added a metadata-only Search tab and equivalent batch and interactive commands. Search by object type, name, extension, size, depth, exact timestamp, and calendar or relative interval.
- Added Normal results for complete first-level project trees, Strict results for ranked or independently matching objects, directory summaries, and paged result views.
- Added optional metadata diagnostics with distinct evidence for missing values, unsupported capabilities, and native errors.
- Added explicit Search report selection, policy-filtered exports and evidence bundles. Updated the offline guide, synthetic examples, and portable smoke coverage.
- Fixed Search so the selected result view survives new searches, refreshes, and Normal/Strict changes. Save settings to reuse the view at startup.

## 1.0.0 — Cross-platform SHA-256 verification

- Added Windows native file handles for local checksum verification and capability-checked support for Windows SMB/UNC, Linux SMB/CIFS and NFS. Local Linux verification remains available.
- Added measured bytes, rate and elapsed time, candidate estimates and separate outcomes for changed, failed, unavailable, cancelled and limited verification. Retained metadata-only Fast and Quick defaults.
- Reused one bounded SHA-256 reader, session cache and comparison engine across providers. Updated offline Help, the compatibility matrix and the portable packages.
- Started the 1.x Beta development series. Official releases require physical acceptance and separate maintainer authorization.

## 0.10.0 — Duplicates & Similarity

- Added a dedicated comparison tab and batch command options for regular files and recursive directory branches across depths.
- Added metadata-only Fast mode, independently enabled directory thresholds, Strict mode and policy-gated candidate SHA-256 verification on supported local Linux filesystems.
- Added paged exact groups, ranked similarity pairs and expandable difference details. Comparison data lives in bounded session memory.
- Added complete CSV/PDF comparison exports and comparison sections in ordinary reports. Updated Help and synthetic examples.

## 0.9.10 — Findings order, report presentation and optional environment

- Findings selects the analysis-specific sort automatically. Exact size, time and length values determine ranking before the display cap, with deterministic ties and unavailable values last. Current-analysis exports preserve the operator's ordering. Selected and overview reports use the analysis defaults.
- Executive storage ranks the first-level directories independently of direct root files. Standard and Executive tables show compact local time. Technical reports retain the UTC offset and provenance detail. Machine-readable evidence retains exact measurements. PDF dependency errors identify the missing package or failed import.
- Compact charts add spacing and adapt to the available height. Desktop tables show compact timestamps with full local timestamps in tooltips, align numeric values and preserve size-unit choices.
- The standalone Managed and Minimal environment installer shares one package definition and delegates package transactions to Micromamba. The portable application, the environment and the installer can be used and removed independently.

### Component removal log

- Replaced the Findings widget's display-only comparison and dedicated permission page comparator with shared raw-value ordering before Top N and pagination.
- Removed the separate hard-coded SI formatter and desktop timestamp suffix formatter. Visual report profiles and desktop tooltips now share the existing instant conversion.
- Removed root-file buckets from Executive directory rankings. Direct-file coverage is reported in the independent root-file summary.

## 0.9.9 — Windows and SMB acceptance corrections

- Track direct file coverage separately from recursive directory coverage in Storage, Findings and reports.
- Size numerical columns to fit their values in Storage and Findings and retain manual widths during the session.
- Use singular and plural labels consistently in scan status, diagnostics, reports and command-line output.

## 0.9.8 — Partial observations and directory lifecycle reporting

- Isolate filesystem failures, retain bounded native diagnostics and retry transient errors within a shared budget. Worker recovery identifies the last transferred provisional observation.
- Distinguish unavailable contents, observed partial subtotals and measured zero throughout storage analysis. Use recursive modification and genuine creation times for first-level lifecycle summaries.
- Export directory-only summaries independently of GUI pagination and normal report limits. Select report content, analysis scope, profile and output format separately and preview the planned artifacts.
- Recognize documented UNIX permission SIDs and try a server-scoped Windows lookup for an unresolved SID on an explicit UNC path. Preserve native identifiers and independent directory-service preferences.
- Launch the portable build from Windows PowerShell with `.\diranalyser.cmd`. Both the portable package and the source archive include the launcher.

## 0.9.7 — Findings consistency

- Show retained directory and file permissions together by default after an all-object collection. Sort and page the merged rows and filter by object type within the sealed observation.
- Separate collection counts from displayed rows and clarify retained-data availability for compatibility, path rankings and file listings.
- Point the project README to the public source on main while practical platform acceptance is pending.

## 0.9.6 — Windows compatibility and portable CI — 2026-11-29

- Use native directory identity when Windows enumeration omits it. Preserve stale ancestor counts when a branch cannot be verified.
- Recognize staged and completed output files across Windows short and long path names. Preserve the settings conflict check and write native separators in retained CSV listings.
- Install the required Qt runtime on Ubuntu CI. Use explicit CSV delimiters and report encodings in tests, and preserve the bundled evidence bytes during checkout so manifest verification works on Windows.
- Verify the portable ZIP on Ubuntu and Windows CI and smoke-test the extracted Linux desktop build. See the [acceptance record](docs/acceptance.md#096-windows-compatibility-validation) for results and open platform tests.

## 0.9.5 — Exact Compact chart bounds

- End the Compact X-axis at the largest positive value in Top N on both Linear and Log10 scales.
- Keep regular ticks and gridlines within that range, including a partial final log decade. Show the maximum above its full-width bar.

## 0.9.4 — Compact chart labels

- Reserve space for directory names and values above Compact bars at ordinary window sizes.
- Scroll through dense Compact results with the numeric axis and grid fixed. Keep the labels for tiny, zero and unavailable values visible.

## 0.9.3 — Compact Storage charts and first-close feedback

- Restore full-width horizontal Storage bars with labels above each bar as the default Compact layout. Keep the side-label layout available.
- Draw base-10 gridlines at each decade and add lighter intermediate lines when the plot has room.
- Explain why automatic preference creation is blocked when the installation lies within a scanned scope.

## 0.9.2 — Storage chart axes

- Add numeric axes, consistent scale units and a persistent Show grid option to both desktop chart orientations.
- Use a zero-based linear axis or a base-10 logarithmic axis, and retain exact values in bar tooltips.

## 0.9.1 — beta presentation corrections

- Align measurements and numeric column headings in PDF and HTML reports, including missing measurements.
- Refresh the synthetic examples with native high-DPI PNG captures and fit Help images to the available width.
- Add the Help menu and About Diranalyser. Keep the application version in About, the CLI, report metadata and package filenames.

## 0.9.0 — first beta candidate

- Preserve Unix execution permissions and LF line endings for the portable launcher.
- Expand home-relative source paths consistently in the GUI and CLI.
- Keep permission findings and material warnings visible while technical analysis details are collapsed.
- Open the bundled operating guide offline from Help or F1.
- Distribute Diranalyser under the MIT License and include the notice for fonts embedded in example PDFs.

Versions 0.1.0–0.1.8 were development builds. The 0.9.x line covers beta corrections. The first official release will use a version accepted after physical testing and explicitly authorized by the maintainer.

## 0.1.8 — local mount boundary correction

- Show excluded mounted directories in Storage with unavailable sizes and counts. Exclude their contents from the source observation and state the boundary exclusions in reports.
- Require explicit approval before collecting a mounted filesystem as a separate branch observation. Preserve Parent navigation, cached views and the original result.

## 0.1.7 — local navigation correction

- Quick and Detailed reopen cached descendants and ask before collecting missing directory detail within the selected branch. Branch observations retain their own interval and preserve earlier analyses.
- **Use current directory** fills the source field for the next scan. The field keeps that path during navigation, refresh and profile changes.

## 0.1.6 — local portable correction

- Rank permission results by logical size across the observed scope. Show recursive directory size, individual file size, and the scan root separately.
- Apply ownership, principal, account, native ACL and minimum-size filters before ranking. Distinguish confirmed matches, unknown evidence and omissions.
- Configure retained results, bytes and page size through the desktop and CLI. Page and sort retained rows without another scan. Permission reports include selection and coverage.

## 0.1.5 — local portable correction

- Save the OS name resolution preference even when an unchanged report directory is temporarily unavailable. Preserve explicit OFF across restarts.
- Replace an existing settings file after confirmation on portable filesystems without hard links. Keep the settings dialog open when a save fails.

## 0.1.4 — local release candidate

- Explicit ownership and ACL analysis now resolves OS names by default where policy permits. Save a different preference or use `--no-identity`. Ordinary Quick Scan, AD/LDAP enrichment and nested group defaults are unchanged.
- Inspect name-first ownership tables with native ID fallback, view-specific optional columns, exact-byte sorting and name or identifier filters. Inspect native ACLs, masks, ordered ACEs and local lookup times directly. Technical JSON is available separately.
- Authorized PDF and HTML profiles show readable names and native permission evidence. Executive evidence distinguishes affected accounts from objects and logical bytes.

## 0.1.3 — local release candidate

- Preserve the selected observation through invalid requests, failed scans and cancellation. Scan and Analyse share ordinary selections. Reports show the selected interval and missing capabilities.
- Inspect extended timestamps, three file scopes and bounded session-only distribution groups. Rank files, directories and components independently of compatibility. Configure Custom rules graphically.
- Separate actual ownership, ACL references, account state and effective-access uncertainty. Support policy-authorized on-screen resolution and independently gated report detail.
- Report Linux worker memory using process-specific high-water RSS. Improve permission and performance reporting and update the synthetic portable acceptance examples.

## 0.1.2 — local acceptance candidate

- Inspect immediate files and page through complete retained listings. The desktop retains listing and multi-report selections for the session. Findings can collect multiple ordinary statistics in one scan.
- New installations use comma-delimited listings. Select a delimiter, optional extended UTC metadata, analytical quota and report bundle preferences.
- Export four distinct PDFs, Executive JSON, a detached manifest and any authorized existing listing into one collision-safe timestamped directory.
- Display each timestamp in the operating system's local zone with its historical offset. Machine-readable evidence keeps UTC. Reports describe observation identity, coverage, metric definitions, pause time and scanner memory.

## 0.1.1 — first acceptance corrections

- Default administration sessions show real directory and source labels. Optional pseudonymisation, deployment restrictions, file listing and SQLite retention are independent.
- Added a single-use basic file-list checkbox, sortable findings, per-kind longest paths, compatibility CSV and recursive timestamps.
- Added output preferences, startup-directory fallback, UTC filename previews, collision handling, one-click profile exports and per-profile outcomes.
- Improved ordinary report size units, timestamps, coverage, criteria and directory tables. Performance exports use neutral names. Failed exports can be retried from the sealed observation.
- Updated the portable package, synthetic desktop examples and Executive PDF. Native Windows, Raspberry Pi and real network acceptance remain pending.

## 0.1.0 — local acceptance build

First portable source build of Diranalyser. The desktop and both CLI modes share read-only, supervised scans. Includes storage and age investigation, bounded navigation, explicit reports and evidence bundles, compatibility simulation, permissions, optional directory enrichment, opt-in file listings and inventory comparisons. The performance profile emits aggregate scan counters.

See docs/acceptance.md for tested configurations, limitations and outstanding native gates.
