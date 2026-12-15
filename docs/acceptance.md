# Acceptance, test evidence and open gates

Diranalyser 1.0.1 is the current Beta development build. The reviewed architecture-and-requirements.md and requirements-supplement.md define the target. Run from the repository root using the intended interpreter. Use only synthetic data. The package smoke test is also available in the ZIP.

The Storage selection follow-up passed three focused Qt tests. The synthetic scan regression covers first scan and rescan, focus, sorting, redraw, and manual table and bar selection in both chart orientations. It also checks that Findings clears its selection on a new scan. Offscreen captures confirmed the unselected post-scan display in both views.

## 1.0.1 Beta Advanced Search and Metadata Diagnostics

| Requirement | Component and reproducible evidence | Local result and limits |
|---|---|---|
| Strict independent matches, Normal first-level expansion, context, rank before expansion | `engine`, `search_store`, `test_search`, `test_search_cli`, `test_search_gui` | PASS. Exact five independent paths, 26 Normal flat rows and seven Strict context paths verified against a separate manifest. Directory-only matches, unmatched trees, root-only match, and exact Top N ties are covered. |
| Names, relative paths, extensions, sizes, depth and timestamps | `search_criteria`, native fixtures in `test_search` and `test_search_cli` | PASS. Unicode, spaces, long POSIX paths, zero size, nanosecond boundaries, leap-day clamping, invalid input and Helsinki daylight transitions verified. Timestamp availability depends on the provider. |
| Summary, coverage, paged order and exception views | `search_store`, `test_search`, `test_search_gui`, `bench_search` | PASS. Counts, independent byte sums, incomplete directories, sort before pages and ancestor context verified. Percentage denominators describe observed objects. |
| Native diagnostic stream and three-valued criteria | `search_metadata`, `diagnostics`, `test_search`, `test_search_cli` | PASS locally for empty entries, links, blocked traversal and error evidence beyond the Storage sample. Synthetic adapter cases cover errno, WinError and changes. Windows link targets and provider-specific ownership require native acceptance. |
| No content read, policy isolation, bounded state and cancellation | `SearchJob`, `SearchStore`, `test_search_cli`, `test_search_gui` | PASS for source-open auditing, restricted policy, temporary workspace cleanup, fail-closed validation and retained selection. A blocked OS call and terminated disk workspace remain operational limits. |
| Export scopes and privacy | `search_export`, `reports`, `test_search_exports`, `test_search_gui` | PASS. Real PDF, HTML, XLSX, JSON, CSV, TSV, compressed delimited files and evidence integrity. PDF was rendered and reviewed. Offline Firefox rendered HTML. Local fixture checks include create-only retry, pseudonymization, and full export beyond the displayed page. |
| Desktop and CLI | `search_gui`, `search_cli`, `shell`, functional Qt and launcher tests | PASS in offscreen PySide6 and PyQt5 and the native Linux CLI. Date typing and picker selection, tree expansion, sorting, paging, clipboard, exact selected-report rows, cancel, and offline Help are exercised. Physical desktop acceptance remains open. |
| Desktop Search view persistence | `search_gui`, `settings`, `test_search_gui` | PASS for Normal with Flat list and Strict with Directory tree on a real synthetic tree. Tests check mode and criteria changes, a new search, F5 refresh, and reopening an explicitly saved preference. |
| Portable installation | `scripts/package.py`, `scripts/smoke.py`, optional extracted-ZIP CLI cases | Extract into a path containing Unicode and spaces. Exercise the executable, Search, reports, prior preference bytes, offline images, and checksum verification from a separate working directory. |

The local fixture is a real synthetic tree. Its fixed expected paths, kinds, sizes, summaries and timestamps are in `tests/test_search.py`. The Qt cases exercise real controls and worker jobs. `tests/test_search_cli.py` can run against an independently extracted portable archive with `DIRANALYSER_TEST_ZIP`. Tests use the Python 3.14.10 runtime. The starting 1.0.0 suite passed 197 of 203 cases, with six Windows-only cases skipped.

### Real filesystem measurements

Measurements on local tmpfs include worker startup in elapsed time. The 1,000, 10,000 and 100,000 file runs use the default memory workspace. The million-file Search runs use an explicitly authorized 1 GiB disk workspace on tmpfs. The benchmark includes no rescans for projection, sorting, paging, or reporting.

| Files | 1.0.0 Quick (s) | 1.0.1 Quick (s) | Sparse Search (s) | Diagnostics (s) |
|---:|---:|---:|---:|---:|
| 100,000 | 0.35 | 0.35 | 0.98 | 2.09 |
| 1,000,000 | 2.93 | 2.94 | 9.07 | 19.90 |

At one million files, Quick issued 1,000,100 traversal metadata calls in both versions. Search added 1,000,101 native birth-time probes. Worker high-water RSS remained about 27–28 MiB. Sparse Search used about 337 MiB of workspace, 43 MiB coordinator high-water RSS, and retained every result. Normal and Strict aggregate projections took 0.62 s and 0.04 s respectively on the sparse observation. All-match timestamp-sort pages took about 0.16 s. A complete all-match CSV streamed in 14.31 s, produced 84,009,594 bytes, and left coordinator high-water RSS below 67 MiB. The million-finding diagnostic workspace used about 395 MiB and coordinator high-water RSS of about 126 MiB. Local tmpfs timings do not characterize NVMe or network filesystems. Run `tests/bench_search.py` for repeated measurements with equivalent local fixtures.

### Physical acceptance checklist

1. **Ubuntu desktop / existing science environment.** Extract the ZIP next to the current installation. Verify the SHA-256. Start from another working directory and check About, F1, the calendar, a five-path Strict fixture, Normal subtree expansion, paging, and report creation. Repeat at the desktop scale factors in use. Preserve existing settings.
2. **Windows 11 / NTFS.** Use `diranalyser.cmd` from PowerShell in a different working directory. Check an existing preference file, long Unicode and extended paths, NTFS birth/modification times, junction boundaries, the local calendar and XLSX/PDF reports. Inspect unavailable Metadata changed values explicitly.
3. **Raspberry Pi 5 / Raspberry Pi OS Trixie ARM64.** Run Quick, Normal, Strict and a complete export in the existing Python 3.14 environment. Check Linux birth-time support, memory during a wide directory search, and cancellation on a slow source.
4. **SMB/UNC and CIFS.** Test an explicitly authorized synthetic share on Windows and Linux separately. Include denied directories, unsupported birth time, a disconnect during discovery and a collision on a separate approved output location. Confirm uncertainty and preserved prior results.
5. **NFS.** Use an authorized synthetic fixture with one inaccessible branch and a documented mount boundary. Confirm read-only traversal and removal of the temporary workspace after cancellation. Check provider timestamp availability, stale-handle diagnostics where a test server can safely simulate them, and complete report bytes against the fixture manifest.

Windows 11, Raspberry Pi, SMB/UNC, CIFS and NFS physical acceptance is open. The prerelease gate requires successful automated platform validation. Stable release additionally requires physical acceptance and maintainer authorization.

## 1.0.0 Cross-platform SHA-256

| Environment | Automated evidence | Open acceptance |
| --- | --- | --- |
| Linux x86-64 | Native local descriptor verification, forced `statx` metadata, file replacement, content mismatch and cache reuse. Quick and Fast tests reject source data reads. | Physical device and target desktop workflow. |
| Windows local disk | Native Windows CI exercises synthetic files using 128-bit file IDs, Windows change time and sharing, hard links, Unicode and extended paths. The source archive smoke verifies checksums through `diranalyser.cmd`. | Physical Windows 11 acceptance. |
| Windows SMB/UNC, Linux SMB/CIFS and Linux NFS | Simulated transient and interrupted reads, access denial, missing capabilities, changed file identity, cancellation, partial coverage and one bounded retry. Mount-option and provider rules have automated checks. | Native share and server behavior using separately authorized fixtures. |
| Raspberry Pi OS ARM64 | The Linux verifier uses the same standard library and kernel interfaces. | Physical device and version-specific filesystem support. |

The local Python 3.14.10 suite ran 203 tests. It passed 197 and skipped six Windows-only cases. The native Windows fixtures require the platform adapter and verify results through the shared comparison path. Network simulations exercise failure handling and capability rules without making a real share connection.

### Physical checksum acceptance checklist

1. **Local Linux.** Verify equal bytes under different names and equal lengths with different bytes. Check an empty file, a hard link, Unicode and a file large enough to observe streaming progress.
2. **Local Windows.** Repeat on NTFS through the extracted `diranalyser.cmd` and the desktop. Include an extended path, a hard link and a file held open by a writer. Confirm the sharing failure stays unverified.
3. **Windows SMB/UNC.** Use an approved SMB 2 or 3 share with stable file IDs and change time. Verify synthetic candidates and test a share or file with an unavailable capability. Check that the output explains the provider outcome.
4. **Linux SMB/CIFS and NFS.** Use approved mounts that meet the [provider requirements](guide.md#checksum-provider-compatibility). Verify candidates, interrupt access during a read and confirm retained success and explicit incomplete coverage. Check an incompatible mount stays unverified.
5. **Fast and Strict.** Compare files and directories with SHA-256 off, toggle Strict, and check that content reads begin only after an explicit SHA-256 request or **Verify selected match**.
6. **Changed files and cancellation.** Modify or replace a candidate during verification where the provider allows it. Check for rejection or a native sharing conflict. Cancel a long verification and reopen the previous usable observation.
7. **Directory similarity.** Compare non-overlapping branches at different depths with one equal-length file of different content. Confirm the score, difference detail and SHA-256 verification status.
8. **Reports and Help.** Export full CSV and PDF and include a comparison section in an evidence bundle. Verify redaction, coverage, provider and verification interval. Open F1 and view the current comparison screenshots from both archive types.

## 0.10.0 Duplicates and Similarity

The focused suite covers cross-depth and overlapping branches, repeated files, exact and similarity ordering, zero shared keys with a difference-only threshold, empty directories, incomplete traversal and bounded broad comparison. Native Linux fixtures check verified copies, aliases, checksum reuse and a file changed mid-read. Fast and Quick fixtures reject any source content open/read. The suite also exercises worker replay, grouped desktop navigation, redacted saved evidence, complete CSV beyond the normal report cap and multipage PDF. The offscreen Qt examples use the actual application with synthetic trees. Standalone screenshots whose layouts are unaffected are retained.

The local Python 3.14.10 suite ran 191 tests, with 189 passing and two Windows-only skips. A synthetic local tree with 10,000 files in 100 branches used 10,100 traversal metadata calls in both Quick and Fast directory comparison. The respective in-process timings were 0.029 and 0.062 seconds in one run. Fast retained one exact group of 100 branches and performed no pair expansion. These timings describe the fixture and do not predict network throughput.

### Physical acceptance checklist

1. On the target Linux desktop, extract both archives into a path containing spaces and Unicode. Launch from another working directory, confirm 0.10.0 in About and `--version`, and use F1 to open the comparison guide and its images.
2. Use a synthetic tree containing an exact pair at different depths, a 9-of-10 match and a single-file pair with zero matching indicators and one same-path modification. Check Fast and Strict, independent thresholds, group order, member paths and expandable differences. Repeat the metadata workflow on native Windows and an authorized SMB/UNC or NFS fixture.
3. On a supported local Linux filesystem, verify a selected group with same-size equal and different content, then repeat with a changed or replaced file. Check cancellation while reading a large fixture and confirm the prior observation remains usable. On Windows and network sources check the unavailable-content status and usable Fast results.
4. Export complete CSV/PDF, include differences, and create a report containing the comparison and an ordinary analysis. Confirm ordering, coverage, verification status, redaction and create-only behavior. Exercise partial scope and blocked access on the authorized share. Run the evidence verifier for a report bundle.

## 0.9.10 reporting, usability and environment

| Requirement | Evidence |
|---|---|
| Analysis-specific ranking | PASS in both Findings scopes. Tests cover exact byte and nanosecond ranking, ties, unknown-last pagination, sort changes before Top N, oldest inactivity retention and manual ordering in Current analysis. Other report selections use the analysis defaults. |
| Report evidence | PASS for all four profiles, current and complete directory export, machine-readable times, PDF dependency diagnostics, output privacy and detached manifest verification. Executive Top N retains its full directory population when direct root files use more space. |
| Readability | PASS in offscreen Qt and reviewed synthetic PDF renders. On one identical 50-row Standard fixture, pagination fell from five pages in 0.9.9 to two pages in 0.9.10. Both timestamp columns show one line per row. Updated Help/README images come from actual Qt widgets on synthetic data at 2× scale. |
| Standalone Linux environment | PASS on Ubuntu 26.04 x86-64. An installer-only directory with spaces and Unicode in its path installed, validated and removed the same definition with Minimal and Managed. Application Quick Scan and PDF export passed in that environment. An interrupted clean prefix was recovered. An unrelated prefix survived both removals. A manually added `psutil` package survived a normal online update. The upstream bootstrap executable matched the pinned digest and passed Managed installation and removal with a local test transport. |
| Platform acceptance | MANUAL VERIFICATION REQUIRED on physical Windows 11 and the target Ubuntu desktops. Raspberry Pi OS Trixie ARM64 and Ubuntu 24.04 environment transactions are NOT TESTED. |

The local Python 3.14.10 suite completed 176 tests with 174 PASS and two Windows-only skips. Eight focused PyQt5 tests also passed offscreen.

Micromamba 2.10.0 resolved seven direct default specifications to 150 installed packages for Linux x86-64. Initial package download and extraction transferred 312,863,984 bytes and took about 27 seconds. Linking from the populated cache took 2.4 seconds. The installed prefix occupied about 1.4 GiB. Normal online Update took 3.6 seconds with the cache warm. These are one-host observations from separate download and link steps.

## 0.9.9 acceptance corrections

The maintainer's physical Windows and SMB tests on 2026-12-01 identified recursive coverage on the direct file row, clipped numerical cells and incorrect singular labels.

| Requirement | Regression evidence |
|---|---|
| Direct file coverage | A denied descendant leaves the direct row complete. An immediate file metadata failure or interrupted immediate enumeration leaves an observed direct subtotal partial. Checks cover Storage, Findings, standard JSON and overview PDF, HTML, JSON and CSV. Earlier partial JSON without separate evidence regenerates with unknown direct coverage. |
| Numerical columns | The desktop regression checks that Storage and Findings fit a synthetic count of 377,425 and preserve manually resized columns through redraw. |
| Singular and plural labels | Checks cover a single scan error and diagnostic event, an observed single file in the CLI and zero, singular and plural formatting. |
| Screenshots and help | A synthetic partial scan shows the independent direct row and singular error count. Refreshed Findings images use the actual application table layout. The integrated help test loads the images and checks viewport scaling. |

For the site retest, use one authorized SMB scan with readable direct files and a denied descendant. Confirm partial recursive coverage, complete direct coverage in Storage and the exported analysis, a readable large file count, and singular error wording when the observation has one error. The organizational SMB retest remains open.

## 0.9.8 acceptance matrix

The maintainer's physical v0.9.7 tests on 2026-11-30 established local Windows and UNC scanning, partial CLI results on SMB, portable Python execution, native owner/group/DACL acquisition and ordinary AD names through the Windows OS. On the inaccessible multiprotocol directory, native Linux and Windows reported different errors for enumeration. The earlier stale GUI observation had no captured worker trace. Inspection of v0.9.7 established two independent paths: the CLI could print partial totals directly, while the GUI rejected failed/cancelled observations and partial results lacking nonzero object counts; a lost worker could transfer progress without a usable final result. The original GUI failure cannot be attributed conclusively to the known access error.

| Requirement | Automated evidence and boundaries |
|---|---|
| P0 traversal and diagnostics | Synthetic single-object failures, mid-iterator failure, successful retries, WinError 59 followed by 5, shared retry budget and cancellation. An unprivileged Linux fixture with mode 01354 exercises real enumeration denial. Original errors and accessible siblings survive. |
| P0 observation integrity | Supervised worker interruption after a transferred branch, partial selection, cancellation, retained observations after output failure and independent earlier observations. Selection checks policy, generation, scope and observation identity. |
| P0 unknowns | Unreadable, empty and partly observed directories are distinct. Nullable totals, native Unix permission metadata, recursive timestamp completeness, chart omission and incomplete rankings have regression coverage. |
| P1 scope and identity | First-level lifecycle and detailed views, repeated sorting and no-rescan display, genuine birth time, native SID fields, exact synthetic UNIX namespace, ordinary lookup and separate positive/negative server-context caches. Live multiprotocol name lookup remains open. |
| P1 reporting | Explicit content modes, review of displayed columns and filters, profile limits, saved evidence, manifest and privacy checks. Directory-only CSV, PDF, JSON and XLSX operate independently of normal report pagination. Tests include 10, 100, 750 and 5,000 immediate branches and a retention limit of five nodes. |
| P1 portability and P2 charts | The Windows command launcher forwards arguments and status. CI checks the extracted package and Git-style source archive. Human-readable chart endpoints use the selected unit and tooltips expose exact bytes. |
| Documentation and screenshots | README and the offline guide use views checked against the application. Qt captures the lifecycle table, partial-scan diagnostics and report preview from one synthetic observation. The help test checks all four embedded guide images at narrow and wide viewport sizes. |

Local Linux validation on Python 3.14.10 ran 168 tests. Of these, 166 passed and two Windows-only tests were skipped. All six focused desktop tests also passed with PyQt5 offscreen. The complete suite and primary desktop checks used PySide6. Formatting, syntax and static checks passed. A 750-row directory PDF produced 40 numbered A3 pages, with repeated column headers checked in a rendered page. Report PDFs give the source path the full page width. A synthetic Windows path and a longer wrapped path verify that text extraction preserves the source. CLI lifecycle exports were checked for local-time presentation in PDF and HTML, UTC instants in data exports and separate metadata and traversal qualifications.

The documentation review compared all 14 previous PNGs with current Qt captures. Four accurate dialogs were retained, nine changed views were replaced, and the standalone unresolved-identity screenshot was retired. The account-status view includes the unresolved example. Two new images show first-level lifecycle analysis and error details. Full-window captures are 2,660 pixels wide at 2× scale. The Reports capture uses a taller window to show the preview and main export controls together. Generate comparison screenshots in an empty staging directory on Linux with `QT_QPA_PLATFORM=offscreen python -B scripts/examples.py --screenshots-only EMPTY_STAGING_DIRECTORY`. The existing sample report bundle is independent of the screenshot refresh.

### Synthetic performance measurements

The Linux Python 3.14 fixed-shape Quick benchmark used one retained node. At one million entries, v0.9.7 took 1.177 s and v0.9.8 took 1.191 s. At ten million entries the times were 11.517 s and 11.958 s. Each version had the same in-process peak RSS at all tested counts, 29,480 KiB and 30,632 KiB respectively. The generated adapter isolates reducer cost.

On a separate 10,000-file synthetic native tree, Quick including worker startup took 0.0677 s and 0.0760 s, with 10,100 metadata calls and zero errors in each version. Reported v0.9.8 worker high-water memory was 28,471,296 bytes compared with 27,201,536 bytes in v0.9.7. The ACL runs took 0.0913 s and 0.1003 s. Measurements are single local runs with unmeasured filesystem cache state.

The median of three generated 100,000-file, 100-branch runs was 0.12784 s for direct Quick, 0.12833 s including checkpoint encoding (nine packets) and 0.12881 s with all branch summaries also encoded. Detailed distribution took 0.25443 s. On 1,000 empty branches, successful traversal took 0.00876 s; injected access denial took 0.01151 s with 64 samples, 936 omitted and no retries. A widespread injected I/O failure took 0.57528 s with 16 retries shared across the scan and 952 samples omitted. Run `python -B tests/bench_recovery.py` to repeat these synthetic comparisons. They exclude native network and IPC scheduling delays.

Two end-to-end CLI exports from real synthetic trees limited the retained observation to five nodes. All 750 and 5,000 distinct branch names were verified in the sorted CSVs. The calls took 0.180 s and 0.289 s. Sampled parent RSS peaked at 38.3 and 39.3 MB, worker RSS at 26.5 and 26.3 MB. Runtime and memory on organizational SMB remain unmeasured for v0.9.8.

### Focused physical Windows and SMB checklist

1. Extract the GitHub main source ZIP into a Unicode path with spaces. Activate the existing Python environment. From a different working directory run the command launcher with `--help`, then open the desktop.
2. Scan the known affected branch once with the relevant authorized options. Compare Error details with native access, inspect the original WinError sequence when available, and confirm sibling branches, observed totals, N/A content and the selected observation ID. Use `scan PATH --error-details` only if a CLI comparison is needed.
3. Reuse that observation to check first-level lifecycle sorting, a deep modification, timestamp completeness and an unknown branch in Storage. Check selected units on the largest bar. Export the current analysis and a complete directory summary and compare their stated scopes, rows and observation references.
4. On an authorized multiprotocol branch, collect native permissions with OS names enabled. Compare an ordinary AD identity, a UNIX UID/GID and the raw owner/group/ordered ACEs with the client. A numeric UNIX identity or an unresolved server lookup is a valid observation. Record which names the actual server returns and confirm effective access remains unknown.

For the exact committed revision, the [main workflow](https://github.com/kmiikki/diranalyser/actions/workflows/verify.yml?query=branch%3Amain) runs the suite and both archive checks on Linux and Windows. From a matching checkout use `python -B scripts/package.py --verify-source path/to/main.zip` to compare and exercise the downloaded source archive.

The fixture tests and hosted Windows jobs cannot establish the organizational server's name-mapping behavior. Site acceptance is pending. The separate Raspberry Pi, LDAP and quota gates below retain their existing scope.

## 0.9.7 Findings consistency

- The permission table combines both retained object types after an all-object collection. Regression coverage uses a synthetic tree with six descendant directories and 23 regular files. It checks projection, exact-byte ordering, paging, separate root inspection, retained record limits, partial evidence and policy restrictions.
- Switching the permission display, combined or type-specific path rankings and compatibility views reuses sealed data. File listings distinguish available detail from a separate authorized collection request. Principal summaries and the intentionally file- or directory-specific views retain their scope.
- The public repository serves source from main. The first planned GitHub release follows practical platform acceptance. Development ZIPs and checksums can be built and verified locally.

## 0.9.6 Windows compatibility validation

- **Ubuntu CI:** 130 PASS, 2 SKIPPED. ZIP build and verification both passed.
- **Windows CI:** 120 PASS, 12 SKIPPED. ZIP build and verification both passed. The native extended Unicode path and NTFS DACL test passed.
- **Linux portable ZIP smoke test:** startup, Quick Scan of a synthetic tree, bundled Help and About all passed. CLI output, About, packaged source and citation metadata agree on version 0.9.6.
- Regression coverage checks Windows directory identity, stale preference protection, in-tree stage exclusion, reuse of a completed inventory, CSV path separators and UTF-8 report reads.
- Practical Windows user acceptance remains open, including desktop use and manual NTFS ACL checks. Native UNC/SMB, real AD/LDAP, physical Raspberry Pi, enforced server quotas and broader offline HTML browser acceptance also remain open. The broader Linux maintainer acceptance recorded below applies to 0.9.5.

See the [verified 0.9.6 CI run](https://github.com/kmiikki/diranalyser/actions/runs/46269611470) and the [main workflow runs](https://github.com/kmiikki/diranalyser/actions/workflows/verify.yml?query=branch%3Amain).

## 0.9.5 Linux acceptance

### Maintainer acceptance on Linux

The maintainer accepted the 0.9.5 build from commit `ff2ad46` on Linux.

| Manual check | Result |
|---|---|
| Storage Compact layout with the Linear scale | PASS |
| Storage Compact layout with the Log10 scale | PASS |

### Automated verification

- The full Linux suite recorded **131 passes and one skipped test**. The skip is the native Windows extended-path and DACL fixture.
- Linear and log tests use a maximum of 303. They check in-range ticks and gridlines, an unchanged decade ratio on Log10 and a bar reaching the right edge. Tests cover zero and equal values.
- The Qt regression checks full-width maxima and a stable axis across Compact scroll pages for all seven metrics. The side-label Horizontal and Vertical retain their rounded bounds.

### Open validation and known limits

- Native Windows and NTFS ACLs, SMB/UNC shares, real AD/LDAP, Raspberry Pi OS and enforced server quotas remain open. Offline HTML interaction was checked locally with synthetic reports in Chromium on Linux. See the [platform matrix](#platform-acceptance) for other environments.
- A wholly unreadable directory may show zero size or counts. Use the coverage and errors to assess those figures. Focused branch and original observations can have different coverage and observation times.

## 0.9.4 beta candidate

- The extracted 0.9.3 build reproduced missing Compact names and values with 22 synthetic rows in a non-maximized Linux window. The row-height condition skipped every label.
- The 0.9.4 Qt regression checks actual draw calls for all seven metrics in Linear and Log10, including short bars, zero and unavailable values. A visual check in a non-maximized window confirmed both label positions and access to the remaining rows. Scrolling retains the axis scale and grid.

## 0.9.3 beta candidate

- Fresh 0.9.0 and 0.9.1 ZIP extractions reproduced the first-close ValueError when a scan included the installation. The destination validator refused an in-scope write, and the close handler exposed only the exception class.
- Fresh 0.9.3 ZIP tests used the normal GUI close path. A first scan outside the installation produced valid JSON next to the launcher, including when launched from another working directory. A restart loaded the saved values and left the file unchanged on exit. When the installation lay within a scanned source, the new diagnostic identified the scope conflict and the settings file remained absent.
- Compact and side-label Horizontal layouts were exercised with Linear and Log and a shared axis and grid. Compact provided more drawing width, preserved the selected observation without another scan, and survived navigation, a new scan, orientation changes and a restart after Save Settings. The Vertical plot rendered identically across the two values of the Compact preference.
- Large and narrow Log plots were visually inspected in Vertical and both Horizontal layouts. Major lines mark every decade, even where a tick label is skipped. Minor lines use the same transform as the bars and thin out with the available plot width or height. Show grid switches both line weights off while preserving the axes.

## 0.9.2 beta candidate

- Synthetic Qt tests exercised all seven Storage chart metrics in both orientations with Linear and Log10 scales and SI/IEC size units. Tests covered zero, unavailable and empty data, readable scale density, exact hover values and table selection.
- Grid toggling retained the axis coordinates and the active observation. A saved OFF preference survived a restart. Navigation, a new scan and the existing chart activation tests covered the normal GUI entry points.
- New PDF and HTML reports were checked with synthetic counts, sizes and quotas. The report PDF bars retained the expected 2:1 lengths and value labels. Offline Chromium verified linear axes, labels and values for size, file count and quota plots. Reports retain their existing rendering and ignore the Storage grid preference.

## 0.9.1 beta candidate

- Linux automated verification covered numeric and text alignment in all four PDF and HTML report profiles, unit-bearing values, unavailable measurements and values that look numeric in text columns. All four synthetic PDFs were rasterized for visual inspection. Chromium opened the corresponding HTML profiles offline and reversed the chart order twice to confirm that it returned to the original ordering.
- The Help button, Help menu and F1 open the same guide. About displays the current version, beta status, copyright, MIT license and runtime details. The GitHub link is shown when the project's `Repository` URL is configured in `pyproject.toml`.
- Qt captured all synthetic example screenshots directly at 2× scale. The shared Storage PNG is 2,660 × 1,700 pixels. Help was checked at 1×, 1.25× and 2× with PySide6 and PyQt5. The same PNG was visually checked in a local Chromium preview of the GitHub-flavored Markdown guide.
- Maintainer acceptance, live GitHub rendering, and the remaining platform gates are open.

## 0.9.0 beta candidate

- Linux x86-64, Python 3.14 and offscreen PySide6. The full suite passed 120 tests and skipped one native Windows extended-path and DACL test.
- GUI, interactive CLI and batch tests used a synthetic home to verify `~`, `~/projects`, `~/projects/`, absolute and relative paths. A failed source left the usable observation intact.
- The desktop regressions covered incomplete permission coverage with Analysis details collapsed, retained-row omissions, the Help button, F1, offline guide navigation and local images, a missing guide, and opening Help during an active scan.
- The Linux portable check used `unzip` to extract the ZIP to a Unicode path with spaces. Both `./diranalyser.py` and `python diranalyser.py` opened the desktop and responded to `--help`. Tests also opened Help and collected a new observation when launched from another working directory. The ZIP SHA-256 and a newly generated Executive evidence manifest verified successfully.
- In a same-environment synthetic one-million-record Quick Scan, 0.1.8 took 1.153 s and used 28,936 KiB peak RSS. Version 0.9.0 took 1.151 s and used 29,420 KiB. Both retained one node. Each process reported the same peak RSS at 10,000 and one million records.

Known display limits remain. A directory whose contents are wholly inaccessible may show zero for size or counts. Check its coverage and errors before interpreting these values. The original scan and the active directory can show different coverage when they refer to different observation intervals.

Native Windows, NTFS ACLs, SMB shares, AD/LDAP, Raspberry Pi, enforced server quotas and interaction with offline HTML reports in a browser remain open. Mocked providers and compatibility rule checks establish behavior only for the simulated fixtures.

## 0.1.8 release candidate

### Maintainer acceptance on Linux

The maintainer accepted the 0.1.8 build from commit `d8f84a2` on Linux.

| Manual check | Result |
|---|---|
| Unscanned mount points are visible in Storage | PASS |
| An approved mount scan creates a separate observation | PASS |
| **Parent** returns to the original directory view from the mounted filesystem | PASS |

### Automated mount boundary verification

The Linux suite passed 116 of 117 tests. The native Windows fixture was skipped.

- Synthetic mount-table and device fixtures confirm that mounted directories appear in Storage with unavailable counts, while their contents remain outside the original totals. Tests cover decline, separate collection after approval, Parent, cached reopening, nested mounts, changed boundaries and PDF/HTML exclusions.
- Windows volume identification, exclusion of links and junctions, and approved path-based crossing were exercised with simulated providers. Native Windows, NTFS, SMB and the other platform gates remain open. A real Linux mount was checked through read-only mount metadata. Its contents were outside the verification scope.
- The one-million-record Quick comparison used 1.166 s and 28,952 KiB in 0.1.7 and 1.148 s and 29,724 KiB in 0.1.8. Each retained one node. Peak RSS stayed at the same measured level from the 10,000-record warm-up through one million records within each version.

## 0.1.7 navigation correction

The maintainer manually tested and accepted **Use current directory** on Linux in 0.1.7. The automated Linux suite passed 109 of 110 tests. The native Windows fixture was skipped.

- Offscreen Qt tests navigate a 12-level synthetic directory tree with Quick and Detailed, then return to the original root. Back, Forward and Parent reuse available detail. Tests verify scoped requests, independent observations, retained analyses, bounded cache eviction, decline and cancellation.
- **Use current directory** fills the source editor without a scan. Regression tests retain the copied path through navigation, Parent, Refresh, tab and profile changes, and scan completion. Pressing Scan uses the copied path and selected profile for the new session.
- Additional checks cover partial cached listings, the traversal-frame limit, original exclusions, interactive CLI confirmation and refusal to open a branch through a replaced symbolic-link ancestor. A separate authorized read-only Linux metadata check reproduced the missing child rows and verified recovery with a targeted scan while preserving the original observation.
- The fixed-shape one-million-record Quick check retained one node in both versions. Version 0.1.6 took 1.146 s with 29,432 KiB peak RSS. Version 0.1.7 took 1.149 s with 29,632 KiB.

## 0.1.6 release candidate

### Maintainer acceptance on Linux

The maintainer accepted the 0.1.6 portable build from commit `3cb58e3`. The SHA-256 of the ZIP before inclusion of this acceptance record was `83136b669929e501d74c6d95d1e67b41e24712ec379a3f0555d31c6315040951`.

| Manual check | Result |
|---|---|
| Identification of the largest directories | PASS |
| Adjustable permission result limits | PASS |
| Permission result pagination | PASS |
| Owner filtering | PASS |
| OS name resolution | PASS |
| Optional UID and GID columns | PASS |

Native Windows, NTFS, SMB, real AD/LDAP, Raspberry Pi, enforced server quotas and offline HTML browser interaction remain open.

### Automated permission selection verification

| Priority | Verified workflow |
|---|---|
| P0 ranking and counts | A 301-descendant synthetic fixture places its largest branches last. Tests verify recursive sizes, deterministic ties, file rankings, one metadata read per entry and full-scope match counts. |
| P0 identity and privacy | Late UID/GID and ACL matches survive the ownership summary cap. Synthetic unresolved, disabled and expired accounts stay distinct from unknown evidence. Quick Scan creates no permission collector. |
| P1 retention and desktop | Separate root, row and byte accounting, honest incomplete ranking, GUI filters, paging and sorting without collection, and explicit settings persistence. |
| P1 reports and portable | Authorized report snapshots preserve selection counts and verify detached evidence. The Executive selection redacts identifiers, and Performance carries aggregate-only work. |

The Linux suite discovered 103 tests. It passed 102 and skipped the native Windows fixture. The six targeted tests also run against the extracted ZIP. The comparable one-million-record synthetic Quick run used 1.181 s and 29,112 KiB peak RSS in 0.1.5 and 1.144 s and 28,996 KiB in 0.1.6. Each retained one directory node. This is a fixed-shape local check. Native Windows/NTFS, SMB, real AD/LDAP and Raspberry Pi/lab314 acceptance remain open.

For a focused manual check, select a synthetic tree with differently sized branches. Collect directory permissions and check that the largest descendant leads the table. Set a smaller retention limit and collect again. Then select an owner before collection and compare the confirmed and retained counts. For an entirely local exercise, turn off OS name resolution and use the fixture UID or GID.

## 0.1.5 portable correction

The offscreen Qt test drives **Save Settings** in Output and Reporting with an unavailable existing report directory. It also drives the Settings menu save with a simulated hard-link error. Both paths confirm overwrite on an existing settings file. Fresh application processes load the saved OFF value, reload it through the menu and run **Permissions and identity** with zero name lookups. A mandatory lookup restriction overrides a saved ON value, and ordinary Quick Scan collects no identity evidence.

To repeat the test against the built ZIP on Linux, run `DIRANALYSER_TEST_ZIP=dist/diranalyser-0.1.5.zip python -B -m unittest discover -s tests -p test_release_015.py` from the repository root.

## 0.1.4 release candidate

On Linux x86-64 the suite ran 96 tests. Ninety-five passed and one native Windows-only test was skipped. The acceptance suite exercises the actual offscreen Qt tables and dialogs. Synthetic names, SIDs and provider outcomes keep tests independent of local or network accounts. The existing 0.1.3 regression suite remains in use. The native platform and provider gates below remain open.

| Priority | Verified workflow |
|---|---|
| P0 lookup boundary | A plain Quick Scan performs zero lookups. Explicit ACL selection enables bounded OS lookup when allowed. A saved opt-out, command override, legacy settings, budget exhaustion and mandatory policy denial are covered. AD/LDAP and nested group queries default off. |
| P1 desktop | Name-first Linux and simulated Windows views, unresolved fallback, native ID zero, same-name principals, distinct UID/GID roles, exact-byte sorting, filtering, column selection and explicit persistence. Detail tabs preserve POSIX masks and ordered native ACE semantics. Local lookup times and the optional UTC technical JSON are exercised separately. |
| P1 reports | Executive counts distinguish affected accounts and owned bytes. Standard shows readable labels. Technical retains authorized names, identifiers, masks and order. Policy-restricted reloads suppress identifying evidence. Performance carries only aggregate work. |

The extracted portable tree passed its startup and streaming smoke test and seven focused acceptance tests covering conditional lookup, saved preferences, native presentation, sibling bundle collisions, both manifests and the historical daylight-saving transition. The four synthetic PDF profiles contain 2 Executive, 7 Standard, 10 Technical and 1 Performance pages. All 20 pages were rasterized and visually reviewed. The six owner, group and permission screenshots include separate default and numeric-column views. The generated one-million-record Quick workload retained one node, as in 0.1.3.

Use the five permission and ownership views in Findings on an authorized synthetic tree. Compare **Resolve OS names** enabled and disabled in two explicitly collected observations. Toggle identifier columns, save, restart, and repeat. Check **Permissions**, **Owners**, **Groups**, **Account status** and an individual ACL against the same observation. The synthetic PNG and PDF examples in this release show these cases. Native Windows/NTFS/UNC/SMB, real AD/LDAP, Raspberry Pi/lab314, server quotas and offline HTML browser interaction still require acceptance in the corresponding environments.

## 0.1.3 release candidate

The local Linux x86-64 run discovered 91 tests. Ninety passed and the native Windows-only test was skipped. Test data, identities and provider responses were synthetic. Qt ran offscreen. The deployment and native-platform gates below apply to this candidate.

| Priority and workflow | Verified behavior |
|---|---|
| P0 observation and provenance | Scan honors the active view, failed replacement leaves the selected Result ID and scope intact, invalid Custom rules fail before worker launch, cancellation preserves prior evidence, and export never invokes traversal. |
| P0 privacy and streaming | Ordinary collection enables no identity or persistence operation. Restricted policies suppress identifiable detail on export and saved-view reload. Prior bundle tamper, source protection, local-time transitions, output collisions, million-row pagination and native ACL tests remain in the suite. |
| P1 combined statistics | Select, reuse, remove or refresh ordinary statistics. Reports show the selected interval, available capabilities and gaps. Targeted file inspection keeps a separate observation. |
| P1 file detail | One-pass extended CSV retains UTC timestamps. The inspector reuses a complete top-file sample or a matching authorized SQLite inventory. Three scopes, inclusive calendar dates, SI/IEC size filtering, global sort, native path copy and directory actions are covered. A targeted 1,003-match fixture retained 1,000 rows without writing a listing. |
| P1 paths and compatibility | Independent Top 10/25/100 rankings, deterministic ties, all four measurement units, fewer-than-N results and byte caps. The graphical Custom editor uses the shared request validator. |
| P1 permission evidence | Independent ownership and owning-group totals reconcile with regular-file bytes. Root directories, ACL references, lookup budgets, cache reuse, cap disclosure, unknown resolver states, confirmed expired/disabled flags, profile-specific projections and re-import restrictions were exercised. |
| P1 distribution and reporting | Chronological month/year counts, bytes, category drill-down, explicit targeted collection, chart and table populations, source versus report directories, four PDFs and detached integrity verification. |

### Measured workloads

| Version | Generated 1M | Generated 10M | Reducer peak RSS |
|---|---:|---:|---:|
| 0.1.1 | 1.149 s | 11.299 s | 29,060 KiB |
| 0.1.2 | 1.133 s | 11.243 s | 29,404 KiB |
| 0.1.3 | 1.140 s | 11.554 s | 29,028 KiB |
| 0.1.4 | 1.143 s | Not repeated | 29,116 KiB |

The fixed-shape Quick adapter retained one directory node at both sizes. The separate native fixture contained 10,000 files and 100 descendant directories. Wall time including worker startup was 0.0773 s for Quick, 0.1143 s for streaming CSV, 0.1262 s for extended CSV and 0.1421 s for all-object native permission acquisition without name resolution. Each made 10,100 traversal metadata calls with zero errors. Native ACL acquisition adds its separate native calls. Cache state was unmeasured. The Qt heartbeat test recorded a 0.101 s 95th percentile, 0.111 s maximum interval and 0.152 s until cancellation completed.

With a 112 MiB allocation in the launching process, the original Linux resource counter reported 142,991,360 bytes on a 100-file Quick fixture. At child startup its own VmHWM was 25,228 KiB. With a small launcher the original counter reported 25,317,376 bytes. The scanning child had loaded no Qt, Matplotlib or Plotly modules. After switching to the process-specific Linux VmHWM, the large-launcher repeat reported 26,169,344 bytes. The inherited pre-exec high-water effect is reproducible. The earlier field observation cannot be attributed retrospectively to a single cause.

### Portable acceptance and examples

Verify the ZIP against its detached SHA-256 file and extract it into a new directory. Run `python -B scripts/smoke.py` there. Use a small synthetic source with a nested directory and files with known winter and summer modification times. In Findings request Top 25 paths, press Scan, then add a distribution with Analyse. An invalid Custom profile must leave the usable observation available. Enable the extended listing for a fresh scan and compare the local display against UTC CSV. Export all reports twice. Check the two sibling directories, the stable base path, the common Result ID/revision and the per-export Report IDs. Run `python diranalyser.py verify "<bundle>/manifest.json"` on each.

An extracted-package Qt run used winter and summer files, produced two consecutive sibling report directories from the same observation and verified both manifests with the extracted CLI. Eight individual PDF report IDs were distinct across the two exports. The original listing digest stayed unchanged. Verification rejected a tampered copy.

The 11 screenshots in docs/examples cover ten demonstration workflows, with separate Owners and Groups images. The Executive, Standard, Technical and Performance PDF examples contain 2, 7, 9 and 1 pages respectively. All 19 pages were rasterized and visually inspected. The examples use real Linux POSIX mode, access and default ACL observations from a disposable synthetic tree. Fixture identifiers are substituted before aggregation. Account resolution, authority and account states are synthetic. Four PDFs and Executive JSON are linked to one observation in the detached manifest. Regenerate comparable examples with `python -B scripts/examples.py EMPTY_STAGING_DIRECTORY` on an authorized Linux test filesystem with POSIX ACL support. The script is part of the development repository.

Native Windows/NTFS/UNC, real SMB/AD, physical Raspberry Pi, enforced quotas and offline HTML browser interaction await separate acceptance. The tests cover report/HTML generation and simulated Windows provider contracts.

## 0.1.2 acceptance results

The Linux x86-64 suite exercised 78 cases using Python 3.14. One Windows-only native extended-path/DACL case was skipped. The Qt desktop ran offscreen. Native filesystem fixtures were synthetic. Physical Windows, Raspberry Pi, network shares, production identities, enforced quotas and organizational acceptance remain open.

| Area | Evidence |
|---|---|
| Storage and Findings | Immediate files, directory/file mtime separation, explicit non-recursive inspection, ordinary grouped collection, retained-data reuse, applicable criteria and exact SI/IEC quota conversion. Listing and report selections survive scan, failure and cancellation. |
| Large listing | The Qt file dialog opened a generated one-million-row CSV with 100 visible rows. A global minimum-size filter and descending sort found the final twenty records. A separate million-row test checked continuation ordering. Page transitions stream the listing again and may be slower on remote storage. |
| Output safety | Local in-tree CSV, TSV, nested SQLite and report outputs, exclusion of the current staged files, inclusion of pre-existing files, one observation per bundle, base preference stability, sibling collisions, reduced policy and redaction. An altered original listing aborts the export while preserving the observation and existing files. |
| Time and identity | Tested real Helsinki zone rules for both sides of the autumn fold, historical winter time, local PDF/HTML output, UTC JSON/extended CSV and collision-safe local names. Verified new Report IDs and a shared Result ID/revision. |
| Evidence | The four real PDFs share one synthetic lifecycle observation. All 14 pages were rasterized and visually inspected (Executive 2, Standard 5, Technical 5, Performance 2). Separate extracted-text assertions exercise long labels and billion-scale counts. Tests include tamper, missing artifacts, inconsistent IDs and malformed manifests. |
| Package | Allowlisted ZIP with the example PDFs, JSON, manifest and GUI screenshots. Extracted-package smoke testing exercises Unicode paths, a different working directory, independent checksum and example-manifest verification. |

The fixed-shape Quick adapter observed one million records in 1.133 s (883 thousand records/s) and ten million in 11.243 s (889 thousand/s). Linux in-process peak RSS was 29,404 KiB at both sizes with one retained node. Version 0.1.1 recorded 1.149 s, 11.299 s and 29,060 KiB. On a separate run over 10,000 native files, Quick took 0.0774 s and streaming CSV 0.1163 s including worker startup. Each made 10,100 metadata calls and recorded zero errors. Cache state was unmeasured. The generated benchmark measures the reducer, while the native benchmark includes filesystem and process costs.

For manual acceptance, check local date/offset and directory names on the target OS, immediate-file navigation and readable tables at the intended screen size. Export two bundles into the same approved directory, verify both, inspect the source listing and check the four profiles against the decision being documented. On an authorized share, exercise a read-only destination, connection failure and retry. Repeat on native Windows and Raspberry Pi before platform sign-off.

## Requirement traceability

| ID / priority | Delivered behavior | Evidence / open gate |
|---|---|---|
| STO / P0 | Recursive and direct totals, allocation where reported, bounded top files, capacity, first-level rows and synthetic buckets | Native Linux and generated totals, budgets, deep/wide cases; no exact deduplicated physical size |
| NAV / P0 | Retained directory views, branch investigation, stale/mixed observation handling, synchronized clickable chart and table | Session and offscreen Qt navigation tests. The 0.9.2 tests cover both chart axes and persisted grid visibility. Desktop assistive technology and physical displays await checks |
| AGE / P0 | Fixed calendar cutoffs, file/combined predicate, departure waiting period, maximal non-overlapping branches, distributions | Generated 10,000 old siblings versus qualifying parent, equality, future and missing evidence |
| PRIV / P0 | Frozen policy, transient default, explicit output guards, policy-filtered renderers, bytecode suppression, no mutation path for source data | Invalid required policy, restrictive categories, source-inside-program, redacted exports, cancellation and isolated cache tests |
| RUN / P0 | Spawn, coalesced progress, pause, cancellation, kill/reap and failure states | Blocked and killed synthetic workers, native delayed Qt scan, heartbeat and cancel UI measurements |
| REP / P0 | Executive, Standard, Technical and aggregate Performance views, raw analysis ordering, evidence bundle and headless HTML/PDF/CSV/XLSX/JSON | 0.9.10 verifies Top N before display, typed current-analysis exports, profile time formats and exact report identifiers and hashes. See reports.md for the schema boundary |
| CFG / P0 | Validated portable JSON, allowlisted preference serialization, alternate target, create-only first exit and checked overwrites | Settings race/conflict, shell shutdown and the extracted 0.9.3 GUI close/restart tests |
| DIST / P0 | Source-only allowlisted ZIP, checksum, executable Linux launcher, offline guide, cross-CWD Unicode extraction and startup | 0.9.10 application and installer validate independently. Linux offscreen startup and environment lifecycle passed. Windows/RPi native gates remain open |
| PATH / P1 | Versioned Windows/POSIX/optical and custom simulations, bounded sibling collisions, capacity and feature-loss warnings | Rule and Unicode boundary tests; no transfer or physical mastering verification |
| ACL / P1 | POSIX modes and ACLs including masks/default ACL, Windows descriptors and ACEs, bounded findings | Linux native plus synthetic. Windows native DACL evaluation and server share ACLs unverified |
| ID / P1 | Separate numeric identifiers, conditional OS resolution and scoped LDAPS/Kerberos adapter | Synthetic directory states/group cycles; actual AD/LDAP and Windows resolver NOT TESTED |
| NET / P1 | Reuse established OS access, classify errors, preserve existing mappings, provide external authentication workflow | Alternate credential acquisition and direct SMB NOT SUPPORTED. Actual CIFS/NFS/UNC NOT TESTED |
| INV / P1 | Stream listings and local SQLite, explicit partial handling, checkpoint reuse to a new destination, export from inventory | Native synthetic round trips, output authorization, comparison and resume |
| HIST / P1 | Explicit saved observations, scope-compatible aggregate/file comparisons, conservative handling of missing observations | Local synthetic comparisons; redacted scopes cannot establish a compatible identified history |
| QUOTA / P1 | Manual/imported limits and optional current-user filesystem query | Manual units and scope tested; actual enforced server quota and Windows quota provider unverified |
| ADD-01/02/03 / P0 | Matched PDF/JSON evidence, detached verification, no source cleanup executor | Report tests cover integrity, tamper, partial and policy restrictions. Check visible evidence with an authorized reviewer |
| ADD-04 / P1 | Aggregate Performance Summary from existing counters | Zero/partial and privacy tests; physical I/O throughput is unknown |
| ADD-05 / P0 and P2 | Default link/reparse/placeholder boundaries, provider uncertainty | Mock placeholders and native Linux links; full sync topology deferred |
| ADD-06 | Repository instructions, docs, tests, deterministic package verification | Follow the reproducible handover procedure below |
| DUP / P2 | Unified file and subtree matching, independent similarity thresholds, session-only verified digests, dedicated tab and complete CSV/PDF export | Synthetic core, native Linux and Windows checks, simulated network failures and desktop tests. Physical local and approved remote verification remain open. |
| ADV, PDF-A / P2 | Backlog for external dependencies/usage evidence, costs, full storage topology and PDF/A | Deferred. No classification relies on these capabilities |

## First acceptance corrections

| Operator requirement | Verification |
|---|---|
| Identification, optional pseudonyms, policy precedence | Synthetic identified directories and candidate rows, separate listing/inventory permissions, mandatory policy rejection, explicit pseudonym and Performance canaries. Saved projections and JSON imports retain checks. |
| Streaming File/Size CSV | GUI scan with quoted delimiters, Unicode-capable UTF-8/BOM, embedded newline on POSIX, gzip, absolute paths and exact byte accounting. Deferred listing reuses SQLite or a complete retained top-file sample; late selection waits for manual action. |
| Preferences and output resolution | Startup CWD, portable save/load, session-only path under restrictive policy, protected first-exit behavior, one-event Export As, filename limits and collisions. |
| Four reports and retry | Offscreen Qt clicks generate one Executive evidence bundle and three PDFs without a browse dialog or another scan. Verified the manifest, PDF content and identifier-free Performance metadata. Injected permission denial, retried the same result ID. |
| Presentation and compatibility | Sorted findings, per-kind longest rows, profile-specific thresholds and CSV redaction. Existing tests cover both installed Qt bindings and numerical boundary rules. Rendered synthetic Executive pages were visually inspected. |
| Streaming regression | Generated 1,000,000 and 10,000,000 observations took 1.149 and 11.299 seconds with one retained node and 29,060 KiB process peak RSS for both. Native synthetic 10,000-file Quick and CSV jobs each used 10,100 metadata calls with zero errors. One local run including worker startup took 0.068 and 0.114 seconds respectively. These are fixture measurements, independent of production throughput. |
| Distribution | Run the allowlisted ZIP builder and independent verification from the repository. Extraction into a Unicode path tests the shipped entry point from a different working directory. Dependencies come from the selected Python environment. |

The 0.1.1 Linux suite runs 65 cases. One Windows-native extended-path/DACL fixture is platform-gated. The screenshots and Executive PDF in `docs/examples` use generated data. Device, network and organisational acceptance still require the native checks below.

## Recorded baseline suite result

The 0.1.0 baseline ran 53 tests: 52 passed and one native Windows extended-path/Unicode/DACL fixture was skipped on this platform. Ruff static checks for syntax and undefined/unused names passed. The privacy checks include the separate offscreen GUI startup/shutdown, spawn and empty-profile assertions, offline report de-identification and restricted terminal output. The Windows provider mock and native Linux ACL checks exercise different evidence. An actual default ACL on a synthetic Linux directory was inherited by its child; the permission mask and source metadata were checked.

## Test procedure

```sh
python -B -m unittest discover -s tests -v
python -B tests/bench_stream.py
python -B tests/bench_filesystem.py
python -B scripts/package.py
python -B scripts/package.py --verify-only
```

REV-01 through REV-03 exercise bounded wide, deep and fixed-shape traversal. REV-04/05 cover cooperative cancellation, stalled worker termination, process death and staged output. REV-06/07 cover maximal collapse, revisions and replacement evidence. REV-08 through REV-13 concern policy, lookup suppression, settings concurrency, write boundaries and literal treatment in reports. REV-14/15 concern actual renderer and GUI behavior. REV-16 requires a native Windows long-path/UNC test. Consult individual test names for the exact exercised cases. Linux GUI tests use Qt's offscreen platform. Mocked endpoints, unavailable providers and CI definitions do not constitute physical tests.

## Engineering measurements

The declared scale criteria were exact counts/bytes, one metadata call per generated file, bounded retained rows and no file-count-dependent rise in peak RSS after warm-up. GUI targets were p95 below 250 ms on a 100 ms heartbeat, no interval above one second and cancel display below 500 ms. Linux x86-64, Python 3.14.10, one worker; synthetic local data only. Storage cache was not flushed. Elapsed time includes process startup for the filesystem test. These observations are workload-specific.

| Generated Quick records | Elapsed seconds | Process peak RSS (KiB) | Retained nodes |
|---:|---:|---:|---:|
| 10,000 (warm-up) | 0.014 | 28,268 | 1 |
| 1,000,000 | 1.146 | 28,268 | 1 |
| 10,000,000 | 11.251 | 28,268 | 1 |

The generated adapter produces seven logical bytes per file with no source I/O. In-process measurement isolates the reducer. A separate native filesystem benchmark creates 100 subdirectories and 10,000 nine-byte files in temporary memory-backed storage. The baseline walk/stat took 0.0334 s. All modes returned 90,000 logical bytes, 101 retained nodes, 10,100 entry metadata calls and zero scan errors.

| Native mode | Elapsed seconds | Files/s | Sampled peak child RSS (MiB) | Output bytes |
|---|---:|---:|---:|---:|
| Quick | .0804 | 124366 | 25.2 | 0 |
| Inactivity | .0755 | 132524 | 26.4 | 0 |
| Largest 100 | .0754 | 132703 | 26.6 | 0 |
| Compatibility | .1426 | 70145 | 29.9 | 0 |
| CSV | .1141 | 87604 | 30.1 | 268907 |
| SQLite | .0929 | 107697 | 30.7 | 417792 |
| ACL | .1256 | 79627 | 29.9 | 0 |
| Lifecycle | .0832 | 120158 | 33.6 | 0 |

An additional 100,000-file, 100-directory test passed the same exactness checks in all eight modes. The reference traversal took 0.2677 s, Quick took 0.2683 s, compatibility 0.9108 s and ACL 0.8096 s. SQLite occupied 5,414,912 bytes and CSV 2,788,907 bytes. Every mode made 100,100 entry metadata calls with zero scan errors.

RSS for a short-lived spawned process is sampled and may miss the true peak. The offscreen native delayed scan ran at 20 entries/s. A measured 100 ms heartbeat had p95 101 ms and max 102 ms. The cancel control updated in under 1 ms; the job reached terminal state after 61 ms. Forced termination of a blocked synthetic worker is tested separately. No 30–90 minute network workload, production data or platform capacity guarantee is implied.

The tested runtime included Python 3.14.10, PySide6 6.12.0, PyQt5 5.15.11 (Qt 5.15.15), Matplotlib 3.11.2, Plotly 7.2.0, ReportLab 5.1.2, pypdf 7.2.0, Jinja2 3.1.6, Pillow 13.0.0 and openpyxl 3.1.5. Primary desktop interaction tests used PySide6. A separate PyQt5 process scanned a synthetic directory and rendered the selected chart.

The baseline run did not test offline browser interaction. HTML parser tests verified embedded Plotly and zero external script/image references. Chromium startup was blocked by the sandbox, and the installed QtWebEngine QA backend could not load a compatible QtPositioning symbol. See the 0.9.1 entry for the later offline Chromium check. Neither acceptance tool is needed at application runtime.

## Platform acceptance

| Gate | Linux x86-64 | Windows 11 x64 | Raspberry Pi OS ARM64 | Institutional environment |
|---|---|---|---|---|
| Startup, CLI, synthetic scans and portable source | PASS locally | NOT TESTED | NOT TESTED | NOT TESTED |
| GUI navigation and responsiveness | PASS offscreen | NOT TESTED | NOT TESTED | NOT TESTED |
| Headless reports and synthetic decision evidence | PASS PDF/HTML generation and offline Chromium chart interaction | NOT TESTED | NOT TESTED | NOT TESTED |
| SHA-256 file and recursive comparison in v1.0.0 | Native local tests | Native hosted CI on a local disk | Physical check open | Provider-specific support with simulated failure tests. Physical share checks open. |
| Network, share ACL and authentication | NOT TESTED on network | NOT TESTED | NOT TESTED | NOT TESTED |
| Alternate authentication / direct SMB | NOT SUPPORTED | NOT SUPPORTED | NOT SUPPORTED | NOT SUPPORTED |
| Active Directory against a real directory | NOT TESTED | NOT TESTED | NOT TESTED | NOT TESTED |
| Physical long-path and optical target behavior | Rule simulation only | NOT TESTED | NOT TESTED | NOT TESTED |

Use a separately authorized native environment for each outstanding gate. Verify the detached ZIP hash; extract to a Unicode path with spaces and run doctor and scripts/smoke.py from a different directory. Open the GUI, test table/bar navigation and cancel a delayed synthetic scan. Generate an evidence bundle outside the fixture; verify it, alter a disposable copy and confirm verification fails. Check restricted file-list rejection. On Windows include long native paths and a specifically authorized UNC scope. On Raspberry Pi record actual lab314 binding, libraries, memory and results. For institutional use establish authorized scope, policy, retention and pre-existing access separately; check native ownership semantics, partial/error reporting and report usefulness with the responsible human reviewer.

The repository workflow runs the automated suite and builds and checks a disposable portable ZIP on Ubuntu and Windows. The Windows fixtures exercise native directory identity and explicitly authorized output, including in-tree staging and reuse of a completed inventory. Native device acceptance remains open. No real credential, privileged installation or network-share setup is part of the synthetic procedure.

## Handover

From a fresh extracted package, discover the version and dependencies with doctor and run scripts/smoke.py. From the repository, read AGENTS.md, this matrix and architecture.md, then run a representative test via unittest discovery. The detailed user/CLI instructions, provider limits and evidence fields are in guide.md, optional-capabilities.md and reports.md.

A fresh agent used repository documentation without prior discussion. It identified version 0.1.0 via doctor, ran all 16 core tests and the smoke test from a different working directory, verified a new evidence bundle and detected a modified copy. Invalid inventory output was rejected; the synthetic source contents and mtimes were preserved. This exercise also uncovered shell-output policy and offline export problems, subsequently covered by regression tests.

During the 0.1.0 baseline handover, the fresh agent also independently verified the detached checksum, extracted a 33-file package in a Unicode location, and checked that offline regeneration of identified evidence produced redacted PDF, JSON and manifest by default. File hashes for the installation tree and synthetic source were checked. The final package build reruns extraction and smoke validation after documentation changes.
