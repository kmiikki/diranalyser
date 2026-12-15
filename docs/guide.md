# Operating guide

Diranalyser 1.0.1 is a Beta development build that measures logical storage use, searches metadata, and compares files and directory branches. Ordinary scanning, Search and Fast comparison read source metadata. Use it only on authorized directories.

- [Getting started](#getting-started)
- [Scan coverage and error details](#scan-coverage-and-error-details)
- [Branch lifecycle and complete directory exports](#branch-lifecycle-and-complete-directory-exports)
- [Desktop](#desktop)
- [Advanced Search and Metadata Diagnostics](#advanced-search-and-metadata-diagnostics)
- [Duplicates & Similarity](#duplicates--similarity)
- [Batch CLI](#batch-cli)
- [Search commands](#search-commands)
- [Network Storage Assessment – Practical Workflows](#network-storage-assessment--practical-workflows)
- [File listing and report export](#file-listing-and-report-export)
- [Findings and dates](#findings-and-dates)
- [Ownership and native permissions](#ownership-and-native-permissions)
- [Interactive shell](#interactive-shell)
- [Time and coverage](#time-and-coverage)
- [Preferences, policy and upgrades](#preferences-policy-and-upgrades)
- [Platform testing](#platform-testing)

## Getting started

Activate the existing Scientific Python Environment or lab314 with Python 3.14. For the desktop, use the installed PySide6 or PyQt5 binding. The CLI works without Qt. `DIRANALYSER_QT` can select an existing binding. Run `python diranalyser.py doctor` to inspect local capabilities. `doctor --output-directory PATH` also checks destination permissions without creating a file.

On Linux, extract the ZIP with a tool that preserves Unix execute permissions, such as `unzip`. Run `./diranalyser.py` from the extracted directory. `python diranalyser.py` is equivalent and works with extractors that strip the executable bit. On Windows PowerShell, run `.\diranalyser.cmd` in the extracted ZIP or use `python .\diranalyser.py`. The command launcher uses the active Python environment and forwards arguments and the exit code. With no arguments the launcher opens the desktop. Add `cli` for the interactive shell, `scan PATH` for batch mode, or `--help` for commands. From another working directory use the path to the extracted launcher.

The desktop and both CLI modes accept absolute paths, paths relative to the process working directory, and home-relative paths such as `~`, `~/projects` and `~/projects/`. Quote paths containing spaces on the command line. The application uses the operating system's home directory and treats the rest as a literal path. On Windows, pass a drive-qualified path or an already authorized UNC path. On Linux, use the authorized local mount path for a network share. Symbolic links follow the safety rules described under [Time and coverage](#time-and-coverage).

Quick mode counts regular file entries by logical bytes, including direct files in the selected root. Directory counts exclude the selected root. Hard-linked names each contribute their logical size. Capacity is the scope reported by the filesystem. It may describe a share. Allocation and physical reclamation have different meanings. Reported capacity may include data outside the selected tree. Root and first-level summaries survive within the configured limits. A capped or partial scan shows its reasons. Start a targeted scan to collect missing detail.

## Scan coverage and error details

A completed scan can have partial coverage. Counts and bytes in a partial branch describe what the scanner observed. A measured empty branch has zero bytes and zero files. If its contents could not be examined, its totals are unavailable (N/A). Its name, own timestamp and any accessible permission evidence remain usable. Intentional scope exclusions have separate counters. An interrupted or failed scan can also have useful data. A provisional worker checkpoint carries the interval and branch sample actually received.

**Files in current directory** covers only regular files directly under the selected directory. If those files were enumerated and measured successfully, the row can show **complete** even when a descendant branch is unreadable. A failure while enumerating the selected directory or reading an immediate file can leave the direct subtotal partial. In reports saved before v0.9.9, a partial scan without separate direct coverage is shown as unknown when regenerated.

Use **Error details…** for the selected observation or latest attempt. It shows a bounded session-only sample with native operation, exception, errno/WinError, progress, time and retry outcome where available. Select **Copy details** when needed. A single Windows error 59 can be followed by access denied. The CLI option `--error-details` writes diagnostic JSON lines to stderr and keeps the normal JSON result on stdout. Pseudonymisation suppresses identifying fields.

![Error details for a partial synthetic scan, showing the directory open operation, errno 13 and the failed attempt](examples/error-details.png)

## Branch lifecycle and complete directory exports

In Findings, **Analysis scope** applies across analyses. **First-level directories** groups the full observed subtree beneath each immediate child of the selected root. Direct root files have a separate scope. **Normal analysis** opens detailed results. Save Settings keeps the scope for a later launch. Changing the view reuses collected data. When navigation or an analysis needs more data, review its scope before starting another observation.

Latest and oldest modification include the branch root and all observed descendant files and directories. Latest creation uses genuine filesystem birth times. POSIX metadata-change time does not establish creation. Check timestamp availability as well as traversal coverage before interpreting these measurements. A recent deep file can be the latest event in an old directory. The CLI analysis reports separate coverage for each maximum, including missing metadata and incomplete traversal. Machine-readable analysis rows retain UTC instants. Ages in the directory summary use the fixed observation reference.

In **Directory modification times**, select **Lifecycle columns…** to add **Own directory modification (local)**. In this example a nested file gives Active a newer subtree timestamp than its own directory timestamp. Restricted has an observed directory timestamp and unavailable content size.

![First-level lifecycle table comparing latest subtree modification and own directory modification, with a restricted branch marked partial](examples/lifecycle.png)

**Export all first-level directories…** offers all observed names, a filtered list or Top N, with selectable columns and sorting. CSV contains exact bytes and UTC timestamps. JSON uses null for missing data. The paginated PDF identifies its source, interval, coverage and selection. Existing complete branch summaries suffice even if a GUI table shows just one page. If summaries were evicted, the complete export requires a separately authorized collection, with temporary local staging limited to directory summaries. Root enumeration can be incomplete even when every observed name is exported.

```sh
python diranalyser.py scan "Synthetic tree" --analysis modification --analysis-scope first-level
python diranalyser.py scan "Synthetic tree" --directory-summary branches.csv --directory-sort newest_mtime_ns --directory-descending
python diranalyser.py scan "Synthetic tree" --directory-summary branches.pdf --directory-mode filtered --directory-min-bytes 1024
```

Choose **Export current analysis…** in Findings to transfer the active selection to Reports. The [report workflow](#file-listing-and-report-export) describes the content choices and preview.

## Desktop

Enter an authorized path, or use Browse to explicitly enumerate its immediate directories. Choose the profile and optional features, then Scan. Quick is the lightest mode. Inactivity enables timestamp review and distributions. Detailed collects distributions. Lifecycle includes inactivity and distributions. Inventory and exports have separate, explicit controls. Options can request extra per-object I/O or OS/directory lookups. Review the source, capability checks and destinations before starting. Browse does not keep a persistent recent-directory list. Open this guide with the **Help** button, **Help → User guide**, or **F1**. You can select and copy text in the resizable offline window while the main window remains usable. **Help → About Diranalyser** shows the application version, license and runtime details.

A single click selects a row or bar and synchronizes the Storage table and chart. A new scan clears the previous selection in Storage and Findings. Double-click or Enter opens a directory. Backspace or **Parent** moves up. Alt+Left and Alt+Right follow navigation history. Quick and Detailed reuse cached immediate child rows. If a deeper directory lacks those rows, confirm the prompt to scan only that branch. **Cancel** keeps the previous view. Storage shows the selected observation interval and coverage. The root and previous analyses stay available. The bounded navigation cache may evict older branches, and very wide directories may still show **Other directories** after a focused scan. Use the table context menu for a focused investigation. F5 refreshes the displayed scope. Open **Files in current directory** to inspect immediate regular files. When metadata was not retained, confirm a separate non-recursive inspection. Table sorting, filtering, units, scale and chart metric change the current view without a new scan. The filter applies only to retained detail. Pause and cancellation are requests. A blocked operating-system call can delay completion. Closing an active window requests cancellation and waits asynchronously.

Mounted directories in Storage show **Mount boundary – not scanned** and **N/A** for size and counts. Their contents are outside the totals for the current observation. Open a mount row and confirm to scan that filesystem as a separate observation. Parent returns to the original view, where the mount is still shown as an excluded boundary. A cached mount view can be reopened without a scan. A nested mount requires its own approval. Reports state how many boundary entries were skipped.

**Use current directory** copies the displayed directory's absolute path into the source field for the next scan. The field is independent of browsing, Parent, Refresh, tab changes and the selected profile. Edit it, use Browse, or press **Use current directory** again to change it. Select a profile and press **Scan** when ready to start a new session.

The Findings tab gives the selected observation's criteria, feature status, bounded findings and omissions. The Reports tab takes a sealed observation and an explicit local output. Refresh a branch if it has no sealed observation of its own. The Settings menu displays the active settings target. Apply stricter policy stops active work before dropping old session views. Existing authorized outputs remain the operator's responsibility.

Both **Horizontal** layouts place the numeric axis along the bottom. **Compact layout** starts enabled and shows a directory name on the left and its value on the right above each bar, including zero and N/A values. Scroll the Compact rows when they exceed the available height. The X-axis stays visible at the bottom and uses the same scale across all rows in the selected Top N. Clear **Compact layout** to put the names on the Y-axis and values on the right. The choice is available in Horizontal and survives orientation changes, navigation and scans. **Save Settings** keeps it for later launches. **Vertical** places the numeric axis on the left and the directory labels along the bottom. Logical size uses one unit per axis. With **SI** or **IEC**, the largest bar in the chart determines the unit. You can also select a fixed unit. Counts use whole-number ticks on a linear axis, and proportions use percent. Proportions can exceed 100% when logical size exceeds the selected capacity, used-space or quota reference.

The **Linear** scale starts at zero. **Log** uses base 10. Its major gridlines mark every power of ten, even when labels are spaced farther apart. Minor gridlines mark 2–9 within each decade when space permits. Smaller plots may show only 2 and 5 or only the decade lines. Zero values have no bar and are shown at the baseline. An unavailable measurement has no bar and is shown as **N/A** where labels fit. Hover over a row or bar for the exact observed bytes or count. Percentage tooltips show the numerator and denominator. **Show grid** starts enabled. Clear it to hide the major and minor gridlines while keeping both axes. The choice applies across Storage navigation and scans. Use **Save Settings** to keep it for future launches. Reports use their own presentation.

In Compact, the largest positive value in the selected Top N sets the right edge on both scales. For example, an axis can end at 303 while the last labelled tick is 300. On the Log scale the upper decade may be partial, with decade intervals still evenly spaced. The largest bars show their values above the bars. Logical-size labels follow the selected SI, IEC or explicit unit. Hover for exact bytes. All-zero and unavailable measurements use a reference scale and have no bar. The side-label Horizontal layout and Vertical use rounded bounds.

![Storage table and chart from a synthetic demonstration](examples/storage.png)

Storage and Findings size numerical columns to fit their values. Drag a column header divider to change its width for the session. Scroll horizontally to see additional columns.

## Advanced Search and Metadata Diagnostics

Set the source in the main window and open **Search**. Blank filters are inactive. Combine object type, name, optional relative path, extensions, logical size, depth, empty directories, and a timestamp using AND. Choose plain text, wildcard, or safe-subset regex for a name. The extension filter applies to regular files. Directory size means recursive logical regular-file bytes. Incomplete directory rows can show an observed subtotal and keep the comparable size unavailable.

1. To find projects updated in a month, select **Modified**, **Between dates**, and the month's first and last days. Use **Normal** with **Directory tree**. A single match anywhere within a first-level project includes its observed sibling branches and files. An unexpanded first-level directory can be **No match** or **Incomplete**. A match for the source directory itself does not expand all projects.
2. For the newest or oldest files, select **Files**, a timestamp and **Newest** or **Oldest**. The default Top 25 applies to ranked matches before project expansion. Select all matches to remove that cut. Missing values stay outside the timestamp ranking.
3. Use **On date**, **Before date** or **After date** for a single day. Type dates as `yyyy-MM-dd` or click the calendar control. Enable clock times for a precise interval. Day-only Between includes both days. The calendar follows the system zone and may have 23- or 25-hour days. Ambiguous or nonexistent explicit clock times require a different time. See the [time boundary definitions](advanced-search-design.md#calendar-and-ranking).
4. Select **Strict search** to restrict the results to independent matches. Choose **Flat list** for a list of the matches or **Directory tree** to see ancestor paths as **Path context**. The result view stays selected when you change criteria or search mode, run a new search, or refresh. Select **Directory summary** to compare full, partial and uncertain results. Its percentages use observed files and observed logical bytes. Empty and unavailable denominators have no percentage.
5. To find missing timestamps, link problems, denied access, or native metadata errors, select **Anomalies & Diagnostics** and choose the criteria. **Any** matches at least one requested finding and **All** requires every requested finding. The anomalies table keeps each finding separate. Informational findings include zero-byte files and empty directories. **Unsupported** and **Unknown** describe metadata availability. Link diagnostics use targets inferred from the observed local tree without traversing links. Missing metadata and lack of an observed error do not establish content integrity.
6. Click column headings to sort, then move between pages. Use **Export results…** for selected, paged, or complete results, or **Use in Reports** for the selected observation. Full exports are independent of page size. Review the [report scope and privacy controls](reports.md#search-results-and-metadata-diagnostics) before publishing.

![Normal Search with a selected project directory and its descendants](examples/search-normal.png)

![Strict Search with independent matches only](examples/search-strict.png)

![Calendar opened for a Search date field](examples/search-calendar.png)

![Search directory summaries with counts and coverage](examples/search-summary.png)

![Selection of diagnostic criteria for Search](examples/search-diagnostics.png)

![Search anomalies and diagnostic findings](examples/search-anomalies.png)

![Search export configuration and data scope](examples/search-report.png)

## Duplicates & Similarity

Choose a source and open **Duplicates & Similarity**. Select **Files** or **Directories**, choose the scope and click **Analyse comparison**. Normal directory comparison includes branches at different depths and skips ancestor/descendant pairs. **First-level directories** uses the complete subtree of each immediate branch. In Files mode this scope pools files under those branches. **Selected branches** allows up to 32 non-overlapping directory names from the active observation. To analyse within one deeper branch, open it in Storage first. Criteria changes use compatible retained evidence when available. Use **Refresh** or **F5** on the comparison tab to collect a fresh observation after known changes.

Files start with **File name** and **Logical size**. Directories start with **Relative path** and **Logical size**. Names and relative paths are case-sensitive. Modification and creation indicators require observed native values. For file comparisons the relative path is rooted at the source. For directory comparisons it is rooted at each candidate branch. Metadata-only Fast mode is on and SHA-256 is off. Expand a group to view its member paths. File groups can show metadata variants or known aliases. An alias does not establish a separate physical copy.

![Fast file comparison with expanded metadata match groups](examples/comparison-files.png)

Directory comparison defaults to at least 90% by **File count**. **Limit differing files** is off and its default value is one. Enable either threshold independently or enable both to require both. The default minimum is one regular file per nonempty directory. **Include empty directories** is off. Enable **Logical bytes** to score by the share of both subtrees' logical bytes in matched file pairs. Scores are tested before rounding. Repeated files match one to one. A remaining file at the same path counts once as modified. A paired move counts once when relative path is selected and can match at no cost when path is clear. Each unpaired file counts once as missing or additional. With relative path selected, empty directory layout also affects exactness and appears separately in **Difference details**.

![Directory comparisons ordered with an exact group first and 90-percent pairs below it, with a modified file in Difference details](examples/comparison-directories.png)

**Strict** shows exact groups under the selected indicators and keeps the current SHA-256 setting. **SHA-256** or **Verify selected match** requests file-content access when policy permits. The worker checks the source capability before reading. The checkbox starts off on every platform, and navigation, Quick scans, Fast comparison and report generation use metadata or retained evidence. Checksum-verified equality describes file bytes, while differing digests or known lengths establish a content mismatch. Changed, failed, unavailable and cancelled verification have separate outcomes. Either member of an insufficient pair can still have useful metadata. Use **Error details…** for traversal diagnostics and the comparison status for checksum outcomes and resource limits.

![Strict directory comparison with SHA-256 selected and a checksum-verified exact group](examples/comparison-strict.png)

Exact groups come first, with their full paths in alphabetical order. Similar directory matches are pairs in descending similarity order. Check coverage before interpreting results. A fully observed pair can remain useful when the overall search was partial. **Export results…** writes complete ordered CSV or PDF independently of Top N and report profiles. For partial data the button labels the export as partial. **Include differences** adds directory detail rows. **Use in Reports** selects **Current comparison**. **Selected analyses** can also include the section alongside Findings. See [comparison reporting](reports.md#comparison-results).

### Checksum provider compatibility

| Source | Verification requirements |
| --- | --- |
| Local Linux and Raspberry Pi OS | On supported filesystems such as ext4, XFS, Btrfs, tmpfs, F2FS and ZFS, the verifier uses descriptor-relative access, mount ID, native identity and modification/change timestamps. |
| Local Windows | On NTFS and other disk providers that expose a reliable file ID and usable change time, the verifier uses handle-relative opens and compares file ID, volume, size and timestamps. It opens the reading handle with read sharing only. A writer or delete-capable open can produce a sharing failure. |
| Windows SMB/UNC | SMB 2 or 3 handles must expose remote protocol, file ID, change time and the required sharing and path-binding operations. DFS referrals, other remote protocols and objects with missing capabilities stay unverified. |
| Linux SMB/CIFS | The mounted client must expose `serverino`, `cache=strict` or `cache=none`, and zero attribute-cache time (`actimeo=0` or zero `acdirmax` and `acregmax`). SMB 1, offline or reparse objects, missing DOS attributes and missing synchronized file metadata are excluded from verification. |
| Linux NFS | The mounted client must expose `lookupcache=none` and keep close-to-open consistency enabled. File identity, size and timestamps must be available from a synchronized metadata query. |

The application uses existing approved mounts and UNC access. Mount options and credentials remain managed outside Diranalyser. File checks use the live provider and do not establish snapshot isolation. Windows directory enumeration can lack a per-file native ID. In that case the verifier checks the observed length and timestamps and binds native identity from the start of verification. Changes made before verification that preserve the observed metadata can remain undetectable. Some providers can update access times or recall bytes without exposing an offline marker.

Progress shows processed and remaining candidates, bytes actually read, an estimated total before skips, cache hits or retries, average read rate, elapsed time and unverified outcomes. Verification runs one streaming reader. **Cancel** stops between chunks. An unresponsive provider can delay a native call and require the existing worker termination path. The earlier usable observation remains available. Session-only cache entries are reused only after validating identity and file version again.

## Batch CLI

```sh
python diranalyser.py scan ./fixture --quiet --json
python diranalyser.py scan ./fixture --aggregation-depth 2 --traversal-depth 3 --exclude 'work/*'
python diranalyser.py scan ./fixture --departure 2019-06-01 --waiting-months 4
python diranalyser.py scan ./fixture --compatibility windows-legacy --projected-root 'C:\Archive'
python diranalyser.py scan ./fixture --acl --acl-scope directories --quota-bytes 100000000
python diranalyser.py scan ./fixture --list-all-files --output-directory ../approved
python diranalyser.py scan ./fixture --personal --inventory ../approved/items.sqlite
python diranalyser.py scan ./fixture --format svg --chart size --output ../approved/storage.svg
python diranalyser.py scan ./fixture --duplicates directories --similarity 0 --difference-limit 1 --comparison-output ../approved/comparison.csv
python diranalyser.py scan ./fixture --duplicates files --match-by "" --sha256 --comparison-output ../approved/verified.csv
python diranalyser.py scan ./fixture --personal --identified --format json --output ../approved/first.json
python diranalyser.py inspect ../approved/first.json --personal
python diranalyser.py compare ../approved/first.json ../approved/second.json --personal
python diranalyser.py report ../approved/aggregate.json --source-root ./fixture --format pdf --output ../approved/review.pdf
```

Pass frontend options after the subcommand. See `scan --help` for all options, resource budgets and outputs. File-listing columns and target profile IDs are documented in optional-capabilities.md. New output may be created inside the source tree when policy permits. The scanner excludes its current staged outputs. Earlier exports are ordinary source objects unless explicitly excluded. Existing source data is protected. Deployment policy may require a separate output directory. Existing result files are protected. A relative path on the CLI uses the process working directory. Batch never prompts for credentials or modifies preferences. The terminal may redirect or record its own arguments and output. The selected report projection is written to stdout with `--json`. Use `--pseudonymise` or `--report performance` for output without source labels. Progress goes to stderr. Exit codes are 0 for complete within scope, 2 for invalid requests or policy refusal, 3 for partial traversal or a requested capability with incomplete coverage, 4 for failed operations and 130 for interruption. Review feature-specific statuses even when traversal completed.

## Search commands

Use the `search` subcommand for a supervised metadata search. The CLI and desktop use the same criteria and retain one observation for result projections. An invalid query is refused before traversal. See `search --help` for names and limits and `search --list-anomalies` for diagnostic criterion IDs.

```sh
python diranalyser.py search ./fixture --strict --object-type files --name '*.csv' --name-mode wildcard --json
python diranalyser.py search ./fixture --condition between --from-date 2026-03-01 --to-date 2026-03-31 --view summary
python diranalyser.py search ./fixture --strict --timestamp modified --condition after --date 2026-03-01 --from-time 13:15
python diranalyser.py search ./fixture --condition newest --top 25 --view tree
python diranalyser.py search ./fixture --anomaly zero_byte_files --anomaly future_modification_time --anomaly-logic any --view anomalies
python diranalyser.py search ./fixture --strict --page-size 20 --json --pseudonymise --format csv.gz --output ../approved/results.csv.gz
python diranalyser.py search ./fixture --format evidence --output ../approved --pseudonymise
```

Normal Search is the default. Use `--mode strict` or `--strict` for independent matches. Choose `--view flat`, `tree`, `summary`, `anomalies` or `exceptions`. `--sort COLUMN` and `--descending` change row order in flat views. The hierarchy uses stable path order. Newest and Oldest open the flat view by default. Directory summaries also support `--filter any-match|full|partial|no-match` and `--min-match-percentage P`. `--page` is one-based and `--page-size` controls only the console projection unless the export scope is `page`. JSON goes to stdout and progress goes to stderr. Specify `--error-details` to print the projected diagnostic sample on stderr. Size operands are logical bytes. Repeat `--extension` to search multiple extensions and `--anomaly` for multiple diagnostic criteria. `--anomaly-logic all` requires every specified diagnostic. `--acl` authorizes permission analysis. Add `--no-identity` to use native IDs with permission analysis. OS name resolution is used for the unresolved-user-or-group diagnostic when enabled by the selected settings and policy.

Timestamp options are `modified`, `created`, `accessed` and `changed`. Conditions are `all`, `newest`, `oldest`, `before`, `after`, `between`, `on`, `within` and `older`. For relative time, pass `--age N --age-unit days|weeks|months|years`. The reference instant stays fixed in the observation. `--all-matches` removes the Newest or Oldest rank limit. Dates are `YYYY-MM-DD` in system local time by default. `--timezone` accepts an available IANA identifier. The machine-readable projection preserves UTC instants.

Search creates no persistent artifact unless an output format is selected. `--format` accepts `pdf`, `html`, `xlsx`, `csv`, `tsv`, `csv.gz`, `tsv.gz`, `json` and `evidence`. Use a new explicit `--output` path or `--output-directory` for automatic naming. Evidence takes an existing directory and writes a new bundle there. `--export-content` selects the report table or summary. `--export-scope matches` selects independent matches and `--export-scope included` uses the full Normal listing. The default `mode` scope exports the entire retained mode projection. The `selected` scope uses repeated `--selected` relative paths, and the `top` scope uses `--report-limit`. `--report performance` produces aggregate output. `--pseudonymise` applies to the console and exports. Destination and publication approval rules also apply to Search.

For a larger disposable workspace, explicitly select `--search-disk-directory` with an absolute, verified local directory and an inventory-enabled policy. The directory must be outside source, installation, repository and recognized sync scopes. `--workspace-bytes` sets the retention budget. The maximum is 256 MiB in memory or 1 GiB in an authorized disk workspace. A budget-limited result reports partial coverage.

In `diranalyser.py cli`, type `search PATH [OPTIONS]`. Omit `PATH` when a current directory is selected. Type `search-results --mode strict --page 2 --json` to reproject the retained Search observation without reading the source again. `search-results` also takes the report and export options. Ctrl+C cancels Search and preserves the previous usable interactive observation. Batch exit codes are 0 for complete results within the selected scope, 2 for an invalid request or policy refusal, 3 for partial results, 4 for a failed operation, and 130 for interruption.

## Network Storage Assessment – Practical Workflows

Use an already authorized mount or UNC path. Begin with a small representative scope and review **Coverage** and **Error details** before interpreting rankings. Use a separate approved local directory for reports.

| Task | Workflow |
|---|---|
| Locate the largest directories | Run **Quick Scan** and sort **Storage** by logical size. Open a branch to compare its immediate children. |
| Locate the largest individual files | Enable **Largest files** before scanning, or choose **Files** in Search, set a minimum size, and sort by logical size. |
| Review allocation across first-level directories | Use the first-level Storage chart and table, with a consistent byte unit. Review directly contained root files separately. |
| Find long-unused collections | Select Inactivity in Findings and use the required cutoff. Review unknown timestamps and the source's retention policy. |
| Find recently modified collections | Select **Modified** and **Newest** or **Within last** in Search. Use directory summaries to see how modifications are distributed. |
| Find active project trees | In Normal Search, select a modification period. Expand a first-level tree to inspect independently matched objects and their context. |
| Locate exact individual files | Use Strict Search, **Files**, and combine a name or extension with date, size or relative path. Export matches for review. |
| Locate older material | Select **Before date** or **Older than**. Use **Modified** for observed change history or **Created** when genuine birth time is available. |
| Identify duplicate and similar trees | Use **Duplicates & Similarity**, choose a scope, and start with metadata comparison. Request content verification only where separately authorized and supported. |
| Find missing metadata and denied access | Select **Anomalies & Diagnostics**. Choose the specific missing fields or **Access denied** and review native codes and subtree coverage. |
| Brief management | Export an **Executive Summary** with scope, coverage, logical usage and selected findings. Use pseudonymization when sharing calls for it. |
| Document technical evidence | Export a **Technical Report** with acquisition criteria, exact times, exceptions, and the observation ID. Verify a detached bundle manifest when applicable. |

Logical bytes count names and can include multiple links or copies with shared storage. Use the storage provider's independent accounting to estimate physical space reclaimable after an approved action. Diranalyser supports review. The responsible data owner authorizes archiving or deletion separately.

## File listing and report export

Select **List all files (CSV)** beside Scan to stream one UTF-8 record per observed regular file to the displayed output directory. The default header is `File,Size`. Select **Include modification times in CSV** before scanning to authorize the extended `File,Size,Modified,Extension` listing. The same traversal supplies complete UTC timestamps in the CSV and local times in the desktop inspector. A complete retained top-file sample or an authorized inventory can also supply those timestamps. A basic listing alone preserves only path and size. File contains the absolute native path. Size is the exact logical byte count. The selection stays active until cleared or the application restarts. Quick Scan alone creates no file-level output. Options can independently request a SQLite inventory when authorized. Reports → **Open / export retained listing** opens a completed list or exports from a complete retained file sample or authorized SQLite inventory. Without complete retained rows, the window explains that another scan is needed and waits for the operator.

File-list settings offer comma (factory default), semicolon, tab, pipe or one printable punctuation delimiter, UTF-8 with or without a BOM, gzip and a policy-gated lossless CSV mode. A CSV reader handles separators, quotes and embedded newlines. In the basic listing, safe mode protects formula-leading fields. Machine mode preserves literal Unicode fields. For absolute POSIX paths containing non-UTF-8 bytes, a field starting with `fsbytes:` contains the hexadecimal native path bytes. Decode those bytes when reconstructing such a path. Advanced listings have their own columns and escaping conventions.

The Reports tab shows the effective directory. **Export As…** selects a destination for one event. **Browse…** sets a session default. **Settings → Output and Reporting → Save Settings** persists a default if policy permits. A blank preference uses the working directory at application startup. Automatic first-exit settings creation omits the output directory. Choose a writable, approved directory. Administration permits explicit in-tree output. Deployment policy can restrict it or permit only specific destinations. The application requests approval before identifiable GUI output to a recognized Git, installation or sync directory. A replacement directory requires an operator choice. Sync detection covers common directory names and OneDrive environment locations, and does not inspect cloud accounts.

Use **Report content** to choose **General overview**, **Current analysis**, **Selected analyses** or **All collected analyses**. For **Selected analyses**, open **Choose analyses…**. Set **Report profile** and **Output format**, then review the observation, coverage, filenames and row counts under **Export preview**. **Preview section details…** shows the scope, filters and availability of each section. See the [report guide](reports.md) for regeneration and integrity verification.

![Reports tab with Current analysis, Standard Report, PDF output and the first-level lifecycle preview](examples/reports.png)

**Export** uses the current sealed observation. **Export all report profiles** writes Executive, Standard, Technical and Performance from that observation. The default bundle directory is diranalyser-{source}-{YYYYMMDD-HHMMSS}. All four PDFs, Executive JSON and the detached manifest share this directory. An additional chosen format and an authorized, verified copy of the observation’s listing can be included. Choose source-independent naming, flat output, listing inclusion and optional directory opening under Output and Reporting. Pseudonymisation omits source names and identified listings. **Open Output Directory** opens the latest bundle. The base preference continues to point to its parent. Select a generated artifact to open it, copy identifiers or verify the evidence. **Open Last Report** opens the most recent successful artifact. Failed exports leave the observation available for retry. Report collection, complete listings, ACLs and directory services each have separate activation.

Automatic names use program, source basename, profile and a single system-local timestamp per event. The default timestamp format is `YYYYMMDD-HHMMSS`. Output and Reporting provides the format, optional stem, component switches and preview. Collision suffixes such as `-2` preserve existing artifacts. Pseudonymised names omit source and free-text stems. Performance names always use a neutral performance stem. Export As can select a different directory for redacted outputs. In batch mode, `--format pdf` and `--list-all-files` can generate names in the effective directory. Use `--output-directory` for a one-time directory or `--output` for an explicit target. Recognized publication-risk locations require `--approve-publication-risk` for identified batch output.

## Findings and dates

Options lists every implemented compatibility profile and accepts a projected destination root. For Custom, select **Edit custom rules…**, choose a measurement unit and enter positive limits or a case rule. A full-path limit requires an absolute projected destination root. The CLI accepts the same fields in JSON. In Findings, **Compatibility** lists retained violations and warnings, including the measured object, unit, applicable limit and excess where relevant. A dash means the rule has no numeric threshold. **Longest file paths**, **Longest directory paths** and **Longest components** work independently of compatibility. Choose Top N (1–1,000), relative or absolute paths, and Unicode code points, UTF-8 bytes, UTF-16 units or filesystem bytes. A minimum of zero includes every measured length. The table states the collected limit and any byte-budget truncation. **Export compatibility CSV** exports the retained rule findings, including their profile and status. Totals may exceed the bounded detail shown. Largest files, inactivity, permissions, quotas and distributions have sortable tables. **Technical JSON** exposes the authorised report projection.

Storage and Findings tables show local time to the second. Hover over a timestamp for its time zone, UTC offset and any metadata coverage qualification. Repeated wall-clock times at the end of daylight saving time can have different offsets. Machine-readable report timestamps and the extended CSV Modified field retain ISO 8601 UTC values. The Technical Report gives the offset with each timestamp. Scroll horizontally for combined latest modification, the directory's own mtime and the latest descendant regular-file mtime.

The default listing has exactly two columns. Select extended listing for **File, Size, Modified, Extension** in machine-readable exports. A tab delimiter produces a TSV file. Compression appends .gz. Existing saved valid delimiters take precedence over the factory default. Full streamed listings use collection order or the source inventory/listing order. The file inspector's **Export filtered** uses this same source order. **Export selected** follows the displayed page.

Select an analysis in **Findings** to inspect the current sealed scope. **Select statistics…** groups ordinary analyses for one traversal. **Analyse** uses compatible retained data or starts the requested collection. Additional scans create separately identified observations. Directory views distinguish retained detail from total objects. Double-click a distribution row to examine its group. A missing group detail can be collected in a separate explicit traversal with up to 1,000 matching rows and 1 MiB of accounted metadata in memory. The dialog identifies this new observation and preserves the selected category. Reports continue to use the original selected observation. **File listing → Analyse** opens a paged view with global search, sorting, three scopes (immediate files, the selected directory recursively, or the entire original tree), minimum size with SI/IEC units and inclusive local-date filters. Column headers sort the full available population. The context menu copies native paths or opens the source or containing directory. Exporting selected or filtered rows requires file-output permission.

**Scan** starts fresh with the active Findings view and the ordinary selections retained for the session. **Analyse** reuses compatible sealed data or explicitly starts collection. Remove individual choices or use **Clear selection** in **Select statistics…**. **Reports** identifies the selected scope, interval, coverage, available capabilities and missing selections. **Collect selected statistics together** requests a new observation. An invalid Custom request, cancellation or failed source preserves the last usable observation.

### Default analysis order

Changing the analysis selects its default order automatically. Click a column heading to change the sort and click it again to reverse the direction. Both scopes order exact observations before applying Top N, display bounds or paging. Unavailable values follow measured values, including zero, in both directions. Equal measurements use the retained object path or native key and stable category order. A table ranks the retained population. Collect a larger ranking if the current observation does not contain enough detail for a different order.

| Findings analysis | Default order |
| --- | --- |
| Largest files, Largest directories, Storage distribution | Logical bytes, largest first. First-level Largest files compares the largest retained file in each immediate branch and the root-file group. |
| Directory modification times, Most recently modified | Latest observed modification in the subtree, newest first. |
| Oldest modification | Earliest observed modification in the subtree, oldest first. |
| Directory creation times | Latest observed native birth time in the subtree, newest first. |
| Inactivity | Oldest last activity first, using the active combined or file-only criterion. |
| Regular file count, Descendant directory count | Highest count first. |
| Show all directories | Relative directory path, ascending. |
| Longest paths, Longest file paths, Longest directory paths, Longest components | Measured length, longest first. Longest paths applies the limit independently to each object kind. |
| Compatibility, Directory compatibility, File compatibility | Excess over the rule limit, largest first. The first-level Compatibility rollup starts with the most affected objects. |
| File size | Numeric size bands, largest first. |
| File age, Directory age | Numeric age bands, oldest first. Unavailable or future observations follow measured bands. |
| File type | Observed regular-file count, largest first. |
| Modification month, Distributions | Calendar periods in chronological order. |
| Directory depth | Numeric depth, shallowest first. |
| Permissions, Owners, Groups | Observed logical bytes, largest first. |
| Account status, Unresolved identities | Principal label, ascending. |
| Observation, Size / Quota, Coverage and exclusions, Permissions Summary | Metric label, ascending. |
| File listing inspector | Path, ascending. |
| Technical JSON | Structured observation in its schema order. |

Distribution controls can switch to category order or rank by count or bytes. **Export current analysis…** retains the current order, filters and page. **Selected analyses** and **All collected analyses** use the default order.

### Ownership and native permissions

Under **Permissions and identity**, choose directories (the default), files, or both, then select **Analyse**. Use Owners or Groups for object counts and logical sizes, Permissions for native ACLs, and Account status or Unresolved identities for lookup results. Double-click to inspect associated records. **Include permissions in combined scans** controls subsequent collection. Explicit ownership or ACL collection defaults to **Resolve OS names** when policy permits. The operating system may contact network directory services. Clear the box to use native identifiers. **Save Settings** retains your choice in `resolve_os_names`. A plain Quick Scan performs no identity lookups. Additional AD/LDAP account-state and nested group queries default off. Use **Provider settings…** for the session LDAPS host, base and optional nested group budget. The lookup control explains missing dependencies or policy restrictions.

With **Normal analysis** and permission collection scope **all**, the Permissions table starts at **All**. It combines retained descendant directories and regular files, with shared sorting and paging. **Directories** and **Files** filter the same observation without collecting metadata or resolving identities again. **First-level directories** shows permission rows for immediate directories. The logical size column sorts by exact bytes. Use **Inspect scan root** for the separate root record. The checked, confirmed and retained counts describe the collection. The page counter describes the selected display. Directory and file detail have separate retention budgets, and recursive directory sizes can overlap. Owners, Groups and account views summarise the collected scope.

Before **Analyse**, open **Permission filters and limits…**. Enter exact owner or group names, numerical IDs or typed identifiers such as `UID 1005`, `GID 1005` or a full SID. The native-ID field searches ownership and ACL references, while the ACL principal field searches explicit native references. Account states apply to observed owning and referenced principals. Disabled and expired require confirmation from the configured directory provider. Enter an exact POSIX octal mode or select an applicable ACL criterion. Select a minimum logical size in bytes or SI/IEC units. Active filters are combined and applied to the entire observed scope. **All objects** clears the filters in the dialog. Principal selectors stay in the session.

The default retention is 1,000 matching descendants with a 4 MiB detail budget and 100 results per page. Files use their individual logical size. Directory sizes include the observed subtree and can overlap. When collecting both object types, the retention budget is split between them. Page size and sorting operate on the retained results. Recollect explicitly to change the predicate, scope or retention limits. **Save Settings** retains scope, row and byte limits, page size, minimum size and its unit.

The selection summary shows the scope, observation time, coverage, active filters, checked objects, confirmed matches, retained detail and ordering. Important coverage and evidence warnings stay visible. Open **Analysis details** for per-object-type counts, retention budgets and lookup outcomes. It starts collapsed. Reports retain the technical breakdown. ACL acquisition, identity lookups and storage traversal have separate coverage. Ownership and identity summary views use bounded, scope-wide counters. The result list and authorized report examples show the selected matches. See [optional capabilities](optional-capabilities.md) for provider configuration and [report evidence](reports.md) for integrity verification.

The Owner and Group columns show observed names, with `UID 1005`, `GID 1005` or the original complete Windows SID as fallbacks. **Select columns…** reveals native identifiers and octal POSIX mode. Choices apply to the current platform and view. Use **Save Settings** to restore them at the next launch. Owners and Groups accept a name or native ID filter and sort logical sizes by exact bytes. Right-click a cell to copy its value. Totals include the scanned root and attribute each regular file to its observed owner and owning group.

Double-click an object for its owner, group, lookup times and native permissions. Inspect the access ACL and default directory ACL in separate tabs. Each ACL uses its own mask for named users, named groups and the owning group. Windows shows the descriptor's primary group separately from the ordered DACL, including ACE type, inheritance, configured rights and optional native masks and SIDs. **Copy technical JSON** copies the selected retained record, including UTC timestamps. Ordinary views use local time. Opening a detail or changing the display reuses the selected observation.

Windows first tries ordinary OS SID resolution. On a UNC source, an unmapped SID can receive a second lookup against the computer named in that UNC path. Both use the current OS session. Results and lookup failures are reused only within that provider and observation. A documented ONTAP UNIX-permission SID can identify a numeric UID, GID or UNIX other even when the server does not supply a name. Inspect its raw SID in the technical columns. A descriptor observed over SMB may be the server's translation of UNIX permissions. The branch root's descriptor describes that object alone. Effective access remains unknown. [NetApp UNIX permission SID forms](https://kb.netapp.com/on-prem/ontap/da/NAS/NAS-KBs/How_does_ONTAP_generate_permissions_for_NFS_and_CIFS_clients_when_the_volume_security_style_is_not_native_to_the_protocol) · [Microsoft LookupAccountSidW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupaccountsidw)

Name resolution and account status are independent. A directory search can report no match in its configured scope. An account can be both disabled and expired. Unresolved names and provider failures leave account deletion and effective access unknown.

In **Size / Quota**, enable the manual analytical target, enter a positive amount and select an SI or IEC unit. **Apply quota** updates the current summary, chart and later reports. **Save Settings** retains its exact byte value. Logical size can exceed this target. Filesystem capacity and native quota are separate measurements.

## Interactive shell

Start with `cli`, then `scan "Synthetic tree"`. Use `ls`, `open 1`, `cd "Branch name"`, `up` and `pwd`. Confirm a branch collection when directory detail is missing. Ctrl+C cancels the scan. Numbered ASCII bars work on a plain terminal. Use `largest files 25`, `largest dirs 10`, `inactive 5y`, `compatibility fat32`, `permissions`, `quota 100000000`, `summary`, and `report evidence "../Approved outputs"`. The commands that need fresh source evidence initiate a focused scan. Quota recalculates a manual target in the current view. Use `help` for settings and navigation commands, and `exit` for normal shutdown.

## Time and coverage

Traversal uses bounded, read-only metadata collection. Directory links and reparse points are subject to the existing no-follow rules. Mount boundaries are shown separately and require an explicit focused scan to cross. A directory whose contents are entirely inaccessible shows N/A for content size and counts. Check the coverage and error information before drawing conclusions. Consult the interval and coverage for the displayed scope: the original scan and the active directory can refer to different observations and show different coverage.

An mtime strictly before the fixed cutoff qualifies. Equality counts as recent. Relative years and months follow calendar boundaries with end-of-month clamping. Dates without an offset mean UTC. A departure date supplies the activity cutoff unless overridden. The waiting period determines the earliest review date. Combined mode considers directory and regular-file mtimes. File-only mode is labelled separately. Missing, excluded or future observations can prevent a qualifying whole-branch conclusion. Candidate counts and bytes refer to maximal non-overlapping branches, independently of the displayed row cap. Copying and restoring metadata, filesystem timestamps, cache effects and activity during a scan affect interpretation. No timestamp establishes no reads or a right to delete.

## Preferences, policy and upgrades

Factory preferences live in code. A versioned `diranalyser.json` beside the script overrides them. See `diranalyser.example.json`. Command-line/session choices apply last. Interactive exit creates missing default settings once, next to the launcher even when started from another working directory. If the installation is inside a scanned source, the exit message explains why it was protected. Use **Save settings as…** outside every scanned source or close a session that keeps the installation outside the scanned scope. An existing file requires explicit Save. Save As and Load choose an explicit target. Factory Defaults affects the session. External changes to a previously loaded target trigger a save conflict. An invalid existing preference file is preserved. Basic batch, help, version and doctor do not create preferences.

Search starts with **Directory tree** when the settings have no saved result view. Choose a view and use **Save settings…** to reuse it after restarting.

Administration is the factory operational profile. It displays real directory names, permits ordinary identified reports and allows an explicitly requested file listing. Quick Scan starts with no listing, SQLite inventory, history, reporting, ACL collection, identity lookup or directory enrichment. Personal mode can request additional permissions for persistent inventory or history. Neither profile grants OS rights.

A managed installation can set `DIRANALYSER_POLICY` to a required JSON file. Without this variable, an adjacent `diranalyser-policy.json` is used if present. Optional `--policy` cannot override the deployment policy. Missing required files, invalid policies and unknown fields stop startup. Policy JSON uses `schema_version: 1`. Explicit policy documents retain conservative legacy defaults for omitted fields. The distribution includes [an example organizational policy](../diranalyser-policy.example.json).

This example permits identified on-screen directory labels and restricts ordinary reports to pseudonyms. Set `mandatory_pseudonymisation` to true to suppress labels even if preferences request them. Set `output_roots` to an array of approved absolute local directories to limit exports. An empty array denies all destinations. Older policies omitting `file_listing` inherit the old `inventory` permission for file lists. Keep the deployment policy and launcher under appropriate OS controls.

For upgrades, extract into a clean directory and verify the published checksum against a trusted reference. Preserve the operator's existing preferences and authorized outputs separately. Test the new copy with doctor and the synthetic smoke check, then explicitly transfer the approved configuration. Never replace or remove user outputs as part of program installation.

## Platform testing

Physical v0.9.7 testing established Windows local and UNC scans, ordinary Windows name resolution and native DACL collection. Physical v0.9.8 testing identified the direct file coverage, column width and count-label issues corrected in v0.9.9. The corrected build and server-mapped UNIX identities still require focused site checks. Raspberry Pi, LDAP and enforced server quotas have separate gates. The [acceptance record](acceptance.md#platform-acceptance) distinguishes synthetic tests and rule simulations from native acceptance.
