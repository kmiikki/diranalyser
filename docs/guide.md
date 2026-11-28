# Operating guide

## Ordinary analysis

Use Python 3.14 in the existing compatible environment. GUI binding precedence is PySide6 then PyQt5. DIRANALYSER_QT can choose an existing binding explicitly. On Windows PowerShell enter `python .\diranalyser.py gui`. On Linux or Raspberry Pi use `python diranalyser.py cli`. An already authorized Windows UNC path or OS-mounted directory can be passed as the source. Linux does not translate a Windows UNC string into an SMB connection. Run `doctor` or `doctor --output-directory PATH` to inspect installed capabilities. The optional directory check tests permissions without creating a file. Physical platform and provider evidence is in acceptance.md.

Quick mode counts regular file entries by logical bytes, including direct files in the selected root. Directory counts exclude the selected root. Hard-linked names each contribute their logical size. Capacity is the scope reported by the filesystem. It may describe a share. Allocation and physical reclamation have different meanings. Reported capacity may include data outside the selected tree. Root and first-level summaries survive within the configured limits. A capped or partial scan shows its reasons. Start a targeted scan to collect missing detail.

## Desktop

Enter an authorized path, or use Browse to explicitly enumerate its immediate directories. Choose the profile and optional features, then Scan. Quick is the lightest mode. Inactivity enables timestamp review and distributions. Detailed collects distributions. Lifecycle includes inactivity and distributions. Inventory and exports have separate, explicit controls. Options can request extra per-object I/O or OS/directory lookups. Review the source, capability checks and destinations before starting. Browse does not keep a persistent recent-folder list.

A single click selects a row or bar. Double-click or Enter opens a directory. Backspace navigates to the parent with table/chart focus. Alt+Left and Alt+Right follow navigation history. Use the table context menu for a focused investigation. F5 refreshes the displayed scope. Open **Files in current directory** to inspect immediate regular files. When metadata was not retained, confirm a separate non-recursive inspection. Table sorting, filtering, units, scale and chart metric change the current view without a new scan. The filter applies only to retained detail. Pause and cancellation are requests. A blocked operating-system call can delay completion. Closing an active window requests cancellation and waits asynchronously.

The Findings tab gives the selected observation's criteria, feature status, bounded findings and omissions. The Reports tab takes a sealed observation and an explicit local output. Refresh a branch if it has no sealed observation of its own. The Settings menu displays the active settings target. Apply stricter policy stops active work before dropping old session views. Existing authorized outputs remain the operator's responsibility.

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
python diranalyser.py scan ./fixture --personal --identified --format json --output ../approved/first.json
python diranalyser.py inspect ../approved/first.json --personal
python diranalyser.py compare ../approved/first.json ../approved/second.json --personal
python diranalyser.py report ../approved/aggregate.json --source-root ./fixture --format pdf --output ../approved/review.pdf
```

Pass frontend options after the subcommand. See `scan --help` for all options, resource budgets and outputs. File-listing columns and target profile IDs are documented in optional-capabilities.md. A source and every output destination must be distinct. Existing result files are protected. A relative path on the CLI uses the process working directory. Batch never prompts for credentials or modifies preferences. The terminal may redirect or record its own arguments and output. The selected report projection is written to stdout with `--json`. Use `--pseudonymise` or `--report performance` for output without source labels. Progress goes to stderr. Exit codes are 0 for complete within scope, 2 for invalid requests or policy refusal, 3 for partial traversal or a requested capability with incomplete coverage, 4 for failed operations and 130 for interruption. Review feature-specific statuses even when traversal completed.

## File listing and report export

Select **List all files (CSV)** beside Scan to stream one UTF-8 record per observed regular file to the displayed output directory. The first row is `File,Size`. File contains the absolute native path. Size is the exact logical byte count. The selection stays active until cleared or the application restarts. Quick Scan alone creates no file-level output. Options can independently request a SQLite inventory when authorized. Reports → **Open / export retained listing** opens a completed list or exports from a complete retained file sample or authorized SQLite inventory. Without complete retained rows, the window explains that another scan is needed and waits for the operator.

File-list settings offer comma (factory default), semicolon, tab, pipe or one printable punctuation delimiter, UTF-8 with or without a BOM, gzip and a policy-gated lossless CSV mode. A CSV reader handles separators, quotes and embedded newlines. In the basic listing, safe mode protects formula-leading fields. Machine mode preserves literal Unicode fields. For absolute POSIX paths containing non-UTF-8 bytes, a field starting with `fsbytes:` contains the hexadecimal native path bytes. Decode those bytes when reconstructing such a path. Advanced listings have their own columns and escaping conventions.

The Reports tab shows the effective folder. **Export As…** selects a destination for one event. **Browse…** sets a session default. **Settings → Output and Reporting → Save Settings** persists a default if policy permits. A blank preference uses the working directory at application startup. Automatic first-exit settings creation omits the output directory. Choose a writable, approved folder. Administration permits explicit in-tree output. Deployment policy can restrict it or permit only specific destinations. The application requests approval before identifiable GUI output to a recognized Git, installation or sync directory. A replacement folder requires an operator choice. Sync detection covers common folder names and OneDrive environment locations, and does not inspect cloud accounts.

**Export** uses the current sealed observation. **Export all reports** writes Executive, Standard, Technical and Performance from that observation. The default bundle folder is diranalyser-{source}-{YYYYMMDD-HHMMSS}. All four PDFs, Executive JSON and the detached manifest share this folder. An additional chosen format and an authorized, verified copy of the observation’s listing can be included. Choose source-independent naming, flat output, listing inclusion and optional folder opening under Output and Reporting. Pseudonymisation omits source names and identified listings. **Open Output Folder** opens the latest bundle. The base preference continues to point to its parent. Select a generated artifact to open it, copy identifiers or verify the evidence. **Open Last Report** opens the most recent successful artifact. Failed exports leave the observation available for retry. Report collection, complete listings, ACLs and directory services each have separate activation.

Automatic names use program, source basename, profile and a single system-local timestamp per event. The default timestamp format is `YYYYMMDD-HHMMSS`. Output and Reporting provides the format, optional stem, component switches and preview. Collision suffixes such as `-2` preserve existing artifacts. Pseudonymised names omit source and free-text stems. Performance names always use a neutral performance stem. Export As can select a different folder for redacted outputs. In batch mode, `--format pdf` and `--list-all-files` can generate names in the effective folder. Use `--output-directory` for a one-time folder or `--output` for an explicit target. Recognized publication-risk locations require `--approve-publication-risk` for identified batch output.

## Findings and dates

Options lists every implemented compatibility profile and accepts a projected destination root. For Custom, supply the length unit and limits as JSON. In Findings, **Compatibility** lists retained violations and warnings, including the measured object, unit, applicable limit and excess where relevant. A dash means the rule has no numeric threshold. **Longest paths** ranks retained relative file paths, directory paths and individual components separately by Unicode code points. **Export compatibility CSV** exports the retained rule findings, including their profile and status. Totals may exceed the bounded detail shown. Largest files, inactivity, permissions, quotas and distributions have sortable tables. **Technical JSON** exposes the authorised report projection.

Storage, Findings, PDF and HTML show system-local time at each instant, including the zone abbreviation and UTC offset. Repeated wall-clock times at the end of daylight saving time can have different offsets. Machine-readable report times and the extended CSV Modified field retain ISO 8601 UTC values. Scroll horizontally for combined latest modification, the directory's own mtime and the latest descendant regular-file mtime. Partial coverage qualifies a reported maximum. Missing evidence is shown as unavailable.

The default listing has exactly two columns. Select extended listing for **File, Size, Modified, Extension** in machine-readable exports. A tab delimiter produces a TSV file. Compression appends .gz. Existing saved valid delimiters take precedence over the factory default.

Select an analysis in **Findings** to inspect the current sealed scope. **Select statistics…** groups ordinary analyses for one traversal. **Analyse** uses compatible retained data or starts the requested collection. Additional scans create separately identified observations. Directory views distinguish retained detail from total objects. Double-click a distribution row to examine its group. File age drill-down requires timestamps and may offer explicit collection of an extended listing. **File listing → Analyse** opens a paged view with global search, sorting, current-directory and complete-tree scopes. Exporting selected or filtered rows requires file-output permission.

In **Size / Quota**, enable the manual analytical target, enter a positive amount and select an SI or IEC unit. **Apply quota** updates the current summary, chart and later reports. **Save Settings** retains its exact byte value. Logical size can exceed this target. Filesystem capacity and native quota are separate measurements.

## Interactive shell

Start with `cli`, then `scan "Synthetic tree"`. Use `ls`, `open 1`, `cd "Branch name"`, `up` and `pwd`. Numbered ASCII bars work on a plain terminal. Use `largest files 25`, `largest dirs 10`, `inactive 5y`, `compatibility fat32`, `permissions`, `quota 100000000`, `summary`, and `report evidence "../Approved outputs"`. The commands that need fresh source evidence initiate a focused scan. Quota recalculates a manual target in the current view. Use `help` for settings and navigation commands, and `exit` for normal shutdown.

## Time and coverage

An mtime strictly before the fixed cutoff qualifies. Equality counts as recent. Relative years and months follow calendar boundaries with end-of-month clamping. Dates without an offset mean UTC. A departure date supplies the activity cutoff unless overridden. The waiting period determines the earliest review date. Combined mode considers directory and regular-file mtimes. File-only mode is labelled separately. Missing, excluded or future observations can prevent a qualifying whole-branch conclusion. Candidate counts and bytes refer to maximal non-overlapping branches, independently of the displayed row cap. Copying and restoring metadata, filesystem timestamps, cache effects and activity during a scan affect interpretation. No timestamp establishes no reads or a right to delete.

## Preferences, policy and upgrades

Factory preferences live in code. A versioned `diranalyser.json` beside the script overrides them. See `diranalyser.example.json`. Command-line/session choices apply last. Interactive exit creates missing default settings once. An existing file requires explicit Save. Save As and Load choose an explicit target. Factory Defaults affects the session. External changes to a previously loaded target trigger a save conflict. Settings inside observed source scopes are protected. An invalid existing preference file is preserved. Basic batch, help, version and doctor do not create preferences.

Administration is the factory operational profile. It displays real directory names, permits ordinary identified reports and allows an explicitly requested file listing. Quick Scan starts with no listing, SQLite inventory, history, reporting, ACL collection, identity lookup or directory enrichment. Personal mode can request additional permissions for persistent inventory or history. Neither profile grants OS rights.

A managed installation can set `DIRANALYSER_POLICY` to a required JSON file. Without this variable, an adjacent `diranalyser-policy.json` is used if present. Optional `--policy` cannot override the deployment policy. Missing required files, invalid policies and unknown fields stop startup. Policy JSON uses `schema_version: 1`. Explicit policy documents retain conservative legacy defaults for omitted fields. The distribution includes [an example organizational policy](../diranalyser-policy.example.json).

This example permits identified on-screen directory labels and restricts ordinary reports to pseudonyms. Set `mandatory_pseudonymisation` to true to suppress labels even if preferences request them. Set `output_roots` to an array of approved absolute local directories to limit exports. An empty array denies all destinations. Older policies omitting `file_listing` inherit the old `inventory` permission for file lists. Keep the deployment policy and launcher under appropriate OS controls.

For upgrades, extract into a clean directory and verify the published checksum against a trusted reference. Preserve the operator's existing preferences and authorized outputs separately. Test the new copy with doctor and the synthetic smoke check, then explicitly transfer the approved configuration. Never replace or remove user outputs as part of program installation.
