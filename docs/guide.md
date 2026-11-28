# Operating guide

## Ordinary analysis

Use Python 3.14 in the existing compatible environment. GUI binding precedence is PySide6 then PyQt5. DIRANALYSER_QT can choose an existing binding explicitly. On Windows PowerShell enter `python .\diranalyser.py gui`. On Linux or Raspberry Pi use `python diranalyser.py cli`. An already authorized Windows UNC path or OS-mounted directory can be passed as the source. Linux does not translate a Windows UNC string into an SMB connection. Run `doctor` or `doctor --output-directory PATH` to inspect installed capabilities. The optional directory check tests permissions without creating a file. Physical platform and provider evidence is in acceptance.md.

Quick mode counts regular file entries by logical bytes, including direct files in the selected root. Directory counts exclude the selected root. Hard-linked names each contribute their logical size. Capacity is the scope reported by the filesystem. It may describe a share. Allocation and physical reclamation have different meanings. Reported capacity may include data outside the selected tree. Root and first-level summaries survive within the configured limits. A capped or partial scan shows its reasons. Start a targeted scan to collect missing detail.

## Desktop

Enter an authorized path, or use Browse to explicitly enumerate its immediate directories. Choose the profile and optional features, then Scan. Quick is the lightest mode. Inactivity enables timestamp review. Detailed adds distributions. Lifecycle combines them. Inventory and exports have separate, explicit controls. Options can request extra per-object I/O or OS/directory lookups. Review the source, capability checks and destinations before starting. Browse does not keep a persistent recent-folder list.

A single click selects a row or bar. Double-click or Enter opens a directory. Backspace navigates to the parent with table/chart focus. Alt+Left and Alt+Right follow navigation history. Use the table context menu for a focused investigation. F5 refreshes the displayed scope. Synthetic buckets have no destination. Table sorting, filtering, units, scale and chart metric change the current view without a new scan. The filter applies only to retained detail. Pause and cancellation are requests. A blocked operating-system call can delay completion. Closing an active window requests cancellation and waits asynchronously.

The Findings tab gives the selected observation's criteria, feature status, bounded findings and omissions. The Reports tab takes a sealed observation and an explicit local output. Refresh a branch if it has no sealed observation of its own. The Settings menu displays the active settings target. Apply stricter policy stops active work before dropping old session views. Existing authorized outputs remain the operator's responsibility.

## Batch CLI

```sh
python diranalyser.py scan ./fixture --quiet --json
python diranalyser.py scan ./fixture --aggregation-depth 2 --traversal-depth 3 --exclude 'work/*'
python diranalyser.py scan ./fixture --departure 2019-06-01 --waiting-months 4
python diranalyser.py scan ./fixture --compatibility windows-legacy --projected-root 'C:\Archive'
python diranalyser.py scan ./fixture --acl --acl-scope directories --quota-bytes 100000000
python diranalyser.py scan ./fixture --personal --listing ../approved/list.csv.gz --delimiter ';'
python diranalyser.py scan ./fixture --personal --inventory ../approved/items.sqlite
python diranalyser.py scan ./fixture --format svg --chart size --output ../approved/storage.svg
python diranalyser.py scan ./fixture --personal --identified --format json --output ../approved/first.json
python diranalyser.py inspect ../approved/first.json --personal
python diranalyser.py compare ../approved/first.json ../approved/second.json --personal
python diranalyser.py report ../approved/aggregate.json --source-root ./fixture --format pdf --output ../approved/review.pdf
```

Pass frontend options after the subcommand. See `scan --help` for all options, resource budgets and outputs. File-listing columns and target profile IDs are documented in optional-capabilities.md. A source and every output destination must be distinct. Existing result files are protected. A relative path on the CLI uses the process working directory. Batch never prompts for credentials or modifies preferences. The terminal may redirect or record its own arguments and output. Aggregate JSON is written on stdout with `--json`. Progress goes to stderr. Exit codes are 0 for complete within scope, 2 for invalid requests or policy refusal, 3 for partial traversal or a requested capability with incomplete coverage, 4 for failed operations and 130 for interruption. Review feature-specific statuses even when traversal completed.

## Interactive shell

Start with `cli`, then `scan "Synthetic tree"`. Use `ls`, `open 1`, `cd "Branch name"`, `up` and `pwd`. Numbered ASCII bars work on a plain terminal. Use `largest files 25`, `largest dirs 10`, `inactive 5y`, `compatibility fat32`, `permissions`, `quota 100000000`, `summary`, and `report evidence "../Approved outputs"`. The commands that need fresh source evidence initiate a focused scan. Quota recalculates a manual target in the current view. Use `help` for settings and navigation commands, and `exit` for normal shutdown.

## Time and coverage

An mtime strictly before the fixed cutoff qualifies. Equality counts as recent. Relative years and months follow calendar boundaries with end-of-month clamping. Dates without an offset mean UTC. A departure date supplies the activity cutoff unless overridden. The waiting period determines the earliest review date. Combined mode considers directory and regular-file mtimes. File-only mode is labelled separately. Missing, excluded or future observations can prevent a qualifying whole-branch conclusion. Candidate counts and bytes refer to maximal non-overlapping branches, independently of the displayed row cap. Copying and restoring metadata, filesystem timestamps, cache effects and activity during a scan affect interpretation. No timestamp establishes no reads or a right to delete.

## Preferences, policy and upgrades

Factory preferences live in code. A versioned `diranalyser.json` beside the script overrides them. See `diranalyser.example.json`. Command-line/session choices apply last. Interactive exit creates missing default settings once. An existing file requires explicit Save. Save As and Load choose an explicit target. Factory Defaults affects the session. External changes to a previously loaded target trigger a save conflict. Settings inside observed source scopes are protected. An invalid existing preference file is preserved. Basic batch, help, version and doctor do not create preferences.

A policy JSON contains `schema_version: 1` and boolean permissions. Start with the restrictive defaults. Examples of categories are aggregates, identifiers, file_findings, inventory, history, acl and identity. Personal mode explicitly requests additional categories. An external required policy at `DIRANALYSER_POLICY` limits the effective permissions. Invalid required policy fails closed. Permissions attached to saved results continue to apply. Use protected launch configuration in a managed deployment. For a private personal inventory, keep the database in an approved, access-controlled local directory outside the source. The operator owns retention and backups. No scan automatically starts a historical archive.

For upgrades, extract into a clean directory and verify the published checksum against a trusted reference. Preserve the operator's existing preferences and authorized outputs separately. Test the new copy with doctor and the synthetic smoke check, then explicitly transfer the approved configuration. Never replace or remove user outputs as part of program installation.
