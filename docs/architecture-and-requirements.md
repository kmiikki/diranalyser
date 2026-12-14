# Diranalyser
## Architecture and Requirements Specification

**Document version:** 0.2  
**Date:** 2026-11-28  
**Proposed initial software release:** v0.1.0  
**Status:** Reviewed implementation baseline; no application or native acceptance results are implied  
**Product description:** Cross-platform Storage Analysis and Cleanup Decision Support Tool

> **Use in the subsequent Codex implementation assignment:** This is the single self-contained requirements and architecture baseline. Version 0.2 incorporates the independent design review of v0.1 and supersedes it and the earlier Dirlife prompts. The review itself does not implement or validate the application. In the later authorized implementation task, produce working software, tests, documentation and a validated portable ZIP. Record justified engineering refinements; do not silently reduce requirements. Stop before remote publication unless the maintainer has separately authorized it.

## 0. Reading guide and decision precedence

The product is the modern successor to the original Diranalyser. The earlier working name `dirlife` is retired. The original GUI and INI file were functional references, not source compatibility requirements. This specification consolidates the latest decisions; it does not require the old source code, old configuration format or original application binary.

- **MUST** denotes a required behavior or invariant. **SHOULD** denotes a preferred design that may be changed with documented justification. **MAY** denotes optional functionality. **P0** is the core acceptance scope; **P1** is an additional intended capability, implemented after the core is stable; **P2** is optional or explicitly deferred. Optional to use does not mean optional to implement when listed as P1. If a P1 feature cannot be safely implemented or verified, expose its limitation explicitly and report it as an outstanding requirement; do not silently drop it.
- The first release is conditional on maintainer acceptance. The intended publication window is 30 November–6 December 2026, not a guarantee or a reason to bypass release gates.
- This specification describes requirements, not verified implementation results. Native platform, dependency and infrastructure support must be tested before it is claimed. Numerical limits and example performance targets below are engineering proposals unless expressly stated as product requirements.
- This entire document is intended to be safe to version-control as generic project documentation. Machine-specific paths, credentials and actual acceptance targets belong in the authorized implementation conversation or a separate untracked local handoff. They are not part of this document. Maintain the architecture, requirement matrix and short architecture decision records in the project repository, independently of any AI conversation or vendor.

### 0.1 Decisions replacing earlier proposals

| Topic | Current decision | Supersedes |
|---|---|---|
| Product / entry point | Diranalyser / `diranalyser.py` | Dirlife / `dirlife.py` |
| Core purpose | Storage consumption and cleanup decision support, equally important | Generic lifecycle management system |
| Ordinary analysis | Streaming aggregation, session results, selective drill-down | Mandatory file-level SQLite database |
| Persistent inventory | Explicit opt-in only where authorized; prohibited for institutional user-file inventories under the maintainer's stated policy | Default SQLite file records and automatic history |
| Settings | JSON next to entry script, no automatic overwrite, no INI support | External-only settings and INI migration |
| Language | English only for product, UI, reports, documentation | FI/EN localization |
| Quota | Optional; capacity and relative consumption are core | Quota as ordinary analysis prerequisite |
| User interaction | Single click selects, double click/Enter opens, Backspace goes up; charts follow same semantics | Unspecified or automatic navigation on selection |
| Execution | GUI, interactive CLI, batch CLI; one engine | GUI-only or CLI as secondary afterthought |
| Release | Public GitHub-ready design; actual release only after approval | Any automatic publication |

### 0.2 Review decisions incorporated in v0.2

The architecture remains a shared streaming engine with a GUI and CLI, session-only default, optional inventory and explicit reports. The review resolves contracts for resource overflow (§5.4), supervised processes (§5.3), result revisions and metric validity (§3.3/§6), maximal candidates (§8.3), policy lifecycle (§9.3), dependency writes (§9.4), identity resolution (§13), literal rendering (§9.2), settings (§18), and completion milestones (§24). It also separates public architecture from local operational instructions (§25).

These are design decisions and acceptance obligations, not measurements. No statement in this document establishes that Windows, Linux, ARM64, a network share, a PDF renderer or an AD provider has passed a test. The companion review is rationale; implementers should use this document as the normative baseline without merging multiple competing prompts.

### 0.3 Advanced Search in 1.0.1 Beta

The shared read-only walker MUST support an independently requested metadata-only Search observation. Normal and Strict MUST share independent object matching and consistent coverage. Normal includes the immediate source entries and the observed subtrees of matching first-level directories. Strict lists independent matches and uses ancestor paths only as context in its tree projection. The same sealed observation MUST support ranking, paging, diagnostics, optional reporting and both command-line entry points. Search MUST preserve source, symlink, mount, identity and output policy boundaries. It retains a bounded in-memory observation and MAY use an explicitly authorized disposable local workspace. See the [implemented Search design](advanced-search-design.md) and [acceptance evidence](acceptance.md#101-beta-advanced-search-and-metadata-diagnostics).

## 1. Product scope and objectives

Diranalyser MUST answer two principal questions:

1. **Where is storage consumed?** Identify large directories and individual files, relative contributions, file counts and storage capacity. Use a lightweight scan and clear bar charts as primary tools.
2. **What should be considered for cleanup?** Identify entire directory subtrees without observed recent modifications, investigate selected problem branches, and provide evidence for retaining, relocating, consolidating, archiving or considering deletion.

These are human decisions. Old data, unchanged data, unused data and unnecessary data are distinct. A disabled account, old timestamp or absence of usage evidence is never sufficient grounds to delete data.

Diranalyser is a read-only analysis and decision-support application, not a cleanup executor, permanent search index, surveillance system, continuous monitoring service, storage migration engine, backup engine or disc mastering tool. It MUST NOT rename, delete, move, modify, retimestamp or change permissions of scanned data, even when recommending an action. It MUST NOT mount privileged filesystems, install software, alter Windows registry/long-path settings or change system configuration. No telemetry, cloud services, AI services or automatic uploads are required or permitted.

### 1.1 Functional priority map

| ID | Priority | Capability | Acceptance focus |
|---|---|---|---|
| STO | P0 | Recursive size/count statistics, capacity and relative storage, largest directory/file identification | Accurate totals, bounded memory, bar chart |
| NAV | P0 | Top-down navigation and selective drill-down | Single-click selection, Enter/double-click, Backspace, session reuse |
| AGE | P0 | Recursive latest modification, inactivity candidates, configurable relative/absolute cutoffs, departure review | Highest qualifying non-overlapping branches, no false certainty |
| PRIV | P0 | Data minimization, session-only default, privacy policy, read-only behavior | No hidden file inventory, no unintended writes |
| RUN | P0 | Responsive GUI, CLI, progress/cancel/error/completeness | Long-running and blocked-I/O tests |
| REP | P0 | Executive Summary, PDF, HTML, core charts and summary exports | Actual generated content, English, offline/headless |
| CFG | P0 | Portable JSON settings and safe explicit saving | No overwrite on normal exit; first creation rules |
| DIST | P0 | Windows/Linux/RPi compatibility design, ZIP, GitHub-ready project | Extracted package, dependency checks, documented native tests |
| PATH | P1 | Path/name/target filesystem compatibility and migration preflight | Length units, exact boundary rules, collisions, loss warnings |
| ACL | P1 | Native ownership and ACL analysis | Preserve native semantics, unknown effective rights |
| ID | P1 | Optional identity/AD/LDAP enrichment | No AD dependency; clear account and provider states |
| NET | P1 | Optional safe network authentication | Existing connection preserved, no secrets persisted |
| INV | P1 | Optional full file listing, streaming CSV and authorized inventory | No re-traversal when data available, policy gates |
| HIST | P1 | Explicitly saved summaries and comparison; file comparison only when permitted | No automatic retention; unknown ≠ removed |
| QUOTA | P1 | Optional quota information and chart | Manual vs real quota distinguished |
| ADV | P2 | Optional duplicate verification, external usage/dependency evidence, cost estimates | Explicit selection, no overclaiming |
| PDF-A | P2 | PDF/A and more specialized advanced features | Not claimed without actual validation |

P0/P1 priority is an implementation order, not a publication authorization. Report any gaps and let the maintainer decide whether a limited release is acceptable. The institutional acceptance gates in §21 must be met for the intended use.

## 2. Target environment and distribution

| Target | Primary runtime |
|---|---|
| Windows 11 x64 | Scientific Python Environment, `science` |
| Ubuntu/Linux x86-64 | Scientific Python Environment, `science` |
| Raspberry Pi OS Trixie ARM64 | `lab314` Python environment |

Python 3.14 is the primary version. Raspberry Pi uses the Linux backend; no separate fork. Other compatible Python 3.14 installations should work if required libraries are available; do not check environment names as a restriction. No need to support historical Python versions by default.

A single common source ZIP MUST run after extraction, without an application installer, pip-installing Diranalyser itself, bundled Python, extra environment, registry changes, persistent PATH changes, privilege elevation or automatic package installs. The entry script resolves its own resources from its location, independently of the current working directory. Support spaces, Unicode and platform paths; preserve original path representation. The ZIP is portable source, not a standalone executable that includes Python.

Runtime dependencies: prefer the standard library, use existing Matplotlib, Plotly, ReportLab, pypdf, Jinja2, Pillow and spreadsheet libraries as appropriate. NumPy/Pandas/Polars are available candidates, not obligatory for a streaming accumulator. Check the actual environments rather than assuming a dependency exists. Prefer the already installed Qt binding, using an abstraction only where useful. Do not add a second binding or depend on QtWebEngine. Use Matplotlib Agg for headless reports and a compatible Qt canvas for desktop charts. Full inventory uses standard-library SQLite only when enabled. CLI basic scans must work without importing Qt, Matplotlib, Plotly, AD or report modules. Load optional capabilities lazily.

For platform ACLs, identities and Windows networking, evaluate standard-library `ctypes` and safe native interfaces first. If another package is needed (e.g. pywin32, ldap3, smbprotocol), document technical justification, packaging/license, Python 3.14 and ARM64 availability, fallback and impact on the existing environments. Do not install it or modify those projects without authorization. `doctor` must report actual capability availability. Distinguish required runtime, optional feature and development/CI dependencies.

### 2.1 Deterministic capability selection

Inspect the actual authorized runtimes before choosing a Qt binding. Record the supported binding(s), deterministic precedence when more than one is present, and tested versions in an architecture decision. Select one binding per process and match the Matplotlib Qt backend to it; never mix bindings in one object graph or install a second binding for convenience. If target environments require different bindings, use a small compatibility layer only for the API subset actually needed. GUI capability failure must leave basic CLI and headless reporting available.

Define a tested PDF/chart pipeline from the installed packages. A readable raster chart is an acceptable baseline; vector output is preferred where the chosen pipeline supports it. Do not silently add SVG converters, browser-based exporters or system packages to satisfy an optional vector preference. Fonts require known licensing and documented glyph coverage; unsupported glyphs need a visible reversible fallback, not silently lost characters. Renderer/cache initialization follows §9.4.

## 3. Logical architecture and boundaries

```mermaid
flowchart TD
    GUI["GUI"] --> APP["Application services and policy"]
    CLI["CLI"] --> APP
    APP --> SUP["Job supervisor"]
    SUP --> WORK["Isolated scan worker"]
    WORK --> FS["Filesystem and identity adapters"]
    WORK --> AGG["Streaming aggregation"]
    AGG --> STORE["Bounded session results"]
    AGG --> SINK["Explicit optional sinks"]
    STORE --> VIEW["Authorized result views"]
    VIEW --> GUI
    VIEW --> CLI
    VIEW --> REPORT["Charts and reports"]
    APP --> VIEW
```

The diagram describes ownership and data flow, not an implementation framework. Policy applies to acquisition, session data, every sink and presentation. A separate report job may isolate expensive rendering; it consumes an authorized result view and never traverses the source implicitly.

### 3.1 Components and ownership

| Component | Responsibility and boundary |
|---|---|
| Application services | Validate requests, resolve effective policy, coordinate scan jobs, navigation, cancellation, results and explicit export. Only one owner for a job and its resources. |
| Configuration/policy | Versioned JSON, validation, explicit saves, restrictive privacy defaults; enforce policy at acquisition, store and output boundaries, not only GUI. |
| Filesystem adapter | Enumerate entries and return typed metadata or typed errors; local Windows/POSIX and optional direct SMB adapter. No data writes. |
| Scan controller | Iterative traversal, scheduling, bounded queues, progress, mount/link policy, lifecycle of workers and optional sinks. |
| Aggregation | Incremental totals, time extrema, histogram bins, top-N, branch candidate selection, completeness propagation. No GUI or credential dependency. |
| Session store | Scoped aggregate nodes and bounded findings, observation provenance, freshness and cached navigation; memory first. |
| Optional sinks | Streaming CSV/TSV/gzip/JSONL and permitted local SQLite inventory or summary snapshots, with policy checks and explicit ownership. |
| Permissions/identity | Native ACL acquisition, identity resolution, capability and uncertainty; cache only within authorized scope. |
| Network connection | Explicit alternative credential interaction and accountable connection ownership; no credentials in reusable task/result messages or persistent state. |
| Compatibility rules | Versioned target profiles, name/path measurements, collision simulation and limitations. |
| Assessment | Deterministic evidence-based recommendations and human decision annotations. |
| Reporting/charts | Pure consumers of authorized results; do not silently scan source; sanitize and redact output. |
| GUI/CLI | Identical service requests and meanings, different presentations; no duplicate scanner logic. |

Suggested internal package name `diranalyser_core` or another unambiguous name distinct from the entry script; avoid module shadowing. Exact layout is delegated to Codex. Keep modules cohesive and testable, not an oversized framework. Use standard-library data classes, enums and explicit result types or equivalent. Domain records MUST distinguish zero, missing, unsupported, not requested, not checked and error; never use zero to hide unavailable information.

### 3.2 Suggested service contracts (conceptual, not code)

- `ScanRequest`: root, requested features, scan boundary, aggregation depth, retention mode, policy, output destinations, timestamps/cutoffs, performance limits. Immutable validated job configuration.
- `FilesystemAdapter`: enumerate children, obtain metadata/capabilities and optional ACL/volume metadata. Distinguish physical roots and logical remote namespaces; no assumed equivalence of paths.
- `ScanEvent`: job ID, monotonic sequence, progress snapshot / aggregate update / error / completed / cancelled. Coalesce progress events; no per-file GUI signal.
- `ScanResult`: scan ID, observation interval, root identity/scope, policy, selected capabilities, summary, available navigation nodes, findings, completeness, reasons, optional output references. No credentials.
- `ReportRequest`: result or approved saved summary, output profile, scope, redaction, format, destination. Refuse unavailable features or explain missing evidence; never silently rescan.

Use a common typed domain model for GUI, CLI, reports, SQLite (if enabled) and exports. Keep policy enforcement independent of frontend and report format. Model status at scope and feature level (enumeration, timestamps, ACL, identities, compatibility etc.).

### 3.3 Result identity and orthogonal status

Every request has a `job_id`, a session generation, a validated policy identifier, and a metric-definition identifier. Every sealed observation has a separate `result_id` and revision. Messages identify the job, generation and monotonic per-producer sequence; an obsolete generation cannot mutate the active view. An identity is session-scoped unless separately permitted to persist. Stable GUI IDs are not proof that a filesystem object survived a rename or replacement.

Do not encode all meanings in one enum. Model the following dimensions independently:

| Dimension | Required meaning |
|---|---|
| Job lifecycle | Created, running, pause requested, paused, cancel requested, completed, failed, cancelled, or termination unresolved |
| Feature availability | Requested and available; not requested; unsupported; provider unavailable; failed |
| Observation coverage | Complete within declared scope, partial with reasons, or unknown; never inferred from retained row count |
| Retained detail | Complete, capped, evicted, or not retained; include exact omitted count only when actually known |
| Assessment finality | Provisional, final for completed scope, or completed-subtree evidence with whole-scope maximality unresolved |
| Freshness/consistency | Observation interval, sealed result revision, mixed observation intervals, or stale derived metric; never a live snapshot by implication |

Represent unavailable metric values as absent with a typed reason; zero is an observed value. `COMPLETE_WITHIN_SCOPE` does not establish completeness beyond exclusions, an atomic filesystem snapshot, or complete retained detail. Exact arithmetic means exact aggregation of applicable observations under the recorded semantics, not an exact census of a changing share at one instant. Partial totals are not necessarily lower bounds on the share's current contents.

A metric definition includes size semantics, cutoff/reference time, calendar/timezone convention, age-bin boundaries, link/mount/exclusion policy, source scope, requested evidence and relevant profile versions. Result/export views carry provenance and availability. Retained policy is provenance plus restrictions, never authority to weaken current policy.

## 4. Scan modes, retention and scope

### 4.1 Independently selectable features

| Feature | Quick default | Notes |
|---|---|---|
| Recursive size, file/dir counts | On | Core operation |
| Storage chart, relative consumption, volume query | On | If capacity query succeeds |
| Directory summaries | On | Root + first-level; optional additional cached levels |
| Basic newest modification aggregate | Reuse already acquired metadata | No extra per-file lookup or file retention; report missing timestamp coverage explicitly |
| Detailed age / inactivity / departure analysis | Off by default | Inactivity preset requests the required complete timestamp evidence and assessment rules |
| Largest files | Explicit option | Bounded top-N; no full inventory |
| File type and size distribution | Off | Stream counters |
| Path compatibility | Off | Target-specific or basic warning mode |
| Ownership / ACL | Off | Can be expensive on remote shares |
| AD / LDAP | Off | Explicit opt-in |
| Quota | Off | Optional |
| List all files | Off | Policy-gated, streaming export |
| Full file metadata persistence | Off | Policy-gated, explicit opt-in |
| Hash / duplicate content | Off | Reads file content; optional advanced operation |

Provide Quick Scan, Inactivity Analysis and configurable Detailed/Lifecycle Analysis presets. File Inventory is a separate explicit choice, not implicit in Detailed or Lifecycle. Users may combine features into one scan. Do not force file-level retention for timestamps, age distributions, largest files, directory totals or decision reports. Preview selected features, scope, expected extra I/O and data retention before starting costly operations. Unavailable features are explained, not silently enabled or substituted.

### 4.2 Three independent retention modes

| Mode | Default | Contents | Lifetime |
|---|---|---|---|
| Session Only | Yes | Necessary directory aggregates and policy-approved bounded findings; no retained individual file inventory | Current session; release on close |
| Saved Directory Summary | No | Explicitly authorized summary with scope, times, completeness and selected aggregate metrics | User-selected local output and retention |
| Full File Inventory | No | Explicitly authorized file records in local SQLite; optional exports | User-selected purpose, output and retention |

A streaming CSV sink is orthogonal to these modes; it can be selected without a permanent database if policy permits. No automatic history, background indexing, recursive filesystem watching or automatic saved inventories. Optional transient spill is not an excuse to persist file records in restricted mode. If aggregate memory cannot be bounded safely, reduce retained depth/evict cache, or stop with explicit limitations rather than writing disallowed data to disk.

### 4.3 Depth semantics

- **Traversal depth:** how far the scanner enumerates. Normally recurse through all accessible descendants to compute first-level totals.
- **Aggregation retention depth:** how many levels of directory summaries are kept in the session. Complete root and first-level summaries are required within the declared supported resource budget; overflow must visibly report unmet detail coverage under §5.4. Two retained levels are a proposed practical default if resource limits permit. Configurable; deeper data may be discarded.
- **Display/report depth:** selected presentation scope; never mistaken for a traversal limit.
- **Inventory detail:** independent explicit control; not required for directory aggregation.

A partial-depth traversal cannot claim recursive totals. Scope exclusions, links and volume boundaries must be reported. The initial high-level scan should collect only evidence needed for the requested purpose; further analysis is selectively applied to problem branches.

## 5. Traversal, metadata and scalable processing

### 5.1 Traversal contract

Support local paths, mounted SMB/CIFS and NFS, NAS, Windows drive letters, mapped drives and UNC paths. Use iterative traversal (e.g. `os.scandir`) and reuse available entry metadata to avoid unnecessary remote round trips. Do not open file contents by default. Include root-level regular files in totals and present them as a distinct non-navigable row when relevant. Count the root itself separately from descendant directory counts; define direct and recursive metrics and avoid counting directories twice. Confirm empty only after a complete enumeration proving no entries; distinguish no regular files from empty directory.

By default do not follow symbolic links, junctions or other directory reparse points, or cross identifiable mount/filesystem boundaries. Identify links without following them when possible, and report special objects, inaccessible targets and excluded scopes. Optional following must be explicit, bounded and cycle-safe; detect repeated reliable identities and namespace boundaries. If boundary or identity information is unavailable, state the limitation. Guard against concurrent replacement of an entry by a link/reparse point as far as platform APIs allow; no security claim beyond verified behavior.

Metadata requested only as necessary: type, size in bytes, timestamps and provenance, ownership, allocated size, attributes, identity/link count, compatibility-related attributes, permissions when requested. Preserve exact original names without lossy normalization. Linux non-decodable byte names need a reversible representation (e.g. surrogateescape or explicit encoded raw name) and a safe display representation; no accidental round-trip corruption. UNC path syntax is not a POSIX pathname; use platform-aware lexical path logic, including when simulating a Windows target from Linux.

### 5.2 Aggregation algorithm (proposed)

The initial baseline uses serial iterative depth-first traversal in one isolated scan process, with a post-order completion/reduction step and the explicit budgets in §5.4. Keep iterators under explicit ownership and close them on every normal unwinding path. Do not replace a depth problem with an unbounded list of sibling paths. For each regular file, update the active directory's direct counters and optional feature accumulators, then discard file metadata unless an authorized finding or sink needs it. On directory completion, combine its totals with its parent. Store only selected directory summaries, candidate records and required accumulators. Do not add each record to a global list or re-read each ancestor subtree separately. One traversal should serve every enabled feature that can use the same metadata acquisition.

Maintain integer byte totals, file/dir counts, optional size/time histograms, min/max timestamps and explicit feature completeness. Use `heapq` or equivalent bounded top-N structure for largest files; define deterministic ties, avoid full sorting of millions of paths. Cap detail lists, top-N per branch and distinct-category caches; report truncation and use exact aggregate counters where feasible. Unbounded arbitrary extension/owner/ACL cardinality must not exhaust memory; use policy-compatible bounded strategies or signal reduced detail. Do not silently approximate exact requested metrics.

Logical path-based size counts every regular file entry. Unique-object size or allocated size is separate, calculated only when reliable object IDs or allocation data and safe bounded resource strategy exist. Hard links, sparse/compressed/deduplicated data and snapshots may make logical totals very different from physically allocated or reclaimable bytes. Exact unique-object deduplication may require storage proportional to distinct IDs; never silently claim exact results when disabled or capped. Unsupported allocated sizes are unknown, not zero. Distinguish links/special objects from regular files. Document platform-specific semantics.

### 5.3 Long operations and resource boundaries

Network scans of millions of files may take 30–90 minutes or longer. The core MUST operate for such durations without unbounded growth or freezing the GUI. No promised fixed scan duration: remote latency, file count and enabled metadata calls dominate. Conservative concurrency defaults, sequential option, bounded worker queues and configurable concurrency/rate limits. Avoid competing recursive workers on the same branch and descriptor exhaustion. Use independent controls for expensive ACL/AD and content reads. Reuse metadata and cache identity lookups within session, but do not assume permissions are identical across objects merely because an ancestor matches.

Use a supervised scan process with an explicitly selected and tested `spawn` context on Windows and Linux. Keep GUI objects and report imports out of the worker bootstrap. The entry point must be import-safe. The initial baseline has one scan worker and no nested process pool; parallel traversal is a later measured refinement, not a prerequisite. Threads may handle short local coordination, but are not the isolation boundary for potentially blocked remote I/O. [R2, R3]

The supervisor owns lifecycle, policy validation, generation changes, IPC endpoints, output publication and connection bookkeeping. Never perform a blocking `join`, filesystem probe, export or renderer call in the GUI thread. Use bounded IPC with bounded payloads, coalesced progress and reliable terminal/control messages. A saturated progress channel must not hide completion or cancellation. Do not use approximate queue size as correctness logic.

Pause and cancel are cooperative requests until the worker reaches a safe boundary. Display the actual state while an OS call remains blocked. Escalation may terminate only the application's worker; after forced termination, discard its IPC channels, invalidate unfinished work and reap resources asynchronously. Do not rely on the worker's `finally` handlers to run after termination. Do not promise an absolute deadline for kernel-blocked I/O or let repeated cancelled jobs accumulate unresolved processes: the initial baseline permits at most one unresolved scan worker, and refuses another scan until that worker is resolved. Keep the UI responsive and explain the state. Never kill unrelated processes or disconnect unrelated sessions.

The worker may stream an authorized incomplete output, but only the supervisor may finalize publication after a validated completion record, closed sink and successful job outcome. A terminated worker cannot publish a successful result. The supervisor serializes cancellation, generation changes and output publication: cancellation accepted before publication prevents a completed final artifact, while cancellation arriving after successful publication reports that the job has already completed. Keep the completion seal tied to the job, generation, output counts and effective policy; an unexpected worker exit is not completion. Cancellation may produce an explicitly partial artifact only under the user's permitted retain/discard choice. Connection ownership must follow §14 rather than assume process termination cleans up authentication.

Progress: elapsed time, scanned file/dir counts, observed bytes, current scope (redacted when policy requires), recent/average rate, completed first-level branches, errors, access-denied count, available output space, state. Coalesce updates (proposed 1–2 Hz). Unknown total work = indeterminate progress; no preliminary full scan just to estimate percentage. If estimated ETA is offered, label its uncertainty. Do not signal a GUI update per file.

Support partial results after cancellation or error. Session-only mode can pause/resume while the session lives; restart recovery across processes requires explicitly allowed persisted checkpoint data. Do not create a durable journal or file inventory as a workaround for restricted mode. A permitted persistent mode may support restart/resume with re-enumeration of interrupted branches, idempotent replacement and explicit mixed observation times. Handle disk-full and output failure without silently declaring success. Production data outputs use approved local storage, not automatically RAM-backed `/tmp` or the scanned share. Temporary development tests are a separate policy.

### 5.4 Explicit resource budgets and overflow

Bound resources across the whole pipeline, including worker, supervisor, GUI models and result copies. Define limits for retained directory records, encoded name/path bytes, candidate and finding records, active traversal frames, open directory iterators/handles, pending IPC bytes/messages, identity/ACL caches and collision sets. Account for per-frame candidate heaps as well as root-level top-N. A count limit alone is insufficient for long paths or large descriptors. Measure total process RSS in addition to internal accounting; an internal byte budget is not a guarantee about the Python allocator or native-library RSS.

Proposed initial engineering defaults, to be checked and recorded before benchmarking: one scan worker; progress at most twice per second; 64 pending data messages with at most 64 KiB per message; 100,000 retained directory records; 10,000 bounded issue details; default largest/candidate K=100; 256 MiB of accounted retained analysis data with an included 64 MiB name/path budget; at most 128 active directory iterators and traversal frames, reduced where host descriptor limits require a reserve. These are conservative starting settings, not measured product capacity or a universal maximum. A single oversized record must be reported safely, not bypass payload or retention limits. Bounded transport fragmentation is permitted.

Apply overflow in this order:

1. Release evictable optional deeper cache and reduce optional detail while preserving the current result's scalar accumulators and provenance.
2. If complete first-level rows no longer fit, continue exact observed root totals where possible and expose an explicitly capped first-level view. Retain a deterministic bounded largest-directory view and an `Others` aggregate if valid; `Others` is not navigable. State that full first-level detail was not retained. No unrestricted global sort/filter/page promise may be made from the capped rows. The first-level coverage requirement is visibly unmet for this run; it is not redefined as success.
3. If continuing traversal itself would exceed depth/handle/state limits, stop the affected branch with `RESOURCE_LIMIT`, propagate incomplete coverage and continue unaffected work only when feasible. Do not close and reopen live iterators pretending an unverified resume position is exact.
4. Never spill prohibited analysis data to temporary files, SQLite or a hidden index. Offer explicit narrower scope or a changed permitted budget for a later scan. Explain when a targeted rescan is necessary because details were not retained.

A fixed number of directories containing progressively more files must not cause retained file records to grow in Quick Scan. A progressively wider tree may legitimately exhaust the directory budget; this is a different condition and must be tested separately. Complete scalar counts can coexist with capped detail. Unknown omitted counts remain unknown. If a detail cap invalidates exact top-K ranking, label the retained set as a sample/incomplete selection rather than exact largest K.

## 6. Observation freshness, navigation and completeness

A live scan is an observation over an interval, not a filesystem snapshot. Keep scan start/end times, branch observation time(s), status, enabled features and source/scope. An unobserved concurrent change may be undetectable. Show scan age and mixed-age results, and never describe cached results as live. Directory mtime alone cannot prove descendant data are unchanged. No continuous monitoring by default.

Navigation: one click selects only; Enter or double-click opens the selected directory; Backspace in a navigation view moves up one level; in text input it is ordinary editing. Use cached aggregates when available, showing age. If deeper data were not retained or requested, initiate a targeted scan of only that branch, with visible scope and progress. Moving above the original root requires a new scope/scan or an existing valid session result; no invisible expansion. Provide refresh current, refresh selected branch and full-root refresh. F5 is proposed refresh; address/breadcrumb and navigation history are recommended. Do not trigger automatic rescan merely by selecting a row or changing units/charts/quota.

Branch refresh: replace the complete old branch aggregate with the new result, not incrementally add duplicates. Recompute ancestors or invalidate metrics that cannot be reliably updated. Keep historical saved summaries immutable. Do not combine feature results from incompatible settings or times without explicit provenance; show partial refresh and stale features. If refreshed branch fails, retain prior result separately labelled stale and show new partial status; do not hide errors.

Use the orthogonal status dimensions in §3.3. Error reasons include `ACCESS_DENIED`, `NETWORK_ERROR`, `RESOURCE_LIMIT`, concurrent replacement and excluded scope; they are not job lifecycle states. Distinguish confirmed empty, inaccessible, excluded, interrupted and concurrently changed. Propagate child incompleteness upward. Scope exclusions must not be used to claim entire physical subtree complete. Report observed counts and known gaps; if unseen descendants are unknown, don't invent a coverage percentage. Errors and diagnostic outputs must obey privacy policy. A child can be known recently modified even when other children are unknown; absence of observed recent changes needs complete applicable evidence before qualifying as an inactivity candidate.

### 6.1 Safe branch replacement and derived metrics

Store sealed observations immutably. Refresh builds a new branch observation; integration is an atomic replacement against the intended parent/result generation. Never add a refreshed branch on top of its old contribution or accept a late completion from a superseded job. For the initial implementation, serialize overlapping source-scope scans and refreshes; navigation and reports may continue to use clearly dated sealed results. Disjoint concurrency is unnecessary until measured.

| Metric family | Replacement rule |
|---|---|
| Additive counts/bytes/fixed bins | Subtract a compatible complete old branch contribution and add the new one only when both are available; the result has mixed observation intervals |
| Min/max timestamps | Recompute from sufficient retained contributors; otherwise retain the old sealed metric as stale and show the new branch separately |
| Largest K, maximal-candidate sets and classifications | Re-reduce from sufficient supporting summaries; never infer an exact replacement from the old winner or a capped detail list |
| Histograms with changed bins, new cutoffs or new target projections | Reuse only if retained evidence is sufficient; otherwise report unavailable and request an explicit targeted scan |

A cached ancestor maximum of 2026 cannot be updated correctly merely because a refreshed child now has maximum 2024: an evicted sibling may have maximum 2025. Invalidate that derived ancestor value instead of manufacturing a new one. A failed refresh preserves the previous sealed observation separately as stale; the new partial observation never inherits its completeness. Do not automatically rescan the root to repair missing evidence.

Compatibility of observations includes scope/source namespace, exclusions/link/mount policy, metric definitions, requested capabilities, policy restrictions and time provenance. Root summaries containing mixed generations must say so; for review-sensitive inactivity decisions, preserve the fully assessed old scope or run an explicit fresh assessment rather than silently mixing cutoffs or coverage.

## 7. Storage consumption and largest objects (P0)

Show root + first-level directory rows with size, recursive file and directory counts, percentage, scan status and optional newest modification. Root-level files are separately accounted for. Sort, filter, drill down and view total. Units Auto, fixed B/kB/MB/GB/TB/PB or IEC KiB/MiB/GiB/TiB/PiB; retain exact byte integers and use one explicit conversion convention per displayed graph. Avoid rounded figures in calculations.

Modes: absolute size, percentage of observed scanned tree, percentage of available/reportable volume capacity, percentage of used volume, file count, directory count, optional quota percentage. Query capacity through suitable OS interfaces (e.g. `shutil.disk_usage`, platform APIs). Preserve source, observation time, reported scope and credential context without credentials. A remote server may report share- or quota-limited capacity, not physical disk capacity. Capacity, used/free and quota are different. If denominator is unavailable, zero or mismatched to the scan scope, show N/A. A scan spanning multiple volumes cannot use one arbitrary denominator; group by volume or omit. A logical-size/physical-capacity ratio may exceed 100% due to hard links, compression or reporting differences: label it as such, do not clamp or call it actual occupied physical space. Where reliable allocated bytes are comparable, provide a separate ratio.

Bar charts are the primary overview: current directory's immediate children with recursive totals; optional direct-files bucket. Sort by size/name/count/original order. Vertical/horizontal, linear/log (handle zero safely), top N, optional Others bucket, exact tooltips, SI/IEC units and percentage modes. Others and direct-files buckets must not pretend to be a single navigable directory. Provide optional treemap and Pareto, file counts, size histograms and stacked age-by-directory charts where data were requested. Top-N largest file scan retains only authorized bounded findings (e.g. 10/100/1000 chosen by user); can run alongside quick scan without a full file listing. Show size metric, path or approved redacted representation and observation time. Threshold exceedance counts may be exact without storing each matching path. Offer targeted largest-file investigation for selected branch. Potential recoverable storage must not be equated to total logical file size.

### 7.1 Quota (P1, optional to use)

No quota required or assumed. Manual user-specified limits (explicit units and scope), imported JSON/CSV or actual OS/server quota when reliably exposed. Distinguish configured targets from enforced quotas, soft/hard limits and used/free. Absence of quota is not a scan failure. Quota graph/mode shown only when meaningful. Recalculate graph from existing aggregates when manual quota changes. Never guess the old INI quota unit or silently infer quota from free space.

## 8. Directory age, inactivity and departure-based review (P0)

Track separately the directory object's mtime, max descendant regular-file mtime, max directory mtime (including selected root where relevant), max observed modification across both, oldest/newest supported creation/birth time, oldest modification, optional access time extrema and metadata completeness. Linux ctime is metadata-change time, not birth time. Windows and Linux timestamp semantics must be documented. Store UTC/offset-aware timestamps with sufficient precision and explicit provenance; display dates/times with clear time zone. Missing birth time stays unknown. Future/invalid timestamps are flagged, not treated as old or zero. Account for copying, restoration, timestamp preservation, clock differences, atime/relatime/noatime, server caching and scan-induced access time changes. An mtime distribution is a distribution of observed file timestamps, not a history of events.

### 8.1 Cutoff rules

Support relative ages (e.g. 5 years), absolute cutoff date/time, and post-departure review. Define exact boundary semantics in UI and tests, including timezone, equality, leap years and calendar months. Recommended: `mtime < cutoff` means strictly before cutoff; provide clear inclusive option or document exact behavior. Use scan-start/reference time fixed for whole job. Default example age bins: <1 month, 1–3 months, 3–12 months, 1–2 years, 2–5 years, 5–10 years, >10 years, unknown; configurable, non-overlapping and exhaustive for valid timestamps. Return counts and size by bin, cumulative size above age threshold and monthly/yearly distributions if requested.

Departure-based review distinguishes departure date D, waiting period W (e.g. four calendar months), earliest review date D+W and activity cutoff (typically D, configurable). Do not confuse `no observed modifications since departure` with `last modification older than four months`. Waiting period determines eligibility for review; a post-departure change prevents a no-change conclusion. A user-entered date or authorized input is required; disabled AD account is not proof of departure date. Do not infer identity ownership from folder name without evidence. If no dates/ownership link are known, report uncertainty. No automatic deletion or retention policy inferred from these thresholds.

### 8.2 Maximal qualifying inactive branches

For each selected subtree calculate whether all applicable observed modification timestamps precede cutoff and required enumeration/timestamp coverage is adequate. Include directory mtime in the conservative combined rule; separately allow file-only interpretation with explicit labelling. A fresh directory containing old files does not qualify as wholly unchanged under combined rule. A single recent deep descendant makes its ancestor nonqualifying; siblings may qualify. If timestamps are missing or scope incomplete, no unqualified whole-branch inactivity conclusion; show candidate/unknown with reasons only when appropriate.

Identify **highest qualifying non-overlapping directory branches** for the selected rule. When a parent qualifies, suppress its qualifying descendants from the candidate list and count its storage once. If parent does not qualify, retain qualifying child branches. Proposed algorithm: post-order reduce per-directory state and candidate summaries, collapse child candidate sets when parent qualifies; retain exact non-overlapping candidate counts/bytes independent of detail caps where feasible. Avoid retaining unbounded per-file state or complete candidate paths. If result detail is capped, report total, cap, omitted count and targeted follow-up. Empty directories are separate class; do not inflate storage opportunities. Test old parent with fresh descendant; old siblings within active parent; incomplete branch; equality, missing/future timestamps, zero-byte files, links/exclusions, mixed observation times and parent/child double-count prevention.

Use `NO_OBSERVED_MTIME_AT_OR_AFTER_CUTOFF` for the timestamp predicate, with a readable label such as "All applicable observed modification timestamps precede the cutoff"; use `INACTIVITY_REVIEW_CANDIDATE` for the human-review classification. Do not label timestamp evidence `unused` or claim an event history. Timestamp-preserving copies/restores and unobserved concurrent changes can defeat such an inference even when enumeration completes. Access-based analysis and audit evidence are optional and clearly scoped. A disabled user or old AD logon is not evidence that the directory has not been read. Provide filters on age/cutoff, size, complete-only, maximal branch and selected scope, plus age/size charts and Executive Summary. Age distributions of file data and maximal-branch distributions are different and must not be mixed into one additive total.

### 8.3 Candidate reduction and finality contract

Fix the cutoff, timestamp interpretation and scope for the assessment. A completed subtree carries scalar candidate count/bytes independently of its bounded detail records. If a nonempty directory qualifies, replace its descendant candidates with that directory and its observed subtree bytes. If it does not qualify, sum child candidate counts/bytes and merge their bounded top-K details under one deterministic ordering. Zero-byte regular files do not make a directory empty. Truly empty and no-regular-file structures have separate structural summaries; they must not inflate claimed storage opportunities. Incomplete/missing/invalid timestamp evidence cannot establish a qualifying whole subtree.

The algorithm must never calculate total candidate count/bytes by summing only displayed rows. A qualifying parent replaces all descendant candidates even when their details have already been capped. For this example, each of the 10,000 child directories contains at least one regular file with an old mtime, and all applicable timestamp coverage is complete. With K=3, those 10,000 old children under a qualifying old parent produce one final candidate. Under a nonqualifying parent they may produce 10,000 candidates, three retained rows and 9,997 omitted details. Counts and bytes must never double count ancestor/descendant candidates.

During traversal those candidate counts can shrink. Publish provisional replacement snapshots, not append-only final candidate events or a claimed monotonic lower bound. After cancellation, proven qualifying completed subtrees may be shown, but whole-scope coverage and final maximality remain unresolved. The report must distinguish such evidence from a completed maximal-branch assessment.

Per-frame top-K reduction can require O(depth × K) records; include it in §5.4 budgets. A naive single global top-K can lose required runners-up when later parent collapse removes previously selected descendants. Preserve the necessary bounded reduction state or explicitly lose detail/ranking completeness while retaining valid scalar results. A new filter applied to capped findings cannot claim complete filtered coverage. All examples here describe observed timestamp predicates, not proof of no reads or no real modification events.

## 9. Privacy and data protection (P0, cross-cutting)

Default is Privacy / Session Only: no persistent file-level inventory, no automatic export, no automatic history, no remembered recent target or identity data by default. The maintainer's institutional rule prohibits a persistent database of users' individual files. Treat this as a deployment policy, not a universal legal claim. CSV/JSONL/XLSX and other equivalent file listings present the same data retention concern; don't evade policy through format changes. Restrict full inventory/export to explicit, permitted personal or other authorized use. Ordinary metadata reads remain useful without retaining individual records. Use purpose limitation, minimization, least privilege and retention controls. No software claim of GDPR compliance based solely on a mode selector.

### 9.1 Policy enforcement model

Provide a restrictive default and explicit optional personal/custom policies. An institutional policy can disable persistent and transient file inventory, full listings, identifiable path/identity exports, history, recent paths and other categories. Use a versioned external policy JSON if useful; do not embed any particular organization in public source. Separate policy permissions from ordinary session preferences. Effective permission is the intersection of application invariants and applicable restrictive policy; changing ordinary preferences or using CLI must not silently bypass a supplied policy. Local portable app settings are not a tamper-proof organizational enforcement boundary. Document external file permissions/deployment controls needed if an administrator must enforce a policy; do not claim a user-editable JSON prevents deliberate bypass. No real credentials or personal data in policy examples.

| Data | Default handling |
|---|---|
| File name/path/individual timestamp | Transient processing only; bounded selected findings if allowed; no durable inventory |
| Directory name/path | Necessary session navigation and selected summaries; redact in export unless authorized |
| Owner/SID/UID/ACL/AD group identity | Collect only if enabled; session-scoped, deduplicated and minimized |
| Aggregates | Session-only; explicit approved summary export possible |
| Error details | Minimal, sanitized; no automatic persistent sensitive logs |
| Credentials | Never persist; only needed during authentication |
| Reports/CSV/SQLite | Explicit authorized output outside analyzed scope; no automatic exports |
| Settings | No scan results, credentials, AD lookup data or hidden recent-target history |

Anonymization is not guaranteed by replacing names; rare counts or unique paths can identify individuals. Describe redaction/pseudonymization honestly. Provide executive-level aggregate-only/redacted views and policy-filtered detail. Raw identifiable findings shown in memory only when needed and allowed. Do not write full paths in persistent exception traces, debug output, crash reports, command history or temporary artifacts automatically. Never include report data in telemetry or public repo. Consider OS swap, core dumps, page files, backup and caches; no promise of secure deletion/zeroization from Python. Clean up application-owned transient artifacts, avoid creating disallowed files in first place.

### 9.2 Output safety

Validate output paths outside analyzed tree (including resolved symlink/junction aliases and case/UNC semantics where possible); refuse known conflicts or ambiguous unsafe destination. Don't overwrite unrelated files; explicit user approval for overwrite. Use appropriate local file permissions/ACLs; no assertion of encryption unless implemented. Escape HTML, including metadata embedded in JavaScript/Plotly payloads; prevent script injection and unsafe links. Escape or visibly neutralize control characters in terminal output. Provide spreadsheet formula-injection-safe CSV/XLSX modes; exact raw machine-readable export only with explicit selection and warning where applicable. CSV quoting alone is not a formula-injection defense. Preserve original names in safe reversible representation when required; do not silently mutate source. Apply policy before every sink, chart, output and report (including logs, stdout and partial files).

Treat filenames, identities, errors and human annotations as untrusted literal data in **every** presentation channel. Keep trusted templates separate from values. Escape ReportLab paragraph XML; use explicit plain-text Qt fields; disable filename-driven math/TeX interpretation in charts; safely encode HTML/JSON-script data; neutralize terminal controls and spreadsheet formulas according to the selected export mode. Names must not select external images, fonts, local files, links or URI actions. A literal `R&D <pilot>` must render safely. [R7, R8]

Redact before constructing the result view passed to a renderer, not merely its visible labels. Apply the same rules to bookmarks, PDF metadata, SVG text/metadata, Plotly JSON/custom data/hover text, tooltips, accessible text, error payloads and export filenames. A pseudonymized visible chart with raw paths in embedded JavaScript is not a redacted export. Keep any allowed reversal mapping session-only unless separately authorized. Saved inputs use bounded versioned data schemas, never executable Python/pickle/templates supplied as data.

### 9.3 Policy loading and lifecycle

Ordinary preferences, optional user choices and deployment-required policy are distinct inputs. If an explicitly supplied or deployment-required policy is missing, unreadable, malformed, invalid or of an unsupported version, fail closed: do not scan, import saved results, resolve names, authenticate or export under substitute permissions. Help and non-sensitive diagnostics remain available. A malformed preference file may fall back to defaults only after a valid effective policy has been established independently.

Bind the validated effective-policy identifier/version and allowed data categories to every job. The initial baseline freezes this policy while jobs or sinks are active. A request to tighten policy must wait for active jobs and sinks to stop normally or cancel them. After either route, remove newly forbidden session data, caches and pending presentation payloads before showing the stricter policy as active. Existing authorized files are not silently deleted; report their continued existence when relevant. Removing application references does not promise secure memory zeroization. If a worker remains unresolved, show the transition as pending and keep sensitive operations disabled; do not claim successful revocation. Relaxing preferences never overrides a required policy. A new policy starts a new job/session generation rather than mutating an active request.

Results carry acquisition provenance and retained restrictions; these are not authorization to bypass current policy. Display, import and export must satisfy both current restrictions and restrictions attached to the source result. A less restrictive current setting cannot recover data never collected. Validate saved input schema, sizes and permitted categories before exposing its contents. Do not load an unbounded detailed inventory into session memory merely to redact it afterward.

Policy enforcement is an application contract, not a claim of tamper-proof local administration. No inventory authorization is inferred from being able to read a source or from running in a particular environment. The application cannot prevent an external shell from redirecting stdout or retaining a command line; it must control and minimize its own output and document that boundary.

### 9.4 Application-controlled writes and dependency side effects

The read-only promise covers all application-controlled operations, including import bytecode, library caches, temporary charts and shutdown. Before application imports, disable bytecode writes for the entry point and spawned workers; verify propagation, rather than assuming the parent setting suffices. Configure plotting/rendering caches before loading those libraries. Python and Matplotlib provide relevant controls, but their behavior must be checked in the actual runtime. [R9, R10]

Allowed write categories are: the explicit settings lifecycle (§18), user-authorized result outputs outside all applicable source scopes, and bounded non-sensitive support caches in an application-owned approved runtime location outside those scopes. Support caches are not an exception for inventories, analysed or projected paths, principal identities, report payloads or result checkpoints. Dependency caches may contain references to installed resources such as fonts; document and minimize any incidental identifying runtime paths, keep these caches within the declared bounded session lifecycle, and do not describe them as path-free. Clean up application-owned temporary support artifacts; keep their policy and storage use visible in diagnostics. Do not silently choose a persistent home cache, the application tree or a scanned share. No new mandatory persistent configuration directory is introduced.

Initialize and validate write locations before enabling the relevant capability. If a proposed scan includes the program folder, settings location or active support-cache directory, suppress conflicting automatic writes and relocate/disable the affected optional capability before that scan; never exclude the directory silently to conceal the conflict. If no allowed rendering scratch location exists, basic scanning remains available and the affected report/GUI capability reports its limitation. Writes already made before a target was selected must not be described as having occurred during a read-only scan.

Test actual writes in an isolated synthetic home/cache environment, including spawn and shutdown. Do not promise control over pre-existing interpreter startup hooks, operating-system paging, filesystem atime updates, network authentication infrastructure, server audit logs or unrelated browser/desktop behavior. Opening a saved report in an external viewer is an explicit external action with its own behavior.

## 10. File inventory, export, optional storage and history (P1)

### 10.1 File listing is an independent feature

Retain the original `List all files` capability, disabled by default. It is not a requirement for storage, largest-file, age, compatibility or lifecycle analysis. When explicitly selected and permitted, stream individual rows directly to the chosen destination during the same traversal; do not materialize an entire list in memory or silently start a second traversal. Basic CSV includes relative or absolute full path and exact size in bytes, optionally filename. Extended columns may include extension, timestamps, path lengths, compatibility findings; technical columns may include allocation, owner, group, ACL, identifiers, optional hash. Only include actually collected and permitted data, with explicit missing markers. User selects delimiter (semicolon is supported), columns, encoding (UTF-8; optional UTF-8 BOM), and relative versus absolute path. Use a standard CSV writer with correct quoting, newline handling and reversible filename representation. Avoid unnecessary sorting; if global ordering is requested, explain its extra memory/disk cost and use an allowed external strategy or decline it.

Support streaming CSV, TSV, optionally CSV.gz and JSON Lines. Where full inventory is approved, SQLite plus CSV or deferred export from SQLite is possible; when full metadata are absent, explain that a subsequent complete file listing or arbitrary per-file analysis requires a new targeted scan. No invisible fallback to rescanning a large network share. XLSX is suitable for bounded summaries and issue lists; for complete listing, detect spreadsheet row limit (1,048,576 rows per worksheet including heading) and offer CSV or explicitly selected splitting; never silently truncate. Prefer write-only workbook mode for large authorized exports. JSON summaries are appropriate; avoid loading millions of rows into one JSON array.

Outputs must be outside source scope, explicit and policy-gated. Stream to an exclusively created partial output with a clear incomplete status, then let the supervisor publish the final output atomically where possible after the completion checks in §5.3. An explicitly retained partial artifact must remain visibly partial in its name/metadata and accompanying result status. Cancellation, crash and disk-full behavior must not leave a partial CSV labelled complete. Provide explicit retain/discard partial results option, subject to privacy policy; no automatic persistent partial files in restricted mode. Track counts, output bytes and progress. Consider free space before and during export; no fixed assumption that data fit in RAM or local disk.

### 10.2 Optional SQLite and saved summaries

SQLite is **not the central mandatory data store**. Core scanner, session navigation, aggregation and report generation must work without creating any database on disk. A small versioned JSON summary may suffice for approved aggregate snapshots. SQLite MAY be used for approved directory summaries or opt-in full inventory. It must not be required for ordinary operation or used as a hidden cache of institutional user files. Keep output files in a user-selected approved location, not the replaceable program directory or scanned share by default.

Proposed optional schema: schema version; scan/session metadata; scope and feature flags; directory nodes (parent reference, component name or allowed pseudonym, aggregate metrics, observation times, completeness); approved findings; optional file rows linked to directory IDs; ACL descriptors and identity records only when separately authorized; error summary; assessment and decision records. For file inventory normalize repeated path prefixes and deduplicate truly identical descriptors/identities; limit indexes to actual query needs. Use parameterized SQL, transactions/batches, explicit migrations, safe failure modes, and distinguish missing from zero. Do not retain unnecessary raw identities or paths to optimize reporting. Estimate and measure bytes per record and index/WAL/temporary overhead, expose storage budget. Use local storage; document journal and backup files, ownership and cleanup. SQLite can require gigabytes for millions of files; never imply persistence is free or universally appropriate.

For permitted persisted inventories, enable optional restart/resume using committed branch checkpoints, with safe re-enumeration of incomplete branches and explicit temporal provenance. Do not silently restore stale file listings as current. Provide explicit deletion/retention management for Diranalyser-owned saved results only, with confirmation and scope checks; this must never delete source files or unrelated output. No automatic history accumulation, no automatic purging of user-owned artifacts. The owner determines lawful purpose, authorized destination, access and retention. Keep saved historical snapshots immutable unless the user explicitly manages/removes them.

### 10.3 Comparisons and unavailable evidence

Optional aggregate history compares scope-compatible snapshots: observed size/count changes, age-bin differences, candidate counts, ACL/identity aggregate changes if available. File-level added/removed/changed comparison only with compatible authorized inventories and sufficient completeness. A missing observation caused by exclusion, access denial or interrupted scanning is not a confirmed deletion. Rename detection requires reliable identity or explicit evidence; do not infer from equal size/name. Record differences in scope, cutoff, time, feature availability, policy and filesystem. Reports from a saved summary may be regenerated offline only for retained data. Arbitrary later path projection, new age thresholds requiring raw values, exact collision checks or file-level history may require a new scan; clearly explain this. Do not promise all future analyses from a lossy summary.

## 11. Path, filename and filesystem compatibility / migration preflight (P1)

Provide an independently selectable metadata-based analysis for cross-platform transfer, migration, archival, backup, software distribution and optical media preparation. A directory can be valid on the source but invalid or lossy on a destination. Core scan remains lightweight when the feature is not selected.

Three claims are separate: (1) the source backend can enumerate a real path; (2) a versioned target profile predicts a compatibility issue; (3) a real transfer has succeeded. Diranalyser provides the first two within observed and verified scope, not the third. A source path that cannot be enumerated makes coverage incomplete; unseen descendants cannot produce a clean compatibility result. Maintain native source-access tests separately from host-independent target-profile tests.

### 11.1 Measurements and rules

Measure absolute and root-relative path length, each name component length, maximum depth, distributions, longest N paths/components, configurable thresholds and affected object counts/bytes for root and first-level branches. Distinguish Unicode code points, UTF-8 bytes, filesystem-encoded bytes and UTF-16 code units; the target's convention matters. Preserve original names; never silently normalize for storage. Absolute length depends on root and path syntax; distinguish path length from component limit and include separators, drive/UNC prefix, NUL or terminator overhead as specified by rule. Projected Windows path syntax must work on Linux without relying on host-specific `Path` semantics.

Versioned, documented profiles (implementation must verify authoritative standards/vendor documentation, cite source/version in rule definitions and document limitations): Windows legacy Win32 paths; Windows long-path-aware applications; NTFS; FAT32; exFAT; Linux/ext4; macOS/APFS; ISO 9660 Levels 1, 2 and 3; Joliet; Rock Ridge; UDF; user-defined application and target profiles. Distinguish filesystem limits, OS/API limits, application-specific restrictions, encoding and media format revision. Example Windows legacy warnings at 200, 240, 248 and 260 measured units are proposed configurable warning bands, not universal failure boundaries. Classic `MAX_PATH` is normally 260 including NUL, while specific APIs may impose shorter limits; extended paths require supported application/OS configuration. Do not claim that enabling long paths guarantees compatibility. Optical disc limitations depend on chosen mastering format and software, not merely CD/DVD/Blu-ray media; verify depth, naming, extent, character-set and file-size rules for each exact profile. FAT32 file-size ceiling is 4 GiB minus 1 byte; verify exact other limits before implementing. If an authoritative rule is unavailable, mark unverified/unsupported instead of inventing a constant.

Detect profile-specific prohibited characters, reserved device names (including extensions and relevant case/normalization cases), trailing dots/spaces, leading spaces when relevant, control characters, invisible Unicode/bidi controls, invalid or unsupported encodings, unsupported non-ASCII characters, normalization differences, shell-sensitive characters and excessively long components. Distinguish invalid from valid but potentially inconvenient. Ordinary Unicode names and Finnish/Swedish characters are valid in many modern environments; do not flag them as universally invalid. Provide safe visible rendering of control characters.

### 11.2 Destination simulation and collision detection

User may select a prospective destination root and compatibility profile. Compute projected target paths without moving data; detect length, component, depth and individual file-size violations, potential capacity problems and collisions within the projected target directory namespace. Evaluate case-insensitive comparison, Unicode normalization, trailing-dot/space removal, unsupported-character replacement, truncation and legacy optical format transformations. Rule-specific collision keys must be distinguished from actual target filesystem behavior. Do not claim exact emulation when comparison, conversion or target contents are unknown. Existing destination data are not scanned without separate explicit scope authorization. A simulated target is not a guarantee of successful transfer.

Sibling collision analysis can run during traversal with a bounded set/map for the relevant directory. Very large sibling sets require bounded memory, approved temporary storage only when allowed, or explicit reduced coverage; do not bypass privacy with an on-disk global name index. Detect directory-name collisions and the possibility that parent mappings merge namespaces; where exact full projected collisions cannot be established, warn and describe the limitation. Full later re-projection of paths not retained requires re-scan or authorized file inventory. No default file inventory for compatibility findings.

### 11.3 Feature preservation and output

Report potential loss of hard links, symbolic links, junctions/reparse points, sparse files, compression, alternate data streams, extended attributes, ACLs, ownership, timestamp resolution, filesystem encryption and other relevant metadata; probe only where requested and safe. Distinguish actually observed attributes, possible target loss and unverified support. Capacity calculations use reported destination capacity or user-specified media capacity with units and overhead caveats; do not assume logical size equals actual mastering/copy size. No automatic renaming, truncation, conversion, copying, mounting or burning.

Issue data: original relative path or allowed redacted identifier, projected target where permitted, object type, observed lengths and units, rule/profile/version, severity (`VIOLATION`, `WARNING`, `POSSIBLE`, `UNKNOWN`), explanation and suggested mitigation. Maintain counts/bytes per profile and rule, with no double-counted combined affected-object totals unless explicitly labelled. Bounded detail in session, privacy-safe exports and aggregate charts in Executive Summary, standard/technical reports, GUI/CLI. Exact boundary tests with synthetic in-memory names are required even when host cannot create such names. Include reserved names, supplementary Unicode, normalization, case, invalid byte names, target root lengths, long names, path depths, ISO restrictions and oversized file metadata. Native target verification remains a separate activity.

## 12. Ownership and permissions (P1)

Implement as an opt-in metadata capability, independent of AD and ordinary scan. Preserve native access-control semantics rather than collapsing all platforms to a common inaccurate rwx model. Query only the chosen scope. Do not change rights, audit settings or owner, attempt elevation, or test unauthorized write/delete operations.

**Linux/RPi:** POSIX owner UID/GID (names only when separately enabled under §13.1), mode bits, POSIX access ACL, default directory ACL, named user/group entries, mask, local group membership when available. POSIX ACL availability depends on filesystem/client/mount. Evaluate safe native interfaces for birth time and ACL (e.g. statx/libacl where appropriate), feature-detect instead of assuming tools installed. Default ACL is inheritance template, not necessarily access ACL. Directory traversal/search, ancestor permissions and parent write/sticky-bit behavior are relevant to effective access/deletion.

**Windows:** obtain native security descriptor as authorized, owner/group SID, DACL, allow/deny and inherited/explicit ACEs, access masks, inheritance flags, well-known SIDs, and separately enabled local/domain name resolution under §13.1. Account for NULL versus empty DACL, ACE ordering, object/inheritance semantics and applicable token privileges. Use robust native APIs and correct resource ownership; review `ctypes` structures, pointer widths, signatures, errors and allocated memory release, or justify an available library. Do not query SACL/audit data by default or request extra privileges. Preserve original descriptor or canonical representation only within policy. SMB share-level permissions and NTFS DACL are separate; an SMB client may not have visibility into server policy. Linux-mounted SMB ACL view may not reflect native NTFS ACL; report provider limitations.

**Common views:** ownership/group summaries, recorded allow/deny or permission bits, read/write/modify/delete/admin-related rights, inheritance, exceptions, unresolved IDs, representative identical descriptors and detailed selected-object view when authorized. Distinguish configured permissions, possible effective rights, evaluated effective access for a specific known identity/token and confirmed actual access. Effective rights must only be claimed with sufficient context and a correct algorithm or supported OS authorization check, considering parent traversal, group membership, deny/mask/inheritance, share-level restrictions and privileges. If insufficient, show `UNKNOWN` with reason; do not infer `everyone can read` or `nobody can access` from incomplete data. Never claim access by testing destructive operations.

Deduplicate identical observed descriptors and identity queries when possible, but do not assume all descendants share an ACL or skip per-object checks when user requested them. Limit/cap details and identity cache; aggregate counts with completeness. Distinguish ACL enumeration completeness from file enumeration and identity-resolution completeness. Report exact scope of analysis (directory-only versus file-inclusive). Keep raw permission/identity data session-only unless explicitly permitted; public/management reports default to aggregates and redaction.

## 13. Identity providers and optional Active Directory (P1)

Separate identity resolution from filesystem traversal and network access. Native UID/GID/SID acquisition, separately enabled OS principal-name resolution, optional AD/LDAP provider, and offline/mock test provider. Default no additional name-resolution or AD/LDAP queries; see §13.1. AD unavailable or absent does not impair basic scan, reporting or other local capabilities. A credential used to reach a share is not automatically an authorization to query AD or a reason to reuse that credential for directory services.

Where authorized and supported, resolve identities observed in selected ACLs/ownership to names, account type (user/group/service/computer/other), status, expiration, relevant last-logon information, membership and nested groups, active/disabled counts. Organizational information only if explicitly needed and permitted. Use scoped queries, bounded recursion and query budgets, caching within session and cycle detection. Include relevant domain/authority provenance, time of query, partial search scope, pagination and errors; avoid broad organizational enumeration. No persistent identity cache by default.

States include `ENABLED`, `DISABLED`, `EXPIRED`, `NOT_FOUND_IN_SCOPE`, `UNRESOLVED`, `NOT_CHECKED`, `PROVIDER_UNAVAILABLE`, `UNKNOWN`; preserve orthogonal flags when disabled and expired coexist. Group status is not a user account state. A failed lookup, absent provider or missing permissions are not proof of deleted accounts. `lastLogonTimestamp` is approximate account logon evidence, not proof of file access. Distinguish account enabled, recently logged on, and actually accessed this directory. Do not infer departure date from account state. Show counts and uncertainty. Use secure, supported authentication and certificate verification; no broad credentials or production test secrets. Implement synthetic group graphs, cycles and partial-provider failures in tests. Real AD acceptance is explicitly separate.

### 13.1 Identity-resolution side effects

Expose three independent capabilities: native identifier acquisition (SID/UID/GID/ACL entries), name resolution through the operating system's configured resolver, and optional AD/LDAP enrichment. Generic OS name resolution is potentially network-backed even if it begins locally. `LookupAccountSidW` can consult domain controllers, and Unix user/group lookup may use remote directory sources. Therefore `AD off` alone does not define an offline identity boundary. [R4, R5]

Default to no additional application-initiated principal-name resolution or enrichment. ACL acquisition may show raw identifiers and locally defined well-known identifier labels. Calling generic SID/UID/GID resolvers for prettier names requires explicit permission and a separate budgeted capability; show `NOT_CHECKED` when disabled. Enabling OS name resolution does not authorize broad group expansion or account-state enrichment. Native filesystem/network authentication may itself use operating-system infrastructure; the promise is about additional lookup/enrichment initiated by this application, not all traffic generated by the OS.

Use typed capability status, budgets, bounded caches, time provenance and errors. Tests with ACL collection enabled but resolution disabled must instrument resolver boundaries and observe no generic name-service or LDAP invocation.

## 14. Network access and optional authentication (P1)

Network share authentication and AD-based identity enrichment are different subsystems. Ordinary use must work with existing user session, mapped share, SMB/NFS mount and local paths, including without AD. Server-admin access is a possible user-selected context, not a general application requirement.

### 14.1 Workflow and error model

1. User explicitly chooses target. Attempt with existing credentials/connections first.
2. If successful, never prompt for credentials. If failed, distinguish unreachable host, DNS/network, missing path, authorization/ACL denial, authentication failure, session conflict and ambiguous errors. Do not claim a permission error necessarily means bad password.
3. Where alternative authentication is appropriate, provide an explicit option and identify target server/share and expected security context. No repeated automatic retries or credential guessing.
4. Establish only approved temporary access; perform scan with that context. Release only application-owned connections that can safely be identified on normal finish, cancellation or error.
5. If platform cannot safely provide alternate authentication, give clear instructions to establish authorized access externally; continue normal mounted path support.

### 14.2 Windows backend

Evaluate supported native network APIs such as `WNetAddConnection2W`/`WNetCancelConnection2W` via ctypes or a justified installed wrapper. Prefer existing session and UNC support; avoid persistent mapping and saved credentials. Track ownership at the appropriate session/share granularity; if attribution is ambiguous or disconnect could affect unrelated users/processes, preserve connection and explain. Handle error 1219 (conflicting credentials to same server) without automatically deleting existing mappings, invoking `net use * /delete`, changing aliases to evade restrictions, or logging out other connections. Offer explicit user-controlled external resolution or isolated authorized session if supported. Native Windows tests required for actual behavior. Worker process/session identity and authentication must be designed together; no passwords in subprocess command lines, environment or reusable serialized task data.

The initial portable scan baseline uses already-established OS access. For optional alternate credentials, record a separate architecture decision showing which process/security context establishes access, which worker uses it, and which surviving owner can account for cleanup after worker termination. A new spawned process is not, by itself, a new Windows logon session or proof of connection isolation. Connection cleanup cannot rely solely on the killable scan worker.

Do not put a password into `ScanRequest`, progress/result messages, persistent state, command arguments or environment variables. If an implemented provider requires a cross-process secret handoff, use a dedicated authenticated/owned local transient channel with minimal lifetime, outside reusable task serialization and diagnostic logging; document and test that boundary. Prefer native tokens/integrated authentication or externally established access when available. If safe ownership/security context cannot be established, gate alternate authentication as unavailable and give the external-connection workflow; do not claim it implemented merely because a prompt exists.

### 14.3 Linux/RPi backend

Use existing SMB/CIFS and NFS mounts first. Evaluate OS facilities or optional direct SMB client such as smbprotocol only if compatible with portable and dependency policy. Direct SMB requires its own filesystem adapter with explicit capabilities, not pretending a UNC string is an ordinary Linux path. Avoid installing OS packages, sudo, privileged mounts or persistent mount changes. If safe alternate auth unavailable, explain and let user connect externally. Do not degrade ordinary Linux operation. Explicitly distinguish direct SMB feature from mounted SMB access.

### 14.4 Credential protection

Use masked GUI/TTY input; never accept passwords in CLI flags, JSON, databases, reports, logs, command history, temporary plaintext files or unnecessary environment variables. Minimize copies/lifetime in memory; no claim of guaranteed Python string zeroization. No automatic privilege elevation, custom authentication protocols, disabling transport security/certificate validation or secret discovery. Only send credentials to user-approved target; do not forward to unapproved redirects or unrelated servers. Redact exceptions and structured logs, including test secrets. No real privileged credentials in development/CI. Cancel safely; best-effort cleanup only own connections; report ownership ambiguity, orphan risk and limitations. Authentication required in noninteractive mode without approved existing session must fail clearly rather than wait for invisible prompt.

## 15. GUI architecture and behavior (P0)

Codex should propose and implement an initial coherent Qt-based layout using an available compatible binding. The visual arrangement is delegated, not an instruction to reproduce old screenshots pixel-for-pixel. Preserve the proven interaction model. Avoid clutter from too many permanently visible tabs. Recommended main window: address/breadcrumb and browse, profile/options, Scan/Refresh/Pause/Cancel, summary metrics, directory table and synchronized storage bar chart (side by side or stacked, resizable); additional panels for Largest files, Inactivity/Lifecycle, Compatibility, Permissions/Identity, Reports and Info/Diagnostics. Advanced options and privacy/retention policy clearly accessible but not in the way of a one-click Quick Scan.

| Interaction | Required behavior |
|---|---|
| Single click on directory row or bar | Select corresponding directory; no navigation or expensive scan |
| Double click on row or bar | Open that directory exactly once |
| Enter on selected row/bar | Open selected directory |
| Backspace in table/chart navigation context | Parent directory |
| Backspace in text editing | Ordinary text deletion |
| Chart hover | Name/allowed identifier, exact size, relative share and optional completeness |
| Chart selection | Highlight same stable directory ID in table; works after sort/filter/redraw |
| Context menu | Open, refresh, selected-branch largest files/age/inactivity/compatibility/permissions/report (only available actions), optional copy path per policy |
| F5 / refresh actions | Explicit current/selected/root refresh with correct scope |

Arrow keys, Home/End, Alt-left/right history, Esc cancellation and breadcrumbs are recommended. Do not navigate on synthetic Others/direct-files buckets, missing/disabled entries or during conflicting toolbar zoom/pan interaction. Handle Matplotlib double-click event sequencing and chart replot without duplicate scans. Keep selection synchronized via stable node identifiers, not displayed row index/rounded label. Bar chart is an active navigation surface, not decoration. Preserve standard keyboard focus and accessible labels. Provide obvious controls for size unit, metric, scale, top-N, and optional quota; no rescan for presentation changes.

Use model/view (`QTableView`, `QTreeView` or equivalent) with lazy/paged/virtualized rows; never load millions of file rows into Qt widgets. Long-running scans, exports, report generation and expensive sorting/aggregation outside GUI event loop; avoid blocking network paths in synchronous file picker/probe where possible. Use queued/coalesced job updates, separate progress state and result view, ignore stale events from replaced jobs, protect against simultaneous refresh and result mutation. Cancel/pause state visible and actionable; allow window move/resize and ordinary navigation/menus during scan; ensure shutdown handles active jobs. Display scan scope, enabled features, age, completeness, errors and privacy/retention mode. Do not display fake progress percentage. Charts generated from bounded aggregates and updated sensibly; no rendering per file. Support high DPI, resizing, Unicode and readable long labels/tooltips. No QtWebEngine requirement; Plotly may open in external browser on explicit request; offline resources, no personal desktop keyring dependency. GUI, menus, errors and labels English only. No localization machinery.

Test GUI with intentionally delayed and blocked mock adapter, actual slow job, progress and cancellation, table/bar selection parity, double-click navigation, keyboard focus, nonnavigable bars, redraw/sort and shutdown. Test large synthetic models without per-record widget creation. Produce synthetic screenshots for review; do not reuse screenshots containing real paths or identities.

## 16. CLI architecture (P0)

Provide three entry modes with the same core, policy, output and semantics:

```text
python diranalyser.py                     # GUI on suitable desktop
python diranalyser.py gui                 # explicit GUI
python diranalyser.py cli                 # interactive shell
python diranalyser.py scan PATH           # noninteractive batch, quick defaults
python diranalyser.py doctor
python diranalyser.py --help
python diranalyser.py --version
```

On headless system where GUI cannot start, provide actionable CLI guidance; no silent scan. `--help`, `--version`, basic `scan`, interactive CLI and report generation must not require Qt or desktop/browser. Lazy imports and dependency error messages. Support Windows PowerShell, Linux shell and RPi examples. No password command-line argument.

Example proposed syntax (Codex may refine consistently and document):

```text
python diranalyser.py scan /data/projects --largest-files 100
python diranalyser.py scan /data/projects --inactive 5y
python diranalyser.py scan /data/projects --modified-before 2026-07-01
python diranalyser.py scan /data/projects --compatibility windows-legacy
python diranalyser.py scan /data/projects --inactive 5y --report executive --format pdf --output summary.pdf
python diranalyser.py scan /data/projects --list-all-files --delimiter ";" --output files.csv
python diranalyser.py scan "\\server\share" --profile quick
python diranalyser.py scan /data/projects --chart storage --chart-format svg --output storage.svg
python diranalyser.py scan /data/projects --config config-custom.json
```

Support explicit scan scope/depth, aggregation/report depth, exclusions, unit, largest N, age cutoff, path profile and projected root, identity/ACL/AD, optional network auth, quota, retention, privacy policy, workers/rate, output formats, redaction and logging. Commands `report`, `inspect`, `compare`, `charts` may operate on explicitly saved authorized results, and must explain unavailable data instead of silently rescanning. Do not require a saved database to use batch reports in the same scan.

Interactive CLI: `open <id>`, `cd <name>`, `cd ..`/`up`, `ls`, `pwd`, `scan`, `refresh`, `largest files N`, `largest dirs N`, `inactive 5y`, `permissions`, `compatibility`, `quota`, `summary`, `report pdf`, `help`, `exit`. Navigation uses session aggregates like GUI and requests targeted scan when data missing. Provide ASCII fallback for Unicode terminal bar charts. Output terminal text safely; no full file names by default if policy forbids.

Batch mode: no prompt unless explicitly requested interactive authentication with TTY. Ctrl+C cooperative cancellation, partial output status, consistent documented exit codes (proposed 0 complete, 2 invalid arguments/configuration, 3 partial, 4 failed, 130 interrupted; adapt if necessary). Progress to stderr; structured result stdout only when requested, no mixed progress text. Support quiet and non-TTY operation. Provide stable JSON summary schema and explicit output destinations. No background scheduling service. `doctor` checks Python/version/environment, platform/architecture, dependency/GUI/ACL/identity/network/reporting capabilities, limitations and writable output status where requested, without scanning personal/system paths or exposing secrets.

## 17. Reports, charts and decision support (P0/P1)

### 17.1 Deterministic assessment

Human decision support, not AI-based or automated deletion. Rule engine may classify `RECENTLY_MODIFIED`, `NO_OBSERVED_MTIME_AT_OR_AFTER_CUTOFF`, `INACTIVITY_REVIEW_CANDIDATE`, `POST_DEPARTURE_REVIEW`, `POSSIBLE_READ_ONLY_USE`, `ARCHIVE_CANDIDATE`, `RELOCATION_CANDIDATE`, `DUPLICATE_CANDIDATE`, `DELETION_CANDIDATE`, `PROTECTED`, `REVIEW_REQUIRED`, `UNKNOWN`. Separate observed facts, proposed action, evidence source, applicable rule, observation date, uncertainty and human decision. Old files, size, disabled accounts, absence of logs, missing ACL or incomplete scan cannot establish dispensability. Unknown retention requirement is not permission to delete. Protect known retention/dependency constraints; no positive deletion recommendation with missing critical evidence. A deletion candidate means review only, not authorization. If no approved retention/dependency evidence, propose review or archival investigation, not deletion. Human annotations optional and only persist when permitted. Overlapping branch/classification totals must not be double-counted; differentiate mutually exclusive primary classifications from secondary tags.

### 17.2 Executive Summary and report profiles

Executive Summary mandatory; typically 1–2 A4 pages, automatically generated from collected, permitted evidence. It must remain useful for Quick Scan even when only storage metrics are available. Show scan scope (redacted if necessary), time interval and age, total observed logical size, counts, volume/capacity context, biggest branches and top findings, age/inactivity findings if requested, relevant permission/AD/compatibility findings when collected, important risks and unknowns, actionable next steps and conservative conclusion. Clearly state analyses not performed, completeness, exclusions and distinction between potential archive volume and actual reclaimable physical space. No fictional figures except labelled synthetic examples. Human decision section optional (retain/relocate/archive/review/consider deletion, owner, justification, approval and date; no automatic action). All report text English; Unicode data and fonts still required.

| Profile | Scope |
|---|---|
| Executive | Management summary and essential charts; aggregate/redacted defaults |
| Standard | Directory summaries, storage, age, selected permissions/identity/compatibility, evidence and limitations |
| Technical | More detailed methodology, selected findings, errors and native permission information where policy allows; no unconditional full inventory appendix |

PDF: ReportLab, paginated A4 professional layout, repeat table headers, page numbers, headers/footers, bookmarks and contents where appropriate, version/report ID, observation date/scope, charts, Unicode font support. Use Matplotlib vector export where practical; pypdf for validation/merging if needed. Avoid bundling unlicensed fonts. Handle very long names and huge tables, detail cap with transparent statement, no clipped cells. Optional organization name/logo supplied locally, no hardcoded institutional branding. PDF/A explicitly optional; never claim compliance without validation. HTML: Jinja2 templates and self-contained Plotly.js charts; no CDN/external fetch needed. Safely encode arbitrary metadata, avoid script injection including `</script>` payloads. Validate static HTML structure separately from actual interactive browser behavior. JSON/CSV/XLSX summary and permitted findings exports; standalone PNG/SVG/PDF chart files. No implicit writing into source tree. Offline/headless PDF/HTML independent of Qt, browser, Office, LaTeX, external service or keyring.

Report acceptance has two parts: structural/content checks using pypdf and rendering/inspection of representative synthetic pages. Extractable text and correct page count do not prove that long labels fit, glyphs are visible or charts are readable. Include long filenames, markup-like text, many-row tables, Unicode with documented fallback, empty results and partial results. Inspect page layout and redacted hidden metadata as well as visible content. The PDF rendering tool is development/acceptance tooling, not necessarily a new production dependency. Record actual inspection evidence. Exercise HTML chart interaction offline separately from checking embedded resources.

### 17.3 Visualization catalogue

Core size bar chart, file/dir count bars, relative capacity/tree/used and quota if available, largest files/directories. Age histograms by count and bytes, cumulative older-data curve, monthly/yearly observed timestamp distribution, stacked age/size per branch, largest nonoverlapping inactive branches, candidate storage and completeness. Optional extension/type, file-size histogram, depth, compatibility/path length, Pareto, treemap, identity/ACL distribution and meaningful permission heatmap, compatible historical trends. Charts only for collected data; distinguish unknown/zero, ensure readable long labels, avoid misleading scaling and duplicate counts. No requirement to display every chart in every report. Quota/cost estimates optional and labelled assumptions; cost inputs user-supplied, no promise of realized savings.

## 18. Portable JSON configuration (P0)

The active default `diranalyser.json` is beside `diranalyser.py` (resolved entry-script location, not current working directory). No INI parser, migration, compatibility layer or localization settings. The old INI was only a functional reference. Factory defaults in code/resource; saved JSON overlays defaults; CLI/session changes apply last without weakening an applicable restrictive policy. Versioned schema with validation, precise error messages and no lossy automatic rewrite. Example file `diranalyser.example.json` may be shipped, but never ship a user's active JSON.

Lifecycle:

- If the default JSON is absent at GUI/interactive CLI startup and the session uses the default configuration slot, use factory defaults. On normal interactive exit, create it **only if still absent** and the session has not switched to an alternate configuration. Initial contents are the current generic allowlisted preferences described below, not the full session or `ScanRequest`. Never overwrite another instance's file. Loading an alternate file via `--config` or `Load Settings` disables automatic default creation for that session; an explicit save is required to establish it as the default.
- If JSON already exists, read and validate it. Changes made in the session do not overwrite it on close. Explicit `Save Settings` writes the displayed active target (confirm overwrite), `Save Settings As…` selects a new target, `Load Settings…` changes the active source, `Reload Settings` reloads it, and `Restore Factory Defaults` affects the session only. Show the active source and save target. Detect a changed external file/version before overwriting a previously loaded target; report a conflict instead of losing another instance's changes. Equivalent interactive CLI commands. `--config` can load a separate named JSON; do not silently create or overwrite a missing explicitly requested alternate config. Relative explicit path resolution documented.
- Invalid preference JSON/version: preserve original bytes, report error, offer safe preference defaults for interactive use without overwriting, but only after independently establishing valid policy. Batch fails for invalid explicit configuration. Missing/invalid required policy always fails closed in every frontend under §9.3; there is no permissive interactive policy fallback. Read-only application directory: application still works with session defaults; report inability to save nonfatally. A batch scan never creates/modifies settings unless explicitly requested through a dedicated save operation. Help/doctor/version never create settings.
- Writes atomic where possible, create-only semantics for first creation (avoid exists-then-replace race), explicit overwrite confirmation and validation for saves. Preserve only schema-supported permitted fields, not unknown unvalidated values; no automatic schema migration writeback. Prevent accidental writes into scanned source if program folder is within scan scope; refuse such automatic saves during that operation and explain. Avoid obsolete backup accumulation. Do not create OS registry settings, hidden persistent config directory or persistent PATH.

Use a dedicated preference model and allowlisted serializer. Automatic first-exit settings may include generic scan feature defaults, aggregation depth, concurrency/rate, numeric budgets, units/chart layout, CSV delimiter/encoding, generic compatibility profile IDs/thresholds, age rules and window geometry. Persistent file inventory, export destinations, credentials and identity enrichment require explicit per-job authorization and are not armed by an automatic settings save. Generic manual quota values/units may be saved; source-bound quota mappings are session data.

Never automatically persist source/projected/output paths, path-bearing exclusion patterns, principal identities, per-person departure dates, scan results, identity lookup data, hidden recent-target history or nested session objects. An explicit permitted save of identifiable preferences must separately declare its categories and destination. `remember_recent_target=false` is not a substitute for filtering other path-bearing fields. Do not serialize `ScanRequest` as settings. Restrictive policy is independent and ordinary settings cannot override it. Test distinctive synthetic canaries in all nested path/identity fields; none may leak through the automatic save.

Proposed minimal example (schema details delegated):

```json
{
  "schema_version": 1,
  "scan": {"profile": "quick", "aggregation_depth": 2, "follow_links": false, "cross_filesystems": false, "workers": 1},
  "display": {"size_unit": "auto", "size_system": "SI", "storage_metric": "absolute", "chart": "bar"},
  "analysis": {"largest_files": false, "list_all_files": false, "acl": false, "ad": false, "hash_content": false},
  "retention": {"mode": "session_only", "remember_recent_target": false},
  "quota": {"enabled": false, "value": null, "unit": "GB", "source": "manual"},
  "export": {"delimiter": ";", "encoding": "utf-8"},
  "report": {"profile": "executive", "redact_identifiers": true}
}
```

This is illustrative, not a fixed schema. Validate all settings and numerical ranges. Upgrade procedure: retain active JSON and authorized user outputs separately during replacement, then restore JSON without overwrite or loss; distribute code and resources only. Do not automatically delete prior user files. Avoid accumulating obsolete application versions or temporary files; document explicit replacement procedure, retain intentional backups only by user choice.

## 19. Advanced optional capabilities (P2)

Metadata-based duplicate candidates (name, size, optionally time) are not proven duplicates. Optional SHA-256 content hashing only after explicit user selection and approved scope, bounded I/O, safe open/read semantics, awareness of access-time side effects and changes during hashing. Detect hard links separately. Verify candidates by sufficient evidence; do not equate equal sizes/names with identical data. Store only allowed details. Optional directory-level duplicate candidates must document method. No automatic deletion or content scanning by default.

Dependency/use evidence: optionally inspect links/junctions, Git markers (without reading repository contents by default), approved local open-file information, relevant services/scheduled tasks, existing SMB/audit logs and backup/retention information where authorized and feasible. Do not enumerate unrelated system processes or organizational infrastructure indiscriminately. Absence of logs or observations cannot establish no dependency/read usage. Manual retention/dependency notes may be used, subject to privacy and output policy. No continuous user monitoring. Advanced capability limits must be explicit, not nonfunctional GUI controls presented as supported.

## 20. Testing strategy and measurable engineering checks

Use deterministic synthetic fixtures with independently defined expected results. Native and mock adapter tests separately labelled; do not generate expected outcomes by repeating the production algorithm. Cover Linux, Windows and ARM64 where actually available. No real production share, personal files or credentials in automation. Synthetic metadata generator supports testing names that host cannot create. Run `pytest` or available equivalent and property-based tests (Hypothesis if installed). Test all frontends through shared core and compare results.

| Suite | Minimum coverage |
|---|---|
| Traversal/aggregation | Root-level files, nested/deep/wide/empty trees, zero-byte files, hidden/special objects, inaccessible/vanishing entries, link loops, hard links, sparse/compressed/unknown allocation, mount and reparse boundaries, exact direct/recursive counts and bytes |
| Freshness/navigation | Cache depth/eviction, selected branch refresh, ancestor recomputation, stale/partial result, mixed times, no re-scan on unit/sort/chart changes |
| Inactivity | Deep recent descendant, maximal non-overlap, file-only/combined rule, incomplete/future/missing time, exact cutoff, calendar months, departure waiting period, age distributions, no claim of read usage |
| Storage | Top-N bounded heap, ties, denominator zero/unknown/multi-volume, logical/allocated distinction, quota absent/manual/actual, bar data and unit accuracy |
| Compatibility | Encoded lengths and exact boundaries, Unicode/byte names, reserved names, collision simulation, Windows/optical profiles, target projection on other OS, cap/unknown behavior |
| ACL/AD | POSIX mask/default ACL, Windows DACL/ACE/SID semantics, inheritance, deny, effective-rights unknown, unresolved/provider failures and nested group cycles; native evidence distinguished from mocks |
| Network/security | Existing session success without prompt, authentication vs ACL/network failures, cancellation, ownership, Windows 1219, no unrelated disconnect, no secret in arguments/logs/JSON/outputs, no privilege escalation |
| Privacy/output | Default no file database, no hidden temporary file inventory, no automatic export/history/recent paths, policy enforced in GUI/CLI/sinks, output alias protections, malicious filenames/HTML/spreadsheet formulas, partial exports and cleanup |
| Configuration | First-exit create-only, two-instance race, existing JSON unchanged, explicit saves, malformed/readonly config, no writes from help/doctor/batch, upgrade preservation, no INI support |
| Reporting | Actual PDF text/bookmarks/page count/multipage table/Unicode and charts checked with pypdf, HTML escaping and embedded JS, standalone chart export, incomplete/empty data, English labels, headless/offline |
| GUI/CLI | Responsive during delayed/blocked adapter, cancellation/pause, correct navigation/focus and bar synchronization, bounded models, CLI stdout/stderr/exit codes, no Qt required for batch |
| Optional storage | Streaming CSV correctness and row counts, file inventory opt-in, schema versions, disk-full, transaction/resume and comparisons including unknown removals |
| Portable package | Extract into different location with spaces/Unicode, run from different CWD, no installer/extra env/registry/PATH writes, active JSON not bundled, package paths/checksum, no private artifacts |

### 20.1 Scale/performance plan

The stated workload is millions of files and 30–90 minute scans. Measure actual overhead; the following workloads are suggested engineering test levels, subject to safe resource limits: deterministic unit fixtures ~100–1,000 objects; integration ~10,000; medium ~100,000; large stream ~1,000,000 metadata records; stress up to 10,000,000 simulated records. Do not create ten million real files. Actual filesystem traversal benchmark on bounded real synthetic tree, separately from metadata-stream benchmark. Real SMB latency/ACL performance only measured later on authorized network or isolated test share. Synthetic delays model slow/hung calls but are not native acceptance. Test very wide directories, deeply nested structures, large detail cardinality and resource-limit behavior.

Compare same fixture and scope across Quick, +timestamps, +largest N, +compatibility, +CSV, +optional inventory, +ACL and selected lifecycle scan. Record wall time, file/dir count per second, peak RSS (including workers if measurable), queue/cache sizes, output bytes and DB+WAL size, errors, number of metadata/ACL calls, cancellation latency and GUI responsiveness. Record machine/platform, filesystem, dataset shape, selected features, warm/cold cache caveat and dependency versions. Compare against lightweight reference traversal; old Diranalyser performance not claimed unless actually measured. Target: Quick Scan does not store individual file records, has bounded resource use and avoids extra metadata round trips; changing display options or drilling into retained data requires no filesystem calls. Suggested GUI engineering checks: progress coalesced ~1–2 Hz, GUI event heartbeat monitored during long scan, no sustained blocking due to our code; quantify observed UI lag and cancellation latency rather than claim arbitrary guarantees for OS hangs. Define and document test thresholds before running, report evidence and limits.

Use RAM-backed `/tmp` for ordinary small local development test artifacts only after verifying available space; bound workload, cleanup reliably. Large synthetic stress streams need not be materialized on disk. Do not fill RAM/tmpfs or move test files to persistent storage without authorization. Production output is a separately approved local destination. Report skipped tests and reason. Avoid expensive real network runs without explicit authorization.

### 20.2 Review-derived acceptance cases

These are required tests to implement, not tests already run:

| Test ID | Required observation |
|---|---|
| REV-01 | Fixed directory shape with 1M and 10M generated files: exact aggregates, no retained file inventory, no growth proportional to file count after warm-up |
| REV-02 | Very wide first level, long names and low record/byte budgets: explicit detail caps, correct scalar totals where traversal completes, no hidden spill |
| REV-03 | Deep tree with low iterator/frame budget: scoped `RESOURCE_LIMIT`, closed resources, incomplete affected metrics |
| REV-04 | Blocked adapter, cancel/close, killed IPC producer and repeated cancellation: responsive UI, fresh channels, bounded workers, no false completion |
| REV-05 | Kill during streaming export and race cancellation against publication: no completed artifact after accepted pre-publication cancellation; post-publication cancellation reports already completed; partial handling is explicit |
| REV-06 | K=3 and 10,000 nonempty old child branches (known-size regular files, complete applicable timestamps): old parent collapses to one candidate; recent parent retains exact scalar count with three details; cancelled run remains provisional |
| REV-07 | Refresh previous maximum after sibling summaries are evicted; out-of-order refresh generations: stale ancestor metric and no obsolete overwrite |
| REV-08 | Missing/invalid required policy in all frontends: zero scans/lookups/imports/sink invocations; valid policy survives ordinary preference fallback |
| REV-09 | Policy transition with blocked job/active sink and saved detailed input under restrictive policy: accurate pending transition, no newly forbidden output after activation |
| REV-10 | ACL acquisition with name resolution disabled: raw IDs available and no generic resolver/enrichment calls |
| REV-11 | First default creation, alternate config, simultaneous instances and external file change: correct target, no overwrite, no nested identity/path canaries |
| REV-12 | Program inside synthetic scan root plus isolated home/cache: no application-controlled source writes, including imports, spawned workers and shutdown |
| REV-13 | Cross-renderer names containing XML/HTML/math/control characters: literal output, no resource fetch, redacted hidden metadata and payloads |
| REV-14 | Synthetic PDF structural checks plus rendered page inspection; separate actual offline HTML interaction |
| REV-15 | Per-platform binding selection and CLI/report independence from Qt; missing optional dependencies give truthful capability states |
| REV-16 | Real native Windows source paths beyond legacy full-path threshold, Unicode and claimed UNC scope; separate target-profile rule tests |

Predeclare benchmark pass criteria and machine/runtime before each run. Initial engineering targets: a 100 ms GUI heartbeat with p95 delay below 250 ms and no application-caused event-loop stall over 1 s on the declared idle test machine; cancel-request display within 500 ms (not OS I/O termination); bounded queues/handles/data within configured caps; and no retained-memory slope with file count in fixed-shape streaming tests after warm-up. Record maxima as well as percentiles and include worker RSS. These are proposed measurable starting targets to validate/tune with reasons, not claimed observed performance. Native network/kernel behavior must be reported separately from application-caused delay.

Benchmark basic newest-timestamp aggregation using metadata already returned by the adapter; assert no duplicate per-file acquisition for that path. Any provider requiring additional timestamp I/O must declare it. Neither a capped view nor a successful synthetic stream benchmark alone establishes support for arbitrary million-directory trees.

## 21. Platform acceptance and release gates

Develop and run native Linux tests on authorized environment. Windows cross-platform/static API review, Unicode/UNC/long path analysis, solver/dependency checks, mock native behavior and CI are useful but not physical Windows acceptance. RPi uses Linux adapter; verify actual lab314 dependencies and ARM64 runtime. Do not modify existing environments or Pi systems without authorization. Use explicit matrix with `PASS`, `FAIL`, `NOT TESTED`, `NOT SUPPORTED`; a mock result cannot replace native test status.

| Gate | Native Linux | Native Windows | Native RPi | Authorized institutional use |
|---|---|---|---|---|
| Portable startup, doctor, quick scan | Required | Required | Required for claimed RPi support | As applicable |
| GUI navigation/chart and long job responsiveness | Required | Required | Required for claimed desktop support | Realistic dataset |
| CLI/headless report generation | Required | Required | Required | As applicable |
| Privacy/session-only/read-only behavior | Required | Required | Required | Required; no persistent user-file inventory |
| Inactivity/cutoff and largest object results | Required | Required | Required | Required |
| Mounted/UNC/network path analysis | Where available | Required for network scope | Where available | Required on selected authorized shares |
| Native ACL and identity capabilities | Claimed scope | Claimed scope | Claimed scope | Required to the stated organizational need |
| Alternate network authentication | Claimed safe scope | Claimed safe scope | Claimed safe scope | Test authorized admin access and session preservation |
| Optional AD | Independent core without AD; mock/native as available | Native provider as claimed | Core without AD; provider as claimed | Authorized actual provider tests if claimed |
| Path compatibility | Rule simulations | Native targets as available | Rule simulations | Target-specific verification if needed |
| Report usefulness | Required | Required | Required | Executive Summary/PDF support actual cleanup decisions |

Physical acceptance performed by maintainer with authorized scope, not automatic production scan. Existing account access or separately authenticated access both valid. No requirement to use admin account for local/personal operation. No production credentials/data in development or public CI. The maintainer's acceptance will determine whether all required institutional functionality is adequate; limitations must be documented. Proposed release window 2026-11-30 to 2026-12-06 is conditional. No release on the basis of an attractive demo, static review, dependency resolution, mocks or date pressure alone. If a capability cannot be tested in time, do not claim support; any limited release requires maintainer decision and truthful scope. Do not interfere with other project release gates or deployment work.

## 22. Independent GitHub repository, documentation and distribution

Prepare an independent repository `diranalyser`, generic for home, academic and enterprise use. No runtime dependence on other local repos, organization-specific settings, network names or host paths. Source/code comments, documentation, UI, reports, errors, charts, commit messages and release notes are English. Codex communicates with maintainer in Finnish. No translation assets/locale selection; still support Unicode input and output.

Proposed repository structure (adapt as needed; no empty placeholder directories):

```text
diranalyser/
  diranalyser.py
  diranalyser_core/    # core/services, adapters, aggregation, GUI/CLI, policy, reports
  config/            # generic schemas/profiles if needed
  templates/         # generic report templates
  assets/            # licensed assets only
  tests/             # unit, integration, security, regression, synthetic fixtures
  docs/
  scripts/           # deterministic packaging and developer helpers
  .github/workflows/ # Linux/Windows CI readiness
  .gitignore
  pyproject.toml
  README.md
  CHANGELOG.md
  CONTRIBUTING.md
  SECURITY.md
  THIRD_PARTY_NOTICES.md
```

Use pyproject for metadata/dependency declarations and dev tools without requiring application installation. Include a license only once authorized; MIT is proposed, not confirmed. Review dependency and bundled asset/font redistribution obligations, copyright and provenance; do not bundle proprietary assets. Document any licensing blockers. Use Semantic Versioning and one authoritative version. Prepare English README, architecture/requirements, analysis methodology and timestamp/size semantics, data model, privacy/security/auth design, user/CLI/GUI/config/reporting guides, platform capability matrix, test evidence, known limitations, portable upgrade, contributing/security reporting and release notes. Documentation distinguishes supported, unsupported, partial and untested features, including which uses require additional dependencies/permissions. Provide generic usage examples and synthetic demo reports/screenshots only; no real organizational/user data.

Prepare GitHub Actions for Linux and Windows Python 3.14: syntax/static checks, unit/integration, native platform tests as feasible, security, reporting/headless, extracted ZIP validation and checksums. Use explicit CI dependencies separate from runtime; no real AD/SMB credentials, no production data, no mandatory external runtime calls. Workflow not claimed passing until executed. CI results not substitute for physical/enterprise acceptance. Consider least-privilege workflow permissions and trusted/pinned actions; no unnecessary publishing automation.

Build one platform-neutral portable ZIP (proposed `diranalyser-0.1.0.zip` or prerelease filename while developing), SHA-256 checksum, reproducible/deterministic build where practical. Explicit inclusion allowlist: entry script, required source, schemas/profiles, report templates/assets, version and license/third-party notices when authorized, user docs and diagnostic/smoke test. Exclude active JSON, databases, reports except intentional synthetic examples, logs, cache, secrets, private paths, `.git`, Python interpreter/env, package caches, unrelated files, obsolete versions. Verify paths against traversal/symlink risks, contents and artifact hash, extract clean and run from unrelated CWD with suitable environment. Never bundle confidential screenshots or accepted production reports. Keep output artifacts deliberate, no stale build clutter.

Keep this generic specification in `docs/architecture-and-requirements.md` (or one documented canonical path) together with a requirement-to-test matrix and concise architecture decisions. Update the document when implementation changes semantics. Keep one authoritative copy in the repository; do not depend on a chat transcript or a model-specific project memory. The historical review input is not intended to be copied into public history unchanged.

Local Git initialization and meaningful coherent local commits are permitted for this new project. Preserve unrelated work, review tracked/staged files and all history intended for publication for private data and secrets; no destructive cleanup without approval. Use .gitignore and build allowlist, not only one of them. Git history, CI logs and ZIP may eventually be public. Never embed actual internal hostnames, IP addresses, private user paths, real AD identities, credentials, tokens, private keys, production share paths, real research data or reports. Generic fictional examples only. Do not create/modify remote GitHub repository, push, tag for release, publish artifact or GitHub Release without explicit maintainer authorization. Prepare local clean repository and validated artifact. Public release follows acceptance, license confirmation, privacy/security review, checksums and explicit authorization.

## 23. Implementation roadmap for Codex

In the subsequently authorized implementation task, proceed independently in coherent stages with a documented checklist and local commits within that task's authorization. Validate assumptions and available dependencies first. Begin with the executable risk checks below, then a vertical slice connecting storage scan, chart and report; continue to the full requested scope. An early milestone is not permission to stop with a prototype or silently omit P1.

Before broad feature implementation, prove the supervised worker/blocked-I/O lifecycle, bounded aggregate/candidate reducers, scoped result replacement, and policy/output boundaries using deterministic synthetic adapters. Run a real Windows bootstrap/long-path test when that environment is available; unavailable hardware stays `NOT TESTED`. These checks are part of implementation and do not create a new maintainer approval ceremony between ordinary reversible stages.

1. Verify authorized project location and runtime; record dependencies/capabilities and design decisions. Set up clean independent repository, generic architecture and test skeleton.
2. Implement policy, immutable scan requests, JSON settings lifecycle, platform-neutral filesystem adapter and synthetic fixtures. Implement basic safe iterative traversal, exact aggregates, errors/completeness and resource bounds.
3. Implement storage metrics, session cache/depth and selective refresh, top-N, progress/cancellation, basic CLI and native Linux tests. Benchmark Quick Scan and prove no default persisted file records.
4. Implement inactivity/cutoffs/departure review, streaming age/type metrics and maximal branch detection. Implement deterministic assessment and core Executive Summary, charts and PDF/HTML. Verify correctness and privacy before adding detail.
5. Implement responsive Qt GUI and synchronized table/bar navigation, interactive CLI, batch output and diagnostic behavior. Test slow/blocked adapters, large model and cancellation. Produce synthetic screenshots.
6. Implement path/name/target compatibility, independently versioned profiles and rule tests, permitted findings and optional quota. Document technical standards and verified limits.
7. Implement native ACL and identity adapters, optional AD/LDAP and safe network authentication. Perform dedicated security review and native/mock distinctions. Do not require additional dependencies without approval; preserve safe partial capability and report blockers.
8. Implement policy-gated streaming file listing, optional SQLite and summary history/comparison, advanced optional features only within budget and after P0/P1 quality. No hidden persistent data collection.
9. Integrate reporting, performance, privacy, compatibility and platform tests. Review code and actual outputs, correct regressions. Document unsupported and untested cases; do not present placeholders as features.
10. Complete English documentation, CI workflows, public-repo privacy/license review, build and validate portable ZIP, record version and SHA-256. Provide final report and exact maintainer acceptance procedure. Stop before remote publication.

Ordinary implementation decisions are delegated. Request maintainer intervention only for missing authorized scope, additional environment/system dependencies, real credentials or network shares, unavailable native platform, destructive operations, licensing decision or publication. If a feature cannot be safely completed, implement reliable subset and explicit capability state, report remaining blocker and proposed resolution. Avoid unnecessary reorganization, new envs, dependency expansion, framework complexity and speculative scope. Do not reduce the two core functions, mandatory privacy or GUI responsiveness to meet a date.

## 24. Definition of done and final report

Use distinct completion milestones:

| Milestone | Meaning |
|---|---|
| Core milestone complete | P0 implemented with applicable automated evidence: entry point, storage/navigation/largest-N, inactivity, privacy/read-only, responsive GUI/CLI, reports, settings and portable package |
| Requested implementation complete | P0 and requested P1 implemented, or specific scope changes explicitly accepted; environment/provider limitations and outstanding native tests separately recorded |
| Release candidate prepared | Artifact, documentation, capability/requirement matrix, checksums and test evidence are ready for the applicable maintainer acceptance |
| Publication authorized | Required real-platform/institutional acceptance completed and publication explicitly authorized |

P1 being off by default does not make it optional to implement. Mark each feature/platform with separate implementation state and test evidence (`PASS`, `FAIL`, `NOT TESTED`, `NOT SUPPORTED`). Distinguish implemented capability unavailable on a provider from a feature never implemented. A valid `UNSUPPORTED` result must not conceal unfinished requested work. Do not call P0-only delivery the completed requested project. A built ZIP, static review, mock tests or a more capable coding model do not establish production acceptance.

Report all deviations and engineering decisions with reasons. Keep failed or untested gates visible; no invented PASS results. Scope decisions and publication authority belong to the maintainer, but normal implementation choices do not require repeated permission.

Final report to maintainer in Finnish, with:

- Executive implementation summary and exact local project path, version, base/final commits, working-tree status.
- Implemented architecture, actual runtime dependencies/capabilities, P0/P1/P2 requirement-by-requirement matrix and significant design decisions.
- Native platform test matrix, test counts and evidence, simulated/static/CI checks distinguished, performance measurements and limitations.
- Privacy/read-only/security review including no default inventory, settings non-overwrite, output safety, credential/connection ownership and ACL/AD uncertainty.
- Screenshots of synthetic GUI views, representative synthetic reports, exact entry/doctor/scan commands and acceptance instructions for Linux, Windows, RPi and authorized organizational tests.
- ZIP artifact location, version, checksum, extraction validation, licensing/third-party status, public Git history/contents privacy review and CI status.
- Remaining failed, untested, unsupported or deferred features, release blockers and proposed next actions. Do not confuse optional-to-use with implemented; report unsupported components directly. No remote publication without permission.

## 25. Generic operational handoff boundary

Use the authorized project workspace supplied in the implementation task; do not infer a machine path from an older chat or this document. Preserve unrelated work and existing environments. Current environment names identify intended compatibility targets, not permission to modify their repositories or install dependencies. Actual machine paths, networks, credentials, per-person dates and real acceptance datasets stay outside public source and this specification.

Use synthetic tests unless a specific real-data scope has been authorized. Ordinary permission to implement this application does not authorize scanning unrelated files or production shares. Required native acceptance is maintainer-controlled. Keep public examples and artifacts synthetic and generic. The intended first release is conditional on adequate implemented scope, platform evidence, license confirmation and publication authorization; no calendar date waives those gates.

The implementation conversation may supply a separate local launch instruction. It must not create a second requirements source or be copied into public Git history. The reviewed public architecture can be committed whole under the implementation task's Git authorization. Communication with the maintainer remains Finnish; product and public technical material remain English.

## 26. Open engineering decisions / verification obligations

These are deliberately not silently treated as settled implementation facts:

| Decision / uncertainty | Required resolution |
|---|---|
| Exact local project path and whether old source exists | Verify authorized workspace; legacy code not needed or read without permission |
| GUI binding and exact layout | Record deterministic binding selection under §2.1; implement and inspect actual navigation and rendering |
| Aggregation depth and resource defaults | Start with §5.4 budgets; measure and justify tuning; preserve explicit overflow and unmet-detail status |
| Settings implementation | §18 settles default-slot creation and allowlist; verify race-safe creation and external-change handling on actual platforms |
| Exact CLI syntax, schemas and exit codes | Codex may refine; document stable meanings and tests |
| Windows ACL, alternate authentication, AD and Linux direct SMB | Verify native API behavior, dependency availability and security; honest feature gating if unsupported |
| Filesystem/optical profile limits | Validate against primary vendor/standard documentation and rule version; no unverified universal claims |
| Real-world performance and retention approval | Measure synthetic and later approved native datasets; no persistent institutional file inventory |
| Optional SQLite schema/retention and advanced features | Implement only permitted, documented scope; no mandatory disk DB |
| License and release date | MIT and v0.1.0 proposed; maintainer confirmation, native acceptance and explicit publication permission required |

## 27. Technical references and review traceability

Primary references consulted for the independent design review on 2026-11-28. They support specific interface/behavior constraints, not a claim that any installed version has been tested. Use the actual runtime versions when implementing. Optical/filesystem profile standards still need their own rule-level citations under §11.

| Ref | Primary source | Relevant design point |
|---|---|---|
| R1 | [Python 3.14 os](https://docs.python.org/3.14/library/os.html#os.scandir) | Iterator resources, metadata and concurrent-enumeration limits |
| R2 | [Python 3.14 multiprocessing](https://docs.python.org/3.14/library/multiprocessing.html) | Explicit process context, termination and IPC lifecycle |
| R3 | [Python 3.14 concurrent.futures](https://docs.python.org/3.14/library/concurrent.futures.html#concurrent.futures.Executor.shutdown) | Running thread work and interpreter shutdown |
| R4 | [Microsoft LookupAccountSidW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupaccountsidw) | OS name resolution can query domain infrastructure |
| R5 | [Linux man-pages getpwnam/getpwuid](https://www.man7.org/linux/man-pages/man3/getpwuid.3.html) | User lookup may use remote name-service sources |
| R6 | [Microsoft GetDiskFreeSpaceExW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw) | Caller-visible capacity and quota-sensitive values |
| R7 | [ReportLab paragraphs](https://docs.reportlab.com/reportlab/userguide/ch6_paragraphs/) | XML-style markup and resource-bearing tags |
| R8 | [Qt QLabel](https://doc.qt.io/qt-6/qlabel.html) | Explicit plain-text handling for untrusted labels |
| R9 | [Python 3.14 command line](https://docs.python.org/3.14/using/cmdline.html#cmdoption-B) | Bytecode-write controls |
| R10 | [Matplotlib environment variables](https://matplotlib.org/stable/install/environment_variables_faq.html) | Configuration/cache locations and Qt binding selection |
| R11 | [Microsoft maximum path length](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation) | API/application path limits versus source/target capability |

Review findings K01–K15 and their acceptance mapping are documented in `Diranalyser_Architecture_Review_v0.1.md`. This specification contains the resolved normative requirements; the review is explanatory evidence, not a second implementation prompt. Exact environment selection, safe platform-native APIs and measured budget tuning remain implementation decisions to record and test.

**Final invariant:** collect enough reliable evidence for human storage and cleanup decisions, with the least necessary data collection and retention. Find where storage is consumed, identify unchanged branches, and make it easy to investigate selected problems without turning Diranalyser into a permanent file index or a cleanup executor.
