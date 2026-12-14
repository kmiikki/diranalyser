# Part A — Generic, publication-safe requirements supplement

Advanced Search adds a metadata-only observation to the original decision evidence workflows. Its independently matched object list, contextual directory hierarchy, subtree summaries and explicit diagnostics remain separate projections of one acquisition. Report readers must be able to identify the criteria, selected population, reference instant, coverage, resource limits and evidence scope. A prerelease may carry documented physical platform gaps when the maintainer explicitly authorizes that Beta and the required automated release gates pass. See the [Search design](advanced-search-design.md) and [acceptance record](acceptance.md#101-beta-advanced-search-and-metadata-diagnostics).

## A1. Executive Summary as durable decision evidence (P0)

**Extends:** v0.2 §§3.3, 9, 10.1–10.3, 17.1–17.2, 20–22 and 24.

The Executive Summary (also called Executive Report in operational discussions) is the existing Executive report profile, not a second report type. It MUST be suitable for retention as supporting technical evidence for human cleanup decisions. A report is an observation of the declared scope, not a deletion decision, an authorization or proof that data are dispensable.

An explicitly requested decision-evidence export MUST provide:

- A unique report ID, source result ID and revision, schema version, application version and report-generation timestamp, separately from the scan observation interval and reference/cutoff time. Use timezone-aware timestamps.
- The authorized scope or an approved redacted reference; applicable policy and metric definitions; selected criteria, feature flags, exclusions, evidence status, coverage and important limitations. Retain the existing Executive Summary content and distinguish observed logical bytes from estimated or verified reclaimable space.
- A human-readable English PDF and a corresponding versioned, machine-readable JSON summary, both derived from the same authorized sealed observation and report view. The JSON is a minimized summary, not a file-level inventory. A partial, stale or provisional result is visibly labelled in both formats; it must not masquerade as final evidence.
- A detached integrity record (e.g. JSON manifest) containing the report ID, relative artifact filenames, artifact types and SHA-256 digests of the final PDF and JSON bytes. Do not embed a purported hash of the complete file in that same file. Generate hashes after successful output finalization. A digest supports integrity checking against a trusted reference; it does not authenticate a decision or provide tamper-proof storage by itself.
- Stable references usable by a separate deletion decision register or audit log. Provide documented field names, formats and a simple offline verification procedure. No requirement for a new audit database or integration service.

Persistence MUST remain explicit, policy-gated and outside the scanned scope. No automatic report archive, history, file listing, hidden inventory or automatic uploading. Use the existing output safety, cancellation, redaction and publication contracts of v0.2. Do not overwrite an existing decision-evidence export; allocate a new report ID for a new export, including a regenerated report. A cancelled or failed bundle must not be presented as complete. Use authorized local output chosen by the operator; long-term storage and retention are managed by the responsible organization, not by Diranalyser. A redacted report can be linked to a decision through an authorized reference held separately if identifying paths cannot be exported.

The baseline's PDF/HTML and other report formats remain available. PDF/A remains P2 under v0.2. No external AI or cloud service is needed to generate, verify, interpret or retain the report.

## A2. Human authorization and external deletion log (boundary, P0)

**Extends:** v0.2 §§1, 8, 9, 17.1 and 21.

Diranalyser remains a read-only storage analysis and cleanup decision-support application. There MUST NOT be a source-data delete, move, rename, permission-change or other cleanup execution feature, including an apparently convenient 'red button', in this implementation. A candidate is an invitation to review, not an executable deletion instruction. Administrative access does not establish organizational authority to delete. Neither old timestamps, an account's status, duplicated bytes nor an AI-generated conclusion substitutes for a human decision under applicable retention and authorization rules.

The intended external operational process is: inventory and analysis → retained Executive Summary → authorized human decision → separately approved deletion scope/manifest where applicable → separately controlled execution → verification and deletion audit record.

A future external deletion register should be able to record at least: unique decision/deletion ID; approved scope and description of what was removed; reason; decision time and execution time; decision-maker/authorizer and actual executor (separate roles); applicable authority or approval reference; report ID and digest; manifest reference/digest where applicable; actual outcome, counts/bytes, errors and deviations. Restoration/backup and retention information should be recorded where relevant and permitted. The register and evidence must be maintained in an approved organizational environment with access controls, retention and accountability appropriate to their classification.

This is an external process/interface boundary, not a requirement to build a deletion executor, file-level deletion manifest generator, legal workflow, central logging service or audit-register UI in v0.1.0. The evidence export from A1 is sufficient for the initial integration. Any later manifest/executor project requires separate scope and authorization; it must not bypass the institutional inventory restrictions. The application cannot determine legal authority or applicable retention requirements from filesystem observations alone.

## A3. Aggregate Performance Summary (P1; small report extension)

**Extends:** v0.2 §§5.3, 9, 17, 20.1 and 21.

Reuse counters and timing already acquired by the scan supervisor/worker to provide a separately exportable, privacy-minimized Performance Summary for storage service operators. Include, as available and applicable:

- Scan mode and enabled capability categories, platform and broad storage/access type (local, mounted network, UNC, other or unknown); avoid specific host, share, account and machine identifiers in this profile.
- Observation duration, observed regular-file/directory counts, observed logical bytes, and available aggregate file-size distribution if already collected. Clearly distinguish logical bytes from physical I/O.
- Average file and directory processing rates with declared time denominator (e.g. total elapsed wall time including pauses); optional active-time/recent rates only when actually measured and labelled. Use monotonic time for durations and guard zero/unknown denominators.
- Aggregate errors/access-denied counts, cancellation or partial/completed status, and important scope or coverage limitations. Aggregate timeout/retry counts only if actually instrumented; do not infer them from slow calls.

No additional source traversal, file-content read, copy benchmark, broad system inventory, automatic monitoring or detailed retained inventory is required. Do not report logical scanned bytes per second as actual network throughput; a metadata scan and a copy are different workloads. Do not hardcode external field measurements as product performance targets. Actual performance evidence must identify the workload and conditions and distinguish synthetic, local and authorized network tests.

Expose this summary through the existing report/export mechanism, at least as an English aggregate JSON summary and a human-readable summary (existing PDF/HTML reporting may be reused). No identifiers, raw error paths, filenames, account details, UNC roots, or hidden identifying metadata in the shareable profile. Do not claim anonymity merely because those fields are absent. An explicit authorized export is required; the operator decides whether the summary may be shared. No telemetry or automatic transmission.

Keep this extension small and implement it after the P0 baseline is stable. Preserve the existing §20.1 engineering benchmarks; the shareable operational summary is not a replacement for them.

## A4. Storage topology and synchronization awareness (P2 / deferred follow-up)

**Relates to:** v0.2 §§3.2, 5.1, 6, 9, 11, 14 and 19.

A future module may assist users in understanding local storage, mapped drives and UNC aliases, redirected known folders, junctions/reparse points, SMB/NFS, cloud-sync roots, online-only placeholders, offline caches and synchronization relationships. Distinguish identical namespace aliases from independent copies, physical storage from logical paths, and synchronization from backups. A proposed relation must be supported by evidence and labelled with confidence/unknown status. Do not infer cloud or server-side retention, deletion propagation, synchronization direction, or equivalence from similar paths alone.

For the initial release, preserve v0.2 source/link/mount boundaries and namespace uncertainty. Never claim that two paths represent independent stored copies when they are known aliases. Do not read file content by default or deliberately hydrate/download recognized cloud placeholders during ordinary analysis; report unavailable or incomplete metadata/coverage where safe inspection is not possible. OS/provider metadata access may have side effects that cannot be universally prevented; document verified limits. Do not change sync settings, disable redirection, alter ACLs or create mappings as a side effect of discovery. Do not silently exclude uncertain entries to manufacture completeness.

Full Windows storage topology discovery, provider-specific synchronization mapping and cloud/Offline Files/organizational-policy inspection are deferred; they are not new acceptance gates for v0.1.0. Maintain a concise backlog entry. Any future extension requires a separately agreed scope, not a speculative infrastructure-management framework.

## A5. Portable development and model-independent handover (implementation discipline)

**Extends:** v0.2 §§22–25.

Maintain one canonical development repository per project per development machine; separate native checkouts on different machines are intentional, not redundant working copies. Keep source, architecture, requirements, meaningful decisions, test procedures, status and known limitations in version control. Preserve the distinction between implemented architecture (as-is) and planned target architecture (to-be). Use relative/application-resolved paths and explicit runtime configuration rather than hardcoded development-machine paths. Do not synchronize Git working trees using file-level cloud or NAS synchronization; use an approved common Git remote/branch workflow when separately authorized. Do not sync environments, caches, build outputs, production configuration, credentials or institutional data through Git.

Maintain a concise generic project-root `AGENTS.md` for project-specific engineering rules and commands; machine-specific policy remains outside the public repository. Existing documentation should be reused; do not create multiple redundant architecture or progress reports. Keep one canonical copy of v0.2 and a single generic supplement for the additions in Part A; cross-reference their precedence and track additions in the existing requirement-to-test matrix. Do not copy Part B or the historical review into the public tree.

Before handover, perform a bounded check from repository documentation alone: establish version/capabilities, discover build/run/test procedures, run a representative core synthetic test and identify the remaining limitations or next work. Prefer a fresh authorized checkout or temporary isolated working copy and, when available, a fresh agent session without prior conversation context. A second AI provider or model is not a release prerequisite; label an actual independent-agent test as not performed if unavailable. Do not introduce any AI API or runtime service dependency.

## A6. Prioritization, stopping rules and acceptance additions

**Extends:** v0.2 §§20, 23 and 24.

Implement the required product, not an unrelated directory cleanup, infrastructure inventory, storage migration or comprehensive institutional governance system. Follow the existing implementation stages and P0/P1/P2 definitions. Focus first on correctness, bounded behavior, privacy, the complete core GUI/CLI workflow and decision-evidence reports. Do not silently drop requested P1 functionality to meet a date. The new Performance Summary is P1; the full synchronization/topology module is deferred P2. Record nonessential refinements in the existing backlog; do not keep expanding tasks or create repeated design-review and minor approval cycles. Stop at the agreed delivery milestones; preserve blockers and honest limitations instead of seeking perfection. Safety, privacy, authorization and release gates are not optional optimizations.

Add the following cases to the existing requirements/test matrix (these are required observations, not results):

| ID | Priority | Acceptance observation |
|---|---|---|
| ADD-01 | P0 | A policy-authorized synthetic decision-evidence PDF/JSON pair identifies the same result/revision, criteria, coverage and status. Detached hashes verify and a modified artifact fails verification. A new export does not overwrite the old one. |
| ADD-02 | P0 | Restricted and cancelled/partial export cases obey policy and completion rules; no hidden full inventory, unauthorized output, implicit retention or misleading final status. Verify visible and hidden data. |
| ADD-03 | P0 | No source-data mutation/deletion action in GUI, CLI or engine. Documentation distinguishes candidate, authorization, executor and external log. |
| ADD-04 | P1 | Performance Summary reuses actual counters/timing, distinguishes metadata rate from copy throughput, handles zero/unknown and partial runs, and contains no identifying paths/names in visible or hidden outputs. No additional scan is triggered. |
| ADD-05 | P0 baseline boundary / P2 extension deferred | Native/mock link and alias cases preserve scope uncertainty; known placeholders are not deliberately hydrated by default. Record provider limitations and distinguish mock from native tests. No full topology module required. |
| ADD-06 | Handover | Project runs/tests from a different authorized directory without hardcoded local paths; docs/requirements/test matrix and status suffice for a bounded handover without old AI conversations. Report which platforms and independent-agent checks were actually performed. |

