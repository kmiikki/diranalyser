"""Shared Search job entry point for the desktop, batch CLI and shell."""

from .search_criteria import ANOMALIES, CONDITIONS, TIMESTAMPS, SearchCriteria
from .search_store import SearchStore
from .supervisor import Cancelled, ScanJob

__all__ = ["ANOMALIES", "CONDITIONS", "TIMESTAMPS", "SearchCriteria", "SearchJob", "SearchStore"]


class SearchJob(ScanJob):
    def __init__(self, request, criteria, *, fs=None, cancel_grace=1.0):
        criteria = SearchCriteria.parse(criteria)
        criteria.authorize(request)
        SearchStore.authorize(request)
        super().__init__(request, fs=fs, cancel_grace=cancel_grace, search=criteria)


def seal_search(store, observation, checkpoint):
    def poll():
        try:
            checkpoint()
        except Cancelled:
            return 1
        return 0

    store.db.set_progress_handler(poll, 10000)
    try:
        store.seal(observation, checkpoint)
    finally:
        store.db.set_progress_handler(None, 0)
    evaluator = store.evaluator
    observation["extensions"]["search"] = dict(
        criteria=store.criteria.document(), reference=store.reference.isoformat(),
        reference_ns=evaluator.reference, timezone=evaluator.zone_label,
        lower_ns=evaluator.lower, upper_ns=evaluator.upper,
        expected_lower_ns=evaluator.expected_lower, expected_upper_ns=evaluator.expected_upper,
        coverage=store.coverage, limited=store.limited, retained=store.observed_rows, omitted=store.omitted_rows,
        workspace_bytes=store.workspace_bytes, max_workspace_bytes=store.max_bytes,
        storage="temporary local workspace" if store.path else "memory", unsupported=store.unsupported,
        diagnostics="observed native events; excludes undetectable changes", timings=store.timings,
    )
    if store.coverage != observation["coverage"]:
        observation.update(coverage=store.coverage, finality="provisional")
    observation["collection"]["options"].pop("search_disk_directory", None)
    if store.limited:
        observation["reasons"]["SEARCH_WORKSPACE_LIMIT"] = 1
