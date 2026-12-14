"""Bounded session-only error samples and the traversal retry policy."""

import errno
import os
import time
from collections import Counter

from .model import utc_now


class Diagnostics:
    limit = 64
    retry_budget = 16
    delays = (0.02, 0.05)

    def __init__(self, request, started, counters, classify, observer=None):
        self.request, self.started, self.counters = request, started, counters
        self.classify = classify
        self.rows = []
        self.total = self.retries = 0
        self.optional = Counter()
        self.observer = observer

    def record(self, path, kind, operation, exc, attempt=1, outcome="failed", *, defer=False):
        self.total += 1
        if self.observer is not None and not defer:
            self.observer(path, kind, operation, exc, attempt, outcome)
        if len(self.rows) >= self.limit:
            return None
        identified = self.request.policy.identifiers and (
            self.request.policy.file_findings or kind == "directory"
        )
        message = getattr(exc, "strerror", None) or str(exc)
        row = dict(
            name=os.path.basename(self.request.root) if path == "." else path.rpartition("/")[2],
            relative_path=path,
            source=self.request.root,
            object_type=kind,
            operation=getattr(exc, "operation", operation),
            exception=type(exc).__name__,
            errno=getattr(exc, "errno", None),
            winerror=getattr(exc, "winerror", None),
            message=message,
            classification=self.classify(exc),
            timestamp=utc_now().isoformat(),
            elapsed_seconds=time.monotonic() - self.started,
            files=self.counters["files"],
            directories=self.counters["directories"],
            logical_bytes=self.counters["logical_bytes"],
            attempt=attempt,
            outcome=outcome,
        )
        for field in ("name", "relative_path", "source", "message"):
            if identified and len(row[field]) > 2048:
                row.setdefault("truncated_fields", []).append(field)
            row[field] = row[field][:2048] if identified else None
        self.rows.append(row)
        return row

    def optional_failure(self, path, kind, operation, exc):
        self.optional[operation] += 1
        self.record(path, kind, operation, exc, outcome="optional observation unavailable")

    @staticmethod
    def transient(exc):
        if getattr(exc, "replaced", False):
            return False
        winerror = getattr(exc, "winerror", None)
        if winerror is not None:
            return winerror in (59, 64, 121, 1231, 1232)
        return exc.errno in (
            errno.EIO,
            errno.EAGAIN,
            errno.EINTR,
            errno.ETIMEDOUT,
            errno.ECONNRESET,
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
        )

    def retry(self, exc, path, kind, operation, repeat, checkpoint):
        """Repeat only operations which have yielded no data. Raise the final native error."""
        for attempt in range(1, len(self.delays) + 2):
            retrying = (
                attempt <= len(self.delays) and self.retries < self.retry_budget and self.transient(exc)
            )
            sample = self.record(
                path, kind, operation, exc, attempt, "retry scheduled" if retrying else "failed",
                defer=retrying,
            )
            if not retrying:
                raise exc
            deadline = time.monotonic() + self.delays[attempt - 1]
            try:
                while (remaining := deadline - time.monotonic()) > 0:
                    checkpoint()
                    time.sleep(min(remaining, 0.01))
                checkpoint()
            except BaseException:
                if sample is not None:
                    sample["outcome"] = "retry interrupted"
                if self.observer is not None:
                    self.observer(path, kind, operation, exc, attempt, "retry interrupted")
                raise
            self.retries += 1
            try:
                value = repeat()
            except OSError as next_error:
                if sample is not None:
                    sample["outcome"] = "retry failed"
                if self.observer is not None:
                    self.observer(path, kind, operation, exc, attempt, "retry failed")
                exc = next_error
            else:
                if sample is not None:
                    sample["outcome"] = "retry succeeded"
                if self.observer is not None:
                    self.observer(path, kind, operation, exc, attempt, "retry succeeded")
                return value
