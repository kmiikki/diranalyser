"""Shared bounded SHA-256 streaming and session-cache validation."""

from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass
import errno
from hashlib import sha256
import os
import sys
import time

from .engine import Cancelled

MAX_BYTES = 4 << 30
MAX_SECONDS = 120
CHUNK = 1 << 20
CACHE_LIMIT = 8192
TRANSIENT = frozenset(
    getattr(errno, name) for name in (
        "EAGAIN", "ECONNABORTED", "ECONNRESET", "EHOSTUNREACH", "ENETDOWN",
        "ENETUNREACH", "ENOTCONN", "ETIMEDOUT",
    ) if hasattr(errno, name)
)
WIN_TRANSIENT = {53, 59, 64, 121, 1231, 1236}
WIN_MISSING = {2, 3}
SUPPORTED_PLATFORMS = ("linux", "win32")


def supported():
    return sys.platform.startswith(SUPPORTED_PLATFORMS)


class Unavailable(Exception):
    pass


class Changed(Exception):
    pass


class BudgetExceeded(Exception):
    pass


class InterruptedRead(Exception):
    pass


@dataclass(frozen=True, slots=True)
class Version:
    identity: tuple
    size: int
    modified: int
    changed: int
    created: int | None = None

    def cache_key(self):
        return [*self.identity, self.size, self.modified, self.changed, self.created]


def backend_for(request, evidence):
    if sys.platform == "win32":
        from .comparison_hash_windows import WindowsSource

        return WindowsSource(request.root, evidence)
    if sys.platform.startswith("linux"):
        from .comparison_hash_linux import LinuxSource

        return LinuxSource(request.root, evidence)
    raise Unavailable("This platform has no checksum adapter")


class Verifier:
    def __init__(self, request, evidence, checkpoint, progress):
        self.checkpoint = checkpoint
        self.progress = progress
        self.started = time.monotonic()
        self.deadline = self.started + MAX_SECONDS
        self.bytes = self.files = self.total = self.expected_bytes = 0
        self.next_progress = 0.0
        self.cache = evidence["digests"]
        self.cache_entries = {}
        self.digests = {}
        self.statuses = {}
        self.identity = {}
        self.errors = Counter()
        self.backend = None
        self.provider = "Unavailable"
        self.unavailable = ""
        self.source_outcome = "unavailable"
        if request.policy.content_reads and supported():
            try:
                self.backend = backend_for(request, evidence)
                self.provider = self.backend.provider
            except Unavailable as exc:
                self.unavailable = str(exc)
            except Changed:
                self.unavailable = "The source directory changed before verification"
                self.source_outcome = "changed"
            except OSError:
                self.unavailable = "Source metadata could not be opened for verification"
                self.source_outcome = "failed"
            except (ValueError, OverflowError):
                self.unavailable = "Source capabilities could not be established"
        else:
            self.unavailable = "Content reads are restricted or unsupported"

    @property
    def available(self):
        return self.backend is not None

    def prepare(self, candidates, files):
        self.total = len(candidates)
        self.expected_bytes = sum(files[index][1] for index in candidates)
        self.update(force=True)

    def __call__(self, index, row):
        outcome = self.source_outcome
        original = None
        for attempt in range(2):
            try:
                self.checkpoint()
                self.check_budget()
                if self.backend is None:
                    break
                if any(part in ("", ".", "..") for part in row[0].split("/")):
                    raise Unavailable("Invalid relative file path")
                with ExitStack() as stack:
                    candidate = self.backend.open(stack, row)
                    before = candidate.before
                    if original is not None and before != original:
                        raise Changed
                    original = before
                    digest = self.cached(index, before)
                    if digest is None:
                        if before.size > MAX_BYTES - self.bytes:
                            raise BudgetExceeded
                        digest = self.read(candidate.reader(stack), before.size)
                    candidate.recheck()
                self.remember(index, original, digest)
                outcome = "verified"
                return self.finish(index, outcome, digest)
            except Cancelled:
                self.finish(index, "cancelled")
                raise
            except Unavailable:
                outcome = "unavailable"
                break
            except Changed:
                outcome = "changed"
                break
            except BudgetExceeded:
                outcome = "limited"
                break
            except (OSError, InterruptedRead) as exc:
                if isinstance(exc, OSError) and (
                    exc.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, getattr(errno, "ESTALE", -1)}
                    or getattr(exc, "winerror", None) in WIN_MISSING
                ):
                    outcome = "changed"
                    break
                outcome = "failed"
                transient = isinstance(exc, OSError) and (
                    exc.errno in TRANSIENT or getattr(exc, "winerror", None) in WIN_TRANSIENT
                )
                if attempt or self.backend is None or not self.backend.network or not transient:
                    break
                # Discard partial bytes and retry once on a freshly validated handle.
            except (ValueError, OverflowError):
                outcome = "unavailable"
                break
        return self.finish(index, outcome)

    def finish(self, index, outcome, digest=None):
        self.statuses[str(index)] = outcome
        self.files += 1
        if outcome != "verified":
            self.errors[outcome] += 1
        self.update(force=self.files == self.total)
        return digest

    def cached(self, index, version):
        entry = self.cache.get(str(index))
        if version in self.digests:
            return self.digests[version]
        if isinstance(entry, dict) and entry["version"] == version.cache_key():
            return entry["digest"]
        return None

    def remember(self, index, version, digest):
        self.identity[str(index)] = version.identity
        self.digests[version] = digest
        self.cache_entries[str(index)] = {"version": version.cache_key(), "digest": digest}
        if len(self.digests) > CACHE_LIMIT:
            self.digests.pop(next(iter(self.digests)))
        if len(self.cache_entries) > CACHE_LIMIT:
            self.cache_entries.pop(next(iter(self.cache_entries)))

    def check_budget(self):
        if time.monotonic() >= self.deadline:
            raise BudgetExceeded

    def read(self, reader, size):
        digest, received = sha256(), 0
        while True:
            self.checkpoint()
            self.check_budget()
            # Request one extra byte only if the global budget permits it.
            remaining = MAX_BYTES - self.bytes
            if remaining == 0:
                if received != size:
                    raise BudgetExceeded
                break
            chunk = reader(min(CHUNK, size - received + 1, remaining))
            if not chunk:
                break
            self.bytes += len(chunk)
            received += len(chunk)
            if received > size:
                raise Changed
            digest.update(chunk)
            self.update()
        if received != size:
            raise InterruptedRead
        return digest.hexdigest()

    def update(self, *, force=False):
        now = time.monotonic()
        if force or now >= self.next_progress:
            elapsed = now - self.started
            self.progress(dict(
                comparison_phase="Verifying SHA-256", comparison_files=self.files,
                comparison_candidates=self.total, comparison_bytes=self.bytes,
                comparison_expected_bytes=self.expected_bytes, comparison_seconds=elapsed,
                comparison_rate=self.bytes / elapsed if elapsed else 0,
                comparison_errors=sum(self.errors.values()),
            ))
            self.next_progress = now + 0.25


def progress_text(progress):
    if "comparison_bytes" not in progress:
        return f"{progress['comparison_phase']} · {progress['comparison_work']:,} work units"
    return (
        f"{progress['comparison_phase']} · {progress['comparison_files']:,} processed · "
        f"{max(0, progress['comparison_candidates'] - progress['comparison_files']):,} remaining · "
        f"{progress['comparison_bytes']:,} B read · "
        f"{progress['comparison_expected_bytes']:,} B estimated before cache/retries · "
        f"{progress['comparison_rate']:,.0f} B/s · {progress['comparison_seconds']:.1f} s · "
        f"{progress['comparison_errors']:,} unverified"
    )
