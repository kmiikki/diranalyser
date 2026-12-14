"""Spawned, bounded IPC. Only the parent coordinator may publish staged outputs."""

import json
import multiprocessing as mp
import os
import threading
import time
from copy import deepcopy
from dataclasses import replace
from uuid import uuid4

from .engine import Cancelled, scan
from .model import date_value, utc_now

_CHUNK = 32768
_MAX_RESULT = 64 << 20
_TRANSFER_LIMITS = {"recovery": 512 << 10, "branch": 1 << 20, "search": 1 << 20, "seal": _MAX_RESULT}
_admission = threading.Lock()


def _worker(request, channel, command, fs, result_id, stream_branches=False, replay=None, search=None):
    sequence = 0

    def event(kind, data):
        nonlocal sequence
        sequence += 1
        packet = json.dumps(
            [request.job_id, request.generation, sequence, kind, data],
            ensure_ascii=True,
            allow_nan=False,
        ).encode()
        if len(packet) > 65536:
            raise ValueError("IPC message limit")
        channel.send_bytes(packet)

    def transfer(kind, document):
        blob = json.dumps(document, ensure_ascii=True, allow_nan=False).encode()
        # A requested high retention limit can produce a large final document even when
        # the underlying scan finished normally. Keep the aggregate, stream and highest
        # ranked nodes; disclose removal of the lowest ranked nodes.
        while kind == "seal" and len(blob) > _MAX_RESULT and len(document["nodes"]) > 1:
            nodes = document["nodes"]
            n = max(1, int(len(nodes) * _MAX_RESULT / len(blob) * 0.9))
            detail = document["detail"]
            detail["nodes_omitted"] += len(nodes) - n
            if detail["first_level_omitted"] is not None:
                detail["first_level_omitted"] += sum("/" not in row["path"] for row in nodes[n:])
            del nodes[n:]
            detail["transport_limited"] = True
            del blob
            blob = json.dumps(document, ensure_ascii=True, allow_nan=False).encode()
        if len(blob) > _TRANSFER_LIMITS[kind]:
            raise ValueError(f"{kind} exceeds bounded transport")
        event(kind, len(blob))
        for start in range(0, len(blob), _CHUNK):
            channel.send_bytes(blob[start : start + _CHUNK])

    next_control_check = paused_seconds = 0.0
    pause_start = None

    def checkpoint():
        nonlocal next_control_check, paused_seconds, pause_start
        now = time.monotonic()
        if now < next_control_check:
            return
        next_control_check = now + 0.04
        if not command.poll():
            return
        while True:
            desired = command.recv_bytes(1)
            event("ack", desired[0])
            if pause_start is not None and desired != b"\x01":
                paused_seconds += time.monotonic() - pause_start
                pause_start = None
            if desired == b"\x02":
                raise Cancelled
            if desired == b"\x00":
                event("state", "running")
                return
            if pause_start is None:
                pause_start = time.monotonic()
            event("state", "paused")
            # Block for resume or cancellation while holding the directory iterator.

    try:
        reference = utc_now()
        event("started", reference.isoformat())
        pending = []

        def progress(value):
            event("progress", value)

        def flush_search():
            if pending:
                # Bound JSON even for long, non-ASCII paths. The usual block
                # contains short paths and only needs one transfer.
                def send_block(block):
                    if len(block) > 1 and len(json.dumps(block, ensure_ascii=True)) > _TRANSFER_LIMITS["search"]:
                        half = len(block) // 2
                        send_block(block[:half])
                        send_block(block[half:])
                    else:
                        transfer("search", block)

                send_block(pending)
                pending.clear()

        def collect_search(kind, row):
            pending.append((kind, row))
            if len(pending) >= 96:
                flush_search()

        if replay is None:
            result = scan(
                request, checkpoint, progress, fs, reference=reference, result_id=result_id,
                recover=lambda value: transfer("recovery", value),
                branch_consumer=(lambda value: transfer("branch", value)) if stream_branches else None,
                search_consumer=collect_search if search is not None else None,
                search_criteria=search,
            )
            flush_search()
        else:
            from .comparison import replay_observation

            result = replay_observation(request, replay[0], result_id, checkpoint, progress, replay[1])
        result["paused_seconds"] = paused_seconds
        try:
            import sys
            import resource

            result["scanner_peak_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
                1 if sys.platform == "darwin" else 1024
            )
        except ImportError:
            if os.name == "nt":
                try:
                    import psutil

                    result["scanner_peak_bytes"] = psutil.Process().memory_info().peak_wset
                except ImportError, AttributeError, OSError:
                    pass
        if sys.platform.startswith("linux"):
            # Linux ru_maxrss may include the launcher's pre-exec high water.
            from pathlib import Path

            try:
                with Path("/proc/self/status").open(encoding="ascii") as status:
                    for line in status:
                        if line.startswith("VmHWM:"):
                            result["scanner_peak_bytes"] = int(line.split()[1]) * 1024
                            result["memory_method"] = "Linux worker VmHWM before result transport"
                            break
            except OSError, ValueError:
                pass
        if request.sink and "listing" in request.sink:
            result["listing_extended"] = bool(request.sink.get("extended"))
            result["listing_delimiter"] = request.sink.get("delimiter", ",")
        transfer("seal", result)
        event("done", result["result_id"])
    except Exception as exc:
        # No source path or identity from exception text on persistent channels.
        event("failure", type(exc).__name__)
    finally:
        channel.close()
        command.close()


def _failed(request, state, code, recovery, reference, elapsed, exc, result_id):
    class Missing:
        def root_stat(self, root):
            raise FileNotFoundError

    result = scan(replace(request, sink=None), fs=Missing(), reference=reference, result_id=result_id)
    result.update(
        status=state,
        coverage="partial" if state == "cancelled" else "unknown",
        reasons={},
        errors=0,
        diagnostics=[],
        diagnostics_omitted=0,
        finality="provisional",
    )
    result["summary"]["coverage"] = result["coverage"]
    result["summary"]["errors"] = 0
    result["summary"]["observed_start"] = reference.isoformat()
    result["summary"]["observed_end"] = result["ended"]
    # Optional result payloads never cross the recovery channel.
    result["features"] = dict.fromkeys(result["features"], False)
    result["histogram"] = None
    if recovery is not None:
        summary = recovery["summary"]
        rows = [summary, *recovery["nodes"]]
        result.update(
            **recovery["progress"],
            result_id=recovery["result_id"],
            ended=recovery["ended"],
            summary=summary,
            nodes=rows,
            reasons=recovery["reasons"],
            exclusions=recovery["exclusions"],
            counters=recovery["counters"],
            access_type=recovery["access_type"],
            storage_protocol=recovery["storage_protocol"],
            retries=recovery["retries"],
            optional_errors=recovery["optional_errors"],
            recovered_checkpoint=True,
            finality="provisional checkpoint",
            coverage="partial",
            freshness="last transferred in-memory checkpoint",
            diagnostics=recovery["diagnostics"],
            diagnostics_omitted=recovery["diagnostic_total"] - len(recovery["diagnostics"]),
            usable_observation=summary["files"] is not None or bool(recovery["nodes"]),
        )
        for field in ("files", "directories", "logical_bytes"):
            result[field] = summary[field]
        result["scope"]["filesystems"] = recovery["filesystems"]
        children = summary["direct_directories"]
        result["detail"].update(
            first_level_omitted=None if children is None else children - len(recovery["nodes"]),
            nodes_omitted=max(0, (summary["directories"] or 0) - len(recovery["nodes"])),
        )
    result["elapsed_seconds"] = elapsed if recovery is None else recovery["progress"]["elapsed_seconds"]
    result["reasons"][code] = result["reasons"].get(code, 0) + 1
    result["errors"] += 1
    result["summary"]["errors"] += 1
    result["diagnostics"].append(
        dict(
            source=request.root if request.policy.identifiers else None,
            name=None,
            relative_path=None,
            object_type="worker",
            operation="worker or result transport",
            exception=type(exc).__name__,
            errno=getattr(exc, "errno", None),
            winerror=getattr(exc, "winerror", None),
            message=str(exc)[:2048] if request.policy.identifiers else None,
            classification=code,
            timestamp=utc_now().isoformat(),
            elapsed_seconds=elapsed,
            files=result["files"],
            directories=result["directories"],
            logical_bytes=result["logical_bytes"],
            attempt=1,
            outcome="failed",
        )
    )
    return result


class ScanJob:
    """poll() and control methods never wait for filesystem or worker termination."""

    def __init__(self, request, *, fs=None, cancel_grace=1.0, branch_consumer=None, replay=None, search=None):
        self.request, self.fs, self.grace = deepcopy(request), fs, cancel_grace
        self.state, self.progress = "created", {}
        self.result = None
        self._observation_id = replay[0]["result_id"] if replay is not None else str(uuid4())
        self._recovery = None
        self._branch_consumer = branch_consumer
        self._replay = replay
        self._search, self.store = search, None
        self._ctx = mp.get_context("spawn")
        self._command = 0
        self._cancel_time = None
        self._lock = threading.Lock()
        self._thread = None
        self._publishing = False

    def start(self):
        if self.state != "created" or not _admission.acquire(blocking=False):
            raise ValueError("Another scan worker is active or unresolved")
        os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
        self.state = "running"
        self.reference = utc_now()
        self.started_clock = time.monotonic()
        self._thread = threading.Thread(target=self._coordinate, name="scan-supervisor", daemon=True)
        try:
            self._thread.start()
        except BaseException:
            _admission.release()
            raise
        return self

    def poll(self):
        return self.result

    def pause(self):
        with self._lock:
            if self.state == "running" and not self._publishing:
                self._command = 1
                self.state = "pause_requested"
        return self.state

    def resume(self):
        with self._lock:
            if self.state in ("paused", "pause_requested"):
                self._command = 0
                self.state = "running"
        return self.state

    def cancel(self):
        with self._lock:
            if self._publishing or self.result is not None:
                return self.state
            if self._cancel_time is None:
                self._cancel_time = time.monotonic()
                self._command = 2
                self.state = "cancel_requested"
        return self.state

    def _coordinate(self):
        result, handle, recv, send, process = None, None, None, None, None
        control_read = control_write = None
        request = self.request
        try:
            if request.sink:
                from .features import finish_sink, prepare_sink

                staged, handle = prepare_sink(request)
                request = replace(request, sink=staged)
            recv, send = self._ctx.Pipe(duplex=False)
            control_read, control_write = self._ctx.Pipe(duplex=False)
            process = self._ctx.Process(
                target=_worker,
                args=(
                    request,
                    send,
                    control_read,
                    self.fs,
                    self._observation_id,
                    self._branch_consumer is not None,
                    self._replay,
                    self._search,
                ),
                name="Diranalyser scan",
                daemon=True,
            )
            process.start()
            send.close()
            control_read.close()
            result = self._receive(recv, process, request, control_write)
            while process.is_alive():
                if self._cancel_time is not None and time.monotonic() - self._cancel_time > self.grace:
                    raise TimeoutError("Worker shutdown")
                process.join(0.05)
            if process.exitcode != 0:
                raise RuntimeError("Worker did not exit normally")
            if self.store is not None and result["status"] == "completed" and self._cancel_time is None:
                from .search import seal_search

                def reduce_checkpoint():
                    if self._cancel_time is not None:
                        raise Cancelled

                seal_search(self.store, result, reduce_checkpoint)
            with self._lock:
                if self._cancel_time is not None:
                    result.update(status="cancelled", coverage="partial", finality="provisional")
                    result["summary"]["coverage"] = "partial"
                    result["nodes"][0]["coverage"] = "partial"
                    result["reasons"]["CANCELLED"] = 1
                    comparison = result.get("extensions", {}).get("comparison")
                    if comparison is not None:
                        comparison["coverage"].update(complete=False, cancelled=True)
                self._publishing = True
                if handle is not None:
                    self.state = "finalizing"
            if handle is not None:
                result["outputs"] = finish_sink(
                    handle, result, result["status"] == "completed" and result["coverage"] == "complete"
                )
                handle = None
        except Exception as exc:
            from .output import friendly_error

            if result is None:
                result = _failed(
                    request,
                    "cancelled" if self._cancel_time is not None else "failed",
                    "FORCED_TERMINATION"
                    if self._cancel_time is not None
                    else "WORKER_OR_OUTPUT_" + type(exc).__name__.upper(),
                    self._recovery,
                    self.reference,
                    time.monotonic() - self.started_clock,
                    exc,
                    self._observation_id,
                )
            elif not self._publishing:
                result.update(
                    status="cancelled" if self._cancel_time is not None else "failed",
                    coverage="partial",
                    finality="provisional after worker termination",
                )
                result["summary"]["coverage"] = "partial"
            if request.sink:
                result["output_error"] = friendly_error(exc)
            if self._search is not None:
                result["search_error"] = "Search was cancelled" if self._cancel_time is not None else (
                    "Search workspace could not be completed (" + type(exc).__name__ + ")"
                )
        finally:
            for stream in (recv, send, control_read, control_write):
                if stream is not None:
                    stream.close()
            if process is not None and process.pid is not None:
                if process.is_alive():
                    process.terminate()
                    process.join(0.5)
                if process.is_alive():
                    process.kill()
                    self.state = "termination_unresolved"
                    while process.is_alive():
                        process.join(0.2)
                process.join()
                process.close()
            if handle is not None:
                try:
                    from .features import finish_sink

                    finish_sink(handle, result, False)
                except Exception:
                    result["reasons"]["OUTPUT_CLEANUP_FAILED"] = 1
            if self.store is not None and result["status"] != "completed":
                try:
                    self.store.close()
                except OSError:
                    result["reasons"]["SEARCH_CLEANUP_FAILED"] = 1
                self.store = None
            with self._lock:
                self._recovery = None
                self.state = result["status"]
                _admission.release()
                self.result = result

    def _receive(self, recv, process, request, control):
        sent, acknowledged = 0, True
        sequence, size, blob, transfer = 0, None, bytearray(), None
        while True:
            desired = self._command
            # At most one command remains unacknowledged even if a worker blocks
            # and the operator repeatedly pauses and resumes.
            if acknowledged and sent != desired:
                try:
                    control.send_bytes(bytes([desired]))
                except BrokenPipeError, EOFError:
                    pass  # A terminal result can already be in the other pipe.
                sent, acknowledged = desired, False
            if self._cancel_time is not None and time.monotonic() - self._cancel_time > self.grace:
                raise TimeoutError
            if not recv.poll(0.05):
                if not process.is_alive():
                    raise EOFError
                continue
            packet = recv.recv_bytes(65536)
            if size is not None and len(blob) < size:
                if not 0 < len(packet) <= min(_CHUNK, size - len(blob)):
                    raise ValueError("Invalid result fragment")
                blob.extend(packet)
                if len(blob) == size and transfer != "seal":
                    document = json.loads(blob)
                    if transfer == "recovery":
                        if document["result_id"] != self._observation_id:
                            raise ValueError("Invalid checkpoint observation identity")
                        self._recovery = document
                    elif transfer == "branch" and self._branch_consumer is not None:
                        self._branch_consumer(document)
                    elif transfer == "search" and self.store is not None:
                        self.store.ingest(document)
                    else:
                        raise ValueError("Unexpected branch transfer")
                    size, blob, transfer = None, bytearray(), None
                continue
            job, generation, seq, kind, data = json.loads(packet)
            if (job, generation, seq) != (request.job_id, request.generation, sequence + 1):
                raise ValueError("Invalid worker sequence")
            sequence = seq
            if kind == "started" and seq == 1:
                self.reference = date_value(data)
                if self._search is not None:
                    from .search_store import SearchStore

                    self.store = SearchStore(request, self._search, self.reference, self._observation_id)
            elif kind == "ack" and data == sent:
                acknowledged = True
            elif kind == "progress":
                self.progress = data
            elif kind == "state":
                with self._lock:
                    if self._cancel_time is None and (data != "paused" or self._command == 1):
                        self.state = data
            elif (
                kind in _TRANSFER_LIMITS
                and size is None
                and type(data) is int
                and 0 < data <= _TRANSFER_LIMITS[kind]
            ):
                transfer = kind
                size = data
            elif kind == "done" and transfer == "seal" and len(blob) == size:
                result = json.loads(blob)
                if (
                    result["job_id"],
                    result["generation"],
                    result["result_id"],
                    result["policy_id"],
                ) != (
                    request.job_id,
                    request.generation,
                    data,
                    request.policy.id,
                ) or data != self._observation_id:
                    raise ValueError("Invalid scan seal")
                return result
            elif kind == "failure":
                raise RuntimeError(f"Worker failed ({data})")
            else:
                raise RuntimeError("Worker failed")


def run(request, progress=None, *, branch_consumer=None):
    job = ScanJob(request, branch_consumer=branch_consumer).start()
    last = None
    while (result := job.poll()) is None:
        try:
            if progress and job.progress and job.progress is not last:
                last = job.progress
                progress(last)
            time.sleep(0.03)
        except KeyboardInterrupt:
            job.cancel()
    return result
