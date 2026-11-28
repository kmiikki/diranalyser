"""Spawned, bounded IPC. Only the parent coordinator may publish staged outputs."""

import json
import multiprocessing as mp
import os
import threading
import time
from copy import deepcopy
from dataclasses import replace

from .engine import Cancelled, scan
from .model import date_value, utc_now

_CHUNK = 32768
_MAX_RESULT = 64 << 20
_admission = threading.Lock()


def _worker(request, channel, command, fs):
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
        result = scan(
            request, checkpoint, lambda value: event("progress", value), fs, reference=reference
        )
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
        value = json.dumps(result, ensure_ascii=True, allow_nan=False).encode()
        if len(value) > _MAX_RESULT:
            raise ValueError("Result exceeds bounded transport")
        event("seal", len(value))
        for start in range(0, len(value), _CHUNK):
            channel.send_bytes(value[start : start + _CHUNK])
        event("done", result["result_id"])
    except Exception as exc:
        # No source path or identity from exception text on persistent channels.
        event("failure", type(exc).__name__)
    finally:
        channel.close()
        command.close()


def _failed(request, state, code, progress, reference, elapsed):
    class Missing:
        def root_stat(self, root):
            raise FileNotFoundError

    result = scan(replace(request, sink=None), fs=Missing(), reference=reference)
    result.update(status=state, coverage="unknown", reasons={code: 1}, finality="provisional")
    if progress:
        result.update(progress)
        for key in ("logical_bytes", "files", "directories"):
            result["summary"][key] = progress.get(key, 0)
    result["elapsed_seconds"] = elapsed
    result["errors"] = progress.get("errors", 0) + 1
    result["summary"]["coverage"] = "unknown"
    return result


class ScanJob:
    """poll() and control methods never wait for filesystem or worker termination."""

    def __init__(self, request, *, fs=None, cancel_grace=1.0):
        self.request, self.fs, self.grace = deepcopy(request), fs, cancel_grace
        self.state, self.progress = "created", {}
        self.result = None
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
                args=(request, send, control_read, self.fs),
                name="Diranalyser scan",
                daemon=True,
            )
            process.start()
            send.close()
            control_read.close()
            result = self._receive(recv, process, request, control_write)
            if self._cancel_time is not None and result["status"] == "completed":
                result.update(status="cancelled", finality="provisional")
                result["reasons"]["CANCELLED"] = 1
            while process.is_alive():
                if self._cancel_time is not None and time.monotonic() - self._cancel_time > self.grace:
                    raise TimeoutError("Worker shutdown")
                process.join(0.05)
            if process.exitcode != 0:
                raise RuntimeError("Worker did not exit normally")
            with self._lock:
                if self._cancel_time is not None:
                    result["status"] = "cancelled"
                    result["finality"] = "provisional"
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

            result = _failed(
                request,
                "cancelled" if self._cancel_time is not None else "failed",
                "FORCED_TERMINATION"
                if self._cancel_time is not None
                else "WORKER_OR_OUTPUT_" + type(exc).__name__.upper(),
                self.progress,
                self.reference,
                time.monotonic() - self.started_clock,
            )
            if request.sink:
                result["output_error"] = friendly_error(exc)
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
            with self._lock:
                self.state = result["status"]
                _admission.release()
                self.result = result

    def _receive(self, recv, process, request, control):
        sent, acknowledged = 0, True
        sequence, size, blob = 0, None, bytearray()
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
                continue
            job, generation, seq, kind, data = json.loads(packet)
            if (job, generation, seq) != (request.job_id, request.generation, sequence + 1):
                raise ValueError("Invalid worker sequence")
            sequence = seq
            if kind == "started" and seq == 1:
                self.reference = date_value(data)
            elif kind == "ack" and data == sent:
                acknowledged = True
            elif kind == "progress":
                self.progress = data
            elif kind == "state":
                with self._lock:
                    if self._cancel_time is None and (data != "paused" or self._command == 1):
                        self.state = data
            elif kind == "seal" and size is None and type(data) is int and 0 < data <= _MAX_RESULT:
                size = data
            elif kind == "done" and len(blob) == size:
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
                ):
                    raise ValueError("Invalid scan seal")
                return result
            else:
                raise RuntimeError("Worker failed")


def run(request, progress=None):
    job = ScanJob(request).start()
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
