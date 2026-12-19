"""Finite Linux HTTP worker ownership and metadata-only framed IPC.

No caller receives a result until the worker is reaped and both owned pipe
threads have finished. Trusted kernel spawn/kill scheduling is not hard realtime.
"""

from __future__ import annotations

import json
import math
import os
import struct
import subprocess
import sys
import threading
import time

MAGIC = b"SHADAIHTTP1\n"
MAX_CONTROL = 8192
MAX_BODY = 2 * 1024 * 1024
MAX_OUTPUT = 64 * 1024 * 1024
MAX_FRAMES = 64
OPS = frozenset({"MANAGED_CONFIG", "MANAGED_ACK", "NETSKOPE_PAGE"})
ERRORS = frozenset({"invalid_request", "invalid_response", "network_uncertain", "http_status",
                    "response_limit", "invalid_projection", "worker_failed"})


class BoundedHTTPError(RuntimeError):
    def __init__(self, reason: str, *, retryable=True, status=None, delay=0):
        super().__init__(reason)
        self.reason = reason
        self.retryable, self.status, self.delay = retryable, status, delay


class Deadline:
    def __init__(self, total_seconds: float = 15):
        if type(total_seconds) not in {int, float} or not math.isfinite(total_seconds) or not 1 <= total_seconds <= 300:
            raise ValueError("Invalid HTTP deadline")
        self.start = time.monotonic()
        self.reserve = min(0.5, total_seconds / 4)
        self.final = self.start + total_seconds
        self.work = self.final - self.reserve


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("Invalid JSON constant")


def strict_json(value):
    return json.loads(value, object_pairs_hook=_object, parse_constant=_invalid_constant)


def pack_control(value: dict) -> bytes:
    encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    if len(encoded) > MAX_CONTROL:
        raise BoundedHTTPError("http_control_limit", retryable=False)
    return struct.pack("!I", len(encoded)) + encoded


def encode_result(control: dict, frames=()) -> tuple[bytes, ...]:
    parts = [MAGIC, pack_control(control)]
    if len(frames) > MAX_FRAMES:
        raise ValueError("Too many frames")
    for frame in frames:
        if type(frame) is not bytes or not 0 < len(frame) <= MAX_BODY:
            raise ValueError("Invalid frame")
        parts.extend((struct.pack("!I", len(frame)), frame))
    if sum(map(len, parts)) > MAX_OUTPUT:
        raise ValueError("Output limit")
    return tuple(parts)


def _text(value, maximum=255):
    return isinstance(value, str) and 0 < len(value) <= maximum and all(ord(c) >= 32 and ord(c) != 127 for c in value)


def decode_result(raw: bytes, operation: str) -> dict:
    try:
        if len(raw) > MAX_OUTPUT or not raw.startswith(MAGIC):
            raise ValueError()
        position = len(MAGIC)
        length = struct.unpack_from("!I", raw, position)[0]
        position += 4
        if not 0 < length <= MAX_CONTROL:
            raise ValueError()
        control = strict_json(raw[position:position + length].decode("utf-8"))
        position += length
        if not isinstance(control, dict):
            raise ValueError()
        kind = control.get("kind")
        if kind == "error":
            if (set(control) != {"kind", "code", "retryable", "status", "delay"}
                    or control["code"] not in ERRORS or type(control["retryable"]) is not bool
                    or control["status"] is not None and (type(control["status"]) is not int
                                                           or not 100 <= control["status"] <= 599)
                    or type(control["delay"]) is not int or not 0 <= control["delay"] <= 86400
                    or position != len(raw)):
                raise ValueError()
            raise BoundedHTTPError(control["code"], retryable=control["retryable"], status=control["status"],
                                   delay=control["delay"])
        if operation == "MANAGED_CONFIG":
            if (set(control) != {"kind", "collector_id", "tenant_id", "max_age_days"} or kind != "binding"
                    or not _text(control["collector_id"]) or not _text(control["tenant_id"])
                    or type(control["max_age_days"]) is not int or not 1 <= control["max_age_days"] <= 365):
                raise ValueError()
        elif operation == "MANAGED_ACK":
            if control != {"kind": "ack"}:
                raise ValueError()
        elif operation == "NETSKOPE_PAGE":
            if (set(control) != {"kind", "batch_count", "event_count", "wait_seconds"} or kind != "page"
                    or type(control["batch_count"]) is not int or not 0 <= control["batch_count"] <= MAX_FRAMES
                    or type(control["event_count"]) is not int or not 0 <= control["event_count"] <= 10000
                    or type(control["wait_seconds"]) is not int or not 0 <= control["wait_seconds"] <= 86400):
                raise ValueError()
            frames = []
            for _ in range(control["batch_count"]):
                size = struct.unpack_from("!I", raw, position)[0]
                position += 4
                if not 0 < size <= MAX_BODY or position + size > len(raw):
                    raise ValueError()
                frames.append(raw[position:position + size])
                position += size
            from shadai.collectors.network import DeliveryError
            from shadai.utils.continuous_delivery import _event_count

            try:
                observed_count = sum(_event_count(frame) for frame in frames)
            except DeliveryError:
                raise ValueError() from None
            if observed_count != control["event_count"]:
                raise ValueError()
            control = {"kind": "page", "batches": frames, "event_count": control["event_count"],
                       "wait_seconds": control["wait_seconds"]}
        else:
            raise ValueError()
        if position != len(raw):
            raise ValueError()
        return control
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError, struct.error):
        raise BoundedHTTPError("invalid_worker_result") from None


class HTTPRunner:
    """One active worker and exactly two non-daemon pipe owners; no request queue."""

    def __init__(self):
        self._slot = threading.Lock()
        self._state = threading.Lock()
        self._cancel = threading.Event()
        self._changed = threading.Event()
        self._done = threading.Event()
        self._done.set()
        self._closed = False
        self._active = None
        self.poisoned = False

    def cancel_active(self):
        self._cancel.set()
        self._changed.set()

    def close(self):
        with self._state:
            self._closed = True
            active = self._active
        self.cancel_active()
        if active is not None:
            remaining = max(0, active["deadline"].final - time.monotonic())
            self._done.wait(remaining)
        if self.poisoned or not self._done.is_set():
            self.poisoned = True
            raise BoundedHTTPError("http_worker_poisoned", retryable=False)

    def request(self, operation: str, control: dict, *, body: bytes = b"", deadline: Deadline | None = None,
                stop: threading.Event | None = None) -> dict:
        if not sys.platform.startswith("linux"):
            raise BoundedHTTPError("continuous_http_requires_linux", retryable=False)
        if (operation not in OPS or not isinstance(control, dict) or "op" in control
                or type(body) is not bytes or len(body) > MAX_BODY):
            raise BoundedHTTPError("invalid_http_request", retryable=False)
        deadline = deadline or Deadline()
        if not self._slot.acquire(blocking=False):
            raise BoundedHTTPError("http_worker_busy")
        process, threads, started_threads, output, faults = None, [], [], bytearray(), []
        complete = False
        with self._state:
            if self._closed or self.poisoned:
                self._slot.release()
                raise BoundedHTTPError("http_worker_closed", retryable=False)
            self._cancel.clear()
            self._done.clear()
            self._active = {"deadline": deadline}
        try:
            parts = (MAGIC, pack_control({"op": operation, **control}), struct.pack("!I", len(body)), body)
            if self._cancel.is_set() or stop is not None and stop.is_set() or time.monotonic() >= deadline.work:
                raise BoundedHTTPError("http_request_cancelled")
            process = subprocess.Popen(
                [os.path.abspath(sys.executable), "-I", "-B", "-m", "shadai.utils.bounded_http_worker",
                 str(os.getpid())],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
                shell=False, close_fds=True, env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            )
            # Spawn itself can consume the work budget or race a stop request.
            # No credentials/body may enter the pipes after that cancellation.
            if self._cancel.is_set() or stop is not None and stop.is_set():
                raise BoundedHTTPError("http_request_cancelled")
            if time.monotonic() >= deadline.work:
                raise BoundedHTTPError("http_total_timeout")

            def writer():
                try:
                    for part in parts:
                        position = 0
                        while position < len(part):
                            written = process.stdin.write(memoryview(part)[position:position + 65536])
                            if not written:
                                raise OSError()
                            position += written
                except (OSError, ValueError):
                    faults.append("http_worker_input_failed")
                finally:
                    try:
                        process.stdin.close()
                    except (OSError, ValueError):
                        faults.append("http_worker_input_failed")
                    self._changed.set()

            def reader():
                try:
                    while True:
                        chunk = process.stdout.read(min(65536, MAX_OUTPUT + 1 - len(output)))
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > MAX_OUTPUT:
                            faults.append("http_worker_output_limit")
                            break
                except (OSError, ValueError):
                    faults.append("http_worker_output_failed")
                finally:
                    try:
                        process.stdout.close()
                    except (OSError, ValueError):
                        faults.append("http_worker_output_failed")
                    self._changed.set()

            threads = [threading.Thread(target=writer, name="bounded-http-writer", daemon=False),
                       threading.Thread(target=reader, name="bounded-http-reader", daemon=False)]
            for thread in threads:
                thread.start()
                started_threads.append(thread)
            while True:
                if faults:
                    raise BoundedHTTPError(faults[0])
                if self._cancel.is_set() or stop is not None and stop.is_set():
                    raise BoundedHTTPError("http_request_cancelled")
                if time.monotonic() >= deadline.work:
                    raise BoundedHTTPError("http_total_timeout")
                if process.poll() is not None and all(not thread.is_alive() for thread in threads):
                    break
                self._changed.wait(min(0.02, max(0, deadline.work - time.monotonic())))
                self._changed.clear()
            complete = True
        except BoundedHTTPError:
            raise
        except Exception:
            raise BoundedHTTPError("http_worker_failed") from None
        finally:
            cutoff = min(deadline.final, time.monotonic() + deadline.reserve)
            try:
                if process is not None:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=max(0, cutoff - time.monotonic()))
                for thread in started_threads:
                    thread.join(timeout=max(0, cutoff - time.monotonic()))
                if process is not None:
                    for position, pipe in enumerate((process.stdin, process.stdout)):
                        if position >= len(started_threads):
                            pipe.close()  # Ownership was never transferred to a started pipe thread.
                if process is not None and process.poll() is None or any(t.is_alive() for t in started_threads):
                    raise RuntimeError()
            except BaseException:
                self.poisoned = True
            if not self.poisoned:
                try:
                    if complete and process.returncode == 0:
                        result = decode_result(bytes(output), operation)
                        if self._cancel.is_set() or stop is not None and stop.is_set():
                            raise BoundedHTTPError("http_request_cancelled")
                        if time.monotonic() >= deadline.final:
                            raise BoundedHTTPError("http_total_timeout")
                finally:
                    with self._state:
                        self._active = None
                    self._done.set()
                    self._slot.release()
            if self.poisoned:
                raise BoundedHTTPError("http_worker_poisoned", retryable=False) from None
        if not complete or process.returncode != 0:
            raise BoundedHTTPError("http_worker_failed")
        return result
