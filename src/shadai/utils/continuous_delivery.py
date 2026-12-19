"""Single-owner metadata delivery, bound to verified enrollment and adapter configuration.

A positive backend ACK means Redis admission. It does not attest ClickHouse persistence.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import threading
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from shadai.collectors.network import DeliveryError, EventTransport, ingest_endpoint
from shadai.models.event import CanonicalEvent
from shadai.utils.bounded_http import BoundedHTTPError, Deadline, HTTPRunner
from shadai.utils.delivery_spool import (
    DurableSpool,
    SpoolError,
    _check_path,
    _private_directory,
)

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_ACK_BYTES = 8192
MAX_CHECKPOINT_BYTES = 8192
_CONFIG_SCOPE = "continuous_v1"
METADATA_FIELDS = frozenset({
    "event_id", "timestamp", "source_type", "collector_id", "site_id", "service_name", "domain", "evidence_type",
    "provider", "model", "model_provenance", "measurement_provenance", "input_tokens", "output_tokens", "bytes_in",
    "bytes_out", "catalog_match_id", "parser_version",
})


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("Nonfinite JSON value")


def _loads(payload):
    return json.loads(payload, object_pairs_hook=_object, parse_constant=_invalid_constant)


def _checkpoint_native(value, depth=0):
    if depth > 16:
        raise ValueError("Invalid checkpoint")
    if isinstance(value, dict):
        if any(type(key) is not str for key in value) or len(value) > 512:
            raise ValueError("Invalid checkpoint")
        for item in value.values():
            _checkpoint_native(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > 512:
            raise ValueError("Invalid checkpoint")
        for item in value:
            _checkpoint_native(item, depth + 1)
    elif value is None or type(value) in {str, bool}:
        return
    elif type(value) is int and -(2**63) <= value < 2**63:
        return
    elif type(value) is float and math.isfinite(value):
        return
    else:
        raise ValueError("Invalid checkpoint")


@dataclass(frozen=True)
class DeliveryBinding:
    target: str
    collector_id: str
    tenant_id: str
    adapter: str
    adapter_version: str
    site_id: str = ""
    service_name: str = ""
    scope_name: str = ""
    scope_version: str = ""
    vendor_origin: str = ""
    feed: str = ""

    def encoded(self) -> bytes:
        fields = asdict(self)
        if any(not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value)
               for value in fields.values()) or any(not fields[name] for name in
                                                    ("target", "collector_id", "tenant_id", "adapter",
                                                     "adapter_version")):
            raise ValueError("Invalid continuous binding")
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


class ContinuousSpool(DurableSpool):
    """The base private FULL-sync database with an exclusive lifetime owner lock."""

    def __init__(self, directory: str | Path, *, binding: DeliveryBinding, **kwargs):
        self.binding = binding
        encoded = binding.encoded()
        directory = _private_directory(Path(directory))
        self._owner_fd = None
        existed = (directory / "delivery.sqlite3").exists()
        try:
            self._acquire_owner(directory)
            super().__init__(directory, **kwargs)
            with self._transaction():
                digest = hashlib.sha256(encoded).hexdigest()
                previous = self.db.execute("SELECT digest FROM bindings WHERE scope=?", (_CONFIG_SCOPE,)).fetchone()
                if (previous is None and existed) or (previous is not None and previous[0] != digest):
                    raise SpoolError("spool_binding_mismatch")
                self.db.execute("INSERT OR IGNORE INTO bindings VALUES (?,?)", (_CONFIG_SCOPE, digest))
                self.db.execute("""CREATE TABLE IF NOT EXISTS continuous_checkpoint (
                    id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL CHECK(length(payload)<=8192)
                )""")
            self.bind("target", binding.target)
            self.bind("collector", binding.collector_id)
        except Exception:
            if getattr(self, "db", None) is not None:
                super().close()
            self._release_owner()
            raise

    def _acquire_owner(self, directory: Path) -> None:
        path = directory / "continuous.owner"
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        self._owner_fd = descriptor
        _check_path(path, directory=False)
        observed, opened = path.lstat(), os.fstat(descriptor)
        if (observed.st_dev, observed.st_ino) != (opened.st_dev, opened.st_ino) or opened.st_nlink != 1:
            raise SpoolError("spool_unsafe_owner_lock")
        try:
            if os.name == "nt":
                import msvcrt

                if opened.st_size == 0:
                    os.write(descriptor, b"0")
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SpoolError("spool_owner_busy") from None

    def _release_owner(self) -> None:
        if self._owner_fd is not None:
            os.close(self._owner_fd)
            self._owner_fd = None

    def enqueue_many(self, batches: Sequence[bytes]) -> list[str]:
        """A failure can retain a prefix; callers must retry the same stable event IDs."""
        result = []
        for payload in batches:
            count = _event_count(payload)
            for event in json.loads(payload)["events"]:
                source = {"otlp": "instrumented", "netskope": "casb", "zscaler-web": "proxy"}.get(self.binding.adapter)
                if event["collector_id"] != self.binding.collector_id or event["source_type"] != source:
                    raise DeliveryError("collector_binding_mismatch", retryable=True)
            result.append(self.enqueue(payload, event_count=count))
        return result

    def get_checkpoint(self) -> dict | None:
        with self._transaction():
            row = self.db.execute("SELECT payload FROM continuous_checkpoint WHERE id=1").fetchone()
        if row is None:
            return None
        try:
            if len(row[0]) > MAX_CHECKPOINT_BYTES:
                raise ValueError()
            value = _loads(row[0])
            if not isinstance(value, dict):
                raise ValueError()
            _checkpoint_native(value)
            return value
        except (ValueError, TypeError, RecursionError):
            raise SpoolError("spool_checkpoint_invalid") from None

    def set_checkpoint(self, value: dict) -> None:
        if not isinstance(value, dict):
            raise ValueError("Invalid checkpoint")
        try:
            _checkpoint_native(value)
            payload = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        except (ValueError, TypeError, RecursionError):
            raise ValueError("Invalid checkpoint") from None
        if len(payload) > MAX_CHECKPOINT_BYTES:
            raise ValueError("Checkpoint exceeds limit")
        with self._transaction():
            self.db.execute("INSERT INTO continuous_checkpoint VALUES(1,?) "
                            "ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", (payload,))

    def close(self) -> None:
        try:
            if getattr(self, "db", None) is not None:
                super().close()
        finally:
            self._release_owner()


def _event_count(payload: bytes) -> int:
    if not isinstance(payload, bytes) or len(payload) > MAX_BODY_BYTES:
        raise DeliveryError("batch_size_exceeded")
    try:
        body = _loads(payload)
        events = body["events"]
        if set(body) != {"events"} or not isinstance(events, list) or not 1 <= len(events) <= 500:
            raise ValueError()
        for event in events:
            if (not isinstance(event, dict) or set(event) - METADATA_FIELDS
                    or not {"event_id", "timestamp", "source_type", "collector_id"} <= set(event)
                    or event["source_type"] not in {"instrumented", "casb", "proxy"}):
                raise ValueError()
            CanonicalEvent.model_validate(event)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise DeliveryError("invalid_canonical_batch") from None
    return len(events)


class ManagedEventTransport:
    """Managed discovery/ACKs through one owned whole-request Linux worker."""

    def __init__(self, api_url: str, key: str, *, source_type: str, ca_file=None, allow_http_loopback=False,
                 key_loader=None, http_runner=None, stop=None, total_timeout=15):
        # Reuse endpoint/binding validation, but never create legacy parent-side
        # HTTP/TLS state or consult ambient certificate/proxy configuration.
        self.endpoint = ingest_endpoint(api_url, allow_http_loopback)
        if source_type not in {"instrumented", "casb", "proxy"}:
            raise ValueError("Invalid continuous source scope")
        self.key, self.key_loader, self.source_type = key, key_loader, source_type
        self.require_scoped = True
        self.expected_collector_id = self.verified_key = self.ingestion_max_age_days = self.delivery_spool = None
        self.scoped = False
        self.tenant_id = None
        self.http_runner = http_runner if http_runner is not None else HTTPRunner()
        self.owns_runner = http_runner is None
        self.stop = stop if stop is not None else threading.Event()
        Deadline(total_timeout)  # Validate the configured bound without spawning.
        self.total_timeout = total_timeout
        self.ca_file = ca_file
        self.allow_http_loopback = allow_http_loopback

    def _persist_verified_binding(self):
        EventTransport._persist_verified_binding(self)

    def _control(self):
        return {"url": self.endpoint, "key": self.key, "collector_id": self.expected_collector_id,
                "source_type": self.source_type, "ca_file": self.ca_file,
                "allow_http_loopback": self.allow_http_loopback}

    def _request(self, operation, control, *, body=b"", deadline=None):
        try:
            return self.http_runner.request(operation, control, body=body,
                                            deadline=deadline or Deadline(self.total_timeout), stop=self.stop)
        except BoundedHTTPError as error:
            if error.status == 401:
                self.verified_key = None
            reason = "delivery_http_" + str(error.status) if error.status else error.reason
            raise DeliveryError(reason, retryable=error.retryable) from None

    def discover_binding(self, collector_id: str, *, deadline=None) -> bool:
        self.expected_collector_id = collector_id
        result = self._request("MANAGED_CONFIG", self._control(), deadline=deadline)
        if (result["collector_id"] != collector_id or self.tenant_id is not None
                and self.tenant_id != result["tenant_id"]):
            raise DeliveryError("collector_binding_mismatch", retryable=True)
        self.tenant_id = result["tenant_id"]
        self.ingestion_max_age_days = result["max_age_days"]
        self.scoped, self.verified_key = True, self.key
        self._persist_verified_binding()
        return True

    def send(self, body: bytes) -> None:
        count = _event_count(body)
        try:
            if self.key_loader is not None:
                self.key = self.key_loader()
        except (OSError, ValueError):
            raise DeliveryError("collector_key_unavailable", retryable=True) from None
        if not self.expected_collector_id:
            raise DeliveryError("collector_binding_required", retryable=True)
        deadline = Deadline(self.total_timeout)
        if self.key != self.verified_key:
            self.discover_binding(self.expected_collector_id, deadline=deadline)
        self._persist_verified_binding()
        if not self.tenant_id:
            raise DeliveryError("collector_binding_required", retryable=True)
        self._request("MANAGED_ACK", {**self._control(), "tenant_id": self.tenant_id, "event_count": count},
                      body=body, deadline=deadline)

    def cancel_active(self):
        self.http_runner.cancel_active()

    def close(self):
        if self.owns_runner:
            self.http_runner.close()
        elif self.http_runner.poisoned:
            raise BoundedHTTPError("http_worker_poisoned", retryable=False)


class ContinuousDelivery:
    def __init__(self, transport: ManagedEventTransport, spool: ContinuousSpool):
        binding = spool.binding
        if (not transport.scoped or transport.expected_collector_id != binding.collector_id
                or transport.tenant_id != binding.tenant_id or transport.endpoint != binding.target):
            raise DeliveryError("collector_binding_mismatch", retryable=True)
        self.transport, self.spool = transport, spool
        self.last_error = None
        self._sender_lock = threading.Lock()
        transport.delivery_spool = spool
        transport._persist_verified_binding()

    def flush_once(self, *, max_batches: int = 1) -> int:
        if type(max_batches) is not int or not 1 <= max_batches <= 64:
            raise ValueError("Invalid drain bound")
        delivered = 0
        with self._sender_lock:
            for _ in range(max_batches):
                pending = self.spool.claim(limit=1)
                if not pending:
                    break
                [batch] = pending
                try:
                    self.transport.send(batch.payload)
                except DeliveryError as error:
                    self.last_error = str(error)
                    if self.transport.http_runner.poisoned:
                        raise SpoolError("delivery_worker_poisoned") from None
                    if error.retryable:
                        self.spool.retry(batch)
                    else:
                        self.spool.quarantine(batch, "delivery_rejected")
                else:
                    self.spool.ack(batch)
                    delivered += 1
                    self.last_error = None
        return delivered

    def drain(self, stop: threading.Event, *, interval_seconds: float = 1) -> None:
        if not 0.1 <= interval_seconds <= 60:
            raise ValueError("Invalid drain interval")
        while not stop.is_set():
            self.flush_once()
            stop.wait(interval_seconds)
