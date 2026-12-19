"""Crash-safe Netskope Application DataExportV2 metadata collection.

An epoch/next request advances Netskope's cursor before the local response is
durable. A pending next is consequently recovered with resend, never another next.
Only canonical application observations are written to the private spool.
"""

from __future__ import annotations

import argparse
import math
import random
import re
import signal
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit
from uuid import uuid4

from shadai.models.event import network_hostname
from shadai.utils.delivery_spool import SpoolError, SpoolFullError

from .projection import (
    MAX_BODY_BYTES,
    MAX_RECORDS,
    ProjectionError,
    decode_json,
    epoch_seconds,
    integer,
    label,
    observation,
    unique_events,
)

ADAPTER_VERSION = "netskope-application-v1"
ENDPOINT = "/api/v2/events/dataexport/events/application"
MAX_DELAY = 86400
_INDEX = re.compile(r"[a-zA-Z0-9_-]{1,128}\Z")
_STATE_KEYS = {"version", "index", "start_epoch", "phase", "not_before", "failures", "halted"}


class NetskopeError(RuntimeError):
    def __init__(self, reason: str, *, retryable=False, delay=0, status=None):
        super().__init__(reason)
        self.retryable, self.delay, self.status = retryable, delay, status


def origin_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ("", "/") or not parsed.hostname
                or parsed.port is not None and not 1 <= parsed.port <= 65535):
            raise ValueError()
        host = network_hostname(parsed.hostname)
        return "https://" + host + (":" + str(parsed.port) if parsed.port not in (None, 443) else "")
    except (ValueError, TypeError, AttributeError):
        raise NetskopeError("invalid_vendor_origin") from None


def parse_netskope_page(body: bytes, *, origin: str, collector_id="", site_id="default",
                        max_bytes=MAX_BODY_BYTES, max_records=MAX_RECORDS) -> tuple[list[dict], int]:
    origin = origin_url(origin)
    label(collector_id, optional=True)
    label(site_id)
    document = decode_json(body, max_bytes=max_bytes)
    if not isinstance(document, dict) or type(document.get("ok")) is not int or document["ok"] != 1:
        raise ProjectionError("invalid_application_envelope")
    wait = integer(document.get("wait_time", 0), maximum=MAX_DELAY, code="invalid_wait_time")

    def project(record):
        identity = record.get("_id")
        # Preserve case: the published schema calls this a unique hex string,
        # without guaranteeing case-insensitive identity semantics.
        if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-fA-F]{1,128}", identity):
            raise ProjectionError("invalid_record_identity")
        return observation(adapter=ADAPTER_VERSION, origin=origin, record_id=identity,
                           timestamp=record.get("timestamp"), app=record.get("app"), source_type="casb",
                           collector_id=collector_id, site_id=site_id)

    return unique_events(document.get("result"), project, max_records=max_records), wait


def retry_delay(headers, *, now=None) -> int:
    """Public vendor Retry-After pacing; independent of any HTTP client or record."""
    values = []
    for key in ("Retry-After", "RateLimit-Reset"):
        value = headers.get(key, "")
        if re.fullmatch(r"[0-9]{1,8}", value):
            values.append(min(int(value), MAX_DELAY))
        elif key == "Retry-After" and value:
            try:
                when = parsedate_to_datetime(value)
                if when.tzinfo is not None:
                    current = time.time() if now is None else now
                    values.append(min(MAX_DELAY, max(0, math.ceil(when.astimezone(UTC).timestamp() - current))))
            except (ValueError, TypeError, OverflowError):
                pass
    return max(values, default=0)


@dataclass(frozen=True)
class ProjectedPage:
    """The only vendor result allowed across the owned HTTP worker boundary."""

    batches: tuple[bytes, ...]
    event_count: int
    wait_seconds: int

    @classmethod
    def from_result(cls, result):
        if (not isinstance(result, dict) or set(result) != {"kind", "batches", "event_count", "wait_seconds"}
                or result["kind"] != "page" or not isinstance(result["batches"], list)
                or type(result["event_count"]) is not int or not 0 <= result["event_count"] <= MAX_RECORDS
                or type(result["wait_seconds"]) is not int or not 0 <= result["wait_seconds"] <= MAX_DELAY
                or len(result["batches"]) > 64
                or any(not isinstance(batch, bytes) or not 1 <= len(batch) <= 2 * 1024 * 1024
                       for batch in result["batches"])
                or sum(map(len, result["batches"])) > 64 * 1024 * 1024
                or bool(result["batches"]) != bool(result["event_count"])):
            raise NetskopeError("invalid_projected_page")
        return cls(tuple(result["batches"]), result["event_count"], result["wait_seconds"])


class NetskopeClient:
    """Parent-side projected-page client. All HTTP and vendor parsing run in the worker."""

    def __init__(self, origin: str, token: str, *, max_bytes=MAX_BODY_BYTES, max_records=MAX_RECORDS,
                 total_timeout=60, runner=None, stop=None, ca_file=None):
        from shadai.utils.bounded_http import HTTPRunner

        self.origin = origin_url(origin)
        if (not isinstance(token, str) or not 1 <= len(token.encode()) <= 4096
                or any(ord(char) < 33 or ord(char) > 126 for char in token)):
            raise NetskopeError("invalid_vendor_token")
        if type(max_bytes) is not int or not 1024 <= max_bytes <= 64 * 1024 * 1024:
            raise NetskopeError("invalid_body_budget")
        if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
            raise NetskopeError("invalid_record_budget")
        if (type(total_timeout) not in (int, float) or not math.isfinite(total_timeout)
                or not 1 <= total_timeout <= 300):
            raise NetskopeError("invalid_timeout")
        if ca_file is not None:
            label(ca_file, maximum=1024)
        self.max_bytes, self.max_records, self.total_timeout = max_bytes, max_records, total_timeout
        self.token, self.ca_file = token, ca_file
        self.stop = stop if stop is not None else threading.Event()
        self.runner, self.owns_runner = runner if runner is not None else HTTPRunner(), runner is None

    def close(self):
        if self.owns_runner:
            self.runner.close()

    def fetch_projected(self, operation: str, index: str, *, collector_id: str, site_id: str,
                        stop: threading.Event | None = None) -> ProjectedPage:
        from shadai.utils.bounded_http import BoundedHTTPError, Deadline

        deadline = Deadline(self.total_timeout)
        if not isinstance(operation, str) or not (
                operation in ("next", "resend") or re.fullmatch(r"[0-9]{1,12}", operation)):
            raise NetskopeError("invalid_cursor_operation")
        if not isinstance(index, str) or not _INDEX.fullmatch(index):
            raise NetskopeError("invalid_cursor_index")
        label(collector_id)
        label(site_id)
        cancellation = self.stop if stop is None else stop
        if cancellation.is_set():
            raise NetskopeError("vendor_request_cancelled", retryable=True)
        control = {"origin": self.origin, "token": self.token, "operation": operation, "index": index,
                   "collector_id": collector_id, "site_id": site_id, "max_bytes": self.max_bytes,
                   "max_records": self.max_records, "ca_file": self.ca_file}
        try:
            result = self.runner.request("NETSKOPE_PAGE", control, deadline=deadline, stop=cancellation)
        except BoundedHTTPError as error:
            reason = error.reason + ("_" + str(error.status) if error.status is not None else "")
            raise NetskopeError(reason, retryable=error.retryable, delay=error.delay, status=error.status) from None
        if cancellation.is_set():
            raise NetskopeError("vendor_request_cancelled", retryable=True)
        return ProjectedPage.from_result(result)


class NetskopeCollector:
    """One owned endpoint/index; the spool lock must already be held by the caller."""

    def __init__(self, client: NetskopeClient, spool, *, start_epoch: int | None = None, index: str | None = None,
                 collector_id: str | None = None, site_id: str | None = None, clock=time.time,
                 cadence_seconds=1, jitter=random.random, after=None, stop=None):
        if (type(cadence_seconds) not in (int, float) or not math.isfinite(cadence_seconds)
                or not 1 <= cadence_seconds <= 3600):
            raise NetskopeError("invalid_request_cadence")
        binding = spool.binding
        if (binding.adapter != "netskope" or binding.adapter_version != ADAPTER_VERSION
                or binding.vendor_origin != client.origin or binding.feed != "application"):
            raise NetskopeError("invalid_spool_adapter_binding")
        self.collector_id = label(binding.collector_id)
        self.site_id = label(binding.site_id)
        if ((collector_id is not None and collector_id != self.collector_id)
                or (site_id is not None and site_id != self.site_id)):
            raise NetskopeError("invalid_spool_adapter_binding")
        if index is not None and (not isinstance(index, str) or not _INDEX.fullmatch(index)):
            raise NetskopeError("invalid_cursor_index")
        self.client, self.spool, self.clock = client, spool, clock
        self.cadence, self.jitter, self.after = cadence_seconds, jitter, after or (lambda _stage: None)
        self._step_lock = threading.Lock()
        self.stop = stop if stop is not None else client.stop
        current = spool.get_checkpoint()
        if current is None:
            if start_epoch is None:
                raise NetskopeError("initial_start_epoch_required")
            epoch_seconds(start_epoch)
            if type(start_epoch) is not int:
                raise NetskopeError("invalid_start_epoch")
            current = {"version": 1, "index": index or uuid4().hex, "start_epoch": start_epoch,
                       "phase": "epoch", "not_before": 0, "failures": 0, "halted": ""}
            spool.set_checkpoint(current)
        self._validate_checkpoint(current)
        if index is not None and index != current["index"]:
            raise NetskopeError("cursor_index_mismatch")
        if start_epoch is not None and start_epoch != current["start_epoch"]:
            raise NetskopeError("cursor_start_mismatch")
        self.state = current

    def _validate_checkpoint(self, value):
        if (set(value) != _STATE_KEYS or type(value["version"]) is not int or value["version"] != 1
                or not isinstance(value["index"], str) or not _INDEX.fullmatch(value["index"])
                or type(value["start_epoch"]) is not int or value["phase"] not in ("epoch", "ready", "pending_next")
                or type(value["not_before"]) not in (int, float) or not math.isfinite(value["not_before"])
                or not 0 <= value["not_before"] <= self.clock() + MAX_DELAY + 3600
                or type(value["failures"]) is not int or not 0 <= value["failures"] <= 32
                or value["halted"] not in ("", "vendor_protocol_rejected")):
            raise NetskopeError("invalid_cursor_checkpoint")
        epoch_seconds(value["start_epoch"])

    def _save(self, **changes):
        updated = {**self.state, **changes}
        self.spool.set_checkpoint(updated)
        self.state = updated

    def step(self) -> int:
        """Run at most one vendor request; return event count, or zero when not due.

        Fatal schema/HTTP failures persist a halted marker. Operators must repair the
        adapter/configuration and explicitly repair the checkpoint before resuming.
        """
        if not self._step_lock.acquire(blocking=False):
            raise NetskopeError("cursor_owner_busy", retryable=True)
        try:
            return self._step()
        finally:
            self._step_lock.release()

    def _step(self) -> int:
        if self.stop.is_set():
            raise NetskopeError("vendor_request_cancelled", retryable=True)
        if self.state["halted"]:
            raise NetskopeError("vendor_protocol_rejected")
        now = self.clock()
        if now < self.state["not_before"]:
            return 0
        stats = self.spool.stats()
        if stats["batches"] >= self.spool.max_batches or stats["payload_bytes"] >= self.spool.max_bytes:
            raise SpoolFullError("spool_budget_exhausted")
        self.after("before_intent")
        phase = self.state["phase"]
        operation = str(self.state["start_epoch"]) if phase == "epoch" else "next" if phase == "ready" else "resend"
        # Record a conservative retry deadline *before* an ambiguous vendor call.
        self._save(phase="pending_next" if phase == "ready" else phase,
                   not_before=now + max(self.cadence, 2 ** min(self.state["failures"] + 1, 10)))
        self.after("after_intent")
        try:
            page = self.client.fetch_projected(operation, self.state["index"], collector_id=self.collector_id,
                                               site_id=self.site_id, stop=self.stop)
            self.after("after_response")
            batches, wait = page.batches, page.wait_seconds
            if wait > self.cadence:
                # Retain vendor pacing even if enqueue or the process fails next.
                self._save(not_before=max(self.state["not_before"], self.clock() + wait))
            self.after("after_projection")
            self.spool.enqueue_many(batches)
            self.after("after_enqueue")
        except NetskopeError as error:
            failures = min(self.state["failures"] + 1, 32)
            delay = max(self.cadence, error.delay, min(3600, 2 ** min(failures, 10)) * (1 + self.jitter()))
            self._save(failures=failures, not_before=self.clock() + delay,
                       halted="" if error.retryable else "vendor_protocol_rejected")
            raise
        except ProjectionError:
            self._save(halted="vendor_protocol_rejected")
            raise NetskopeError("vendor_protocol_rejected") from None
        self._save(phase="ready", not_before=self.clock() + max(self.cadence, wait), failures=0)
        self.after("after_checkpoint")
        return page.event_count

    def run(self, stop: threading.Event, *, delivery=None, once=False):
        self.stop = stop
        while not stop.is_set():
            if delivery:
                delivery.flush_once()
            delay = max(0, self.state["not_before"] - self.clock())
            if delay:
                stop.wait(min(delay, 1))
                continue
            try:
                self.step()
                succeeded = True
            except NetskopeError as error:
                if not error.retryable:
                    raise
                print("netskope_retry_pending: " + str(error), file=sys.stderr)
                succeeded = False
            except SpoolFullError:
                print("netskope_queue_full", file=sys.stderr)
                stop.wait(1)
                succeeded = False
            if once:
                if delivery:
                    delivery.flush_once(max_batches=64)
                return succeeded
        return True


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--vendor-origin", required=True, help="HTTPS Netskope tenant origin only")
    parser.add_argument("--token-file", required=True, help="Explicit private Netskope endpoint Read token file")
    parser.add_argument("--start-epoch", type=int, help="UTC epoch seconds; required only for a new state volume")
    parser.add_argument("--index", help="Consumer-owned iterator index; must match persisted state")
    parser.add_argument("--collector-id", required=True)
    parser.add_argument("--site-id", default="default")
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--api-key-file", required=True)
    parser.add_argument("--ca-file")
    parser.add_argument("--vendor-ca-file", help="Explicit public CA bundle for verified Netskope TLS")
    parser.add_argument("--spool-dir", required=True)
    parser.add_argument("--spool-max-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--spool-max-batches", type=int, default=2048)
    parser.add_argument("--spool-ttl-seconds", type=int, default=7 * 86400)
    parser.add_argument("--max-response-bytes", type=int, default=MAX_BODY_BYTES)
    parser.add_argument("--cadence-seconds", type=float, default=1)
    parser.add_argument("--once", action="store_true", help="One due vendor request plus bounded delivery")
    return parser


def read_token(path: str) -> str:
    # This helper validates the configured path; it does not search the environment.
    from shadai.collectors.network import read_api_key

    if not isinstance(path, str) or not path:
        raise NetskopeError("explicit_token_file_required")
    return read_api_key(path)


def main(argv=None) -> int:
    from shadai.collectors.network import DeliveryError
    from shadai.utils.bounded_http import BoundedHTTPError, HTTPRunner
    from shadai.utils.continuous_delivery import (
        ContinuousDelivery,
        ContinuousSpool,
        DeliveryBinding,
        ManagedEventTransport,
    )

    args = argument_parser().parse_args(argv)
    stop, previous = threading.Event(), {}
    wire = spool = vendor = runner = None
    try:
        # Cancellation applies to startup discovery as well as the continuous loop.
        for name in (signal.SIGINT, signal.SIGTERM):
            previous[name] = signal.signal(name, lambda *_args: stop.set())
        if stop.is_set():
            return 0
        if not sys.platform.startswith("linux"):
            raise NetskopeError("continuous_http_requires_linux")
        runner = HTTPRunner()
        origin = origin_url(args.vendor_origin)
        wire = ManagedEventTransport(args.api_url, read_token(args.api_key_file), ca_file=args.ca_file,
                                     key_loader=lambda: read_token(args.api_key_file), source_type="casb",
                                     http_runner=runner, stop=stop)
        if not wire.discover_binding(args.collector_id):
            raise NetskopeError("collector_binding_unavailable")
        if args.spool_ttl_seconds > wire.ingestion_max_age_days * 86400:
            raise NetskopeError("spool_ttl_outside_ingestion_window")
        binding = DeliveryBinding(target=wire.endpoint, collector_id=args.collector_id, tenant_id=wire.tenant_id,
                                  adapter="netskope", adapter_version=ADAPTER_VERSION, site_id=args.site_id,
                                  vendor_origin=origin, feed="application")
        spool = ContinuousSpool(args.spool_dir, binding=binding, max_bytes=args.spool_max_bytes,
                                max_batches=args.spool_max_batches, ttl_seconds=args.spool_ttl_seconds)
        # The lifetime owner lock is acquired before reading vendor credentials or making a vendor request.
        vendor = NetskopeClient(origin, read_token(args.token_file), max_bytes=args.max_response_bytes,
                                 ca_file=args.vendor_ca_file, runner=runner, stop=stop)
        collector = NetskopeCollector(vendor, spool, start_epoch=args.start_epoch, index=args.index,
                                      cadence_seconds=args.cadence_seconds, stop=stop)
        delivery = ContinuousDelivery(wire, spool)
        succeeded = collector.run(stop, delivery=delivery, once=args.once)
        return 0 if succeeded else 1
    except NetskopeError as error:
        if stop.is_set():
            return 0
        print("netskope_collection_unavailable: " + str(error), file=sys.stderr)
        return 1
    except (ProjectionError, SpoolError, DeliveryError, BoundedHTTPError, OSError, ValueError):
        if stop.is_set():
            return 0
        print("netskope_collection_unavailable; check configured adapter and private durable state", file=sys.stderr)
        return 1
    finally:
        stop.set()
        if vendor:
            vendor.close()
        if wire:
            wire.close()
        if runner:
            # Never release the durable cursor owner while an HTTP child can act.
            runner.close()
        if spool:
            spool.close()
        for name, handler in previous.items():
            signal.signal(name, handler)


if __name__ == "__main__":
    raise SystemExit(main())
