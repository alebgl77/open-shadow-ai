"""Standalone metadata-only durable OTLP/HTTP or Zscaler receiver.

Run one selected service/scope or vendor feed per process and private spool.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response

from shadai.collectors.network import DeliveryError, read_api_key
from shadai.collectors.otel import OTLPImportError, _label, encode_batches
from shadai.collectors.otlp import (
    JSON_TYPE,
    MAX_WIRE_BYTES,
    PROTO_TYPE,
    decode_body,
    project_request,
    response_body,
    scope_selector,
)
from shadai.utils.continuous_delivery import ContinuousDelivery, ContinuousSpool, DeliveryBinding, ManagedEventTransport
from shadai.utils.delivery_spool import SpoolError, default_spool_dir


@dataclass(frozen=True)
class ReceiverSettings:
    collector_id: str
    mode: str = "otlp"
    service_name: str = ""
    scope_name: str = ""
    scope_version: str = ""
    site_id: str = "default"
    feed: str = ""
    vendor_origin: str = ""
    api_url: str = "https://localhost:8443"
    api_key_file: str = ""
    ingress_key_file: str = ""
    ca_file: str | None = None
    allow_http_loopback: bool = False
    spool_dir: str = ""
    spool_max_bytes: int = 64 * 1024 * 1024
    spool_max_batches: int = 2048
    spool_ttl_seconds: int = 7 * 86400
    max_wire_bytes: int = 2 * 1024 * 1024
    max_decoded_bytes: int = 2 * 1024 * 1024
    body_timeout_seconds: float = 10
    parse_timeout_seconds: float = 15
    parse_workers: int = 1

    def validate(self) -> None:
        scope_selector(self.collector_id)
        scope_selector(self.site_id)
        if len(self.collector_id) > 255 or len(self.site_id) > 255:
            raise ValueError("Invalid receiver identity bounds")
        if self.mode not in {"otlp", "zscaler-web"}:
            raise ValueError("Invalid receiver mode")
        if self.mode == "otlp":
            _label(self.service_name, optional=True)
            scope_selector(self.scope_name)
            scope_selector(self.scope_version, optional=True)
        else:
            _label(self.feed)
        if (type(self.parse_workers) is not int or not 1 <= self.parse_workers <= 4
                or not 1 <= self.max_wire_bytes <= MAX_WIRE_BYTES
                or not 1 <= self.max_decoded_bytes <= MAX_WIRE_BYTES
                or not 0.1 <= self.body_timeout_seconds <= 30
                or not 0.1 <= self.parse_timeout_seconds <= 60):
            raise ValueError("Invalid receiver bounds")


def _binding(settings: ReceiverSettings, transport: ManagedEventTransport) -> DeliveryBinding:
    version = "otlp-wire-inference-v1"
    if settings.mode == "zscaler-web":
        from shadai.collectors.casb.zscaler import ADAPTER_VERSION

        version = ADAPTER_VERSION
    return DeliveryBinding(transport.endpoint, settings.collector_id, transport.tenant_id, settings.mode, version,
                           site_id=settings.site_id, service_name=settings.service_name, scope_name=settings.scope_name,
                           scope_version=settings.scope_version, vendor_origin=settings.vendor_origin,
                           feed=settings.feed)


def _open_delivery(settings: ReceiverSettings, ingress_secret: str) -> ContinuousDelivery:
    if not settings.api_key_file or not settings.ingress_key_file or (
            Path(settings.api_key_file).absolute() == Path(settings.ingress_key_file).absolute()):
        raise ValueError("Separate private key files required")
    key = read_api_key(settings.api_key_file)
    if hmac.compare_digest(key.encode(), ingress_secret.encode()):
        raise ValueError("Separate ingress and outbound keys required")
    wire = ManagedEventTransport(settings.api_url, key, ca_file=settings.ca_file,
                                 allow_http_loopback=settings.allow_http_loopback,
                                 source_type="instrumented" if settings.mode == "otlp" else "proxy",
                                 key_loader=lambda: read_api_key(settings.api_key_file))
    spool = None
    try:
        if not wire.discover_binding(settings.collector_id):
            raise DeliveryError("collector_binding_unavailable", retryable=True)
        component = "receiver-" + settings.mode + "-" + hashlib.sha256(settings.collector_id.encode()).hexdigest()[:24]
        spool = ContinuousSpool(settings.spool_dir or default_spool_dir(component), binding=_binding(settings, wire),
                                max_bytes=settings.spool_max_bytes, max_batches=settings.spool_max_batches,
                                ttl_seconds=settings.spool_ttl_seconds)
        return ContinuousDelivery(wire, spool)
    except Exception:
        if spool:
            spool.close()
        wire.close()
        raise


class ReceiverRuntime:
    def __init__(self, settings: ReceiverSettings, delivery: ContinuousDelivery, secret: str):
        self.settings, self.delivery, self.secret = settings, delivery, secret
        if delivery.spool.binding != _binding(settings, delivery.transport):
            raise ValueError("Receiver binding mismatch")
        if hmac.compare_digest(secret.encode(), delivery.transport.key.encode()):
            raise ValueError("Separate ingress and outbound keys required")
        self.capacity = threading.BoundedSemaphore(settings.parse_workers)
        self.executor = ThreadPoolExecutor(max_workers=settings.parse_workers, thread_name_prefix="metadata-ingress")
        self.stop = threading.Event()
        self.delivery.transport.stop = self.stop
        self.closing = False
        self.sender = threading.Thread(target=self._send, name="metadata-delivery", daemon=False)
        self.sender.start()

    def _send(self):
        try:
            self.delivery.drain(self.stop)
        except (SpoolError, DeliveryError):
            self.closing = True

    def process(self, raw: bytes, content_type: str, encoding: str) -> None:
        decoded = decode_body(raw, encoding, max_decoded_bytes=self.settings.max_decoded_bytes)
        if self.settings.mode == "otlp":
            result = project_request(decoded, content_type, collector_id=self.settings.collector_id,
                                     service=self.settings.service_name, scope_name=self.settings.scope_name,
                                     scope_version=self.settings.scope_version)
            events = result.events
            now = datetime.now(UTC)
            age = self.delivery.transport.ingestion_max_age_days
            if age is None or any(event.timestamp > now + timedelta(minutes=5)
                                  or event.timestamp < now - timedelta(days=age) for event in events):
                raise OTLPImportError("events_outside_ingestion_window")
            for event in events:
                event.parser_version = self.delivery.spool.binding.adapter_version
            batches = encode_batches(events, site_id=self.settings.site_id)
        else:
            from shadai.collectors.casb.zscaler import zscaler_web_batches

            batches = zscaler_web_batches(decoded, feed=self.settings.feed, collector_id=self.settings.collector_id,
                                          site_id=self.settings.site_id, max_bytes=self.settings.max_decoded_bytes,
                                          max_records=10_000, format="json")
        # A failed prefix remains retryable; upstream IDs are stable across retries/restarts.
        self.delivery.spool.enqueue_many(batches)

    async def close(self):
        self.closing = True
        self.stop.set()
        self.delivery.transport.cancel_active()
        # Never cancel a native parse/enqueue future or close its DB while it is still running.
        await asyncio.to_thread(self.executor.shutdown, wait=True, cancel_futures=False)
        await asyncio.to_thread(self.sender.join)
        self.delivery.transport.close()
        self.delivery.spool.close()


def create_app(settings: ReceiverSettings, *, delivery: ContinuousDelivery | None = None,
               ingress_secret: str | None = None) -> FastAPI:
    settings.validate()

    @asynccontextmanager
    async def lifespan(app):
        runtime = None
        try:
            secret = ingress_secret if ingress_secret is not None else read_api_key(settings.ingress_key_file)
            if not isinstance(secret, str) or not 32 <= len(secret.encode()) <= 4096:
                raise ValueError()
            selected = delivery if delivery is not None else _open_delivery(settings, secret)
            runtime = ReceiverRuntime(settings, selected, secret)
            app.state.runtime = runtime
        except Exception:
            raise RuntimeError("receiver_startup_rejected") from None
        try:
            yield
        finally:
            if runtime:
                await runtime.close()

    app = FastAPI(title="Private metadata receiver", lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)

    def rejected(code: int, content_type: str):
        headers = {"Retry-After": "5"} if code in {429, 503} else None
        return Response(response_body(content_type, status_code=code), status_code=code,
                        media_type=content_type, headers=headers)

    async def receive(request: Request):
        runtime = request.app.state.runtime
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        response_type = PROTO_TYPE if content_type == PROTO_TYPE else JSON_TYPE
        # Authentication is deliberately before body iteration, decompression or protobuf parsing.
        key = request.headers.get("x-api-key", "")
        if (len(request.headers.getlist("x-api-key")) != 1 or not key or len(key) > 4096
                or not hmac.compare_digest(key.encode(), runtime.secret.encode())):
            return rejected(401, response_type)
        encoding = request.headers.get("content-encoding", "identity").strip().lower()
        length = request.headers.get("content-length")
        if any(len(request.headers.getlist(name)) > 1 for name in
               ("content-type", "content-encoding", "content-length")):
            return rejected(400, response_type)
        if (content_type not in ({JSON_TYPE, PROTO_TYPE} if settings.mode == "otlp" else {JSON_TYPE})
                or encoding not in {"identity", "gzip"}):
            return rejected(400, response_type)
        if length is not None:
            if not length.isascii() or not length.isdigit():
                return rejected(400, response_type)
            if len(length) > 12 or int(length) > settings.max_wire_bytes:
                return rejected(413, response_type)
        if runtime.closing or not runtime.capacity.acquire(blocking=False):
            return rejected(503 if runtime.closing else 429, response_type)
        submitted = False
        try:
            data = bytearray()
            async with asyncio.timeout(settings.body_timeout_seconds):
                async for chunk in request.stream():
                    if len(data) + len(chunk) > settings.max_wire_bytes:
                        return rejected(413, response_type)
                    data.extend(chunk)
            if length is not None and len(data) != int(length):
                return rejected(400, response_type)
            if runtime.closing:
                return rejected(503, response_type)
            future = runtime.executor.submit(runtime.process, bytes(data), content_type, encoding)
            future.add_done_callback(lambda _: runtime.capacity.release())
            submitted = True
            wrapped = asyncio.wrap_future(future)
            # A caller can time out/cancel while native work still commits. Consume any
            # later failure so asyncio does not log raw filesystem/parser exception text.
            wrapped.add_done_callback(lambda done: None if done.cancelled() else done.exception())
            try:
                async with asyncio.timeout(settings.parse_timeout_seconds):
                    await asyncio.shield(wrapped)
            except TimeoutError:
                return rejected(503, response_type)
            return Response(response_body(response_type), status_code=200, media_type=response_type)
        except OTLPImportError as error:
            return rejected(413 if str(error) == "decoded_size_exceeded" else 400, response_type)
        except (SpoolError, OSError):
            return rejected(503, response_type)
        except TimeoutError:
            return rejected(400, response_type)
        except asyncio.CancelledError:
            raise
        except Exception:
            return rejected(400, response_type)
        finally:
            if not submitted:
                runtime.capacity.release()

    app.add_api_route("/v1/traces" if settings.mode == "otlp" else "/api/v1/casb/zscaler/web", receive,
                      methods=["POST"])

    @app.get("/health")
    async def health():
        runtime = app.state.runtime
        try:
            stats = runtime.delivery.spool.stats()
        except SpoolError:
            return JSONResponse({"receiver": "unavailable", "storage": "unavailable"}, status_code=503)
        full = stats["batches"] >= runtime.delivery.spool.max_batches or (
            stats["payload_bytes"] >= runtime.delivery.spool.max_bytes)
        state = "stopping" if runtime.closing else "backpressured" if full else "accepting"
        return JSONResponse({"receiver": state, "storage": "available",
                             "delivery": "pending" if stats["pending"] else
                             "quarantined" if stats["quarantine"] else "idle"},
                            status_code=503 if runtime.closing or full else 200)

    return app


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("collector-id", "mode", "scope-name", "scope-version", "site-id", "feed",
                 "vendor-origin", "api-url", "api-key-file", "ingress-key-file", "ca-file", "spool-dir"):
        default = ReceiverSettings.__dataclass_fields__[name.replace("-", "_")].default
        parser.add_argument("--" + name, default=default,
                            required=name in {"collector-id", "api-key-file", "ingress-key-file"})
    parser.add_argument("--service", "--service-name", dest="service_name", default="")
    parser.add_argument("--allow-http-loopback", action="store_true")
    for name, default in (("spool-max-bytes", 64 * 1024 * 1024), ("spool-max-batches", 2048),
                          ("spool-ttl-seconds", 7 * 86400), ("max-wire-bytes", 2 * 1024 * 1024),
                          ("max-decoded-bytes", 2 * 1024 * 1024), ("parse-workers", 1)):
        parser.add_argument("--" + name, type=int, default=default)
    parser.add_argument("--body-timeout-seconds", type=float, default=10)
    parser.add_argument("--parse-timeout-seconds", type=float, default=15)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4318)
    args = vars(parser.parse_args(argv))
    if not sys.platform.startswith("linux"):
        print("continuous_http_requires_linux: use a Linux container or WSL2", file=sys.stderr)
        return 1
    host, port = args.pop("host"), args.pop("port")
    import uvicorn

    uvicorn.run(create_app(ReceiverSettings(**args)), host=host, port=port, workers=1,
                access_log=False, log_level="warning", http="h11", h11_max_incomplete_event_size=16384)


if __name__ == "__main__":
    raise SystemExit(main())
