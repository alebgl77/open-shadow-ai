"""Local-only HTTP/SDK durability and cancellation of native ingress work."""

import asyncio
import dataclasses
import gzip
import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from continuous_http_fakes import SyntheticHTTPRunner
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http import Compression
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from test_otlp_receiver import document

from shadai.collectors import receiver
from shadai.utils import delivery_spool
from shadai.utils.continuous_delivery import ContinuousDelivery, ContinuousSpool, ManagedEventTransport

SECRET = "synthetic-ingress-" + "x" * 32


@pytest.fixture
def configured(tmp_path, monkeypatch):
    if delivery_spool.os.name == "nt":
        monkeypatch.setattr(delivery_spool, "_private_ancestors", lambda path: None)
    def backend(request):
        if request.url.path.endswith("/config"):
            return httpx.Response(200, json={"legacy": False, "tenant_id": "tenant", "collector_id": "collector",
                                             "allowed_source_types": ["instrumented"], "ingestion_max_age_days": 7})
        return httpx.Response(503)
    transport = ManagedEventTransport("https://synthetic.test", "synthetic-outbound-only", source_type="instrumented",
                                     http_runner=SyntheticHTTPRunner(backend))
    assert transport.discover_binding("collector")
    settings = receiver.ReceiverSettings("collector", scope_name="selected.scope", parse_timeout_seconds=0.1)
    spool = ContinuousSpool(tmp_path / "private", binding=receiver._binding(settings, transport))
    delivery = ContinuousDelivery(transport, spool)
    yield settings, delivery
    spool.close()
    transport.close()


def test_http_ack_requires_enqueued_metadata_and_auth_precedes_body(configured):
    settings, delivery = configured
    app = receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)
    body = json.dumps(document()).encode()
    with TestClient(app) as client:
        assert client.post("/v1/traces", content=body, headers={"Content-Type": "application/json"}).status_code == 401
        assert delivery.spool.stats()["batches"] == 0
        result = client.post("/v1/traces", content=gzip.compress(body),
                             headers={"X-API-Key": SECRET, "Content-Type": "application/json",
                                      "Content-Encoding": "gzip"})
        assert result.status_code == 200 and result.json() == {}
        assert delivery.spool.stats()["queued_events"] == 1
        payload = delivery.spool.db.execute("SELECT payload FROM batches").fetchone()[0]
        assert b"PRIVATE-SECRET" not in payload
        assert json.loads(payload)["events"][0]["site_id"] == "default"
        assert client.get("/health").json()["delivery"] == "pending"


def test_native_future_keeps_capacity_after_timeout_and_shutdown_waits(configured):
    settings, delivery = configured
    app = receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)
    started, release = threading.Event(), threading.Event()
    with TestClient(app) as client:
        runtime = app.state.runtime
        original = runtime.process
        def delayed(*args):
            started.set()
            assert release.wait(5)
            original(*args)
        runtime.process = delayed
        headers = {"X-API-Key": SECRET, "Content-Type": "application/json"}
        result = client.post("/v1/traces", json=document(), headers=headers)
        assert started.is_set() and result.status_code == 503
        assert client.post("/v1/traces", json=document(), headers=headers).status_code == 429
        release.set()
        deadline = time.monotonic() + 5
        while delivery.spool.stats()["queued_events"] != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert delivery.spool.stats()["queued_events"] == 1
        while not runtime.capacity.acquire(blocking=False):
            assert time.monotonic() < deadline
            time.sleep(0.01)
        runtime.capacity.release()


def test_partial_enqueue_is_retryable_and_retries_keep_stable_ids(configured):
    settings, delivery = configured
    settings = dataclasses.replace(settings, parse_timeout_seconds=5)
    delivery.spool.max_batches = 1
    value = document()
    template = value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    value["resourceSpans"][0]["scopeSpans"][0]["spans"] = [
        {**template, "spanId": f"{number:016x}"} for number in range(1, 502)]
    with TestClient(receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)) as client:
        headers = {"X-API-Key": SECRET}
        assert client.post("/v1/traces", json=value, headers=headers).status_code == 503
        [retained] = delivery.spool.db.execute("SELECT payload FROM batches").fetchall()
        assert delivery.spool.stats()["queued_events"] == 500
        assert client.post("/v1/traces", json=value, headers=headers).status_code == 503
        assert delivery.spool.stats()["queued_events"] == 500
        assert delivery.spool.db.execute("SELECT payload FROM batches").fetchone()[0] == retained[0]


@pytest.mark.asyncio
async def test_cancelled_request_owns_native_work_until_durable_commit_and_shutdown(configured):
    settings, delivery = configured
    settings = dataclasses.replace(settings, parse_timeout_seconds=5)
    app = receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)
    context = app.router.lifespan_context(app)
    await context.__aenter__()
    runtime = app.state.runtime
    started, release = threading.Event(), threading.Event()
    original = runtime.process
    def delayed(*args):
        started.set()
        assert release.wait(5)
        original(*args)
    runtime.process = delayed
    body = json.dumps(document()).encode()
    sent = []
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    async def send(value):
        sent.append(value)
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": "/v1/traces", "raw_path": b"/v1/traces", "query_string": b"",
             "headers": [(b"content-type", b"application/json"), (b"x-api-key", SECRET.encode())],
             "server": ("127.0.0.1", 4318), "client": ("127.0.0.1", 1)}
    task = asyncio.create_task(app(scope, receive, send))
    assert await asyncio.to_thread(started.wait, 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not sent and not runtime.capacity.acquire(blocking=False)
    close = asyncio.create_task(context.__aexit__(None, None, None))
    await asyncio.sleep(0.01)
    assert not close.done()
    release.set()
    await close
    assert delivery.spool.db is None
    with ContinuousSpool(delivery.spool.directory, binding=delivery.spool.binding) as resumed:
        assert resumed.stats()["queued_events"] == 1


@pytest.mark.parametrize("kind,expected", [("wire", 413), ("decoded", 413), ("encoding", 400),
                                         ("type", 400), ("truncated", 400)])
def test_http_bounds_and_bad_framing_never_ack_or_enqueue(configured, kind, expected):
    settings, delivery = configured
    settings = dataclasses.replace(settings, max_wire_bytes=1024, max_decoded_bytes=512)
    body, headers = b"{}", {"X-API-Key": SECRET, "Content-Type": "application/json"}
    if kind == "wire":
        body = b"x" * 1025
    elif kind == "decoded":
        body = gzip.compress(b"x" * 1025)
        headers["Content-Encoding"] = "gzip"
    elif kind == "encoding":
        headers["Content-Encoding"] = "deflate"
    elif kind == "type":
        headers["Content-Type"] = "text/plain"
    else:
        body = gzip.compress(b"{}")[:-1]
        headers["Content-Encoding"] = "gzip"
    with TestClient(receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)) as client:
        response = client.post("/v1/traces", content=body, headers=headers)
        assert response.status_code == expected
        assert set(response.json()) == {"code", "message"}
        assert delivery.spool.stats()["batches"] == 0
        assert set(client.get("/health").json()) == {"receiver", "storage", "delivery"}


@pytest.mark.asyncio
async def test_auth_failure_does_not_read_receive_channel(configured):
    settings, delivery = configured
    app = receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)
    reads = 0
    async def receive():
        nonlocal reads
        reads += 1
        raise AssertionError("Unauthenticated body must not be read")
    sent = []
    async def send(value):
        sent.append(value)
    async with app.router.lifespan_context(app):
        await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                   "scheme": "http", "path": "/v1/traces", "raw_path": b"/v1/traces", "query_string": b"",
                   "headers": [(b"content-type", b"application/x-protobuf")], "server": ("127.0.0.1", 4318),
                   "client": ("127.0.0.1", 1)}, receive, send)
    assert reads == 0 and sent[0]["status"] == 401


def test_real_python_sdk_http_protobuf_gzip(configured):
    settings, delivery = configured
    # Keep one HTTP exchange well within the normal bounded parse deadline.
    settings = receiver.ReceiverSettings("collector", scope_name="selected.scope")
    app = receiver.create_app(settings, delivery=delivery, ingress_secret=SECRET)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="critical", lifespan="on"))
    thread = threading.Thread(target=lambda: server.run(sockets=[listener]))
    thread.start()
    provider = None
    try:
        deadline = time.monotonic() + 5
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.01)
        for service in ("sdk-app", "second-sdk-app"):
            exporter = OTLPSpanExporter(endpoint=f"http://127.0.0.1:{port}/v1/traces",
                                        headers={"X-API-Key": SECRET}, compression=Compression.Gzip, timeout=3)
            provider = TracerProvider(resource=Resource({"service.name": service, "user.id": "PRIVATE-SECRET"}))
            provider.add_span_processor(SimpleSpanProcessor(exporter))
            tracer = provider.get_tracer("selected.scope", "1.2.3")
            with tracer.start_as_current_span("synthetic inference", kind=trace.SpanKind.CLIENT,
                                              attributes={"gen_ai.operation.name": "chat",
                                                          "gen_ai.provider.name": "openai",
                                                          "gen_ai.input.messages": "PRIVATE-SECRET",
                                                          "gen_ai.usage.input_tokens": 0}):
                pass
            assert provider.force_flush(timeout_millis=3000)
            provider.shutdown()
            provider = None
        assert delivery.spool.stats()["queued_events"] == 2
        payloads = [row[0] for row in delivery.spool.db.execute("SELECT payload FROM batches").fetchall()]
        assert all(b"PRIVATE-SECRET" not in payload for payload in payloads)
        assert {json.loads(payload)["events"][0]["service_name"] for payload in payloads} == {
            "sdk-app", "second-sdk-app"}
    finally:
        if provider:
            provider.shutdown()
        server.should_exit = True
        thread.join(timeout=5)
        listener.close()
        assert not thread.is_alive()
