"""Synthetic SDK/HTTP adapters through real authenticated core API and disposable stores.

Joins the existing compose-integration marker. Never configure a real tenant here.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
import redis.asyncio as aioredis
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.trace import SpanKind
from queue_integration_fixtures import queue_redis as _queue_redis  # noqa: F401
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from starlette.responses import JSONResponse

from shadai.api import agent, collectors, ingestion
from shadai.collectors.casb.netskope import ADAPTER_VERSION, NetskopeClient, NetskopeCollector
from shadai.collectors.receiver import ReceiverSettings, create_app
from shadai.config import get_config, load_config
from shadai.database import init_clickhouse
from shadai.engine.catalog_cache import CatalogCache
from shadai.engine.catalog_loader import load_database_catalog
from shadai.engine.declared_applications import configured_catalog_matcher
from shadai.models.catalog import CatalogItemORM
from shadai.models.collector import CollectorCredentialORM, CollectorORM
from shadai.models.receipts import IngestReceiptORM
from shadai.utils.continuous_delivery import ContinuousDelivery, ContinuousSpool, DeliveryBinding, ManagedEventTransport
from shadai.workers.ingest import EventProcessor
from shadai.workers.redis_lifecycle import reconcile

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("SHADAI_INTEGRATION") != "1", reason="Disposable stores not requested"),
]


def _tls(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic-local-core")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]),
            False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    certificate, private_key = directory / "local-ca.pem", directory / "local-tls.key"
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private_key.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    private_key.chmod(0o600)
    return certificate, private_key


@contextmanager
def _serve(app, *, tls=None):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    options = {"ssl_certfile": str(tls[0]), "ssl_keyfile": str(tls[1])} if tls else {}
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False, **options)
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started, "Synthetic local server failed startup"
        yield ("https" if tls else "http") + "://127.0.0.1:" + str(port)
    finally:
        server.should_exit = True
        thread.join(timeout=30)
        listener.close()
        assert not thread.is_alive(), "Synthetic server did not release its resources"


def _wait(predicate):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("Synthetic delivery did not reach expected state")


async def test_sdk_cloud_nss_and_netskope_reach_real_core_and_stores_after_restart(tmp_path, monkeypatch, queue_redis):
    import subprocess
    import sys

    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True, capture_output=True)
    tenant = "continuous-local-" + uuid4().hex
    item_id, domain = "continuous-" + uuid4().hex, uuid4().hex + ".example.test"
    mapping = tmp_path / "public-application-map.json"
    mapping.write_text(
        json.dumps(
            {
                "version": 1,
                "applications": [
                    {"parser_version": parser, "source_type": source, "reported_name": name, "catalog_item_id": item_id}
                    for parser, source, name in [
                        ("netskope-application-v1", "casb", "Synthetic CASB App"),
                        ("zscaler-cloud-nss-web-v1", "proxy", "Synthetic Web App"),
                    ]
                ],
            }
        )
    )
    monkeypatch.setenv("SHADAI_TENANT_ID", tenant)
    monkeypatch.setenv("SHADAI_DECLARED_APPLICATIONS_PATH", str(mapping))
    get_config.cache_clear()
    config = load_config()
    engine = create_async_engine(config.database.postgres_url, poolclass=NullPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(collectors, "postgres_session_factory", lambda: sessions)
    monkeypatch.setattr(ingestion, "postgres_session_factory", lambda: sessions)
    monkeypatch.setattr(ingestion, "boundary_catalog", CatalogCache())
    async with sessions.begin() as session:
        session.add(
            CatalogItemORM(
                catalog_item_id=item_id,
                canonical_name="Synthetic local AI service",
                category="ai_platform",
                domains=[domain],
                status="active",
                source_of_truth="local",
                local_override=True,
            )
        )
    core_redis = None

    async def get_core_redis():
        nonlocal core_redis
        if core_redis is None:
            core_redis = aioredis.from_url(queue_redis.queue_test_url, decode_responses=True)
        return core_redis

    monkeypatch.setattr(ingestion, "get_redis", get_core_redis)
    await reconcile(queue_redis, execute=True, legacy_writers_stopped=True, settings=config.redis_queue)
    ids, credentials, event_ids = {}, {}, []
    for mode, source in [("otlp", "instrumented"), ("zscaler", "proxy"), ("netskope", "casb")]:
        collector_id, credential_id, secret = mode + "-" + uuid4().hex, uuid4(), secrets.token_urlsafe(32)
        ids[mode] = collector_id
        credentials[mode] = "sc_" + credential_id.hex + "." + secret
        async with sessions.begin() as session:
            session.add(
                CollectorORM(
                    collector_id=collector_id,
                    tenant_id=tenant,
                    display_name="Synthetic local proof",
                    allowed_source_types=[source],
                )
            )
            await session.flush()
            session.add(
                CollectorCredentialORM(
                    credential_id=credential_id,
                    collector_id=collector_id,
                    generation=1,
                    secret_digest=sha256(secret.encode()).hexdigest(),
                    created_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(days=1),
                )
            )
    ch = init_clickhouse(config.database)
    for path in (
        "docker/clickhouse-init/001_create_database.sql",
        "migrations/clickhouse/002_event_metadata.sql",
        "migrations/clickhouse/003_extension_inventory.sql",
    ):
        for statement in Path(path).read_text().split(";"):
            if statement.strip():
                await asyncio.to_thread(ch.execute, statement)
    offline = threading.Event()
    admission_statuses = []
    core = FastAPI()
    core.include_router(agent.router)
    core.include_router(ingestion.router)

    @core.middleware("http")
    async def outage(request: Request, call_next):
        if offline.is_set() and request.url.path == "/api/v1/ingest/events":
            admission_statuses.append(503)
            return JSONResponse({"detail": "synthetic outage"}, status_code=503)
        response = await call_next(request)
        if request.url.path == "/api/v1/ingest/events":
            admission_statuses.append(response.status_code)
        return response

    @core.on_event("shutdown")
    async def close_core():
        if core_redis is not None:
            await core_redis.aclose()

    tls = _tls(tmp_path)
    try:
        with _serve(core, tls=tls) as api_url:
            settings = {}
            for mode in ("otlp", "zscaler"):
                private = tmp_path / mode
                private.mkdir(mode=0o700)
                api_key, ingress = private / "outbound", private / "ingress"
                api_key.write_text(credentials[mode])
                ingress.write_text(secrets.token_hex(32))
                api_key.chmod(0o400)
                ingress.chmod(0o400)
                settings[mode] = ReceiverSettings(
                    collector_id=ids[mode],
                    mode="otlp" if mode == "otlp" else "zscaler-web",
                    scope_name="synthetic-leaf" if mode == "otlp" else "",
                    feed="synthetic-web" if mode == "zscaler" else "",
                    api_url=api_url,
                    ca_file=str(tls[0]),
                    api_key_file=str(api_key),
                    ingress_key_file=str(ingress),
                    spool_dir=str(private / "spool"),
                )
            offline.set()
            app = create_app(settings["otlp"])
            receiver_receipts = []

            @app.middleware("http")
            async def durable_receipt(request: Request, call_next):
                response = await call_next(request)
                if request.url.path == "/v1/traces" and response.status_code == 200:
                    spool = app.state.runtime.delivery.spool
                    with spool._transaction():
                        assert spool.db.execute("PRAGMA synchronous").fetchone()[0] == 2
                        assert spool.db.execute("SELECT count(*) FROM batches").fetchone()[0] == 1
                    receiver_receipts.append(200)
                return response

            with _serve(app) as receiver_url:
                exporter = OTLPSpanExporter(
                    endpoint=receiver_url + "/v1/traces",
                    headers={"X-API-Key": Path(settings["otlp"].ingress_key_file).read_text()},
                    timeout=5,
                )
                provider = TracerProvider(resource=Resource.create({"service.name": "synthetic-service"}))
                provider.add_span_processor(SimpleSpanProcessor(exporter))
                tracer = provider.get_tracer("synthetic-leaf")
                with tracer.start_as_current_span("synthetic-inference", kind=SpanKind.CLIENT) as span:
                    span.set_attribute("gen_ai.operation.name", "chat")
                    span.set_attribute("gen_ai.provider.name", "synthetic-vendor")
                    span.set_attribute("server.address", domain)
                    span.set_attribute("gen_ai.request.model", "synthetic-model")
                    span.set_attribute("gen_ai.usage.input_tokens", 7)
                    span.set_attribute("gen_ai.usage.output_tokens", 0)
                    span.set_attribute("gen_ai.prompt", "PRIVATE-SYNTHETIC-CONTENT")
                provider.shutdown()
                assert receiver_receipts == [200]
                _wait(lambda: app.state.runtime.delivery.spool.stats()["pending"] == 1)
                spool = app.state.runtime.delivery.spool
                with spool._transaction():
                    payload = spool.db.execute("SELECT payload FROM batches LIMIT 1").fetchone()[0]
                assert b"PRIVATE-SYNTHETIC-CONTENT" not in payload
                assert httpx.get(receiver_url + "/health").json()["delivery"] == "pending"
                _wait(lambda: 503 in admission_statuses)
            # Restart from the same private spool while core admission remains unavailable.
            restarted = create_app(settings["otlp"])
            with _serve(restarted):
                assert restarted.state.runtime.delivery.spool.stats()["pending"] == 1
                offline.clear()
                _wait(lambda: restarted.state.runtime.delivery.spool.stats()["pending"] == 0)
            zscaler = create_app(settings["zscaler"])
            with _serve(zscaler) as receiver_url:
                body = [
                    {
                        "recordid": "7001",
                        "epochtime": int(time.time()),
                        "appname": "Synthetic Web App",
                        "prompt_req": "PRIVATE-SYNTHETIC-CONTENT",
                        "url": "https://example.test/private",
                    }
                ]
                response = httpx.post(
                    receiver_url + "/api/v1/casb/zscaler/web",
                    json=body,
                    headers={"X-API-Key": Path(settings["zscaler"].ingress_key_file).read_text()},
                )
                assert response.status_code in (200, 204)
                _wait(lambda: zscaler.state.runtime.delivery.spool.stats()["pending"] == 0)
            # Real local HTTPS fake vendor, trusted explicitly by its synthetic public CA.
            vendor = FastAPI()

            @vendor.get("/api/v2/events/dataexport/events/application")
            def page(request: Request):
                assert request.headers["Netskope-API-Token"] == "synthetic-vendor-token"
                assert request.query_params["operation"].isdigit()
                return {
                    "ok": 1,
                    "wait_time": 0,
                    "result": [
                        {
                            "_id": "a701",
                            "timestamp": int(time.time()),
                            "app": "Synthetic CASB App",
                            "user": "PRIVATE-SYNTHETIC-CONTENT",
                        }
                    ],
                }

            with _serve(vendor, tls=tls) as vendor_url:
                client = NetskopeClient(
                    vendor_url.replace("127.0.0.1", "localhost"), "synthetic-vendor-token", ca_file=str(tls[0])
                )
                wire = ManagedEventTransport(api_url, credentials["netskope"], source_type="casb", ca_file=str(tls[0]))
                assert wire.discover_binding(ids["netskope"])
                binding = DeliveryBinding(
                    target=wire.endpoint,
                    collector_id=ids["netskope"],
                    tenant_id=tenant,
                    adapter="netskope",
                    adapter_version=ADAPTER_VERSION,
                    site_id="default",
                    vendor_origin=client.origin,
                    feed="application",
                )
                spool = ContinuousSpool(tmp_path / "netskope-spool", binding=binding)
                try:
                    poller = NetskopeCollector(client, spool, start_epoch=int(time.time()) - 10)
                    assert poller.step() == 1
                    assert ContinuousDelivery(wire, spool).flush_once() == 1
                finally:
                    spool.close()
                    wire.close()
                    client.close()
        assert admission_statuses.count(202) == 3
        async with sessions() as session:
            index = await load_database_catalog(session)
        processor = EventProcessor(queue_redis, ch, sessions, configured_catalog_matcher(index, config.catalog))
        for source in ("instrumented", "proxy", "casb"):
            rows = await queue_redis.xrange("events:" + source)
            assert len(rows) == 1
            fields = rows[0][1]
            event = json.loads(fields["data"])
            event_ids.append(UUID(event["event_id"]))
            assert event["tenant_id"] == tenant and event["collector_id"] in ids.values()
            assert "PRIVATE-SYNTHETIC-CONTENT" not in fields["data"]
            await processor(fields)
            await processor(fields)
        result = await asyncio.to_thread(
            ch.execute,
            "SELECT source_type, count(DISTINCT event_id) FROM events WHERE tenant_id=%(tenant)s GROUP BY source_type",
            {"tenant": tenant},
        )
        assert sorted(result) == [("casb", 1), ("instrumented", 1), ("proxy", 1)]
        evidence = await asyncio.to_thread(
            ch.execute,
            "SELECT source_type, evidence_type, catalog_match_id, match_field, match_confidence, model, "
            "input_tokens, output_tokens FROM events WHERE tenant_id=%(tenant)s ORDER BY source_type",
            {"tenant": tenant},
        )
        assert [(row[0], row[1], row[2], row[3]) for row in evidence] == [
            ("casb", "observation", item_id, "declared_application"),
            ("instrumented", "usage", item_id, "domain"),
            ("proxy", "observation", item_id, "declared_application"),
        ]
        for row in (evidence[0], evidence[2]):
            assert row[4] == pytest.approx(0.70) and row[5:] == ("", None, None)
        assert evidence[1][5:] == ("synthetic-model", 7, 0)
    finally:
        await asyncio.to_thread(
            ch.execute,
            "ALTER TABLE events DELETE WHERE tenant_id=%(tenant)s SETTINGS mutations_sync=1",
            {"tenant": tenant},
        )
        ch.disconnect()
        async with sessions.begin() as session:
            if event_ids:
                await session.execute(delete(IngestReceiptORM).where(IngestReceiptORM.event_id.in_(event_ids)))
            await session.execute(
                delete(CollectorCredentialORM).where(CollectorCredentialORM.collector_id.in_(ids.values()))
            )
            await session.execute(delete(CollectorORM).where(CollectorORM.collector_id.in_(ids.values())))
            await session.execute(delete(CatalogItemORM).where(CatalogItemORM.catalog_item_id == item_id))
        await engine.dispose()
        get_config.cache_clear()
