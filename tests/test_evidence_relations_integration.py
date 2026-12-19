"""Actual ClickHouse semantics for bounded cross-source evidence, without identity joins."""

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from shadai.api import evidence
from shadai.config import load_config
from shadai.database import init_clickhouse
from shadai.models.event import CanonicalEvent
from shadai.security.auth import get_current_user

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("SHADAI_INTEGRATION") != "1", reason="Disposable ClickHouse not requested"),
]


def test_native_all_source_evidence_keeps_exact_groups_totals_provenance_and_retries(monkeypatch):
    config = load_config()
    ch = init_clickhouse(config.database)
    for path in (
        "docker/clickhouse-init/001_create_database.sql", "migrations/clickhouse/002_event_metadata.sql",
        "migrations/clickhouse/003_extension_inventory.sql",
    ):
        for statement in Path(path).read_text().split(";"):
            if statement.strip():
                ch.execute(statement)
    tenant = "evidence-map-" + uuid4().hex
    anchor = (datetime.now(UTC) - timedelta(seconds=2)).replace(microsecond=500000)
    start = anchor - timedelta(hours=24)
    monkeypatch.setattr(evidence, "get_config", lambda: SimpleNamespace(
        tenant_id=tenant, retention=SimpleNamespace(events_days=90),
    ))
    monkeypatch.setattr(evidence, "get_clickhouse", lambda: ch)
    app = FastAPI()
    app.include_router(evidence.router)
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role="analyst")
    api = TestClient(app)
    rows = []

    def add(**fields):
        event = CanonicalEvent(tenant_id=tenant, timestamp=anchor, normalized_at=anchor, **fields)
        rows.append(event.to_clickhouse_dict())
        return event

    for source in ("dns", "proxy", "endpoint", "browser", "oauth", "directory", "network", "casb"):
        add(
            source_type=source, evidence_type="inventory" if source in ("directory", "browser") else "observation",
            collector_id="collector-" + source, **({"protocol": "DNS"} if source == "network" else {}),
        )
    instrumented = dict(
        source_type="instrumented", evidence_type="usage", collector_id="gateway", site_id="site",
        service_name="customer|application", provider="vendor|one", model="model,two",
        model_provenance="reported", measurement_provenance="instrumented",
    )
    first = add(**instrumented, input_tokens=5, cost_usd=0.0)
    second = add(**instrumented, output_tokens=3)
    # Latest normalized retry moves the UUID out of the old reported model group.
    older = first.to_clickhouse_dict() | {"model": "old-model", "input_tokens": 999,
                                         "normalized_at": anchor - timedelta(seconds=1)}
    rows.extend([older, dict(rows[-1])])
    unknown_usage = add(source_type="instrumented", evidence_type="usage", collector_id="unknown",
                        model_provenance="unknown", measurement_provenance="unknown")
    rows[-1].update(input_tokens=99, output_tokens=88, cost_usd=7.0)  # Legacy invalid provenance remains unmeasured.
    add(source_type="endpoint", evidence_type="inventory", collector_id="boundary", service_name="at-start")
    rows[-1]["timestamp"] = start
    for moment, row_tenant in ((start - timedelta(milliseconds=1), tenant),
                               (anchor + timedelta(milliseconds=1), tenant), (anchor, tenant + "-foreign")):
        rows.append(first.to_clickhouse_dict() | {"event_id": uuid4(), "timestamp": moment, "tenant_id": row_tenant})
    columns = list(rows[0])
    try:
        ch.execute(f"INSERT INTO events ({', '.join(columns)}) VALUES", rows)
        params = {"hours": 24, "end": anchor.isoformat()}
        result = api.get("/api/v1/evidence/relations", params=params | {"limit": 1})
        assert result.status_code == 200, result.text
        data = result.json()
        assert (data["total_events"], data["total_relations"]) == (12, 11)
        assert data["represented_events"] == 2 and data["represented_relations"] == 1 and data["truncated"]
        assert {item["source_type"] for item in data["by_source"]} == set(evidence.SourceType.__args__)
        relation = data["items"][0]
        assert relation["provider"] == "vendor|one" and relation["model"] == "model,two"
        assert relation["input_tokens"] == 5 and relation["output_tokens"] == 3 and relation["cost_usd"] == 0
        assert relation["tokens_reported_events"] == 2
        assert relation["input_tokens_reported_events"] == relation["output_tokens_reported_events"] == 1
        assert relation["cost_reported_events"] == 1
        scope = {field: relation[field] for field in evidence.RELATION_FIELDS}
        event_page = api.get("/api/v1/evidence/events", params=params | scope | {"page_size": 1})
        assert event_page.status_code == 200, event_page.text
        assert event_page.json()["total"] == 2 and len(event_page.json()["items"]) == 1
        assert event_page.json()["window_end"] == data["window_end"]
        next_page = api.get("/api/v1/evidence/events", params=params | scope | {"page_size": 1, "page": 2}).json()
        ids = {event_page.json()["items"][0]["event_id"], next_page["items"][0]["event_id"]}
        assert ids == {str(first.event_id), str(second.event_id)}
        beyond = api.get("/api/v1/evidence/events", params=params | scope | {"page_size": 1, "page": 3}).json()
        assert beyond["total"] == 2 and beyond["items"] == []
        complete = api.get("/api/v1/evidence/relations", params=params | {"limit": 500}).json()
        assert complete["represented_events"] == complete["total_events"] == 12 and not complete["truncated"]
        assert not any(item["model"] == "old-model" for item in complete["items"])
        unknown = next(item for item in complete["items"] if item["collector_id"] == "unknown")
        assert all(unknown[field] is None for field in evidence.MEASUREMENT_FIELDS)
        empty = api.get("/api/v1/evidence/events", params=params | {"provider": "vendor|one", "model": ""}).json()
        assert empty["total"] == 0 and empty["items"] == []
        details = api.get("/api/v1/evidence/events", params=params | {"collector_id": "unknown"}).json()
        assert details["items"][0]["event_id"] == str(unknown_usage.event_id)
        assert all(details["items"][0][field] is None for field in evidence.MEASUREMENT_FIELDS)
        filtered = api.get("/api/v1/evidence/relations", params=params | {"evidence_type": "inventory"}).json()
        assert {item["evidence_type"] for item in filtered["by_source"]} == {"inventory"}
        assert filtered["total_events"] == 3
    finally:
        ch.execute("ALTER TABLE events DELETE WHERE tenant_id IN %(tenants)s SETTINGS mutations_sync=1",
                   {"tenants": (tenant, tenant + "-foreign")})
        ch.disconnect()


def test_native_search_reaches_omitted_relationship_in_100k_group_window(monkeypatch):
    config = load_config()
    ch = init_clickhouse(config.database)
    # This file's preceding case creates the ordinary deployment schema; apply it
    # here as well so this acceptance can be selected independently.
    for path in (
        "docker/clickhouse-init/001_create_database.sql", "migrations/clickhouse/002_event_metadata.sql",
        "migrations/clickhouse/003_extension_inventory.sql",
    ):
        for statement in Path(path).read_text().split(";"):
            if statement.strip():
                ch.execute(statement)
    tenant = "evidence-cardinality-" + uuid4().hex
    anchor = (datetime.now(UTC) - timedelta(seconds=2)).replace(microsecond=500000)
    monkeypatch.setattr(evidence, "get_config", lambda: SimpleNamespace(
        tenant_id=tenant, retention=SimpleNamespace(events_days=90),
    ))
    monkeypatch.setattr(evidence, "get_clickhouse", lambda: ch)
    app = FastAPI()
    app.include_router(evidence.router)
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role="analyst")
    api = TestClient(app)
    seed = uuid4().int - 100_000
    columns = ("event_id", "timestamp", "normalized_at", "tenant_id", "collector_id", "source_type",
               "evidence_type", "service_name", "model", "provider", "model_provenance")

    def row(index, *, service=None, normalized=None):
        return (UUID(int=seed + index), anchor, normalized or anchor, tenant, "source", "instrumented", "usage",
                service or ("needle%_only" if index == 99_999 else f"application-{index:06}"),
                "model-" + str(index % 10), "provider", "reported")

    try:
        ch.execute(f"INSERT INTO events ({', '.join(columns)}) VALUES", (row(i) for i in range(100_000)))
        # A stale duplicate must neither create a group nor contaminate literal search.
        ch.execute(f"INSERT INTO events ({', '.join(columns)}) VALUES", [
            row(99_999, service="stale-needle", normalized=anchor - timedelta(seconds=1)),
        ])
        params = {"end": anchor.isoformat(), "limit": 500}
        began = perf_counter()
        limited = api.get("/api/v1/evidence/relations", params=params)
        elapsed = perf_counter() - began
        assert limited.status_code == 200, limited.text
        payload = limited.json()
        assert payload["total_events"] == payload["total_relations"] == 100_000
        assert payload["represented_events"] == payload["represented_relations"] == 500 and payload["truncated"]
        assert not any(item["service_name"] == "needle%_only" for item in payload["items"])
        found = api.get("/api/v1/evidence/relations", params=params | {"search": "NEEDLE%_ONLY"})
        assert found.status_code == 200, found.text
        result = found.json()
        assert result["total_events"] == result["represented_events"] == result["total_relations"] == 1
        assert result["items"][0]["service_name"] == "needle%_only" and not result["truncated"]
        assert result["by_source"] == [{"source_type": "instrumented", "evidence_type": "usage", "events": 1}]
        assert api.get("/api/v1/evidence/relations", params=params | {"search": "stale-needle"}).json()[
            "total_events"
        ] == 0
        print(f"Native evidence acceptance: 100000 exact groups, top500 query {elapsed:.3f}s")
    finally:
        ch.execute("ALTER TABLE events DELETE WHERE tenant_id = %(tenant)s SETTINGS mutations_sync=1",
                   {"tenant": tenant})
        ch.disconnect()
