import csv
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from fastapi import HTTPException
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy import select
from test_evidence_privacy import evidence_sessions as evidence_sessions
from test_extension_inventory_api import inventory_console as inventory_console

from shadai.config import CatalogSettings
from shadai.engine.catalog_loader import build_catalog_index, load_catalog_from_yaml, sync_catalog
from shadai.engine.correlator import Correlator
from shadai.engine.matcher import CatalogMatcher
from shadai.models.audit import AuditLogORM
from shadai.models.catalog import CatalogItemRead
from shadai.models.detection import DetectionORM
from shadai.models.event import CanonicalEvent
from shadai.models.evidence_identity import EvidenceIdentityORM


@pytest.fixture
def item():
    return CatalogItemRead(
        catalog_item_id="test",
        canonical_name="AI",
        category="ai_platform",
        domains=["openai.com"],
        local_ports=[8080, 11434],
        processes=["ollama"],
    )


@pytest.mark.parametrize("domain", ["evilopenai.com", "openai.com.evil.test", "notopenai.com"])
def test_domain_false_positives(item, domain):
    assert CatalogMatcher(build_catalog_index([item])).match_event(CanonicalEvent(domain=domain)) is None


def test_specificity_generic_ports_disabled_and_directory(item):
    matcher = CatalogMatcher(build_catalog_index([item]))
    assert matcher.match_event(CanonicalEvent(source_type="endpoint", local_port=8080)) is None
    assert (
        matcher.match_event(CanonicalEvent(source_type="directory", evidence_type="inventory", domain="openai.com"))
        is None
    )
    match = matcher.match_event(CanonicalEvent(source_type="endpoint", process_name="ollama.exe", local_port=11434))
    assert match.match_confidence == 0.95
    item.status = "disabled"
    assert CatalogMatcher(build_catalog_index([item])).match_event(CanonicalEvent(domain="openai.com")) is None


def test_real_yaml_catalog_loads():
    items = load_catalog_from_yaml("catalog/builtin", "catalog/local")
    assert len(items) == len(list(Path("catalog/builtin").glob("*.yaml")))
    assert len({item.catalog_item_id for item in items}) == len(items)


async def test_sync_only_overwrites_managed_nonoverride_rows():
    session = AsyncMock()
    count = await sync_catalog(session, CatalogSettings(builtin_path="catalog/builtin", local_path="catalog/local"))
    assert count > 0
    statement = str(session.execute.call_args_list[0].args[0])
    assert "ON CONFLICT" in statement and "catalog.local_override IS false" in statement
    assert "catalog.source_of_truth" in statement


def test_out_of_order_observations_keep_extent_and_stable_identity(item):
    correlator = Correlator(None)
    now = datetime.now(UTC)
    event = CanonicalEvent(
        source_type="endpoint",
        user_id="user-guid",
        username="old-name",
        device_id="device-guid",
        hostname="old-host",
        timestamp=now,
    )
    detection = correlator._create_detection(event, item, "process_name", 0.9, now, now, None)
    earlier = now - timedelta(days=1)
    event.timestamp = earlier
    event.username, event.hostname = "renamed", "new-host"
    correlator._update_detection(detection, event, "process_name", 0.9, earlier, now, None)
    assert detection.last_seen_at == now and detection.first_seen_at == earlier
    assert detection.impacted_users_count == detection.impacted_devices_count == 1
    assert detection.evidence_bundle["_evidence_counts"] == {"observation": 2}


async def test_source_health_reports_inactive_sources(monkeypatch):
    from shadai.api.dashboard import get_source_health

    monkeypatch.setattr("shadai.api.dashboard.get_clickhouse", lambda: SimpleNamespace(execute=lambda *args: []))
    result = await get_source_health(None)
    assert {row["source_type"] for row in result} >= {"directory", "dns", "oauth", "instrumented"}
    assert all(row["status"] == "inactive" and row["last_event"] is None and row["events_1h"] == 0 for row in result)


async def test_confidence_filter_and_page_one():
    from shadai.api.detections import list_detections

    session = AsyncMock()
    session.scalar.return_value = 0
    session.execute.return_value = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
    result = await list_detections(confidence_level="high", page=1, page_size=1, _user=None, session=session)
    assert result.page_size == 1
    sql = str(session.scalar.call_args.args[0])
    assert "confidence_score >=" in sql and "confidence_score <" in sql


async def test_readiness_fails_without_dependencies(monkeypatch):
    from shadai.main import readiness

    def fail():
        raise RuntimeError()

    monkeypatch.setattr("shadai.database.get_clickhouse", fail)
    result = await readiness()
    assert result.status_code == 503


async def test_readiness_probes_the_newest_clickhouse_migration(monkeypatch):
    from shadai.main import CLICKHOUSE_SCHEMA_PROBE, readiness

    queries = []

    async def sessions():
        yield SimpleNamespace(execute=AsyncMock())

    monkeypatch.setattr("shadai.database.get_postgres_session", sessions)
    monkeypatch.setattr(
        "shadai.database.get_redis", AsyncMock(return_value=SimpleNamespace(ping=AsyncMock(return_value=True)))
    )
    monkeypatch.setattr("shadai.database.get_clickhouse", lambda: SimpleNamespace(execute=queries.append))
    result = await readiness()
    assert result.status_code == 200
    # A deployment that skipped migrations/clickhouse/003_extension_inventory.sql must report unavailable
    # rather than let the ingest worker retry inserts into missing columns forever.
    assert queries == [CLICKHOUSE_SCHEMA_PROBE] and "browser_profile" in CLICKHOUSE_SCHEMA_PROBE
    assert "browser_profile" in Path("migrations/clickhouse/003_extension_inventory.sql").read_text()
    assert "SELECT browser_profile FROM shadai.events LIMIT 0" in Path("docker-compose.yml").read_text()


def test_shared_signatures_resolve_independently_of_catalog_order():
    api = CatalogItemRead(
        catalog_item_id="b-api",
        canonical_name="Vendor API",
        category="api_platform",
        domains=["shared.example", "api.shared.example"],
        url_patterns=["/v1/*"],
        user_agent_patterns=["vendor-sdk/*"],
    )
    chat = CatalogItemRead(
        catalog_item_id="a-chat",
        canonical_name="Vendor Chat",
        category="chat_assistant",
        domains=["shared.example", "chat.shared.example"],
        url_patterns=["/v1/chat/completions"],
        user_agent_patterns=["vendor-sdk/*"],
    )
    forward, reverse = (CatalogMatcher(build_catalog_index(items)) for items in ([api, chat], [chat, api]))
    cases = [
        (CanonicalEvent(domain="shared.example"), None),
        (CanonicalEvent(source_type="proxy", domain="eu.shared.example"), None),
        (CanonicalEvent(source_type="proxy", url_host="shared.example", url_path="/v1/chat/completions"), "a-chat"),
        (CanonicalEvent(source_type="proxy", url_host="api.shared.example", url_path="/v1/models"), "b-api"),
        # Equal confidence: the item corroborated by more signal types wins over the lower ID.
        (
            CanonicalEvent(
                source_type="proxy", url_host="shared.example", user_agent="vendor-sdk/1.0", url_path="/v1/models"
            ),
            "b-api",
        ),
        (CanonicalEvent(source_type="proxy", domain="api.shared.example"), "b-api"),
        # A generic path or SDK name on another host is not evidence for these entries.
        (CanonicalEvent(source_type="proxy", url_host="llm.unrelated.example", url_path="/v1/chat/completions"), None),
        (CanonicalEvent(source_type="proxy", url_host="llm.unrelated.example", user_agent="vendor-sdk/1.0"), None),
        (CanonicalEvent(source_type="proxy", url_path="/v1/chat/completions"), None),
    ]
    for event, expected in cases:
        assert forward.match_event(event) == reverse.match_event(event)
        match = forward.match_event(event)
        assert (match.catalog_item_id if match else None) == expected


def test_real_catalog_attribution_is_stable_under_reordering():
    import random

    items = load_catalog_from_yaml(str(Path("catalog/builtin")), str(Path("catalog/local")))
    events = [CanonicalEvent(source_type="dns", domain=d) for item in items for d in item.domains]
    events += [CanonicalEvent(source_type="proxy", domain=d) for item in items for d in item.domains]
    events += [CanonicalEvent(source_type="endpoint", process_name=p) for item in items for p in item.processes]
    events += [
        CanonicalEvent(source_type="proxy", url_path=p)
        for item in items
        for p in item.url_patterns
        if not any(c in p for c in "*?[")
    ]
    events += [
        CanonicalEvent(source_type="proxy", user_agent=p.replace("*", "1.0"))
        for item in items
        for p in item.user_agent_patterns
    ]
    baseline = CatalogMatcher(build_catalog_index(items))
    expected = [baseline.match_event(event) for event in events]
    rng = random.Random(7)
    for _ in range(5):
        shuffled = items[:]
        rng.shuffle(shuffled)
        matcher = CatalogMatcher(build_catalog_index(shuffled))
        assert [matcher.match_event(event) for event in events] == expected


async def test_user_count_sort_is_accepted_and_stable():
    from shadai.api.detections import SORT_COLUMNS, list_detections

    session = AsyncMock()
    session.scalar.return_value = 0
    session.execute.return_value = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
    await list_detections(
        sort_by="impacted_users_count", sort_order="desc", page=1, page_size=100, _user=None, session=session
    )
    sql = str(session.execute.call_args.args[0])
    assert "ORDER BY (SELECT count(*)" in sql
    assert "detection_identity_members.detection_id = detections.detection_id" in sql
    assert "detection_identity_members.kind" in sql and "detection_identity_members.last_seen_at >=" in sql
    assert ") DESC, detections.detection_id" in sql
    frontend = Path("frontend/src/api/detections.ts")
    if frontend.exists():
        declared = frontend.read_text().split("DETECTION_SORT_COLUMNS = [", 1)[1].split("]", 1)[0]
        assert tuple(column.strip().strip("'") for column in declared.split(",")) == SORT_COLUMNS


def test_inventory_sort_columns_and_install_sources_match_the_console():
    """The console mirrors the API's sort columns and install sources; neither may drift alone."""
    from shadai.api.extensions import INVENTORY_SORT_COLUMNS
    from shadai.models.event import EXTENSION_INSTALL_SOURCES
    from shadai.models.extension_inventory import ExtensionInventoryORM

    assert set(INVENTORY_SORT_COLUMNS) <= set(ExtensionInventoryORM.__table__.columns.keys())
    frontend = Path("frontend/src/api/inventory.ts")
    if frontend.exists():
        source = frontend.read_text()
        for name, expected in (
            ("INVENTORY_SORT_COLUMNS", INVENTORY_SORT_COLUMNS),
            ("INSTALL_SOURCES", EXTENSION_INSTALL_SOURCES),
        ):
            declared = source.split(f"{name} = [", 1)[1].split("]", 1)[0]
            assert tuple(column.strip().strip("'") for column in declared.split(",")) == expected, name


async def test_export_applies_every_discovery_filter():
    from shadai.api.exports import export_detections

    session = AsyncMock()
    session.add = lambda entry: setattr(session, "audit", entry)
    session.execute.return_value = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
    user = SimpleNamespace(user_id=None, username="analyst")
    request = SimpleNamespace(client=None)
    exported = await export_detections(
        format="json",
        classification="unsanctioned",
        risk_level="high,critical",
        confidence_level="very_high",
        entity_type="saas_app",
        analyst_status="new",
        search="chat",
        sort_by="risk_score",
        sort_order="desc",
        request=request,
        current_user=user,
        session=session,
    )
    sql = str(session.execute.call_args.args[0])
    for fragment in (
        "detections.classification IN",
        "detections.risk_score BETWEEN",
        "detections.confidence_score >=",
        "detections.entity_type IN",
        "detections.analyst_status IN",
        "lower(detections.entity_name) LIKE lower",
    ):
        assert fragment in sql
    assert session.audit.details["filters"]["risk_level"] == "high,critical"
    assert exported.headers["cache-control"] == "no-store" and "attachment" in exported.headers["content-disposition"]
    with pytest.raises(HTTPException):
        await export_detections(
            format="csv", risk_level="severe", request=request, current_user=user, session=AsyncMock()
        )


@pytest.mark.parametrize(("events", "known"), [(0, 0), (3, 0), (3, 2)])
async def test_evidence_uses_one_snapshot_and_precise_utc_bounds(monkeypatch, events, known):
    from shadai.api.dashboard import get_evidence

    statements = []

    def execute(sql, params, *, settings):
        statements.append((sql, params, settings))
        sources = [(("proxy", "observation"), events)] if events else []
        items = [("a", 1), ("b", 1), ("missing", 1)] if events else []
        models = [(("vendor", "example", "reported"), known)] if known else []
        return [(events, 0, 0, known, 0, 0, None, None, None, sources, items, models)]

    monkeypatch.setattr("shadai.api.dashboard.get_clickhouse", lambda: SimpleNamespace(execute=execute))
    monkeypatch.setattr("shadai.api.dashboard.get_config", lambda: SimpleNamespace(tenant_id="test"))
    session = AsyncMock()
    session.execute.return_value = SimpleNamespace(all=lambda: [("a", "assistant"), ("b", "assistant")])
    result = await get_evidence(30, None, session)
    ((sql, params, settings),) = statements
    assert sql.count("FROM events") == sql.count("LIMIT 1 BY event_id") == 1
    assert "tenant_id = %(tenant)s" in sql and params["tenant"] == "test"
    for bound in ("start", "end"):
        assert f"toDateTime64(%({bound})s, 6, 'UTC')" in sql
        stamp = datetime.fromisoformat(result[f"window_{bound}"])
        assert params[bound] == stamp.strftime("%Y-%m-%d %H:%M:%S.%f")
    assert settings["max_memory_usage"] > 0 and settings["max_execution_time"] > 0
    assert settings["timeout_overflow_mode"] == settings["result_overflow_mode"] == "throw"
    assert session.execute.await_count == int(events > 0)
    assert sum(row["events"] for row in result["by_source"]) == result["total_events"] == events
    expected = [{"category": "assistant", "events": 2}, {"category": "unmatched", "events": 1}]
    assert result["by_category"] == (expected if events else [])
    assert sum(row["events"] for row in result["models"]) == known
    assert result["measurement"] == {
        "model_known_events": known, "tokens_reported_events": 0, "cost_reported_events": 0,
        "input_tokens": None, "output_tokens": None, "cost_usd": None,
    }


async def test_evidence_store_failure_is_not_an_empty_report(monkeypatch):
    from shadai.api.dashboard import get_evidence

    def unavailable(*args, **kwargs):
        raise RuntimeError("private query details")

    monkeypatch.setattr("shadai.api.dashboard.get_clickhouse", lambda: SimpleNamespace(execute=unavailable))
    session = AsyncMock()
    with pytest.raises(HTTPException) as error:
        await get_evidence(30, None, session)
    assert error.value.status_code == 503 and "private" not in error.value.detail
    session.execute.assert_not_awaited()


async def test_empty_dashboard_counters_share_one_statement(evidence_sessions):
    from shadai.api.dashboard import get_summary

    statements = []
    async with evidence_sessions() as session:
        connection = await session.connection()

        @sqlalchemy_event.listens_for(connection.sync_connection, "before_cursor_execute")
        def capture(conn, cursor, statement, parameters, context, executemany):
            statements.append(statement)

        assert await get_summary(None, session) == {"total": 0, "unsanctioned": 0, "high_risk": 0, "unreviewed": 0}
    assert len(statements) == 1


async def test_trend_uses_first_observation_and_keeps_quiet_utc_days(evidence_sessions, monkeypatch):
    from shadai.api.dashboard import get_trend

    end = datetime(2026, 1, 3, 12, tzinfo=UTC)
    start = end - timedelta(days=7)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return end

    def truncate_day(unit, timestamp, zone):
        # The SQLite fixture stores timestamps as naive UTC and lacks PostgreSQL date_trunc.
        assert (unit, zone) == ("day", "UTC")
        return f"{timestamp[:10]}T00:00:00+00:00"

    monkeypatch.setattr("shadai.api.dashboard.datetime", Clock)
    async with evidence_sessions.begin() as session:
        connection = await session.connection()
        raw = await connection.get_raw_connection()
        await raw.driver_connection.create_function("date_trunc", 3, truncate_day)
        assert await get_trend(7, None, session) == []
        for status, observed in (
            ("suspected", start - timedelta(microseconds=1)),
            ("suspected", start),
            ("suspected", start + timedelta(hours=4)),
            ("false_positive", start + timedelta(days=2)),
            ("archived", start + timedelta(days=4)),
            ("suspected", end),
            ("suspected", end + timedelta(microseconds=1)),
        ):
            session.add(DetectionORM(
                entity_type="saas_app", entity_name="test", shadow_ai_status=status,
                first_seen_at=observed, last_seen_at=observed, created_at=end,
            ))
        await session.flush()
        trend = await get_trend(7, None, session)
    assert [row["count"] for row in trend] == [2, 0, 0, 0, 0, 0, 0, 1]
    assert trend[0]["date"] == "2025-12-27T00:00:00+00:00"
    assert trend[-1]["date"] == "2026-01-03T00:00:00+00:00"


async def test_top_tools_rank_ties_and_count_only_retained_users(inventory_console):
    from shadai.utils.privacy import identity_cutoff

    now = datetime.now(UTC)
    async with inventory_console.sessions.begin() as session:
        for index, status in ((2, "suspected"), (1, "suspected"), (3, "archived"), (4, "false_positive")):
            session.add(DetectionORM(
                detection_id=UUID(int=index), entity_type="saas_app", entity_name=str(index),
                shadow_ai_status=status, first_seen_at=now, last_seen_at=now,
                total_events_count=100, impacted_users_count=99,
            ))
        await session.flush()
        for kind, digest, stamp in (
            ("user", "current", now),
            ("user", "expired", identity_cutoff(now) - timedelta(seconds=1)),
            ("device", "device", now),
        ):
            session.add(EvidenceIdentityORM(
                detection_id=UUID(int=1), kind=kind, identity_digest=digest, last_seen_at=stamp,
            ))

    response = await inventory_console.client.get("/api/v1/dashboard/top-tools")
    assert response.status_code == 200
    assert [(row["name"], row["users_count"]) for row in response.json()] == [("1", 1), ("2", 0)]


async def test_dashboard_scope_matches_discovery_and_exports_but_preserves_false_positive_history(inventory_console):
    now = datetime.now(UTC)
    async with inventory_console.sessions.begin() as session:
        for name, score, status, analyst_status in (
            ("active", 71, "suspected", "new"),
            ("archived", 100, "archived", "new"),
            ("reviewed false positive", 86, "false_positive", "false_positive"),
            ("medium", 70, "suspected", "new"),
        ):
            session.add(DetectionORM(
                entity_type="saas_app", entity_name=name, risk_score=score,
                shadow_ai_status=status, analyst_status=analyst_status, classification="unsanctioned",
                first_seen_at=now, last_seen_at=now,
            ))

    client = inventory_console.client
    risk = {"risk_level": "critical,high"}
    scoped = {**risk, "include_false_positives": "false"}
    summary = await client.get("/api/v1/dashboard/summary")
    assert summary.json() == {"total": 2, "unsanctioned": 2, "high_risk": 1, "unreviewed": 2}
    general = await client.get("/api/v1/detections", params=risk)
    assert {item["entity_name"] for item in general.json()["items"]} == {"active", "reviewed false positive"}
    history = await client.get("/api/v1/detections", params={**risk, "analyst_status": "false_positive"})
    assert [item["entity_name"] for item in history.json()["items"]] == ["reviewed false positive"]
    listing = await client.get("/api/v1/detections", params=scoped)
    assert listing.json()["total"] == summary.json()["high_risk"]
    active = listing.json()["items"][0]
    assert active["entity_name"] == "active"

    response = await client.post("/api/v1/exports/detections", params={**scoped, "format": "csv"})
    assert response.status_code == 200
    assert [item["entity_name"] for item in csv.DictReader(response.text.splitlines()[1:])] == ["active"]
    response = await client.post("/api/v1/exports/detections", params={**scoped, "format": "json"})
    assert response.status_code == 200
    assert response.json()["count"] == 1
    assert [item["entity_name"] for item in response.json()["detections"]] == ["active"]
    response = await client.post("/api/v1/exports/detections", params={**risk, "format": "json"})
    assert {item["entity_name"] for item in response.json()["detections"]} == {"active", "reviewed false positive"}
    async with inventory_console.sessions() as session:
        audits = (await session.scalars(select(AuditLogORM))).all()
    assert [entry.details["filters"].get("include_false_positives") for entry in audits].count(False) == 2

    active_url = f"/api/v1/detections/{active['detection_id']}"
    reviewed = await client.patch(active_url, json={"analyst_status": "false_positive"})
    assert reviewed.json()["shadow_ai_status"] == "false_positive"
    summary = await client.get("/api/v1/dashboard/summary")
    assert summary.json()["high_risk"] == 0
    reopened = await client.patch(active_url, json={"analyst_status": "investigating"})
    assert reopened.json()["shadow_ai_status"] == "suspected"
    summary = await client.get("/api/v1/dashboard/summary")
    assert summary.json()["high_risk"] == 1


def test_builtin_exact_signatures_have_a_single_owner():
    """Evidence cannot choose between two items claiming the same exact identifier."""
    from collections import defaultdict

    from shadai.engine.catalog_loader import url_pattern_scope

    owners = defaultdict(set)
    for item in load_catalog_from_yaml("catalog/builtin", "catalog/no-local-overrides"):
        for field in ("domains", "processes", "extension_ids", "oauth_app_ids", "local_ports", "container_patterns"):
            for value in getattr(item, field):
                key = str(value).lower().removesuffix(".exe").rstrip(".")
                owners[field, key].add(item.catalog_item_id)
        domains = tuple(sorted({domain.lower().rstrip(".") for domain in item.domains}))
        for pattern in item.url_patterns:
            glob, hosts = url_pattern_scope(pattern, domains)
            for host in hosts:
                owners["url_patterns", host, glob.lower()].add(item.catalog_item_id)
        for pattern in item.user_agent_patterns:
            for host in domains or ("any host",):
                owners["user_agent_patterns", host, pattern.lower()].add(item.catalog_item_id)
    assert {key: sorted(ids) for key, ids in owners.items() if len(ids) > 1} == {}
    matcher = CatalogMatcher(
        build_catalog_index(load_catalog_from_yaml("catalog/builtin", "catalog/no-local-overrides"))
    )
    for domain, expected in {
        "api.cohere.com": "cohere-api",
        "generativelanguage.googleapis.com": "google-ai-api",
        "huggingface.co": "huggingface",
        "api.together.xyz": "together-api",
        "gemini.google.com": "gemini",
    }.items():
        assert matcher.match_event(CanonicalEvent(source_type="proxy", domain=domain)).catalog_item_id == expected


def test_paths_and_user_agents_identify_products_only_on_their_hosts():
    matcher = CatalogMatcher(
        build_catalog_index(load_catalog_from_yaml("catalog/builtin", "catalog/no-local-overrides"))
    )

    def match(**fields):
        result = matcher.match_event(CanonicalEvent(source_type="proxy", **fields))
        return result and (result.catalog_item_id, result.matched_field, result.matched_value)

    # HuggingChat shares huggingface.co with the hub; only its path tells them apart.
    assert match(url_host="huggingface.co", url_path="/chat/conversation/a1b2?key=secret") == (
        "huggingchat",
        "url_pattern",
        "huggingface.co/chat/*",
    )
    assert match(url_host="huggingface.co", url_path="/chat")[0] == "huggingchat"
    assert match(url_host="huggingface.co", url_path="/models?next=/chat")[0] == "huggingface"
    assert match(url_host="example.org", url_path="/chat/support") is None
    # An OpenAI-compatible path on a private gateway is not an OpenAI or Together call.
    assert match(url_host="llm.corp.example", url_path="/v1/chat/completions") is None
    assert match(url_host="api.together.xyz", url_path="/v1/chat/completions")[0] == "together-api"
    # SDK user agents corroborate their vendor's hosts; a client-identified tool needs none.
    assert match(url_host="api.groq.com", user_agent="openai-python/1.40")[0] == "groq"
    assert match(url_host="gateway.corp.example", user_agent="claude-code/1.0.3") == (
        "claude-code",
        "user_agent",
        "claude-code/*",
    )
