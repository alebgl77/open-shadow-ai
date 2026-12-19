"""Cross-source evidence scope, exact coverage and minimal read contracts."""

import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from shadai.api import evidence
from shadai.security.auth import get_current_user

ANCHOR = datetime(2026, 12, 19, 12, 34, 56, 654321, tzinfo=UTC)
KEY = ("collector", "site", "application", "instrumented", "usage", "", "vendor", "model|x", "reported", "reported")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(evidence, "_now", lambda: ANCHOR)
    app = FastAPI()
    app.include_router(evidence.router)
    user = SimpleNamespace(role="analyst")
    app.dependency_overrides[get_current_user] = lambda: user
    result = {"rows": [(0, 0, [], [])]}
    calls = []

    def execute(sql, params, **kwargs):
        calls.append((sql, params, kwargs, threading.get_ident()))
        if "error" in result:
            raise result["error"]
        return result["rows"]

    monkeypatch.setattr(evidence, "get_clickhouse", lambda: SimpleNamespace(execute=execute))
    return TestClient(app), calls, result, user


def relation(key=KEY, count=3, **overrides):
    values = dict(
        key=key, count=count, first=ANCHOR - timedelta(hours=1), last=ANCHOR,
        input_tokens=0, output_tokens=None, cost_usd=0.0, tokens=2, costs=1, inputs=2, outputs=0,
    )
    values.update(overrides)
    return tuple(values.values())


def event(**overrides):
    values = {
        "event_id": uuid4(), "timestamp": ANCHOR, **dict(zip(evidence.RELATION_FIELDS, KEY, strict=True)),
        "input_tokens": 0, "output_tokens": None, "cost_usd": 0.0, "domain": "api.example.test",
        "parser_version": "test/1", "match_field": "", "match_confidence": 0.0,
    }
    values.update(overrides)
    return tuple(values[field] for field in evidence.EVENT_FIELDS)


def assert_scope(sql, params, kwargs):
    assert params["tenant"] == "test-org"
    assert params["end"] == "2026-12-19 12:34:56.654321"
    assert params["start"] == "2026-12-18 12:34:56.654321"
    assert "tenant_id = %(tenant)s" in sql and "ORDER BY normalized_at DESC LIMIT 1 BY event_id" in sql
    assert kwargs["settings"] == evidence.QUERY_SETTINGS
    assert all(value == "throw" for key, value in kwargs["settings"].items() if key.endswith("overflow_mode"))
    assert "SELECT *" not in sql
    for field in ("username", "user_id", "hostname", "src_ip", "raw_ref", "prompt", "process_path"):
        assert field not in sql


def test_relations_one_snapshot_keeps_full_breakdown_and_partial_measurements(client):
    api, calls, result, _ = client
    result["rows"] = [(2, 5, [(("instrumented", "usage"), 3), (("directory", "inventory"), 2)], [relation()])]
    response = api.get("/api/v1/evidence/relations?limit=1")
    assert response.status_code == 200
    payload = response.json()
    assert payload["total_events"] == 5 and payload["total_relations"] == 2
    assert payload["represented_events"] == 3 and payload["represented_relations"] == 1 and payload["truncated"]
    assert {row["source_type"] for row in payload["by_source"]} == {"directory", "instrumented"}
    row = payload["items"][0]
    assert row["model"] == "model|x" and row["catalog_match_id"] == ""
    assert row["input_tokens"] == 0 and row["output_tokens"] is None and row["cost_usd"] == 0
    assert row["input_tokens_reported_events"] == 2 and row["output_tokens_reported_events"] == 0
    assert row["tokens_reported_events"] == 2 and row["cost_reported_events"] == 1
    assert len(calls) == 1
    sql, params, kwargs, thread = calls[0]
    assert_scope(sql, params, kwargs)
    assert thread != threading.get_ident()
    assert "sumMappedArrays" in sql and "arrayPartialSort" in sql
    assert "sumOrNullIf(toUInt128(input_tokens)" in sql


def test_empty_is_complete_and_anchor_roundtrips_with_timezone(client):
    api, _, _, _ = client
    payload = api.get("/api/v1/evidence/relations").json()
    assert not payload["truncated"] and payload["items"] == payload["by_source"] == []
    assert payload["total_events"] == payload["total_relations"] == 0
    assert api.get("/api/v1/evidence/relations", params={"end": payload["window_end"]}).json() == payload
    shifted = ANCHOR.astimezone(__import__("datetime").timezone(timedelta(hours=2)))
    assert api.get("/api/v1/evidence/relations", params={"end": shifted.isoformat()}).json() == payload


@pytest.mark.parametrize("end", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_utc_conversion_overflow_is_sanitized_422(client, end):
    api, calls, _, _ = client
    assert api.get("/api/v1/evidence/relations", params={"end": end}).status_code == 422 and calls == []


@pytest.mark.parametrize("query", [
    "hours=0", "hours=169", "limit=0", "limit=501", "source_type=magic", "evidence_type=call",
    "end=2026-12-19T13:00:00Z", "end=2026-01-01T00:00:00Z", "end=2026-12-19T12:00:00", "end=bad",
    "search=" + "x" * 129,
])
def test_invalid_relations_are_rejected_before_store(client, query):
    api, calls, _, _ = client
    assert api.get("/api/v1/evidence/relations?" + query).status_code == 422 and calls == []


@pytest.mark.parametrize("path", ["relations", "events"])
def test_viewer_and_anonymous_never_query_store(client, path):
    api, calls, _, user = client
    user.role = "viewer"
    assert api.get("/api/v1/evidence/" + path).status_code == 403 and calls == []
    api.app.dependency_overrides.clear()
    assert api.get("/api/v1/evidence/" + path).status_code == 401 and calls == []


@pytest.mark.parametrize("role", ["analyst", "admin"])
def test_authorized_roles_and_minimal_events(client, role):
    api, calls, result, user = client
    user.role = role
    assert api.get("/api/v1/evidence/relations").status_code == 200
    result["rows"] = [(1, [event()])]
    response = api.get("/api/v1/evidence/events")
    assert response.status_code == 200
    row = response.json()["items"][0]
    assert set(row) == set(evidence.EvidenceEvent.model_fields)
    assert row["match_confidence"] is None
    assert_scope(*calls[-1][:3])


def test_exact_filters_unknown_and_quoted_names_apply_after_dedup(client):
    api, calls, result, _ = client
    fields = dict(zip(evidence.RELATION_FIELDS, KEY, strict=True))
    fields.update(collector_id="collector' OR 1=1", service_name="", provider="a|b", model="x,y")
    result["rows"] = [(1, [event(**fields)])]
    response = api.get("/api/v1/evidence/events", params={**fields, "end": ANCHOR.isoformat()})
    assert response.status_code == 200
    sql, params, kwargs, _ = calls[0]
    assert_scope(sql, params, kwargs)
    for field, value in fields.items():
        assert params[field] == value and f"{field} = %({field})s" in sql
        assert sql.index("LIMIT 1 BY event_id") < sql.index(f"{field} = %({field})s")
    assert "OR 1=1" not in sql


def test_search_is_literal_and_precedes_totals_and_limit(client):
    api, calls, _, _ = client
    response = api.get("/api/v1/evidence/relations", params={"search": "a%_' OR 1=1"})
    assert response.status_code == 200
    sql, params, _, _ = calls[0]
    assert params["search"] == "a%_' OR 1=1" and "OR 1=1" not in sql
    assert "LIKE" not in sql
    for field in ("collector_id", "site_id", "service_name", "catalog_match_id", "provider", "model"):
        assert f"positionCaseInsensitiveUTF8({field}, %(search)s) > 0" in sql
        assert sql.index("LIMIT 1 BY event_id") < sql.index(f"positionCaseInsensitiveUTF8({field}")


@pytest.mark.parametrize("query", ["page=0", "page=100001", "page_size=101", "model=" + "x" * 2049,
                                 "model_provenance=guessed", "measurement_provenance=measured"])
def test_invalid_event_filters_are_rejected(client, query):
    api, calls, _, _ = client
    assert api.get("/api/v1/evidence/events?" + query).status_code == 422 and calls == []


def test_out_of_range_page_retains_total_and_empty_items(client):
    api, calls, result, _ = client
    result["rows"] = [(3, [])]
    response = api.get("/api/v1/evidence/events?page=2&page_size=3")
    assert response.status_code == 200
    assert response.json()["items"] == [] and response.json()["total"] == 3
    assert calls[0][1]["offset"] == 3 and len(calls) == 1


@pytest.mark.parametrize("path", ["relations", "events"])
@pytest.mark.parametrize("failure", [RuntimeError, TimeoutError, OverflowError])
def test_query_failures_remain_sanitized(client, path, failure):
    api, _, result, _ = client
    result["error"] = failure("secret-store-information")
    response = api.get("/api/v1/evidence/" + path)
    assert response.status_code == 503 and "secret" not in response.text


@pytest.mark.parametrize("replacement", [
    {"count": 0}, {"count": 1.5}, {"last": ANCHOR + timedelta(seconds=1)},
    {"first": ANCHOR - timedelta(hours=25)}, {"cost_usd": float("inf")},
    {"outputs": 2}, {"inputs": 0}, {"tokens": 4}, {"costs": 0},
    {"key": (*KEY[:3], "unknown-source", *KEY[4:])},
])
def test_malformed_relations_fail_closed(client, replacement):
    api, _, result, _ = client
    result["rows"] = [(1, 3, [(("instrumented", "usage"), 3)], [relation(**replacement)])]
    response = api.get("/api/v1/evidence/relations")
    assert response.status_code == 503


@pytest.mark.parametrize("rows", [
    [(1, 3, [], [relation()])], [(1, 2, [(("instrumented", "usage"), 2)], [relation()])],
    [(2, 6, [(("instrumented", "usage"), 6)], [relation(), relation()])],
    [(1, 3, [(("instrumented", "usage"), 3)], [relation(key=(*KEY[:4], "inventory", *KEY[5:]))])],
])
def test_invalid_coverage_or_ineligible_measurement_never_returns_partial_data(client, rows):
    api, _, result, _ = client
    result["rows"] = rows
    assert api.get("/api/v1/evidence/relations").status_code == 503


def test_detailed_events_keep_no_measurements_for_non_usage(client):
    api, _, result, _ = client
    result["rows"] = [(1, [event(evidence_type="observation")])]
    payload = api.get("/api/v1/evidence/events").json()
    assert all(payload["items"][0][field] is None for field in evidence.MEASUREMENT_FIELDS)


@pytest.mark.parametrize("rows", [[], [(2, [event()])], [(1, [event(timestamp=ANCHOR + timedelta(seconds=1))])]])
def test_malformed_event_page_never_leaks_partial_rows(client, rows):
    api, _, result, _ = client
    result["rows"] = rows
    assert api.get("/api/v1/evidence/events").status_code == 503


def test_event_filter_mismatch_fails_closed(client):
    api, _, result, _ = client
    result["rows"] = [(1, [event()])]
    assert api.get("/api/v1/evidence/events?provider=other").status_code == 503


def test_routes_are_in_normal_application():
    from shadai.main import app

    paths = app.openapi()["paths"]
    assert "/api/v1/evidence/relations" in paths and "/api/v1/evidence/events" in paths


@pytest.mark.parametrize("tokens", [0, 2**53 - 1, 2**53, 2**63 - 1, 2**128 - 1])
def test_token_totals_keep_exact_json_integer_or_decimal_string(client, tokens):
    api, _, result, _ = client
    result["rows"] = [(1, 3, [(("instrumented", "usage"), 3)], [relation(input_tokens=tokens)])]
    response = api.get("/api/v1/evidence/relations")
    assert response.status_code == 200
    expected = tokens if tokens <= 2**53 - 1 else str(tokens)
    assert response.json()["items"][0]["input_tokens"] == expected
    assert response.json()["items"][0]["output_tokens"] is None
    if tokens <= 2**63 - 1:
        result["rows"] = [(1, [event(input_tokens=tokens)])]
        response = api.get("/api/v1/evidence/events")
        assert response.status_code == 200
        assert response.json()["items"][0]["input_tokens"] == expected


def test_token_response_schema_describes_exact_wire_union(client):
    api, _, _, _ = client
    schemas = api.get("/openapi.json").json()["components"]["schemas"]
    for name in ("EvidenceRelation", "EvidenceEvent"):
        variants = schemas[name]["properties"]["input_tokens"]["anyOf"]
        assert {item["type"] for item in variants} == {"integer", "string", "null"}
        assert next(item for item in variants if item["type"] == "integer")["maximum"] == 2**53 - 1
        assert next(item for item in variants if item["type"] == "string")["pattern"] == r"^(?:0|[1-9][0-9]*)$"
