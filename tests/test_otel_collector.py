"""OTLP metadata projection, immutable span identity and scoped durable delivery."""

import copy
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from queue_fakes import admission_fake

from shadai.api import ingestion
from shadai.api.collectors import CollectorPrincipal, authenticate_collector
from shadai.collectors import network, otel

SECRET = "never-retain-prompt-token@example.invalid"


def attribute(key, value):
    return {"key": key, "value": {"intValue" if type(value) is int else "stringValue": value}}


def span(number=1, **values):
    end = int(datetime.now(UTC).timestamp()) * 1_000_000_000
    result = {
        "traceId": "1" * 32, "spanId": f"{number:016x}", "kind": 3,
        "startTimeUnixNano": str(end - 1000), "endTimeUnixNano": str(end),
        "attributes": [attribute("gen_ai.operation.name", "chat"),
                       attribute("gen_ai.provider.name", "openai"),
                       attribute("gen_ai.request.model", "requested-model"),
                       attribute("gen_ai.response.model", "returned-model"),
                       attribute("server.address", "api.openai.com"),
                       attribute("gen_ai.usage.input_tokens", 0),
                       attribute("gen_ai.usage.output_tokens", 7)],
        "events": [{"name": SECRET}], "name": SECRET,
    }
    result.update(values)
    return result


def resource(spans, service="synthetic-app"):
    return {"resource": {"attributes": [attribute("service.name", service),
                                         attribute("enduser.id", SECRET)]},
            "scopeSpans": [{"scope": {"name": SECRET}, "spans": spans}]}


def document(*spans):
    return {"resourceSpans": [resource(list(spans or [span()]))]}


def change(item, key, value, kind=None):
    item["attributes"] = [a for a in item["attributes"] if a["key"] != key]
    if value is not None:
        item["attributes"].append({"key": key, "value": {kind: value}} if kind else attribute(key, value))
    return item


def binding(**fields):
    return {"collector_id": "collector", "legacy": False, "allowed_source_types": ["instrumented"],
            "ingestion_max_age_days": 30, **fields}


def test_projection_and_reimport_identity_preserve_unknown_versus_zero():
    source = document()
    source["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"].extend([
        attribute("gen_ai.input.messages", SECRET), attribute("gen_ai.output.messages", SECRET),
        attribute("gen_ai.cost.total_cost", SECRET), attribute("user.email", SECRET),
    ])
    result = otel.parse_otlp(source, "collector")
    [event] = result.events
    assert (event.provider, event.model, event.model_provenance) == ("openai", "returned-model", "reported")
    assert (event.input_tokens, event.output_tokens, event.measurement_provenance) == (0, 7, "reported")
    assert event.source_type == "instrumented" and event.evidence_type == "usage"
    assert event.service_name == "synthetic-app" and event.domain == "api.openai.com"
    encoded = otel.metadata(event)
    assert set(encoded) == set(otel.WIRE_FIELDS)
    assert SECRET not in json.dumps(encoded)
    assert not {"tenant_id", "site_id", "catalog_match_id", "privacy_stamp", "normalized_at"} & encoded.keys()
    duplicate = otel.parse_otlp(copy.deepcopy(source), "collector").events[0]
    assert otel.metadata(duplicate) == encoded
    raw = span()
    for key in ("gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens",
                "gen_ai.request.model", "gen_ai.response.model", "server.address"):
        change(raw, key, None)
    [unmeasured] = otel.parse_otlp(document(raw), "collector").events
    assert unmeasured.input_tokens is unmeasured.output_tokens is unmeasured.cost_usd is None
    assert unmeasured.model == unmeasured.domain == ""
    assert unmeasured.model_provenance == unmeasured.measurement_provenance == "unknown"


def test_legacy_provider_is_deliberate_compatibility_and_conflicts_refuse():
    raw = change(span(kind="SPAN_KIND_CLIENT"), "gen_ai.provider.name", None)
    change(raw, "gen_ai.system", "openai")
    assert otel.parse_otlp(document(raw), "collector").events[0].provider == "openai"
    change(raw, "gen_ai.provider.name", "anthropic")
    with pytest.raises(otel.OTLPImportError, match="conflicting_provider"):
        otel.parse_otlp(document(raw), "collector")


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "https://key@host.invalid/?secret", "not a host"])
def test_only_dns_hostnames_can_supply_catalog_signal(address):
    raw = change(span(), "server.address", address)
    event = otel.parse_otlp(document(raw), "collector").events[0]
    assert event.domain == event.catalog_match_id == ""
    assert event.provider == "openai"


@pytest.mark.parametrize("operation", ["execute_tool", "invoke_agent", "unknown"])
def test_other_operations_do_not_become_usage(operation):
    raw = change(span(), "gen_ai.operation.name", operation)
    assert otel.parse_otlp(document(raw), "collector").events == []


@pytest.mark.parametrize("kind", [0, 1, 2, 4, 5, 3.0, True, None, "SPAN_KIND_SERVER"])
def test_only_explicit_client_spans_import(kind):
    assert otel.parse_otlp(document(span(kind=kind)), "collector").events == []


@pytest.mark.parametrize("value,kind", [(-1, "intValue"), (True, "intValue"), (2**63, "intValue"),
                                       (1.5, "intValue"), ("-1", "intValue"), ("1e3", "intValue"),
                                       (7, "doubleValue"), (None, "intValue")])
def test_invalid_tokens_fail_complete_input(value, kind):
    raw = change(span(2), "gen_ai.usage.input_tokens", value, kind)
    if value is None:
        raw["attributes"].append({"key": "gen_ai.usage.input_tokens", "value": {"intValue": None}})
    with pytest.raises(otel.OTLPImportError):
        otel.parse_otlp(document(span(), raw), "collector")


def test_uint64_timestamp_decimal_tokens_and_nanosecond_precision():
    raw = span(startTimeUnixNano="1790000000123456000", endTimeUnixNano="1790000000123456789")
    change(raw, "gen_ai.usage.input_tokens", str(2**63 - 1), "intValue")
    event = otel.parse_otlp(document(raw), "collector").events[0]
    assert event.timestamp.microsecond == 123456 and event.input_tokens == 2**63 - 1


@pytest.mark.parametrize("field,value", [("traceId", "0" * 32), ("traceId", "bad"), ("spanId", "0" * 16),
                                        ("parentSpanId", SECRET), ("endTimeUnixNano", True),
                                        ("endTimeUnixNano", str(2**64)), ("startTimeUnixNano", "-1"),
                                        ("endTimeUnixNano", "1")])
def test_invalid_identity_and_time_rejected(field, value):
    with pytest.raises(otel.OTLPImportError):
        otel.parse_otlp(document(span(**{field: value})), "collector")


def test_duplicate_ids_idempotent_in_file_and_across_files_with_conflicts_refused():
    item = span()
    result = otel.parse_otlp(document(item, copy.deepcopy(item)), "collector")
    assert len(result.events) == result.duplicate_spans == 1
    assert result.events[0].event_id == otel.parse_otlp(document(item), "collector").events[0].event_id
    other = change(copy.deepcopy(item), "gen_ai.usage.input_tokens", 42)
    with pytest.raises(otel.OTLPImportError, match="conflicting_span_identity"):
        otel.parse_otlp(document(item, other), "collector")
    cross = {"resourceSpans": [resource([item]), resource([copy.deepcopy(item)], "gateway")]}
    with pytest.raises(otel.OTLPImportError, match="conflicting_span_identity"):
        otel.parse_otlp(cross, "collector", service="gateway")


def test_multiple_service_layers_require_selection_and_nested_same_service_refuses():
    source = {"resourceSpans": [resource([span()]), resource([span(2, parentSpanId="0000000000000001")], "gateway")]}
    with pytest.raises(otel.OTLPImportError, match="service_selector_required"):
        otel.parse_otlp(source, "collector")
    assert len(otel.parse_otlp(source, "collector", service="gateway").events) == 1
    with pytest.raises(otel.OTLPImportError, match="service_not_observed"):
        otel.parse_otlp(source, "collector", service="absent")
    middle = span(3, kind=1, parentSpanId="0000000000000001")
    child = span(2, parentSpanId="0000000000000003")
    with pytest.raises(otel.OTLPImportError, match="overlapping_inference_spans"):
        otel.parse_otlp(document(span(), middle, child), "collector")
    assert len(otel.parse_otlp(document(span(), span(2)), "collector").events) == 2
    with pytest.raises(otel.OTLPImportError, match="cyclic_span_ancestry"):
        otel.parse_otlp(document(span(parentSpanId="0000000000000001")), "collector")


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(resourceSpans={}),
    lambda d: d["resourceSpans"][0].update(scopeSpans={}),
    lambda d: d["resourceSpans"][0]["scopeSpans"][0].update(spans=[None]),
    lambda d: d["resourceSpans"][0]["scopeSpans"][0]["spans"][0].update(attributes={}),
    lambda d: d["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"].append(
        attribute("gen_ai.provider.name", "openai")),
    lambda d: d["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"][0].update(value={"stringValue": []}),
])
def test_malformed_envelopes_and_typed_attributes_refuse(mutate):
    source = document()
    mutate(source)
    with pytest.raises(otel.OTLPImportError):
        otel.parse_otlp(source, "collector")


def test_limits_duplicate_json_and_raw_content_never_reach_cli_output(tmp_path, monkeypatch, capsys):
    path = tmp_path / "export.json"
    path.write_text(json.dumps(document()), encoding="utf-8")
    monkeypatch.setattr(otel, "EventTransport", Mock(side_effect=AssertionError("no network in dry-run")))
    assert otel.main(["--file", str(path), "--collector-id", "collector", "--dry-run"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report == {"scanned_spans": 1, "selected_events": 1, "duplicate_spans": 0, "skipped_spans": 0}
    for content in ('{"resourceSpans":[],"resourceSpans":[]}', '{"resourceSpans":[],"ignored":NaN}', SECRET):
        path.write_text(content, encoding="utf-8")
        assert otel.main(["--file", str(path), "--collector-id", "collector", "--dry-run"]) == 1
        output = capsys.readouterr()
        assert SECRET not in output.out + output.err
    monkeypatch.setattr(otel, "MAX_FILE_BYTES", 4)
    with pytest.raises(otel.OTLPImportError, match="input_file_bounds"):
        otel.read_otlp(str(path))
    monkeypatch.setattr(otel, "MAX_SPANS", 1)
    with pytest.raises(otel.OTLPImportError, match="span_limit"):
        otel.parse_otlp(document(span(), span(2)), "collector")


def test_serialized_batches_retain_only_canonical_metadata_and_bounds(monkeypatch):
    events = otel.parse_otlp(document(span(), span(2), span(3)), "collector").events
    monkeypatch.setattr(otel, "MAX_BATCH_EVENTS", 2)
    batches = otel.encode_batches(events)
    assert [len(json.loads(b)["events"]) for b in batches] == [2, 1]
    assert all(SECRET.encode() not in body and len(body) <= otel.MAX_BATCH_BYTES for body in batches)
    assert all(set(e) == set(otel.WIRE_FIELDS) for body in batches for e in json.loads(body)["events"])
    monkeypatch.setattr(otel, "MAX_BATCH_BYTES", 100)
    with pytest.raises(otel.OTLPImportError, match="event_size"):
        otel.encode_batches(events)


@pytest.mark.parametrize("config", [binding(legacy=True), binding(allowed_source_types=["network"]),
                                    binding(collector_id="other"), binding(allowed_source_types="instrumented"),
                                    binding(legacy=0), binding(allowed_source_types=[True]), None, []])
def test_scoped_instrumented_transport_refuses_legacy_wrong_source_or_malformed_binding(config):
    requests = []
    def handle(request):
        requests.append(request)
        return httpx.Response(200, json=config)
    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        wire = network.EventTransport("https://api.invalid", "k" * 32, client=client,
                                      source_type="instrumented", require_scoped=True)
        with pytest.raises(network.DeliveryError):
            wire.discover_binding("collector")
    assert len(requests) == 1 and requests[0].method == "GET"


def test_instrumented_transport_cannot_send_before_discovery_or_follow_redirects():
    requests = []
    def handle(request):
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(200, json=binding())
        return httpx.Response(307, headers={"Location": "https://elsewhere.invalid/" + SECRET})
    with httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True) as client:
        wire = network.EventTransport("https://api.invalid", "k" * 32, client=client,
                                      source_type="instrumented", require_scoped=True)
        with pytest.raises(network.DeliveryError, match="collector_binding_required"):
            wire.send(b'{"events":[]}')
        assert requests == []
        assert wire.discover_binding("collector")
        with pytest.raises(network.DeliveryError, match="delivery_http_307"):
            wire.send(b'{"events":[]}')
    assert len(requests) == 2 and requests[1].url.host == "api.invalid"


def test_serialized_import_works_with_real_scoped_ingest_and_rejects_wrong_source(monkeypatch):
    pipe = SimpleNamespace(xadd=Mock(), execute=AsyncMock())
    redis = admission_fake(SimpleNamespace(pipeline=Mock(return_value=pipe)), pipe)
    monkeypatch.setattr(ingestion, "get_redis", AsyncMock(return_value=redis))
    app = FastAPI()
    app.include_router(ingestion.router)
    app.dependency_overrides[authenticate_collector] = lambda: CollectorPrincipal(
        "collector", frozenset({"instrumented"}))
    wire = otel.encode_batches(otel.parse_otlp(document(), "collector").events)[0]
    client = TestClient(app)
    response = client.post("/api/v1/ingest/events", content=wire, headers={"Content-Type": "application/json"})
    assert response.status_code == 202, response.text
    stream, record = pipe.xadd.call_args.args
    stored = json.loads(record["data"])
    assert stream == "events:instrumented" and stored["tenant_id"] == "test-org"
    assert stored["event_id"] != json.loads(wire)["events"][0]["event_id"]
    assert stored["input_tokens"] == 0 and stored["output_tokens"] == 7
    assert SECRET not in json.dumps(stored) and stored["catalog_match_id"] == ""
    app.dependency_overrides[authenticate_collector] = lambda: CollectorPrincipal("collector", frozenset({"network"}))
    pipe.xadd.reset_mock()
    assert client.post("/api/v1/ingest/events", content=wire,
                       headers={"Content-Type": "application/json"}).status_code == 403
    pipe.xadd.assert_not_called()


def test_cli_validates_complete_input_before_opening_transport(tmp_path, monkeypatch, capsys):
    bad = change(span(2), "gen_ai.usage.output_tokens", -1)
    path = tmp_path / "export.json"
    path.write_text(json.dumps(document(span(), bad)), encoding="utf-8")
    constructor = Mock(side_effect=AssertionError("must validate before HTTP"))
    monkeypatch.setattr(otel, "EventTransport", constructor)
    assert otel.main(["--file", str(path), "--collector-id", "collector"]) == 1
    constructor.assert_not_called()
    assert SECRET not in capsys.readouterr().err


def test_json_lines_all_frames_validated_and_duplicate_spans_not_counted_twice(tmp_path):
    source = document()
    path = tmp_path / "traces.jsonl"
    path.write_text(json.dumps(source) + "\n\n" + json.dumps(source) + "\n", encoding="utf-8")
    result = otel.parse_otlp(otel.read_otlp(str(path)), "collector")
    assert len(result.events) == result.duplicate_spans == 1 and result.scanned_spans == 2
    path.write_text(json.dumps(source) + "\n" + json.dumps({"resourceLogs": []}), encoding="utf-8")
    with pytest.raises(otel.OTLPImportError):
        otel.read_otlp(str(path))


def test_cli_persists_only_metadata_and_replays_identical_batch(tmp_path, monkeypatch, capsys):
    import sqlite3

    import shadai.utils.delivery_spool as spool_module

    # Native Windows privacy/DACL behavior is covered in the existing spool suite.
    monkeypatch.setattr(spool_module, "_private_ancestors", lambda path: None)
    source = tmp_path / "traces.json"
    source.write_text(json.dumps(document()), encoding="utf-8")
    directory = tmp_path / "spool"
    posts = []
    failing = [True]
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, json=binding())
        posts.append(request.read())
        return httpx.Response(503 if failing[0] else 202)
    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        constructor = network.EventTransport
        monkeypatch.setattr(otel, "EventTransport", lambda *a, **k: constructor(*a, **k, client=client))
        args = ["--collector-id", "collector", "--api-url", "https://api.invalid", "--spool-dir", str(directory)]
        assert otel.main(["--file", str(source), *args]) == 1
        database = directory / "delivery.sqlite3"
        with sqlite3.connect(database) as db:
            [retained] = db.execute("SELECT payload FROM batches").fetchone()
            assert SECRET.encode() not in retained and json.loads(retained)["events"][0]["input_tokens"] == 0
            db.execute("UPDATE batches SET next_at=0")
        failing[0] = False
        assert otel.main(["--replay", *args]) == 0
    assert len(posts) == 2 and posts[0] == posts[1] == retained
    output = capsys.readouterr()
    assert SECRET not in output.out + output.err
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT count(*) FROM batches").fetchone()[0] == 0


def test_cli_wrong_binding_and_outside_age_never_create_spool_or_post(tmp_path, monkeypatch, capsys):
    source = tmp_path / "traces.json"
    source.write_text(json.dumps(document()), encoding="utf-8")
    directory = tmp_path / "spool"
    configured = [binding(allowed_source_types=["network"])]
    posts = []
    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, json=configured[0])
        posts.append(request)
        return httpx.Response(202)
    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        constructor = network.EventTransport
        monkeypatch.setattr(otel, "EventTransport", lambda *a, **k: constructor(*a, **k, client=client))
        args = ["--file", str(source), "--collector-id", "collector", "--api-url", "https://api.invalid",
                "--spool-dir", str(directory)]
        assert otel.main(args) == 1
        assert not directory.exists() and posts == []
        configured[0] = binding()
        source.write_text(json.dumps(document(span(startTimeUnixNano="1", endTimeUnixNano="2"))), encoding="utf-8")
        assert otel.main(args) == 1
        assert not directory.exists() and posts == []
    assert SECRET not in capsys.readouterr().err
