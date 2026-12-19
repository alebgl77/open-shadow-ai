"""Generated OTLP codecs and metadata-only service/scope projection."""

import copy
import gzip
import json
from datetime import UTC, datetime

import pytest
from opentelemetry.proto.collector.trace.v1 import trace_service_pb2

from shadai.collectors import otlp
from shadai.collectors.otel import OTLPImportError, encode_batches


def document(service="app", scope="selected.scope", span="0000000000000001"):
    now = str(int(datetime.now(UTC).timestamp() * 1_000_000_000))
    return {"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": service}},
        {"key": "user.id", "value": {"stringValue": "PRIVATE-SECRET"}}]},
        "scopeSpans": [{"scope": {"name": scope}, "spans": [{
            "traceId": "ABCDEF1234567890ABCDEF1234567890", "spanId": span,
            "kind": 3, "startTimeUnixNano": now, "endTimeUnixNano": now, "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "gen_ai.provider.name", "value": {"stringValue": "openai"}},
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "0"}},
                {"key": "gen_ai.input.messages", "value": {"stringValue": "PRIVATE-SECRET"}},
            ]}]}]}]}


def project(value, content_type=otlp.JSON_TYPE, service=""):
    raw = json.dumps(value).encode() if isinstance(value, dict) else value
    return otlp.project_request(raw, content_type, collector_id="collector", service=service,
                                scope_name="selected.scope")


def test_json_proto_uppercase_identity_privacy_and_large_integer():
    value = document()
    value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"].append(
        {"key": "gen_ai.usage.output_tokens", "value": {"intValue": str(2**63 - 1)}})
    first = project(value)
    message = otlp.decode_request(json.dumps(value).encode(), otlp.JSON_TYPE)
    assert isinstance(message, trace_service_pb2.ExportTraceServiceRequest)
    second = project(message.SerializeToString(), otlp.PROTO_TYPE)
    assert first.events == second.events
    assert first.events[0].output_tokens == 2**63 - 1
    body = encode_batches(first.events)[0]
    assert b"PRIVATE-SECRET" not in body and b"gen_ai.input.messages" not in body
    assert first.events[0].input_tokens == 0


def test_multiple_services_one_scope_and_input_local_nested_guard():
    value = document()
    value["resourceSpans"].extend(document("second", span="0000000000000002")["resourceSpans"])
    assert {event.service_name for event in project(value).events} == {"app", "second"}
    assert [event.service_name for event in project(value, service="app").events] == ["app"]
    value["resourceSpans"][1]["scopeSpans"][0]["spans"][0]["spanId"] = "0000000000000001"
    with pytest.raises(OTLPImportError, match="conflicting_span_identity"):
        project(value)


def test_missing_service_nonselected_scope_empty_nonai_and_unknown_fields():
    assert project({}).events == []
    assert project(document(scope="other")).events == []
    assert project(document(service="")).events == []
    value = document()
    value["unknownField"] = {"secret": "PRIVATE-SECRET"}
    value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["kind"] = 1
    assert project(value).events == []
    value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["kind"] = 3
    assert len(project(value).events) == 1


@pytest.mark.parametrize("mutate", ["base64", "string-enum", "bool-integer", "bad-proto"])
def test_bad_otlp_is_permanent_and_sanitized(mutate):
    value = document()
    span = value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    if mutate == "base64":
        span["traceId"] = "AAAAAAAAAAAAAAAAAAAAAA=="
    elif mutate == "string-enum":
        span["kind"] = "SPAN_KIND_CLIENT"
    elif mutate == "bool-integer":
        span["startTimeUnixNano"] = True
    with pytest.raises(OTLPImportError) as error:
        project(b"\xff" if mutate == "bad-proto" else value,
                otlp.PROTO_TYPE if mutate == "bad-proto" else otlp.JSON_TYPE)
    assert "PRIVATE-SECRET" not in str(error.value)


@pytest.mark.parametrize("kind", ["valid", "truncated", "trailing", "bomb"])
def test_gzip_is_exactly_one_bounded_complete_stream(kind):
    body = gzip.compress(b"metadata")
    if kind == "truncated":
        body = body[:-1]
    elif kind == "trailing":
        body += b"extra"
    elif kind == "bomb":
        body = gzip.compress(b"x" * 10000)
    if kind == "valid":
        assert otlp.decode_body(body, "gzip", max_decoded_bytes=20) == b"metadata"
    else:
        with pytest.raises(OTLPImportError):
            otlp.decode_body(body, "gzip", max_decoded_bytes=20)


def test_duplicate_ancestry_across_resource_blocks_of_same_service_is_not_bypassed():
    value = document()
    second = copy.deepcopy(value["resourceSpans"][0])
    second["scopeSpans"][0]["spans"][0]["spanId"] = "0000000000000002"
    second["scopeSpans"][0]["spans"][0]["parentSpanId"] = "0000000000000001"
    value["resourceSpans"].append(second)
    with pytest.raises(OTLPImportError, match="overlapping_inference_spans"):
        project(value)


def test_proto_unknown_fields_json_aliases_and_link_ids_follow_otlp_rules():
    value = document()
    span = value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    span["links"] = [{"traceId": "ABCDEF1234567890ABCDEF1234567890", "spanId": "0000000000000002"}]
    message = otlp.decode_request(json.dumps(value).encode(), otlp.JSON_TYPE)
    assert message.resource_spans[0].scope_spans[0].spans[0].links[0].span_id == bytes.fromhex("0000000000000002")
    # A synthetic future field100 varint is ignored by the official binary decoder.
    assert project(message.SerializeToString() + b"\xa0\x06\x01", otlp.PROTO_TYPE).events == project(value).events
    assert project({"resource_spans": value["resourceSpans"]}).events == []
    with pytest.raises(OTLPImportError):
        project(json.dumps(value).encode("utf-16"), otlp.JSON_TYPE)


def test_same_service_duplicate_metadata_ignores_irrelevant_attribute_order():
    value = document()
    duplicate = copy.deepcopy(value["resourceSpans"][0])
    duplicate["scopeSpans"][0]["spans"][0]["attributes"].reverse()
    value["resourceSpans"].append(duplicate)
    result = project(value)
    assert len(result.events) == 1 and result.duplicate_spans == 1


def test_scope_version_is_unrestricted_only_when_selector_is_omitted():
    value = document()
    value["resourceSpans"][0]["scopeSpans"][0]["scope"]["version"] = "1.2.3"
    raw = json.dumps(value).encode()
    assert len(project(value).events) == 1
    for selected, expected in (("1.2.3", 1), ("other-version", 0)):
        assert len(otlp.project_request(raw, otlp.JSON_TYPE, collector_id="collector", service="",
                                       scope_name="selected.scope", scope_version=selected).events) == expected


def test_ancestry_guard_is_per_selected_service_even_within_one_export():
    value = document()
    second = document("second", span="0000000000000002")["resourceSpans"][0]
    second["scopeSpans"][0]["spans"][0]["parentSpanId"] = "0000000000000001"
    value["resourceSpans"].append(second)
    result = project(value)
    assert {event.service_name for event in result.events} == {"app", "second"}
    assert len(result.events) == 2  # Partitioning cannot establish global request uniqueness.
