"""Synthetic Cloud NSS Web records; no vendor tenant or credential discovery."""

import json

import pytest

from shadai.collectors.casb.projection import WIRE_FIELDS, ProjectionError
from shadai.collectors.casb.zscaler import parse_zscaler_web, zscaler_web_batches
from shadai.models.event import CanonicalEvent


def record(**changes):
    return {"recordid": "18446744073709551615", "epochtime": 1770000000, "appname": "Example AI",
            "activity": "upload", "appclass": "AI", "prompt_req": "PROMPT_CANARY", "url": "URL_CANARY",
            "user": "USER_CANARY", "object": "OBJECT_CANARY", **changes}


def parse(records, **kwargs):
    return parse_zscaler_web(json.dumps(records).encode(), feed="synthetic-web-feed", **kwargs)


def test_allowlisted_truthful_observation_and_exact_large_id():
    [event] = parse([record()], collector_id="collector", site_id="site")
    assert event["event_id"] == "c7f01e33-a9a5-5022-99e0-b45c420b07fd"
    assert set(event) == set(WIRE_FIELDS)
    canonical = CanonicalEvent.model_validate(event)
    assert canonical.source_type == "proxy" and canonical.evidence_type == "observation"
    assert canonical.service_name == "Example AI" and canonical.timestamp.isoformat() == "2026-02-02T02:40:00+00:00"
    assert not canonical.domain and not canonical.model and not canonical.provider
    assert canonical.input_tokens is None and canonical.bytes_in == 0 and not canonical.raw_ref
    encoded = zscaler_web_batches(json.dumps([record()]).encode(), feed="synthetic-web-feed")
    assert encoded == zscaler_web_batches(json.dumps([record()]).encode(), feed="synthetic-web-feed")
    assert all(value not in encoded[0] for value in (b"CANARY", b"18446744073709551615", b"activity"))
    assert parse([record(recordid=18446744073709551615)])[0]["event_id"] == parse([record()])[0]["event_id"]
    assert parse([record(recordid="18446744073709551616")])[0]["event_id"] != event["event_id"]


@pytest.mark.parametrize("identity", [True, False, 1.0, -1, "-1", "1.0", "1e3", "", "0" * 129, None])
def test_invalid_record_ids_fail_entire_batch(identity):
    with pytest.raises(ProjectionError, match="invalid_record_identity"):
        parse([record(), record(recordid=identity)])


@pytest.mark.parametrize("timestamp", [True, False, 1770000000000, 1.5, "1.5", -1, 253402300800, None])
def test_explicit_epoch_seconds_rejects_bools_milliseconds_overflow(timestamp):
    with pytest.raises(ProjectionError, match="invalid_epoch_seconds"):
        parse([record(epochtime=timestamp)])


def test_stable_ids_across_batch_order_feed_retries_and_duplicates():
    first, second = record(recordid=1), record(recordid=2)
    assert parse([first, second]) == list(reversed(parse([second, first])))
    assert parse([first, first]) == parse([first])
    with pytest.raises(ProjectionError, match="conflicting_record_identity"):
        parse([first, record(recordid=1, appname="Other app")])
    body = json.dumps([first]).encode()
    assert parse([first])[0]["event_id"] != parse_zscaler_web(body, feed="other-feed")[0]["event_id"]
    assert parse([record(recordid="001")])[0]["event_id"] != parse([first])[0]["event_id"]


def test_full_validation_precedes_projection_delivery_and_chunks_500():
    rows = [record(recordid=n) for n in range(1001)]
    batches = zscaler_web_batches(json.dumps(rows).encode(), feed="synthetic-web-feed")
    assert [len(json.loads(batch)["events"]) for batch in batches] == [500, 500, 1]
    rows[-1]["epochtime"] = True
    with pytest.raises(ProjectionError):
        zscaler_web_batches(json.dumps(rows).encode(), feed="synthetic-web-feed")


@pytest.mark.parametrize("body", [b"{}", b"[]", b"[null]", b"not json", b'[{"recordid":1,"recordid":2}]',
                                  b'[{"x":NaN}]', b"[" * 50 + b"]" * 50])
def test_malformed_and_empty_batches_are_never_success(body):
    with pytest.raises(ProjectionError):
        parse_zscaler_web(body, feed="synthetic")


def test_caps_and_no_accidental_saasschema_support():
    with pytest.raises(ProjectionError, match="body_limit"):
        parse_zscaler_web(b" " * 11, feed="synthetic", max_bytes=10)
    with pytest.raises(ProjectionError, match="invalid_record_collection"):
        parse([record(), record(recordid=2)], max_records=1)
    with pytest.raises(ProjectionError, match="json_field_limit"):
        parse([record(prompt_req="x" * 65537)])
    with pytest.raises(ProjectionError, match="invalid_record_identity"):
        parse([{"activity": "chat", "count": 100, "appname": "Example AI"}])
    with pytest.raises(ProjectionError, match="unsupported_web_format"):
        parse([record()], format="ndjson")
    with pytest.raises(ProjectionError, match="invalid_json_constant"):
        parse_zscaler_web(b'[{"recordid":1,"other":1e999}]', feed="synthetic")
