"""Finite parsing and the only vendor metadata eligible for durable storage."""

from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from shadai.models.event import CanonicalEvent

MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 10_000
MAX_BATCH_BYTES = 2 * 1024 * 1024
MAX_BATCH_EVENTS = 500
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
WIRE_FIELDS = (
    "event_id", "timestamp", "source_type", "collector_id", "site_id", "service_name", "evidence_type",
    "parser_version",
)


class ProjectionError(ValueError):
    """Fixed reason codes; never interpolate vendor data into diagnostics."""


def label(value, *, optional=False, maximum=255) -> str:
    if optional and value == "":
        return ""
    if (not isinstance(value, str) or not 1 <= len(value) <= maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise ProjectionError("invalid_metadata_label")
    return value


def integer(value, *, maximum: int, code="invalid_metadata_integer") -> int:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,128}", value):
        value = int(value)
    if type(value) is not int or not 0 <= value <= maximum:
        raise ProjectionError(code)
    return value


def epoch_seconds(value) -> datetime:
    seconds = integer(value, maximum=253402300799, code="invalid_epoch_seconds")
    try:
        return _EPOCH + timedelta(seconds=seconds)
    except (ValueError, OverflowError):
        raise ProjectionError("invalid_epoch_seconds") from None


def _object(pairs):
    result = {}
    if len(pairs) > 256:
        raise ProjectionError("json_field_limit")
    for key, value in pairs:
        if key in result:
            raise ProjectionError("duplicate_json_field")
        if len(key) > 128:
            raise ProjectionError("json_field_limit")
        result[key] = value
    return result


def _constant(_value):
    raise ProjectionError("invalid_json_constant")


def decode_json(body: bytes, *, max_bytes=MAX_BODY_BYTES):
    if type(max_bytes) is not int or not 1 <= max_bytes <= 64 * 1024 * 1024:
        raise ProjectionError("invalid_body_budget")
    if not isinstance(body, bytes) or len(body) > max_bytes:
        raise ProjectionError("body_limit")
    try:
        result = json.loads(body.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant)
        pending = [(result, 0)]
        nodes = 0
        while pending:
            value, depth = pending.pop()
            nodes += 1
            if depth > 16 or nodes > 300_000:
                raise ProjectionError("json_structure_limit")
            if isinstance(value, str) and len(value) > 65536:
                raise ProjectionError("json_field_limit")
            if type(value) is float and not math.isfinite(value):
                raise ProjectionError("invalid_json_constant")
            if isinstance(value, (dict, list)):
                children = value.values() if isinstance(value, dict) else value
                pending.extend((child, depth + 1) for child in children)
        return result
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        if isinstance(error, ProjectionError):
            raise
        raise ProjectionError("invalid_json") from None


def observation(*, adapter: str, origin: str, record_id: str, timestamp, app,
                source_type: str, collector_id: str, site_id: str) -> dict:
    name = json.dumps([adapter, origin, record_id], ensure_ascii=True, separators=(",", ":"))
    when = epoch_seconds(timestamp)
    event = CanonicalEvent(
        event_id=uuid5(NAMESPACE_URL, "https://open-shadow-ai/casb/" + name),
        timestamp=when, normalized_at=when, source_type=source_type,
        collector_id=label(collector_id, optional=True), site_id=label(site_id),
        service_name=label(app), evidence_type="observation", parser_version=adapter,
    )
    values = event.model_dump(mode="json")
    return {key: values[key] for key in WIRE_FIELDS}


def unique_events(records: list, project, *, max_records=MAX_RECORDS) -> list[dict]:
    if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
        raise ProjectionError("invalid_record_budget")
    if not isinstance(records, list) or len(records) > max_records:
        raise ProjectionError("invalid_record_collection")
    selected = {}
    for record in records:
        if not isinstance(record, dict):
            raise ProjectionError("invalid_record")
        event = project(record)
        key = event["event_id"]
        if key in selected and selected[key] != event:
            raise ProjectionError("conflicting_record_identity")
        selected[key] = event
    return list(selected.values())


def encode_batches(events: list[dict]) -> list[bytes]:
    batches, current = [], []
    size = len(b'{"events":[]}')
    for event in events:
        if set(event) != set(WIRE_FIELDS):
            raise ProjectionError("invalid_wire_fields")
        encoded = json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(encoded) + len(b'{"events":[]}') > MAX_BATCH_BYTES:
            raise ProjectionError("event_size_limit")
        if current and (len(current) == MAX_BATCH_EVENTS or size + len(encoded) + 1 > MAX_BATCH_BYTES):
            batches.append(b'{"events":[' + b",".join(current) + b"]}")
            current, size = [], len(b'{"events":[]}')
        size += len(encoded) + bool(current)
        current.append(encoded)
    if current:
        batches.append(b'{"events":[' + b",".join(current) + b"]}")
    return batches
