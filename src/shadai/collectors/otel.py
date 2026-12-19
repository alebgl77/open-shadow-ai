"""Import bounded OTLP/JSON inference metadata through enrolled HTTP ingestion."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from shadai.collectors.network import (
    MAX_BATCH_BYTES,
    MAX_BATCH_EVENTS,
    DeliveryError,
    DurableEventTransport,
    EventTransport,
    read_api_key,
)
from shadai.models.event import CanonicalEvent, network_hostname
from shadai.utils.delivery_spool import DurableSpool, SpoolError, default_spool_dir

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_SPANS = 10_000
MAX_ATTRIBUTES = 1024
MAX_TOKENS = 2**63 - 1
OPERATIONS = frozenset({"chat", "text_completion", "embeddings", "generate_content"})
TEXT_ATTRIBUTES = frozenset({
    "gen_ai.operation.name", "gen_ai.provider.name", "gen_ai.system",
    "gen_ai.request.model", "gen_ai.response.model", "server.address",
})
TOKEN_ATTRIBUTES = frozenset({"gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"})
WIRE_FIELDS = (
    "event_id", "timestamp", "source_type", "collector_id", "service_name", "domain", "evidence_type",
    "provider", "model", "model_provenance", "measurement_provenance", "input_tokens", "output_tokens",
    "parser_version",
)
_LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,254}\Z")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class OTLPImportError(ValueError):
    """Finite diagnostics never include raw telemetry or attribute values."""


@dataclass
class ImportResult:
    events: list[CanonicalEvent]
    service: str
    scanned_spans: int
    duplicate_spans: int
    skipped_spans: int


def _label(value, *, optional=False) -> str:
    if optional and value == "":
        return ""
    if not isinstance(value, str) or not _LABEL.fullmatch(value) or "://" in value:
        raise OTLPImportError("invalid_metadata_label")
    return value


def _integer(value, *, maximum: int, positive=False) -> int:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        value = int(value)
    if type(value) is not int or not (1 if positive else 0) <= value <= maximum:
        raise OTLPImportError("invalid_metadata_integer")
    return value


def _attributes(value, wanted: frozenset[str]) -> dict:
    if not isinstance(value, list) or len(value) > MAX_ATTRIBUTES:
        raise OTLPImportError("invalid_attribute_collection")
    selected = {}
    for attribute in value:
        if not isinstance(attribute, dict) or not isinstance(attribute.get("key"), str):
            raise OTLPImportError("invalid_attribute_collection")
        key = attribute["key"]
        if key not in wanted:
            continue
        encoded = attribute.get("value")
        expected = "intValue" if key in TOKEN_ATTRIBUTES else "stringValue"
        if key in selected or not isinstance(encoded, dict) or set(encoded) != {expected}:
            raise OTLPImportError("invalid_selected_attribute")
        if expected == "stringValue" and not isinstance(encoded[expected], str):
            raise OTLPImportError("invalid_selected_attribute")
        value = encoded[expected]
        selected[key] = _integer(value, maximum=MAX_TOKENS) if key in TOKEN_ATTRIBUTES else value
    return selected


def _hex(value, length: int, *, optional=False) -> str:
    if optional and value in (None, ""):
        return ""
    if not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{" + str(length) + "}", value):
        raise OTLPImportError("invalid_span_identity")
    if int(value, 16) == 0:
        raise OTLPImportError("invalid_span_identity")
    return value.lower()


def _collection(value, name: str) -> list:
    if not isinstance(value, dict) or not isinstance(value.get(name, []), list):
        raise OTLPImportError("invalid_otlp_envelope")
    return value.get(name, [])


def metadata(event: CanonicalEvent) -> dict:
    """The only payload eligible for durable retention or HTTP delivery."""
    values = event.model_dump(mode="json")
    return {key: values[key] for key in WIRE_FIELDS}


def parse_otlp(document: dict, collector_id: str, *, service: str | None = None) -> ImportResult:
    """Validate the entire input before delivery; select exactly one service layer."""
    if not isinstance(document, dict) or "resourceSpans" not in document:
        raise OTLPImportError("invalid_otlp_envelope")
    if not isinstance(collector_id, str) or not 1 <= len(collector_id) <= 255 or any(
        ord(char) < 32 or ord(char) == 127 for char in collector_id
    ):
        raise OTLPImportError("invalid_collector_id")
    if service is not None:
        service = _label(service)
    candidates = {}
    parents = {}
    scanned = duplicates = skipped = 0
    wanted = TEXT_ATTRIBUTES | TOKEN_ATTRIBUTES
    for resource in _collection(document, "resourceSpans"):
        if not isinstance(resource, dict) or not isinstance(resource.get("resource", {}), dict):
            raise OTLPImportError("invalid_otlp_envelope")
        resource_values = _attributes(resource.get("resource", {}).get("attributes", []), frozenset({"service.name"}))
        for scope in _collection(resource, "scopeSpans"):
            for span in _collection(scope, "spans"):
                scanned += 1
                if scanned > MAX_SPANS:
                    raise OTLPImportError("span_limit_exceeded")
                if not isinstance(span, dict):
                    raise OTLPImportError("invalid_otlp_envelope")
                trace_id = _hex(span.get("traceId"), 32)
                span_id = _hex(span.get("spanId"), 16)
                parent = _hex(span.get("parentSpanId"), 16, optional=True)
                identity = (trace_id, span_id)
                if identity in parents and parents[identity] != parent:
                    raise OTLPImportError("conflicting_span_identity")
                parents[identity] = parent
                attributes = _attributes(span.get("attributes", []), wanted)
                operation = attributes.get("gen_ai.operation.name")
                client = type(span.get("kind")) is int and span["kind"] == 3 or span.get("kind") == "SPAN_KIND_CLIENT"
                if not client or operation not in OPERATIONS:
                    skipped += 1
                    continue
                service_name = _label(resource_values.get("service.name"))
                modern = attributes.get("gen_ai.provider.name")
                legacy = attributes.get("gen_ai.system")
                if modern is not None and legacy is not None and modern != legacy:
                    raise OTLPImportError("conflicting_provider_attributes")
                provider = _label(modern if modern is not None else legacy)
                model = _label(attributes.get("gen_ai.response.model", attributes.get("gen_ai.request.model", "")),
                               optional=True)
                start = _integer(span.get("startTimeUnixNano"), maximum=2**64 - 1, positive=True)
                end = _integer(span.get("endTimeUnixNano"), maximum=2**64 - 1, positive=True)
                if end < start:
                    raise OTLPImportError("invalid_span_time_order")
                timestamp = _EPOCH + timedelta(microseconds=end // 1000)
                input_tokens = attributes.get("gen_ai.usage.input_tokens")
                output_tokens = attributes.get("gen_ai.usage.output_tokens")
                address = attributes.get("server.address", "")
                if not isinstance(address, str):
                    raise OTLPImportError("invalid_server_address_type")
                try:
                    domain = network_hostname(address)
                except ValueError:
                    domain = ""
                event = CanonicalEvent(
                    event_id=uuid5(NAMESPACE_URL, f"https://open-shadow-ai/otlp/{trace_id}/{span_id}"),
                    timestamp=timestamp, normalized_at=timestamp, tenant_id="", collector_id=collector_id,
                    source_type="instrumented", service_name=service_name, domain=domain, evidence_type="usage",
                    provider=provider, model=model, model_provenance="reported" if model else "unknown",
                    measurement_provenance="reported" if input_tokens is not None or output_tokens is not None
                    else "unknown", input_tokens=input_tokens, output_tokens=output_tokens,
                    parser_version="otlp-json-inference-v1",
                )
                record = (event, parent, operation, start, end)
                if identity in candidates:
                    if candidates[identity] != record:
                        raise OTLPImportError("conflicting_span_identity")
                    duplicates += 1
                candidates[identity] = record
    services = {event.service_name for event, *_ in candidates.values()}
    if service is None and len(services) > 1:
        raise OTLPImportError("service_selector_required")
    selected_service = service or next(iter(services), "")
    selected = {
        identity: record for identity, record in candidates.items() if record[0].service_name == selected_service
    }
    if service is not None and not selected:
        raise OTLPImportError("service_not_observed")
    for trace_id, span_id in selected:
        current = parents.get((trace_id, span_id), "")
        visited = {span_id}
        while current:
            if current in visited or len(visited) > MAX_SPANS:
                raise OTLPImportError("cyclic_span_ancestry")
            if (trace_id, current) in selected:
                raise OTLPImportError("overlapping_inference_spans")
            visited.add(current)
            current = parents.get((trace_id, current), "")
    return ImportResult([record[0] for record in selected.values()], selected_service, scanned, duplicates, skipped)


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise OTLPImportError("duplicate_json_field")
        result[key] = value
    return result


def _invalid_constant(_value):
    raise OTLPImportError("invalid_json_constant")


def _decode_document(text: str) -> dict:
    try:
        return json.loads(text, object_pairs_hook=_object, parse_constant=_invalid_constant)
    except json.JSONDecodeError:
        # The Collector file exporter writes one complete OTLP request per line.
        # Validate all frames before returning any events to the delivery path.
        resources = []
        lines = [line for line in text.splitlines() if line.strip()]
        if not lines or len(lines) > MAX_SPANS:
            raise OTLPImportError("invalid_otlp_json_lines") from None
        for line in lines:
            frame = json.loads(line, object_pairs_hook=_object, parse_constant=_invalid_constant)
            if not isinstance(frame, dict) or "resourceSpans" not in frame:
                raise OTLPImportError("invalid_otlp_json_lines")
            resources.extend(_collection(frame, "resourceSpans"))
        return {"resourceSpans": resources}


def read_otlp(path: str) -> dict:
    """A regular UTF-8 JSON file, bounded before and during the read."""
    try:
        info = Path(path).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES
                or getattr(info, "st_file_attributes", 0) & 0x400):
            raise OTLPImportError("input_file_bounds")
        with Path(path).open("rb") as source:
            opened = os.fstat(source.fileno())
            if (info.st_ino, info.st_dev) != (opened.st_ino, opened.st_dev) or not stat.S_ISREG(opened.st_mode):
                raise OTLPImportError("input_file_changed")
            raw = source.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise OTLPImportError("input_file_bounds")
        return _decode_document(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise OTLPImportError("invalid_input_file") from None


def encode_batches(events: list[CanonicalEvent], *, site_id: str | None = None) -> list[bytes]:
    batches, current = [], []
    size = len(b'{"events":[]}')
    for event in events:
        value = metadata(event)
        if site_id is not None:
            value["site_id"] = site_id
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) + len(b'{"events":[]}') > MAX_BATCH_BYTES:
            raise OTLPImportError("event_size_exceeded")
        if current and (len(current) == MAX_BATCH_EVENTS or size + len(encoded) + 1 > MAX_BATCH_BYTES):
            batches.append(b'{"events":[' + b",".join(current) + b"]}")
            current, size = [], len(b'{"events":[]}')
        size += len(encoded) + bool(current)
        current.append(encoded)
    if current:
        batches.append(b'{"events":[' + b",".join(current) + b"]}")
    return batches


def argument_parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", help="Bounded OTLP/JSON trace export")
    source.add_argument("--replay", action="store_true", help="Replay retained metadata only")
    parser.add_argument("--collector-id", required=True)
    parser.add_argument("--service", help="One service.name instrumentation layer; required for mixed services")
    parser.add_argument("--dry-run", action="store_true",
                        help="Validate and print counts only, without credentials or HTTP")
    parser.add_argument("--api-url", default=os.environ.get("SHADAI_API_URL", "https://localhost:8443"))
    parser.add_argument("--api-key-file")
    parser.add_argument("--ca-file")
    parser.add_argument("--allow-http-loopback", action="store_true")
    parser.add_argument("--spool-dir")
    parser.add_argument("--spool-max-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--spool-max-batches", type=int, default=2048)
    parser.add_argument("--spool-ttl-seconds", type=int, default=7 * 86400)
    return parser


def main(argv=None) -> int:
    args = argument_parser().parse_args(argv)
    wire = spool = None
    try:
        if args.dry_run and args.replay:
            raise OTLPImportError("dry_run_requires_file")
        result = parse_otlp(read_otlp(args.file), args.collector_id, service=args.service) if args.file else None
        batches = encode_batches(result.events) if result else []
        if args.dry_run:
            print(json.dumps({"scanned_spans": result.scanned_spans, "selected_events": len(result.events),
                              "duplicate_spans": result.duplicate_spans, "skipped_spans": result.skipped_spans}))
            return 0
        wire = EventTransport(args.api_url, read_api_key(args.api_key_file), ca_file=args.ca_file,
                              allow_http_loopback=args.allow_http_loopback, retries=0,
                              key_loader=lambda: read_api_key(args.api_key_file), source_type="instrumented",
                              require_scoped=True)
        if not wire.discover_binding(args.collector_id) or wire.ingestion_max_age_days is None:
            raise OTLPImportError("instrumented_binding_unavailable")
        if result:
            now = datetime.now(UTC)
            if any(event.timestamp > now + timedelta(minutes=5)
                   or event.timestamp < now - timedelta(days=wire.ingestion_max_age_days) for event in result.events):
                raise OTLPImportError("events_outside_ingestion_window")
        component = "otel-" + hashlib.sha256(args.collector_id.encode()).hexdigest()[:24]
        spool = DurableSpool(args.spool_dir or default_spool_dir(component), max_bytes=args.spool_max_bytes,
                             max_batches=args.spool_max_batches, ttl_seconds=args.spool_ttl_seconds)
        delivery = DurableEventTransport(wire, spool)
        wire._persist_verified_binding()
        for batch in batches:
            delivery.send(batch)
        delivery.drain(limit=args.spool_max_batches)
        stats = spool.stats()
        print(json.dumps({"selected_events": len(result.events) if result else 0,
                          "pending_batches": stats["pending"], "pending_events": stats["queued_events"],
                          "quarantined_batches": stats["quarantine"]}))
        if stats["batches"]:
            print("delivery_pending; replay retained metadata with the same collector", file=sys.stderr)
            return 1
        return 0
    except OTLPImportError as exc:
        print("otel_import_rejected: " + str(exc), file=sys.stderr)
        return 1
    except (DeliveryError, SpoolError):
        print("otel_delivery_unavailable; check enrollment and retained metadata queue", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        print("otel_import_failed; check input and private collector configuration", file=sys.stderr)
        return 1
    finally:
        if wire:
            wire.close()
        if spool:
            spool.close()


if __name__ == "__main__":
    raise SystemExit(main())
