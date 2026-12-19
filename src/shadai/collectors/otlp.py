"""Official generated OTLP codecs and a single configured metadata projection."""

from __future__ import annotations

import base64
import json
import re
import zlib

from google.protobuf import json_format
from google.protobuf.message import DecodeError
from google.rpc import status_pb2
from opentelemetry.proto.collector.trace.v1 import trace_service_pb2

from shadai.collectors.otel import (
    MAX_ATTRIBUTES,
    MAX_SPANS,
    ImportResult,
    OTLPImportError,
    _invalid_constant,
    _label,
    _object,
    parse_otlp,
)

MAX_WIRE_BYTES = 8 * 1024 * 1024
JSON_TYPE = "application/json"
PROTO_TYPE = "application/x-protobuf"


def decode_body(raw: bytes, encoding: str, *, max_decoded_bytes: int) -> bytes:
    if encoding == "identity":
        if len(raw) > max_decoded_bytes:
            raise OTLPImportError("decoded_size_exceeded")
        return raw
    if encoding != "gzip":
        raise OTLPImportError("unsupported_content_encoding")
    try:
        decoder = zlib.decompressobj(31)
        decoded = decoder.decompress(raw, max_decoded_bytes + 1)
        if len(decoded) > max_decoded_bytes:
            raise OTLPImportError("decoded_size_exceeded")
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise OTLPImportError("invalid_gzip")
        return decoded
    except zlib.error:
        raise OTLPImportError("invalid_gzip") from None


def _json_ids(document: dict) -> None:
    """OTLP JSON differs from generic proto JSON: identifiers are hexadecimal."""
    try:
        resources = document.get("resourceSpans", [])
        if not isinstance(resources, list) or len(resources) > MAX_SPANS:
            raise ValueError()
        scopes = scanned = 0
        for resource in resources:
            values = resource.get("scopeSpans", [])
            if not isinstance(values, list):
                raise ValueError()
            scopes += len(values)
            if scopes > MAX_SPANS:
                raise ValueError()
            for scope in values:
                spans = scope.get("spans", [])
                if not isinstance(spans, list):
                    raise ValueError()
                scanned += len(spans)
                if scanned > MAX_SPANS:
                    raise ValueError()
                for span in spans:
                    if "kind" in span and type(span["kind"]) is not int:
                        raise ValueError()
                    if "code" in span.get("status", {}) and type(span["status"]["code"]) is not int:
                        raise ValueError()
    except (ValueError, TypeError, AttributeError, KeyError):
        raise OTLPImportError("invalid_otlp_message") from None


def _proto_json(value, descriptor, depth=0):
    """Use generated descriptors for lowerCamelCase and every trace/link byte ID."""
    if depth > 32:
        raise OTLPImportError("invalid_otlp_message")
    if not isinstance(value, dict):
        return value  # The official parser will reject the wrong message shape.
    known = {field.json_name: field for field in descriptor.fields}
    output = {}
    for name, encoded in value.items():
        field = known.get(name)
        if field is None:
            continue  # Including snake_case aliases: OTLP specifies lowerCamelCase.
        if field.message_type:
            if field.is_repeated and isinstance(encoded, list):
                encoded = [_proto_json(item, field.message_type, depth + 1) for item in encoded]
            else:
                encoded = _proto_json(encoded, field.message_type, depth + 1)
        elif name in {"traceId", "spanId", "parentSpanId"}:
            length = 32 if name == "traceId" else 16
            if encoded != "":
                if not isinstance(encoded, str) or not re.fullmatch(r"[a-fA-F0-9]{" + str(length) + "}", encoded):
                    raise OTLPImportError("invalid_otlp_message")
                encoded = base64.b64encode(bytes.fromhex(encoded)).decode()
        output[name] = encoded
    return output


def decode_request(raw: bytes, content_type: str):
    message = trace_service_pb2.ExportTraceServiceRequest()
    try:
        if len(raw) > MAX_WIRE_BYTES:
            raise ValueError()
        if content_type == JSON_TYPE:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid_constant)
            if not isinstance(value, dict):
                raise ValueError()
            _json_ids(value)
            json_format.ParseDict(_proto_json(value, message.DESCRIPTOR), message,
                                  ignore_unknown_fields=True, max_recursion_depth=32)
        elif content_type == PROTO_TYPE:
            message.ParseFromString(raw)
        else:
            raise OTLPImportError("unsupported_content_type")
        resources = len(message.resource_spans)
        scopes = spans = 0
        if resources > MAX_SPANS:
            raise ValueError()
        for resource in message.resource_spans:
            if len(resource.resource.attributes) > MAX_ATTRIBUTES:
                raise ValueError()
            scopes += len(resource.scope_spans)
            if scopes > MAX_SPANS:
                raise ValueError()
            for scope in resource.scope_spans:
                spans += len(scope.spans)
                if spans > MAX_SPANS or len(scope.scope.attributes) > MAX_ATTRIBUTES:
                    raise ValueError()
                for span in scope.spans:
                    if len(span.attributes) > MAX_ATTRIBUTES:
                        raise ValueError()
        return message
    except (DecodeError, json_format.ParseError, ValueError, UnicodeError, RecursionError, TypeError):
        raise OTLPImportError("invalid_otlp_message") from None


def project_request(raw: bytes, content_type: str, *, collector_id: str, service: str,
                    scope_name: str, scope_version: str = "") -> ImportResult:
    _label(service, optional=True)
    scope_selector(scope_name)
    scope_selector(scope_version, optional=True)
    message = decode_request(raw, content_type)
    document = json_format.MessageToDict(message, preserving_proto_field_name=False, use_integers_for_enums=True)
    selected = {}
    identities = {}
    scanned = sum(len(scope.spans) for resource in message.resource_spans for scope in resource.scope_spans)
    for resource in document.get("resourceSpans", []):
        names = [entry.get("value", {}).get("stringValue")
                 for entry in resource.get("resource", {}).get("attributes", []) if entry.get("key") == "service.name"]
        if len(names) > 1:
            raise OTLPImportError("conflicting_service_name")
        if len(names) != 1 or not names[0] or service and names[0] != service:
            continue
        name = _label(names[0])
        scopes = []
        for scope in resource.get("scopeSpans", []):
            identity = scope.get("scope", {})
            if (identity.get("name", "") != scope_name
                    or scope_version and identity.get("version", "") != scope_version):
                continue
            for span in scope.get("spans", []):
                for field in ("traceId", "spanId", "parentSpanId"):
                    if field in span:
                        span[field] = base64.b64decode(span[field], validate=True).hex()
                identity = (span.get("traceId"), span.get("spanId"))
                if identity in identities and identities[identity] != name:
                    raise OTLPImportError("conflicting_span_identity")
                identities[identity] = name
            scopes.append(scope)
        if scopes:
            selected.setdefault(name, []).append({**resource, "scopeSpans": scopes})
    # Existing input-local ancestry checks apply per selected service after partitioning.
    result = ImportResult([], service, scanned, 0, scanned)
    for resources in selected.values():
        group = parse_otlp({"resourceSpans": resources}, collector_id)
        result.events.extend(group.events)
        result.duplicate_spans += group.duplicate_spans
        result.skipped_spans -= len(group.events) + group.duplicate_spans
    return result


def scope_selector(value: str, *, optional=False) -> str:
    if not isinstance(value, str) or len(value.encode()) > 512 or (not value and not optional) or any(
            ord(c) < 32 or ord(c) == 127 for c in value):
        raise OTLPImportError("invalid_scope_selector")
    return value


def response_body(content_type: str, *, status_code: int = 200) -> bytes:
    if status_code == 200:
        message = trace_service_pb2.ExportTraceServiceResponse()
    else:
        code = {400: 3, 401: 16, 403: 7, 413: 8, 429: 8, 503: 14}.get(status_code, 13)
        message = status_pb2.Status(code=code, message="Telemetry request rejected")
    if content_type == PROTO_TYPE:
        return message.SerializeToString()
    return json_format.MessageToJson(message, indent=None).encode()
