"""Private Linux HTTP subprocess. Raw vendor responses never leave this process."""

from __future__ import annotations

import ctypes
import os
import signal
import sys


def arm_parent_death(expected_parent: int) -> bool:
    if not sys.platform.startswith("linux") or type(expected_parent) is not int or expected_parent < 1:
        return False
    try:
        import resource

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        libc.prctl.restype = ctypes.c_int
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:  # Linux PR_SET_PDEATHSIG
            return False
        if os.getppid() != expected_parent:
            return False
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return True
    except (OSError, ValueError, AttributeError):
        return False


def _read_exact(source, count):
    result = bytearray()
    while len(result) < count:
        chunk = source.read(min(65536, count - len(result)))
        if not chunk:
            raise ValueError()
        result.extend(chunk)
    return bytes(result)


def _read_request():
    import struct

    from shadai.utils.bounded_http import MAGIC, MAX_BODY, MAX_CONTROL, OPS, strict_json

    source = sys.stdin.buffer
    if _read_exact(source, len(MAGIC)) != MAGIC:
        raise ValueError()
    length = struct.unpack("!I", _read_exact(source, 4))[0]
    if not 0 < length <= MAX_CONTROL:
        raise ValueError()
    control = strict_json(_read_exact(source, length).decode("utf-8"))
    length = struct.unpack("!I", _read_exact(source, 4))[0]
    if length > MAX_BODY:
        raise ValueError()
    body = _read_exact(source, length)
    if source.read(1) or not isinstance(control, dict) or control.get("op") not in OPS:
        raise ValueError()
    return control, body


def _error(code, *, status=None, retryable=True, delay=0):
    return {"kind": "error", "code": code, "status": status, "retryable": retryable, "delay": delay}, []


def _text(value, maximum=4096, *, optional=False):
    if not isinstance(value, str) or not optional and not value or len(value.encode()) > maximum or any(
            ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError()
    return value


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError()
    return value


def _response_bytes(response, maximum):
    import re
    import zlib

    if sum(len(k) + len(v) for k, v in response.headers.raw) > 32768:
        raise ValueError()
    length = response.headers.get("content-length")
    if length is not None and (not re.fullmatch(r"[0-9]{1,10}", length) or int(length) > maximum):
        raise ValueError()
    encoding = response.headers.get("content-encoding", "identity").lower()
    if encoding not in {"identity", "gzip"}:
        raise ValueError()
    decoder = zlib.decompressobj(31) if encoding == "gzip" else None
    result, wire = bytearray(), 0
    for chunk in response.iter_raw():
        wire += len(chunk)
        if wire > maximum:
            raise ValueError()
        part = decoder.decompress(chunk, maximum - len(result) + 1) if decoder else chunk
        if len(result) + len(part) > maximum or decoder and decoder.unconsumed_tail:
            raise ValueError()
        result.extend(part)
    if length is not None and wire != int(length):
        raise ValueError()
    if decoder and (not decoder.eof or decoder.unused_data or decoder.unconsumed_tail):
        raise ValueError()
    return bytes(result)


def _http_client(context):
    import httpx

    return httpx.Client(verify=context, trust_env=False, follow_redirects=False, http2=False,
                        timeout=5, limits=httpx.Limits(max_connections=1, max_keepalive_connections=0))


def _execute(control, body):
    import ssl

    import httpx

    from shadai.collectors.network import ingest_endpoint
    from shadai.utils.bounded_http import strict_json

    operation = control["op"]
    common = {"op", "url", "key", "collector_id", "source_type", "ca_file", "allow_http_loopback"}
    if operation in {"MANAGED_CONFIG", "MANAGED_ACK"}:
        expected = common if operation == "MANAGED_CONFIG" else common | {"tenant_id", "event_count"}
        if set(control) != expected or type(control["allow_http_loopback"]) is not bool:
            raise ValueError()
        endpoint = ingest_endpoint(_text(control["url"], 1024), control["allow_http_loopback"])
        key, collector = _text(control["key"]), _text(control["collector_id"], 255)
        if control["source_type"] not in {"instrumented", "casb", "proxy"}:
            raise ValueError()
        url = endpoint.removesuffix("/api/v1/ingest/events") + "/api/v1/agent/config"
        headers = {"X-API-Key": key, "Accept-Encoding": "identity"}
        method, params, maximum = "GET", None, 8192
        if operation == "MANAGED_ACK":
            from shadai.utils.continuous_delivery import _event_count

            count = _integer(control["event_count"], 1, 500)
            tenant = _text(control["tenant_id"], 255)
            if _event_count(body) != count:
                raise ValueError()
            method, url = "POST", endpoint
            headers["Content-Type"] = "application/json"
        elif body:
            raise ValueError()
    else:
        from shadai.collectors.casb.netskope import _INDEX, ENDPOINT, origin_url

        expected = {"op", "origin", "token", "operation", "index", "collector_id", "site_id", "max_bytes",
                    "max_records", "ca_file"}
        if set(control) != expected or body:
            raise ValueError()
        origin = origin_url(control["origin"])
        import re

        if not (control["operation"] in {"next", "resend"} or re.fullmatch(r"[0-9]{1,12}", control["operation"])):
            raise ValueError()
        if not isinstance(control["index"], str) or not _INDEX.fullmatch(control["index"]):
            raise ValueError()
        _text(control["collector_id"], 255)
        _text(control["site_id"], 255)
        maximum = _integer(control["max_bytes"], 1024, 64 * 1024 * 1024)
        _integer(control["max_records"], 1, 10000)
        token = _text(control["token"])
        if any(ord(c) < 33 or ord(c) > 126 for c in token):
            raise ValueError()
        url, method = origin + ENDPOINT, "GET"
        params = {"operation": control["operation"], "index": control["index"]}
        headers = {"Netskope-API-Token": token, "Accept-Encoding": "identity"}
    ca_file = control["ca_file"]
    if ca_file is not None:
        _text(ca_file, 1024)
    context = ssl.create_default_context(cafile=ca_file)
    try:
        with _http_client(context) as client:
            with client.stream(method, url, params=params, headers=headers,
                               content=body if method == "POST" else None, follow_redirects=False) as response:
                status = response.status_code
                if sum(len(k) + len(v) for k, v in response.headers.raw) > 32768:
                    raise ValueError()
                if status != (202 if operation == "MANAGED_ACK" else 200):
                    delay = 0
                    if operation == "NETSKOPE_PAGE":
                        from shadai.collectors.casb.netskope import retry_delay

                        delay = retry_delay(response.headers)
                    return _error("http_status", status=status, retryable=status in {401, 403, 408, 429}
                                  or 500 <= status <= 599, delay=delay)
                if operation != "NETSKOPE_PAGE" and response.headers.get(
                        "content-encoding", "identity").strip().lower() != "identity":
                    raise ValueError()
                raw = _response_bytes(response, maximum)
        # Client and response have both closed before any result is emitted.
        if operation == "MANAGED_CONFIG":
            value = strict_json(raw.decode("utf-8"))
            age = _integer(value.get("ingestion_max_age_days"), 1, 365)
            tenant = _text(value.get("tenant_id"), 255)
            scopes = value.get("allowed_source_types")
            if (value.get("legacy") is not False or value.get("collector_id") != collector
                    or not isinstance(scopes, list) or any(not isinstance(item, str) for item in scopes)
                    or control["source_type"] not in scopes):
                raise ValueError()
            return {"kind": "binding", "collector_id": collector, "tenant_id": tenant, "max_age_days": age}, []
        if operation == "MANAGED_ACK":
            value = strict_json(raw.decode("utf-8"))
            if type(value.get("received")) is not int or value["received"] != count or value.get("tenant_id") != tenant:
                raise ValueError()
            return {"kind": "ack"}, []
        from shadai.collectors.casb.netskope import parse_netskope_page
        from shadai.collectors.casb.projection import encode_batches

        events, wait = parse_netskope_page(raw, origin=origin, collector_id=control["collector_id"],
                                          site_id=control["site_id"], max_bytes=maximum,
                                          max_records=control["max_records"])
        batches = encode_batches(events)
        return {"kind": "page", "event_count": len(events), "batch_count": len(batches), "wait_seconds": wait}, batches
    except httpx.HTTPError:
        return _error("network_uncertain")


def _dispatch(control, body):
    try:
        return _execute(control, body)
    except Exception as error:
        if control.get("op") == "NETSKOPE_PAGE":
            from shadai.collectors.casb.projection import ProjectionError

            return _error("invalid_projection" if isinstance(error, ProjectionError) else "invalid_response",
                          retryable=False)
        # A malformed or unconfirmed core ACK/config must retain existing metadata.
        return _error("invalid_response", retryable=True)


def main():
    try:
        expected = int(sys.argv[1]) if len(sys.argv) == 2 and sys.argv[1].isascii() and sys.argv[1].isdigit() else 0
        if not arm_parent_death(expected):
            return 78
    except Exception:
        return 78
    # No operation imports, input, credentials or network occur before parent-death protection.
    from shadai.utils.bounded_http import encode_result

    try:
        control, body = _read_request()
        result, frames = _dispatch(control, body)
    except Exception:
        result, frames = _error("invalid_request", retryable=False)
    try:
        parts = encode_result(result, frames)
        for part in parts:
            sys.stdout.buffer.write(part)
        sys.stdout.buffer.flush()
        return 0
    except Exception:
        return 79


if __name__ == "__main__":
    raise SystemExit(main())
