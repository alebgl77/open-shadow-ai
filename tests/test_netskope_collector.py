"""Real local HTTP iterator + private SQLite crash/restart tests; never a tenant."""

import gzip
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from shadai.collectors.casb.netskope import (
    ADAPTER_VERSION,
    NetskopeClient,
    NetskopeCollector,
    NetskopeError,
    ProjectedPage,
    origin_url,
    parse_netskope_page,
    read_token,
    retry_delay,
)
from shadai.collectors.casb.projection import WIRE_FIELDS, ProjectionError, encode_batches
from shadai.utils import delivery_spool
from shadai.utils.continuous_delivery import ContinuousSpool, DeliveryBinding
from shadai.utils.delivery_spool import SpoolError, SpoolFullError

ORIGIN = "https://synthetic-vendor.example.test"
TOKEN = "synthetic-token-" + "Z" * 32


@pytest.fixture(autouse=True)
def safe_test_ancestors(monkeypatch):
    # Match test_delivery_spool: sandbox temp ancestors have inherited broad ACLs.
    # Native private leaf/database checks, OS owner lock and SQLite remain real.
    # The separate native ACL smoke covers ancestor rejection without mocks.
    if os.name == "nt":
        monkeypatch.setattr(delivery_spool, "_private_ancestors", lambda _path: None)


def row(identity=1, **changes):
    return {"_id": f"{identity:024x}", "timestamp": 1770000000, "app": "Example AI", "count": 900,
            "url": "URL_CANARY", "user": "USER_CANARY", "object": "OBJECT_CANARY", "prompt": "PROMPT_CANARY",
            "client_bytes": 30, "server_bytes": 50, **changes}


def page(rows, wait=0):
    return json.dumps({"ok": 1, "result": rows, "wait_time": wait}).encode()


class LoopbackTransport(httpx.BaseTransport):
    """Explicit test-only routing; production continues to require validated HTTPS."""

    def __init__(self, port):
        self.port = port
        self.delegate = httpx.HTTPTransport(retries=0, trust_env=False)

    def handle_request(self, request):
        assert str(request.url).startswith(ORIGIN + "/")
        request.url = request.url.copy_with(scheme="http", host="127.0.0.1", port=self.port)
        return self.delegate.handle_request(request)

    def close(self):
        self.delegate.close()


class SyntheticProjectedClient:
    """Test-only real loopback HTTP simulator, outside the production worker path."""

    def __init__(self, origin, token, *, transport):
        self.origin, self.token = origin, token
        self.max_bytes = 16 * 1024 * 1024
        self.stop = threading.Event()
        self.client = httpx.Client(transport=transport, trust_env=False, timeout=5)

    def close(self):
        self.client.close()

    def fetch_projected(self, operation, index, *, collector_id, site_id, stop=None):
        if stop is not None and stop.is_set():
            raise NetskopeError("vendor_request_cancelled", retryable=True)
        try:
            response = self.client.get(self.origin + "/api/v2/events/dataexport/events/application",
                                       params={"operation": operation, "index": index},
                                       headers={"Netskope-API-Token": self.token})
        except httpx.TransportError:
            raise NetskopeError("vendor_network_uncertain", retryable=True) from None
        if response.status_code != 200:
            delay = max(int(response.headers.get("Retry-After", "0")),
                        int(response.headers.get("RateLimit-Reset", "0")))
            raise NetskopeError("vendor_http_" + str(response.status_code),
                                retryable=response.status_code == 429 or response.status_code >= 500, delay=delay)
        try:
            events, wait = parse_netskope_page(response.content, origin=self.origin, collector_id=collector_id,
                                               site_id=site_id)
        except ProjectionError:
            raise NetskopeError("vendor_protocol_rejected") from None
        return ProjectedPage(tuple(encode_batches(events)), len(events), wait)


class Iterator:
    def __init__(self, pages):
        self.pages, self.position, self.calls = pages, -1, []
        self.lose_next = False
        self.response = None


@contextmanager
def simulator(pages):
    vendor = Iterator(pages)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            assert self.headers["Netskope-API-Token"] == TOKEN
            query = parse_qs(self.path.split("?", 1)[1])
            operation, index = query["operation"][0], query["index"][0]
            vendor.calls.append((operation, index))
            if vendor.response:
                status, headers, body = vendor.response
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)
                return
            if operation == "next":
                vendor.position += 1
            elif operation != "resend":
                vendor.position = 0
            if operation == "next" and vendor.lose_next:
                vendor.lose_next = False
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            body = vendor.pages[vendor.position] if 0 <= vendor.position < len(vendor.pages) else page([])
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    client = SyntheticProjectedClient(ORIGIN, TOKEN, transport=LoopbackTransport(server.server_port))
    try:
        yield vendor, client
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def binding(**changes):
    return DeliveryBinding(target="https://backend.example.test/api/v1/ingest/events", collector_id="synthetic",
                           tenant_id="synthetic-tenant", adapter="netskope", adapter_version=ADAPTER_VERSION,
                           vendor_origin=ORIGIN, feed="application", site_id="site", **changes)


def open_spool(path, **kwargs):
    return ContinuousSpool(path, binding=binding(), **kwargs)


class Clock:
    def __init__(self):
        self.now = 1800000000

    def __call__(self):
        return self.now

    def advance(self, seconds=100):
        self.now += seconds


def collector(client, spool, clock, **kwargs):
    return NetskopeCollector(client, spool, start_epoch=1770000000, clock=clock, jitter=lambda: 0, **kwargs)


def payloads(spool):
    return [bytes(record[0]) for record in spool.db.execute("SELECT payload FROM batches ORDER BY rowid")]


def test_real_http_cursor_lost_response_restart_resends_and_privacy(tmp_path, caplog):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([row(1)]), page([row(2)])]) as (vendor, client):
        spool = open_spool(path)
        try:
            first = collector(client, spool, clock)
            assert first.step() == 1
            identity = first.state["index"]
            clock.advance()
            vendor.lose_next = True
            with pytest.raises(NetskopeError, match="vendor_network_uncertain"):
                first.step()
            assert spool.get_checkpoint()["phase"] == "pending_next"
        finally:
            spool.close()
        clock.advance()
        with open_spool(path) as restarted:
            assert collector(client, restarted, clock).step() == 1
            assert [call[0] for call in vendor.calls] == ["1770000000", "next", "resend"]
            assert {call[1] for call in vendor.calls} == {identity}
            wires = payloads(restarted)
            assert len(wires) == 2
            assert all(set(event) == set(WIRE_FIELDS) for body in wires for event in json.loads(body)["events"])
            assert all(b"CANARY" not in body and b"count" not in body and b"client_bytes" not in body for body in wires)
    assert "CANARY" not in caplog.text and TOKEN not in caplog.text
    for file in path.iterdir():
        if file.is_file():
            assert b"CANARY" not in file.read_bytes() and TOKEN.encode() not in file.read_bytes()


@pytest.mark.parametrize("stage", ["before_intent", "after_intent", "after_response", "after_projection",
                                   "after_enqueue", "after_checkpoint"])
def test_every_next_crash_window_recovers_without_skipping(tmp_path, stage):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([row(1)]), page([row(2)]), page([row(3)])]) as (vendor, client):
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            current.step()
            clock.advance()
            def kill(point):
                if point == stage:
                    raise SystemExit("synthetic_crash")
            current.after = kill
            with pytest.raises(SystemExit):
                current.step()
        clock.advance()
        with open_spool(path) as spool:
            restarted = collector(client, spool, clock)
            restarted.step()
            last = vendor.calls[-1][0]
            assert last == ("next" if stage in ("before_intent", "after_checkpoint") else "resend")
            clock.advance()
            restarted.step()
            ids = {event["event_id"] for body in payloads(spool) for event in json.loads(body)["events"]}
            expected, _ = parse_netskope_page(page([row(1), row(2)]), origin=ORIGIN, collector_id="synthetic",
                                               site_id="site")
            assert {event["event_id"] for event in expected} <= ids


def test_initial_ambiguous_request_repeats_same_epoch_and_index(tmp_path):
    clock = Clock()
    with simulator([page([row()])]) as (vendor, client):
        path = tmp_path / "private"
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            current.after = lambda stage: (_ for _ in ()).throw(SystemExit()) if stage == "after_response" else None
            with pytest.raises(SystemExit):
                current.step()
            index = current.state["index"]
        clock.advance()
        with open_spool(path) as spool:
            collector(client, spool, clock).step()
            assert vendor.calls == [("1770000000", index), ("1770000000", index)]


def test_real_process_kill_after_enqueue_and_owner_lock(tmp_path):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([row(1)]), page([row(2)])]) as (vendor, client):
        with open_spool(path) as spool:
            collector(client, spool, clock).step()
            # A second process must fail before any vendor request.
            code = (
                "import runpy,sys; from shadai.utils import delivery_spool; "
                "delivery_spool._private_ancestors=(lambda p:None) if sys.platform=='win32' "
                "else delivery_spool._private_ancestors; "
                "h=runpy.run_path('tests/test_netskope_collector.py'); "
                "h['open_spool'](sys.argv[1])"
            )
            env = {name: os.environ[name] for name in ("SystemRoot", "PATH", "TEMP", "TMP") if name in os.environ}
            env["PYTHONPATH"] = "src;agent" if os.name == "nt" else "src:agent"
            result = subprocess.run([sys.executable, "-c", code, str(path)], env=env, capture_output=True,
                                    timeout=30, check=False)
            assert result.returncode != 0 and b"spool_owner_busy" in result.stderr
            assert len(vendor.calls) == 1
        clock.advance()
        code = (
            "import runpy,sys,os; from shadai.utils import delivery_spool; "
            "delivery_spool._private_ancestors=(lambda p:None) if sys.platform=='win32' "
            "else delivery_spool._private_ancestors; "
            "h=runpy.run_path('tests/test_netskope_collector.py'); "
            "c=h['Clock'](); c.advance(); "
            "s=h['open_spool'](sys.argv[1]); "
            "v=h['SyntheticProjectedClient'](h['ORIGIN'],h['TOKEN'],"
            "transport=h['LoopbackTransport'](int(sys.argv[2]))); "
            "x=h['collector'](v,s,c); "
            "x.after=lambda stage:os._exit(77) if stage=='after_enqueue' else None; x.step()"
        )
        result = subprocess.run([sys.executable, "-c", code, str(path), str(client.client._transport.port)],
                                env=env, capture_output=True, timeout=60, check=False)
        assert result.returncode == 77, result.stderr.decode(errors="replace")
        clock.advance()
        with open_spool(path) as spool:
            assert collector(client, spool, clock).step() == 1
            assert [call[0] for call in vendor.calls] == ["1770000000", "next", "resend"]
            assert len(payloads(spool)) == 2  # immutable content digest deduplicates replayed batches


def test_partial_enqueue_and_capacity_recovery_preserve_exact_batches(tmp_path):
    clock = Clock()
    with simulator([page([row()]), page([row(n) for n in range(2, 503)])]) as (vendor, client):
        with open_spool(tmp_path / "private", max_batches=2) as spool:
            current = collector(client, spool, clock)
            current.step()
            clock.advance()
            with pytest.raises(SpoolFullError):
                current.step()
            retained = payloads(spool)
            assert len(retained) == 2 and current.state["phase"] == "pending_next"
            calls = len(vendor.calls)
            clock.advance()
            with pytest.raises(SpoolFullError):
                current.step()
            assert len(vendor.calls) == calls
            # Delivery releases space; the retained prefix may already have reached backend.
            for batch in spool.claim(limit=2):
                spool.ack(batch)
            clock.advance()
            assert current.step() == 501
            assert vendor.calls[-1][0] == "resend"
            assert payloads(spool)[0] == retained[1]
            assert current.state["phase"] == "ready"


def test_whole_page_validation_fails_closed_before_any_enqueue(tmp_path):
    clock = Clock()
    with simulator([page([row(1), row(2, timestamp=True)])]) as (vendor, client):
        with open_spool(tmp_path / "private") as spool:
            current = collector(client, spool, clock)
            with pytest.raises(NetskopeError, match="vendor_protocol_rejected"):
                current.step()
            assert not payloads(spool)
            clock.advance()
            with pytest.raises(NetskopeError, match="vendor_protocol_rejected"):
                current.step()
            assert len(vendor.calls) == 1


def test_empty_is_not_eof_wait_time_and_restart_cadence(tmp_path):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([], 300), page([row()])]) as (vendor, client):
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            assert current.step() == 0 and current.state["phase"] == "ready"
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            assert current.step() == 0 and len(vendor.calls) == 1
            clock.advance(300)
            assert current.step() == 1 and vendor.calls[-1][0] == "next"


def test_vendor_wait_survives_crash_after_projection(tmp_path):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([row()], 300)]) as (vendor, client):
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            current.after = lambda stage: (_ for _ in ()).throw(SystemExit()) if stage == "after_projection" else None
            with pytest.raises(SystemExit):
                current.step()
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            clock.advance(299)
            assert current.step() == 0 and len(vendor.calls) == 1
            clock.advance(1)
            assert current.step() == 1 and vendor.calls[-1][0] == "1770000000"


def test_429_rate_reset_backoff_survives_restart(tmp_path):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([row()])]) as (vendor, client):
        vendor.response = 429, {"Retry-After": "20", "RateLimit-Reset": "40"}, b"SECRET_RESPONSE"
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            with pytest.raises(NetskopeError, match="vendor_http_429"):
                current.step()
        with open_spool(path) as spool:
            current = collector(client, spool, clock)
            clock.advance(39)
            assert current.step() == 0 and len(vendor.calls) == 1
            vendor.response = None
            clock.advance(1)
            assert current.step() == 1
            assert vendor.calls[-1][0] == "1770000000"


def test_owned_index_and_configuration_binding_refuse_reuse(tmp_path):
    clock = Clock()
    path = tmp_path / "private"
    with simulator([page([])]) as (vendor, client):
        with open_spool(path) as spool:
            collector(client, spool, clock, index="consumer_1")
            with pytest.raises(SpoolError, match="spool_owner_busy"):
                open_spool(path)
            with pytest.raises(NetskopeError, match="cursor_index_mismatch"):
                collector(client, spool, clock, index="consumer_2")
            assert not vendor.calls
        for field, value in (("tenant_id", "wrong"), ("target", "https://wrong.test"), ("feed", "page"),
                             ("vendor_origin", "https://wrong.test"), ("collector_id", "other")):
            with pytest.raises(SpoolError, match="spool_binding_mismatch"):
                ContinuousSpool(path, binding=replace(binding(), **{field: value}))


def test_missing_corrupt_state_token_files_and_once_retry_are_explicit(tmp_path, monkeypatch):
    clock = Clock()
    monkeypatch.setenv("AGENT_API_KEY", "UNREAD_ENV_CANARY" * 4)
    with simulator([page([])]) as (vendor, client):
        with open_spool(tmp_path / "private") as spool:
            with pytest.raises(NetskopeError, match="initial_start_epoch_required"):
                NetskopeCollector(client, spool, clock=clock)
            assert not vendor.calls
            token_file = spool.directory / "synthetic-token"
            token_file.write_text(TOKEN, encoding="utf-8")
            if os.name != "nt":
                token_file.chmod(0o600)
            assert read_token(str(token_file)) == TOKEN
            with pytest.raises(NetskopeError, match="explicit_token_file_required"):
                read_token("")
            current = collector(client, spool, clock)
            vendor.response = 503, {}, b"SECRET_RESPONSE_CANARY"
            assert current.run(threading.Event(), once=True) is False
            checkpoint = spool.get_checkpoint()
            assert checkpoint["phase"] == "epoch" and checkpoint["failures"] == 1
            assert "CANARY" not in json.dumps(checkpoint)
            spool.set_checkpoint({"phase": "ready"})
            with pytest.raises(NetskopeError, match="invalid_cursor_checkpoint"):
                collector(client, spool, clock)
            assert len(vendor.calls) == 1


def test_minimum_cadence_and_delivery_during_signal_aware_wait(tmp_path):
    clock = Clock()
    with simulator([page([], 10)]) as (vendor, client):
        with open_spool(tmp_path / "private") as spool:
            current = collector(client, spool, clock)
            current.step()
            assert current.step() == 0 and len(vendor.calls) == 1
            stop = threading.Event()
            class Delivery:
                calls = 0
                def flush_once(self):
                    self.calls += 1
                    stop.set()
            delivery = Delivery()
            current.run(stop, delivery=delivery)
            assert delivery.calls == 1 and len(vendor.calls) == 1
            with pytest.raises(NetskopeError, match="invalid_request_cadence"):
                collector(client, spool, clock, cadence_seconds=0.25)


def test_concurrent_step_cannot_send_a_second_advancing_request(tmp_path):
    clock = Clock()
    with simulator([page([row()])]) as (vendor, client):
        with open_spool(tmp_path / "private") as spool:
            current = collector(client, spool, clock)
            entered, release = threading.Event(), threading.Event()
            results = []
            def pause(stage):
                if stage == "after_intent":
                    entered.set()
                    assert release.wait(30)
            current.after = pause
            worker = threading.Thread(target=lambda: results.append(current.step()))
            worker.start()
            try:
                assert entered.wait(30)
                with pytest.raises(NetskopeError, match="cursor_owner_busy"):
                    current.step()
                assert not vendor.calls
            finally:
                release.set()
                worker.join(timeout=30)
            assert not worker.is_alive() and results == [1]
            assert len(vendor.calls) == 1



def test_projection_duplicate_conflict_schema_and_no_byte_direction_inference():
    events, wait = parse_netskope_page(page([row(), row()]), origin=ORIGIN)
    assert len(events) == 1 and wait == 0
    assert "bytes_in" not in events[0] and "bytes_out" not in events[0]
    assert encode_batches(events) == encode_batches(parse_netskope_page(page([row()]), origin=ORIGIN)[0])
    with pytest.raises(ProjectionError, match="conflicting_record_identity"):
        parse_netskope_page(page([row(), row(app="Other AI")]), origin=ORIGIN)
    for document in ({"ok": True, "result": []}, {"ok": 1, "result": [], "wait_time": True},
                     {"ok": 1, "result": [row(_id="not-hex")]}, {"ok": 1, "result": [row(timestamp=1770000000000)]}):
        with pytest.raises(ProjectionError):
            parse_netskope_page(json.dumps(document).encode(), origin=ORIGIN)


@pytest.mark.parametrize("origin", ["http://synthetic.test", "https://user:pass@synthetic.test",
                                   "https://synthetic.test/path", "https://synthetic.test?token=x",
                                   "https://127.0.0.1", "https://synthetic.test:0", "https://synthetic.test:65536",
                                   "https://synthetic.test:invalid"])
def test_production_origin_does_not_allow_insecure_or_secret_urls(origin):
    with pytest.raises(NetskopeError, match="invalid_vendor_origin"):
        origin_url(origin)


def test_origin_ports_are_explicit_and_default_port_identity_is_stable():
    assert origin_url("https://Example.Test:443/") == origin_url("https://example.test")
    assert origin_url("https://localhost:49152/") == "https://localhost:49152"
    assert parse_netskope_page(page([row()]), origin="https://example.test:443")[0] == (
        parse_netskope_page(page([row()]), origin="https://example.test")[0])


def test_retry_after_http_date_is_bounded_and_reset_uses_seconds():
    assert retry_delay({"Retry-After": "Thu, 01 Jan 1970 00:01:40 GMT"}, now=80) == 20
    assert retry_delay({"Retry-After": "99999999", "RateLimit-Reset": "7"}, now=0) == 86400
    assert retry_delay({"Retry-After": "malformed", "RateLimit-Reset": "50"}, now=0) == 50


def test_projected_page_rejects_raw_results_and_cancel_starts_no_request():
    class Runner:
        calls = 0
        def request(self, *_args, **_kwargs):
            self.calls += 1
            return {"raw": "RAW_RECORD_CANARY"}
    runner, stop = Runner(), threading.Event()
    client = NetskopeClient(ORIGIN, TOKEN, runner=runner, stop=stop)
    with pytest.raises(NetskopeError, match="invalid_projected_page"):
        client.fetch_projected("next", "owned", collector_id="synthetic", site_id="site")
    stop.set()
    with pytest.raises(NetskopeError, match="vendor_request_cancelled"):
        client.fetch_projected("next", "owned", collector_id="synthetic", site_id="site")
    assert runner.calls == 1


def test_cli_unsupported_platform_fails_before_credentials_or_http(monkeypatch, capsys):
    from shadai.collectors.casb import netskope

    monkeypatch.setattr(netskope.sys, "platform", "win32")
    def forbidden_read(_path):
        raise AssertionError("unsupported runtime read credentials")
    monkeypatch.setattr(netskope, "read_token", forbidden_read)
    assert netskope.main(["--vendor-origin", ORIGIN, "--token-file", "must-not-open",
                          "--api-url", "https://backend.example.test", "--api-key-file", "must-not-open",
                          "--collector-id", "synthetic", "--spool-dir", "must-not-create"]) == 1
    assert "continuous_http_requires_linux" in capsys.readouterr().err


LINUX_HTTP = pytest.mark.skipif(sys.platform != "linux", reason="Owned continuous HTTP worker requires Linux")


def tls_material(path, *, hostname="localhost"):
    """A fresh synthetic self-signed server certificate, never a user's key."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(datetime.now(UTC) - timedelta(minutes=5))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    certificate, key_file = path / "public-ca.pem", path / "synthetic-server-key.pem"
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    key_file.chmod(0o600)
    return certificate, key_file


@contextmanager
def tls_simulator(path, pages, *, hostname="localhost", total_timeout=3):
    cert, key = tls_material(path, hostname=hostname)
    vendor = Iterator(pages)
    vendor.delay_mode = ""
    vendor.trickle = 0.1
    vendor.arrived, vendor.closed, vendor.halt = threading.Event(), threading.Event(), threading.Event()
    vendor.delivered, vendor.drained = [], threading.Event()
    vendor.config_delay = False
    vendor.config_arrived, vendor.config_closed = threading.Event(), threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == "/api/v1/agent/config":
                assert self.headers["X-API-Key"] == TOKEN
                vendor.config_arrived.set()
                if vendor.config_delay:
                    try:
                        for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"x" * 500:
                            if vendor.halt.wait(vendor.trickle):
                                return
                            self.connection.sendall(bytes([byte]))
                    except (OSError, ssl.SSLError):
                        pass
                    finally:
                        vendor.config_closed.set()
                    return
                body = json.dumps({"legacy": False, "collector_id": "synthetic", "tenant_id": "synthetic-tenant",
                                   "allowed_source_types": ["casb"], "ingestion_max_age_days": 365}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            assert self.headers["Netskope-API-Token"] == TOKEN
            query = parse_qs(self.path.split("?", 1)[1])
            operation, index = query["operation"][0], query["index"][0]
            vendor.calls.append((operation, index))
            if operation == "next":
                vendor.position += 1
            elif operation != "resend":
                vendor.position = 0
            vendor.arrived.set()
            body = vendor.pages[vendor.position] if 0 <= vendor.position < len(vendor.pages) else page([])
            status, headers = 200, {}
            if vendor.response:
                status, headers, body = vendor.response
            try:
                if vendor.delay_mode == "headers":
                    # Individual receives keep succeeding; only the outer absolute
                    # process deadline can stop this incomplete header stream.
                    for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"x" * 500:
                        if vendor.halt.wait(vendor.trickle):
                            return
                        self.connection.sendall(bytes([byte]))
                    return
                self.send_response(status)
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(body)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                if vendor.delay_mode == "body":
                    for byte in body:
                        if vendor.halt.wait(vendor.trickle):
                            return
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                else:
                    self.wfile.write(body)
            except (OSError, ssl.SSLError):
                pass
            finally:
                vendor.closed.set()

        def do_POST(self):
            assert self.path == "/api/v1/ingest/events" and self.headers["X-API-Key"] == TOKEN
            size = int(self.headers["Content-Length"])
            assert size <= 2 * 1024 * 1024
            events = json.loads(self.rfile.read(size))["events"]
            vendor.delivered.extend(events)
            body = json.dumps({"tenant_id": "synthetic-tenant", "received": len(events)}).encode()
            self.send_response(202)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            vendor.drained.set()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    serving.start()
    origin = "https://localhost:" + str(server.server_port)
    client = NetskopeClient(origin, TOKEN, ca_file=str(cert), total_timeout=total_timeout)
    try:
        yield vendor, client, cert
    finally:
        client.close()
        vendor.halt.set()
        server.shutdown()
        server.server_close()
        serving.join(timeout=3)


@LINUX_HTTP
@pytest.mark.parametrize("stage", ["headers", "body"])
def test_real_tls_slow_trickle_deadline_reaps_before_return(tmp_path, stage):
    with tls_simulator(tmp_path / "tls", [page([row()])], total_timeout=2) as (vendor, client, _cert):
        vendor.delay_mode = stage
        started = time.monotonic()
        with pytest.raises(NetskopeError) as caught:
            client.fetch_projected("1770000000", "owned", collector_id="synthetic", site_id="site")
        assert caught.value.retryable and time.monotonic() - started < 2.5
        assert vendor.arrived.is_set() and vendor.closed.wait(2)
        assert not any(thread.name.startswith("bounded-http-") for thread in threading.enumerate())


@LINUX_HTTP
@pytest.mark.parametrize("phase", ["epoch", "pending_next"])
def test_real_tls_child_timeout_restarts_with_correct_cursor_intent(tmp_path, phase):
    clock = Clock()
    state = tmp_path / "private"
    with tls_simulator(tmp_path / "tls", [page([row(1)]), page([row(2)])], total_timeout=2) as (
            vendor, client, _cert):
        actual = replace(binding(), vendor_origin=client.origin)
        with ContinuousSpool(state, binding=actual) as spool:
            current = collector(client, spool, clock)
            if phase == "pending_next":
                assert current.step() == 1
                clock.advance()
            vendor.delay_mode = "body"
            with pytest.raises(NetskopeError) as caught:
                current.step()
            assert caught.value.retryable and current.state["phase"] == phase
            assert vendor.closed.wait(2)
        vendor.delay_mode = ""
        clock.advance()
        with ContinuousSpool(state, binding=actual) as spool:
            assert collector(client, spool, clock).step() == 1
            assert vendor.calls[-1][0] == ("1770000000" if phase == "epoch" else "resend")
            for body in payloads(spool):
                assert b"CANARY" not in body and TOKEN.encode() not in body


@LINUX_HTTP
def test_real_tls_ca_and_hostname_are_verified_and_ssl_env_is_ignored(tmp_path, monkeypatch):
    with tls_simulator(tmp_path / "tls", [page([row()])]) as (vendor, client, cert):
        projected = client.fetch_projected("1770000000", "owned", collector_id="synthetic", site_id="site")
        assert projected.event_count == 1 and b"CANARY" not in b"".join(projected.batches)
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        untrusted = NetskopeClient(client.origin, TOKEN, total_timeout=3)
        try:
            with pytest.raises(NetskopeError):
                untrusted.fetch_projected("next", "owned", collector_id="synthetic", site_id="site")
        finally:
            untrusted.close()
        assert len(vendor.calls) == 1
    with tls_simulator(tmp_path / "wrong-san", [page([row()])], hostname="wrong.example.test") as (
            vendor, client, _cert):
        with pytest.raises(NetskopeError):
            client.fetch_projected("1770000000", "owned", collector_id="synthetic", site_id="site")
        assert not vendor.calls


@LINUX_HTTP
@pytest.mark.parametrize("headers,body", [
    ({"Content-Length": "1025"}, b""),
    ({}, b"x" * 1025),
    ({"Content-Encoding": "gzip"}, gzip.compress(b"x" * 5000)),
    ({"Content-Encoding": "gzip"}, b"badgzip"),
    ({"Content-Encoding": "br"}, b""),
    ({"Too-Large": "x" * 33000}, b""),
])
def test_real_tls_finite_wire_headers_and_gzip_limits(tmp_path, headers, body):
    with tls_simulator(tmp_path / "tls", [page([row()])]) as (vendor, client, _cert):
        client.max_bytes = 1024
        vendor.response = 200, headers, body
        with pytest.raises(NetskopeError):
            client.fetch_projected("1770000000", "owned", collector_id="synthetic", site_id="site")
        assert len(vendor.calls) == 1


@LINUX_HTTP
def test_real_tls_redirect_refused_gzip_supported_retry_after_preserved(tmp_path):
    with tls_simulator(tmp_path / "tls", [page([row()])]) as (vendor, client, _cert):
        vendor.response = 302, {"Location": "https://credential-thief.example.test"}, b""
        with pytest.raises(NetskopeError) as caught:
            client.fetch_projected("1770000000", "owned", collector_id="synthetic", site_id="site")
        assert not caught.value.retryable and len(vendor.calls) == 1
        vendor.response = 200, {"Content-Encoding": "gzip"}, gzip.compress(page([row()]))
        projected = client.fetch_projected("1770000000", "owned", collector_id="synthetic", site_id="site")
        assert projected.event_count == 1 and b"CANARY" not in b"".join(projected.batches)
        vendor.response = 429, {"Retry-After": "2", "RateLimit-Reset": "3"}, b"SECRET_RESPONSE_CANARY"
        with pytest.raises(NetskopeError) as caught:
            client.fetch_projected("next", "owned", collector_id="synthetic", site_id="site")
        assert caught.value.retryable and caught.value.delay == 3 and "CANARY" not in str(caught.value)


@LINUX_HTTP
def test_real_tls_malformed_projection_never_returns_or_queues_raw_records(tmp_path):
    clock = Clock()
    with tls_simulator(tmp_path / "tls", [page([row(1), row(2, timestamp=True)])]) as (vendor, client, _cert):
        actual = replace(binding(), vendor_origin=client.origin)
        with ContinuousSpool(tmp_path / "private", binding=actual) as spool:
            current = collector(client, spool, clock)
            with pytest.raises(NetskopeError) as caught:
                current.step()
            assert not caught.value.retryable and not payloads(spool)
            assert current.state["halted"] == "vendor_protocol_rejected" and len(vendor.calls) == 1
        for path in (tmp_path / "private").iterdir():
            if path.is_file():
                assert b"CANARY" not in path.read_bytes() and TOKEN.encode() not in path.read_bytes()


def cli_arguments(origin, certificate, token_file, state, *, once=False):
    result = [sys.executable, "-m", "shadai.collectors.casb.netskope", "--vendor-origin", origin,
              "--vendor-ca-file", str(certificate), "--token-file", str(token_file),
              "--api-url", origin, "--ca-file", str(certificate), "--api-key-file", str(token_file),
              "--collector-id", "synthetic", "--site-id", "site", "--start-epoch", "1770000000",
              "--spool-dir", str(state)]
    return result + (["--once"] if once else [])


def cli_environment():
    env = {name: os.environ[name] for name in ("PATH", "TMPDIR") if name in os.environ}
    env["PYTHONPATH"] = "src:agent"
    env["HTTP_PROXY"] = "http://must-not-be-used.example.test:1234"
    env["HTTPS_PROXY"] = env["HTTP_PROXY"]
    return env


def private_token(tmp_path):
    directory = tmp_path / "private-credentials"
    directory.mkdir(mode=0o700)
    path = directory / "synthetic-token"
    path.write_text(TOKEN, encoding="utf-8")
    path.chmod(0o600)
    return path


def wait_checkpoint(path, predicate, *, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with sqlite3.connect("file:" + str(path / "delivery.sqlite3") + "?mode=ro", uri=True) as db:
                row = db.execute("SELECT payload FROM continuous_checkpoint WHERE id=1").fetchone()
                count = db.execute("SELECT count(*) FROM batches").fetchone()[0]
            if row and predicate(json.loads(row[0]), count):
                return True
        except sqlite3.Error:
            pass
        time.sleep(0.05)
    return False


@LINUX_HTTP
def test_real_tls_cli_once_and_sigterm_wait_with_same_shared_worker(tmp_path):
    token_file = private_token(tmp_path)
    state = tmp_path / "state"
    with tls_simulator(tmp_path / "tls", [page([row()], 300)]) as (vendor, client, cert):
        child = subprocess.Popen(cli_arguments(client.origin, cert, token_file, state), env=cli_environment(),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert vendor.drained.wait(10)
            assert wait_checkpoint(state, lambda checkpoint, count: checkpoint["phase"] == "ready" and count == 0)
            started = time.monotonic()
            child.send_signal(signal.SIGTERM)
            stdout, stderr = child.communicate(timeout=5)
            assert child.returncode == 0 and time.monotonic() - started < 5
            assert b"CANARY" not in stdout + stderr and TOKEN.encode() not in stdout + stderr
            assert len(vendor.calls) == 1 and len(vendor.delivered) == 1
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)
        # A separate new owned volume exercises the actual --once entrypoint.
        result = subprocess.run(cli_arguments(client.origin, cert, token_file, tmp_path / "once", once=True),
                                env=cli_environment(), capture_output=True, timeout=15, check=False)
        assert result.returncode == 0, "synthetic TLS --once failed"
        assert len(vendor.calls) == 2 and len(vendor.delivered) == 2


@LINUX_HTTP
def test_real_tls_cli_sigterm_cancels_initial_binding_discovery(tmp_path):
    token_file = private_token(tmp_path)
    state = tmp_path / "state"
    with tls_simulator(tmp_path / "tls", [page([row()])]) as (vendor, client, cert):
        vendor.config_delay = True
        child = subprocess.Popen(cli_arguments(client.origin, cert, token_file, state), env=cli_environment(),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert vendor.config_arrived.wait(10)
            child.send_signal(signal.SIGTERM)
            stdout, stderr = child.communicate(timeout=5)
            assert child.returncode == 0 and vendor.config_closed.wait(2)
            assert not vendor.calls and not state.exists()
            assert b"CANARY" not in stdout + stderr and TOKEN.encode() not in stdout + stderr
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)


@LINUX_HTTP
@pytest.mark.parametrize("phase", ["epoch", "pending_next"])
def test_real_tls_parent_death_kills_worker_then_restart_recovers_intent(tmp_path, phase):
    token_file = private_token(tmp_path)
    state = tmp_path / "state"
    with tls_simulator(tmp_path / "tls", [page([row(1)]), page([row(2)])]) as (vendor, client, cert):
        actual = replace(binding(), vendor_origin=client.origin,
                         target=client.origin + "/api/v1/ingest/events")
        if phase == "pending_next":
            with ContinuousSpool(state, binding=actual) as spool:
                NetskopeCollector(client, spool, start_epoch=1770000000).step()
        vendor.delay_mode = "body"
        vendor.arrived.clear()
        vendor.closed.clear()
        child = subprocess.Popen(cli_arguments(client.origin, cert, token_file, state), env=cli_environment(),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert vendor.arrived.wait(10)
            assert wait_checkpoint(state, lambda checkpoint, _count: checkpoint["phase"] == phase)
            children = Path("/proc", str(child.pid), "task", str(child.pid), "children").read_text().split()
            assert len(children) == 1
            worker_pid = int(children[0])
            child.kill()
            stdout, stderr = child.communicate(timeout=5)
            assert b"CANARY" not in stdout + stderr and TOKEN.encode() not in stdout + stderr
            assert vendor.closed.wait(2), "owned worker retained its vendor connection after parent death"
            status = Path("/proc", str(worker_pid), "status")
            deadline, terminated = time.monotonic() + 2, False
            while time.monotonic() < deadline:
                try:
                    terminated = "State:\tZ" in status.read_text()
                except FileNotFoundError:
                    terminated = True
                if terminated:
                    break
                time.sleep(0.05)
            assert terminated
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)
        vendor.delay_mode = ""
        result = subprocess.run(cli_arguments(client.origin, cert, token_file, state, once=True),
                                env=cli_environment(), capture_output=True, timeout=15, check=False)
        assert result.returncode == 0, "synthetic parent-death recovery failed"
        assert vendor.calls[-1][0] == ("1770000000" if phase == "epoch" else "resend")
        assert "CANARY" not in json.dumps(vendor.delivered)
