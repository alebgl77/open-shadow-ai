"""Local worker framing, unsupported-platform refusal and hostile IPC ownership."""

import os
import subprocess
import sys
import threading
import time

import pytest

from shadai.utils import bounded_http
from shadai.utils.bounded_http import BoundedHTTPError, Deadline, HTTPRunner, decode_result, encode_result


@pytest.mark.parametrize("control", [{"kind": "ack", "extra": "secret"}, {"kind": "binding"},
                                     {"kind": "error", "code": "arbitrary raw text"}])
def test_parent_rejects_noncanonical_worker_control(control):
    with pytest.raises(BoundedHTTPError, match="invalid_worker_result"):
        decode_result(b"".join(encode_result(control)), "MANAGED_ACK")


def test_frames_have_strict_caps_and_no_trailing_data():
    encoded = b"".join(encode_result({"kind": "ack"}))
    assert decode_result(encoded, "MANAGED_ACK") == {"kind": "ack"}
    for bad in (encoded[:-1], encoded + b"extra", b"bad magic", encoded + b"\x00\x00\x00\x00"):
        with pytest.raises(BoundedHTTPError):
            decode_result(bad, "MANAGED_ACK")
    with pytest.raises(BoundedHTTPError, match="http_control_limit"):
        bounded_http.pack_control({"canary": "x" * 8192})


def test_invalid_canonical_page_frame_is_a_fixed_worker_error():
    raw = b"".join(encode_result({"kind": "page", "batch_count": 1, "event_count": 1,
                                 "wait_seconds": 0}, [b'{"events":[{"bad":"private-canary"}]}']))
    with pytest.raises(BoundedHTTPError, match="^invalid_worker_result$"):
        decode_result(raw, "NETSKOPE_PAGE")


def test_unsupported_runtime_fails_before_process_or_network(monkeypatch):
    monkeypatch.setattr(bounded_http.sys, "platform", "win32")
    def forbidden(*args, **kwargs):
        raise AssertionError("No unsupported process may start")
    monkeypatch.setattr(bounded_http.subprocess, "Popen", forbidden)
    with pytest.raises(BoundedHTTPError, match="continuous_http_requires_linux"):
        HTTPRunner().request("MANAGED_CONFIG", {})


@pytest.fixture
def hostile_worker(monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("Actual continuous worker ownership requires Linux")
    original = subprocess.Popen
    observed = []
    def choose(script):
        def launch(args, **kwargs):
            assert args[1:5] == ["-I", "-B", "-m", "shadai.utils.bounded_http_worker"]
            assert set(kwargs["env"]) == {"PATH", "LANG", "LC_ALL"}
            assert kwargs["shell"] is False and kwargs["close_fds"] is True
            child = original([sys.executable, "-I", "-B", "-c", script], **kwargs)
            observed.append(child)
            return child
        monkeypatch.setattr(bounded_http.subprocess, "Popen", launch)
        return observed
    return choose


@pytest.mark.parametrize("kind", ["never-read", "half-frame", "no-eof", "nonzero", "overflow"])
def test_hostile_ipc_never_outlives_request_or_falsely_acks(hostile_worker, kind):
    script = "import time; time.sleep(10)"
    if kind == "half-frame":
        script = "import os,time;os.write(1,b'SHADAIHTTP1\\n\\x00');time.sleep(10)"
    elif kind == "no-eof":
        script = ("import os,time;from shadai.utils.bounded_http import encode_result;"
                  "os.write(1,b''.join(encode_result({'kind':'ack'})));time.sleep(10)")
    elif kind == "nonzero":
        script = "import sys;sys.stdin.buffer.read();sys.exit(47)"
    elif kind == "overflow":
        script = "import os;\nwhile True: os.write(1,b'x'*65536)"
    children = hostile_worker(script)
    runner = HTTPRunner()
    began = time.monotonic()
    with pytest.raises(BoundedHTTPError):
        runner.request("MANAGED_ACK", {}, body=b"x" * bounded_http.MAX_BODY,
                       deadline=Deadline(2 if kind == "overflow" else 1))
    assert time.monotonic() - began < 3
    assert len(children) == 1 and children[0].poll() is not None
    assert not runner.poisoned
    assert not any(thread.name in {"bounded-http-writer", "bounded-http-reader"}
                   for thread in threading.enumerate())
    runner.close()


def test_repeated_deadlines_do_not_leak_pids_threads_or_fds(hostile_worker):
    children = hostile_worker("import time;time.sleep(10)")
    before = len(os.listdir("/proc/self/fd"))
    runner = HTTPRunner()
    for _ in range(3):
        with pytest.raises(BoundedHTTPError):
            runner.request("MANAGED_ACK", {}, body=b"x" * bounded_http.MAX_BODY, deadline=Deadline(1))
    assert all(child.poll() is not None for child in children)
    assert len(os.listdir("/proc/self/fd")) <= before + 1
    assert not any(t.name.startswith("bounded-http-") for t in threading.enumerate())
    runner.close()


def test_concurrent_request_has_no_queue_and_close_cancels_active_worker(hostile_worker):
    children = hostile_worker("import time;time.sleep(10)")
    runner, errors = HTTPRunner(), []
    def active():
        try:
            runner.request("MANAGED_CONFIG", {}, deadline=Deadline(3))
        except BoundedHTTPError as error:
            errors.append(error.reason)
    thread = threading.Thread(target=active)
    thread.start()
    until = time.monotonic() + 2
    while not children and time.monotonic() < until:
        time.sleep(0.01)
    assert children
    with pytest.raises(BoundedHTTPError, match="http_worker_busy"):
        runner.request("MANAGED_CONFIG", {})
    runner.close()
    thread.join(timeout=1)
    assert not thread.is_alive() and errors == ["http_request_cancelled"]
    assert all(child.poll() is not None for child in children)


@pytest.mark.parametrize("abort", ["deadline", "stop", "cancel"])
def test_abort_during_owned_spawn_sends_no_input_and_starts_no_pipe_threads(monkeypatch, abort):
    if not sys.platform.startswith("linux"):
        pytest.skip("Actual continuous worker spawn requires Linux")
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.05)
    runner, stop, children, starts, writes = HTTPRunner(), threading.Event(), [], [], []
    deadline = Deadline(1)
    original_spawn, original_start = subprocess.Popen, threading.Thread.start

    class ObservedInput:
        def __init__(self, pipe):
            self.pipe = pipe

        def write(self, value):
            writes.append(len(value))
            return self.pipe.write(value)

        def close(self):
            self.pipe.close()

        @property
        def closed(self):
            return self.pipe.closed

    def spawn(args, **kwargs):
        child = original_spawn(args, **kwargs)
        child.stdin = ObservedInput(child.stdin)
        children.append(child)
        if abort == "deadline":
            time.sleep(max(0, deadline.work - time.monotonic()) + 0.02)
        elif abort == "stop":
            stop.set()
        else:
            runner.cancel_active()
        return child

    def start(thread):
        starts.append(thread.name)
        return original_start(thread)

    monkeypatch.setattr(bounded_http.subprocess, "Popen", spawn)
    monkeypatch.setattr(threading.Thread, "start", start)
    control = {"url": f"http://127.0.0.1:{listener.getsockname()[1]}", "key": "synthetic-key",
               "collector_id": "collector", "source_type": "instrumented", "ca_file": None,
               "allow_http_loopback": True}
    try:
        with pytest.raises(BoundedHTTPError):
            runner.request("MANAGED_CONFIG", control, deadline=deadline, stop=stop)
        assert children and children[0].poll() is not None
        assert children[0].stdin.closed and children[0].stdout.closed
        assert starts == [] and writes == []
        with pytest.raises(TimeoutError):
            listener.accept()
        assert not runner.poisoned
    finally:
        runner.close()
        listener.close()


def test_managed_parent_constructs_no_http_or_tls_and_rotation_shares_deadline(monkeypatch):
    from shadai.utils.continuous_delivery import ManagedEventTransport

    observed = []
    class Runner:
        poisoned = False
        def request(self, operation, control, **kwargs):
            observed.append((operation, kwargs["deadline"]))
            if operation == "MANAGED_CONFIG":
                return {"kind": "binding", "collector_id": "collector", "tenant_id": "tenant", "max_age_days": 7}
            return {"kind": "ack"}
        def close(self):
            pass
        def cancel_active(self):
            pass
    def forbidden(*args, **kwargs):
        raise AssertionError("TLS/HTTP construction belongs exclusively to the worker")
    monkeypatch.setenv("SSL_CERT_FILE", "/must-not-open-user-file")
    monkeypatch.setattr("ssl.create_default_context", forbidden)
    monkeypatch.setattr("httpx.Client", forbidden)
    transport = ManagedEventTransport("https://synthetic.test", "first-key", source_type="instrumented",
                                     http_runner=Runner(), key_loader=lambda: "rotated-key")
    assert transport.discover_binding("collector")
    from test_continuous_delivery import canonical_batch

    transport.send(canonical_batch())
    assert [op for op, _ in observed] == ["MANAGED_CONFIG", "MANAGED_CONFIG", "MANAGED_ACK"]
    assert observed[1][1] is observed[2][1]
    assert observed[0][1] is not observed[1][1]
    transport.close()
