"""Actual Linux worker deadlines at public socket calls and parent-arm refusal."""

import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from shadai.utils import bounded_http
from shadai.utils.bounded_http import BoundedHTTPError, Deadline, HTTPRunner

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Actual worker stages require Linux")
WRAPPER = Path(__file__).parent / "helpers" / "bounded_http_stage_worker.py"


@pytest.fixture
def local_server():
    """One owned loopback listener with a hard stop, storing counts only."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.05)
    halt, requested = threading.Event(), threading.Event()
    accepted = []
    cutoff = time.monotonic() + 8

    def serve():
        while not halt.is_set() and time.monotonic() < cutoff:
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            accepted.append(True)
            with connection:
                connection.settimeout(0.05)
                while not halt.is_set() and time.monotonic() < cutoff:
                    try:
                        if connection.recv(4096):
                            requested.set()
                        break
                    except TimeoutError:
                        continue
                    except OSError:
                        break

    thread = threading.Thread(target=serve, name="local-http-stage-server", daemon=False)
    thread.start()
    try:
        yield listener.getsockname()[1], accepted, requested
    finally:
        halt.set()
        listener.close()
        thread.join(timeout=1)
        assert not thread.is_alive()


@pytest.fixture
def stage_worker(monkeypatch, tmp_path):
    original = subprocess.Popen
    children = []

    def choose(stage):
        marker = tmp_path / (stage + ".stage")

        def launch(args, **kwargs):
            assert args == [os.path.abspath(sys.executable), "-I", "-B", "-m",
                            "shadai.utils.bounded_http_worker", str(os.getpid())]
            assert set(kwargs["env"]) == {"PATH", "LANG", "LC_ALL"}
            assert kwargs["shell"] is False and kwargs["close_fds"] is True
            child = original([args[0], "-I", "-B", str(WRAPPER), args[-1], stage, str(marker)], **kwargs)
            children.append(child)
            return child

        monkeypatch.setattr(bounded_http.subprocess, "Popen", launch)
        return marker, children

    try:
        yield choose
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=2)


@pytest.mark.parametrize("stage", ["dns", "connect", "write"])
def test_actual_socket_stall_is_killed_and_reaped_before_deadline_return(local_server, stage_worker, stage):
    port, accepted, requested = local_server
    marker, children = stage_worker(stage)
    control = {"url": f"http://127.0.0.1:{port}", "key": "synthetic-stage-key", "collector_id": "collector",
               "source_type": "instrumented", "ca_file": None, "allow_http_loopback": True}
    runner = HTTPRunner()
    began = time.monotonic()
    try:
        with pytest.raises(BoundedHTTPError, match="^http_total_timeout$"):
            runner.request("MANAGED_CONFIG", control, deadline=Deadline(2))
        elapsed = time.monotonic() - began
        assert marker.read_text(encoding="ascii") == stage, "The actual worker did not enter the requested stage"
        assert elapsed <= 2.25
        assert len(children) == 1 and children[0].returncode == -signal.SIGKILL
        assert children[0].stdin.closed and children[0].stdout.closed
        assert not any(t.name.startswith("bounded-http-") for t in threading.enumerate())
        assert not runner.poisoned
        assert not requested.wait(0.15), "The killed local worker sent a delayed request"
        assert len(accepted) == (1 if stage == "write" else 0)
    finally:
        runner.close()


@pytest.mark.parametrize("stage", ["prctl-refused", "wrong-parent"])
def test_actual_worker_refuses_arm_failure_before_stdin_or_network(tmp_path, local_server, stage):
    _, accepted, requested = local_server
    marker = tmp_path / (stage + ".stage")
    child = subprocess.Popen(
        [os.path.abspath(sys.executable), "-I", "-B", str(WRAPPER), str(os.getpid()), stage, str(marker)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        shell=False, close_fds=True, env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
    )
    try:
        # Keep the empty input pipe open: an input read would block instead of reaching EOF.
        assert child.wait(timeout=2) == 78
        assert marker.read_text(encoding="ascii") == stage
        assert not marker.with_suffix(".stdin").exists()
        assert not marker.with_suffix(".network").exists()
        assert child.stdout.read(1) == b""
        assert not accepted and not requested.is_set()
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=2)
        child.stdin.close()
        child.stdout.close()


def test_actual_parent_dies_before_arm_and_adopted_worker_is_reaped_without_input(tmp_path, local_server):
    _, accepted, requested = local_server
    marker = tmp_path / "before-arm.stage"
    supervisor = subprocess.Popen(
        [os.path.abspath(sys.executable), "-I", "-B", str(WRAPPER), "0", "race-supervisor", str(marker)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        shell=False, close_fds=True, env={"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
    )
    try:
        assert supervisor.wait(timeout=5) == 0
        assert marker.read_text(encoding="ascii") == "before-arm"
        assert marker.with_suffix(".result").read_text(encoding="ascii") == "parent-race-reaped"
        assert not marker.with_suffix(".stdin").exists()
        assert not marker.with_suffix(".network").exists()
        assert supervisor.stdout.read(1) == b""
        assert not accepted and not requested.is_set()
    finally:
        if supervisor.poll() is None:
            supervisor.kill()
        supervisor.wait(timeout=1)
        supervisor.stdout.close()
